//! Streaming, layer-by-layer OCI image disk unpacker for the disposable
//! hosted `standard` pull+unpack KVM VM
//! (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Each compressed layer is staged once in a reusable single-layer scratch
//! file, verified for its exact compressed SHA-256 and uncompressed diff-ID
//! under tight hosted budgets (20 GiB total unpacked, 500k entries), and
//! applied through `setup_apply::ConfinedLowerWriter` (`openat2` confinement).
//! The caller can truncate the scratch file immediately after each layer, so
//! peak scratch overhead is one layer rather than two full copies of the image.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;
use oci_spec::image::ImageConfiguration;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::guest::hosted_oci::DiskOciMeta;
use crate::image_disk::{BuildId, IMAGE_CONFIG_FILE, IMAGE_META_FILE, image_disk_id};
use crate::setup_apply::{ConfinedLowerWriter, SetupApplyError};
use crate::setup_archive::{ArchiveError, StreamError, TarImageBudget};
use crate::zstd_stream::MultiZstdDecoder;
use crate::{LayerEncoding, MAX_SETUP_CONFIG_BYTES, SetupArchitecture, Sha256Value};

const UNPACK_READ_BUFFER_BYTES: usize = 256 * 1024;

/// Default hosted arbitrary-OCI unpacked rootfs cap (20 GiB, sparse on thin-LVM).
pub const HOSTED_MAX_UNPACKED_IMAGE_BYTES: u64 = 20 * 1024 * 1024 * 1024;
/// Default hosted arbitrary-OCI single-layer unpacked cap (20 GiB).
pub const HOSTED_MAX_UNPACKED_LAYER_BYTES: u64 = 20 * 1024 * 1024 * 1024;
/// Default hosted arbitrary-OCI maximum file/directory/link entry count.
pub const HOSTED_MAX_IMAGE_ENTRIES: u64 = 500_000;

/// Resource bounds enforced while streaming and unpacking an arbitrary OCI image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OciUnpackLimits {
    pub max_layer_uncompressed_bytes: u64,
    pub max_image_uncompressed_bytes: u64,
    pub max_image_entries: u64,
}

impl OciUnpackLimits {
    pub const HOSTED_DEFAULT: Self = Self {
        max_layer_uncompressed_bytes: HOSTED_MAX_UNPACKED_LAYER_BYTES,
        max_image_uncompressed_bytes: HOSTED_MAX_UNPACKED_IMAGE_BYTES,
        max_image_entries: HOSTED_MAX_IMAGE_ENTRIES,
    };
}

#[derive(Debug, Error)]
pub enum OciUnpackError {
    #[error("compressed layer ended before its declared descriptor size")]
    TruncatedLayer,
    #[error("compressed layer SHA-256 digest differs from its OCI descriptor")]
    CompressedDigestMismatch,
    #[error("uncompressed layer diff ID differs from the OCI image configuration")]
    LayerDiffIdMismatch,
    #[error("OCI layer exceeds the uncompressed per-layer limit")]
    LayerExpansionLimit,
    #[error("OCI image exceeds the total uncompressed rootfs limit")]
    ImageExpansionLimit,
    #[error("OCI image exceeds the maximum entry count")]
    ImageEntryLimit,
    #[error("OCI image config.json is missing, oversized, or invalid")]
    InvalidConfig,
    #[error("OCI archive verification failed: {0}")]
    Archive(String),
    #[error("OCI layer application failed: {0}")]
    Apply(String),
    #[error("I/O error during OCI image disk unpack: {0}")]
    Io(#[from] io::Error),
}

impl From<ArchiveError> for OciUnpackError {
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error.to_string())
    }
}

impl From<SetupApplyError> for OciUnpackError {
    fn from(error: SetupApplyError) -> Self {
        Self::Apply(error.to_string())
    }
}

/// Streams verified OCI layers one by one into `<image_dir>/lower`, then
/// writes `config.json`, `meta.json`, `syncfs`, and `rootfs.complete`.
pub struct StreamingImageDiskUnpacker {
    image_dir: PathBuf,
    limits: OciUnpackLimits,
    writer: ConfinedLowerWriter,
    tar_budget: TarImageBudget,
    total_uncompressed_bytes: u64,
}

impl StreamingImageDiskUnpacker {
    pub fn begin(image_dir: &Path, limits: OciUnpackLimits) -> Result<Self, OciUnpackError> {
        let writer = ConfinedLowerWriter::begin(image_dir)?;
        Ok(Self {
            image_dir: image_dir.to_owned(),
            limits,
            writer,
            tar_budget: TarImageBudget::default(),
            total_uncompressed_bytes: 0,
        })
    }

    pub fn total_uncompressed_bytes(&self) -> u64 {
        self.total_uncompressed_bytes
    }

    /// Verify a single staged compressed layer file (compressed digest,
    /// uncompressed diff-ID, tar safety + hosted budgets) and unpack it into
    /// `<image_dir>/lower`.
    pub fn apply_verified_layer(
        &mut self,
        compressed: &mut File,
        expected_compressed_size: u64,
        expected_compressed_sha256: Sha256Value,
        expected_diff_id: Sha256Value,
        encoding: LayerEncoding,
    ) -> Result<u64, OciUnpackError> {
        let actual_len = compressed.seek(SeekFrom::End(0))?;
        if actual_len != expected_compressed_size {
            return Err(OciUnpackError::TruncatedLayer);
        }
        compressed.seek(SeekFrom::Start(0))?;
        self.apply_verified_layer_reader(
            io::Read::by_ref(compressed),
            expected_compressed_size,
            expected_compressed_sha256,
            expected_diff_id,
            encoding,
        )
    }

    /// Stream-verify a single compressed layer from any sequential `Read`
    /// source (e.g. a live HTTP chunk channel or in-memory buffer, with zero
    /// scratch disk I/O) and unpack it into `<image_dir>/lower`.
    pub fn apply_verified_layer_reader<R: io::Read>(
        &mut self,
        reader: R,
        expected_compressed_size: u64,
        expected_compressed_sha256: Sha256Value,
        expected_diff_id: Sha256Value,
        encoding: LayerEncoding,
    ) -> Result<u64, OciUnpackError> {
        let remaining_image = self
            .limits
            .max_image_uncompressed_bytes
            .checked_sub(self.total_uncompressed_bytes)
            .ok_or(OciUnpackError::ImageExpansionLimit)?;
        let output_limit = self
            .limits
            .max_layer_uncompressed_bytes
            .min(remaining_image);
        let image_is_tighter = remaining_image <= self.limits.max_layer_uncompressed_bytes;
        if output_limit == 0 {
            return Err(OciUnpackError::ImageExpansionLimit);
        }

        // Hash the exact compressed byte stream, decompress, semantically
        // admit, and unpack into `<image_dir>/lower` in a single streaming
        // pass, eliminating the duplicate gzip/zstd decode while preserving
        // compressed-SHA-256, diff-ID, tar safety, whiteout, and budget checks.
        // Completion (`rootfs.complete`) is only published by `finish()` after
        // every layer passes all verifications.
        let buffered = BufReader::with_capacity(UNPACK_READ_BUFFER_BYTES, reader);
        let mut range = CompressedHashingReader::new(buffered.take(expected_compressed_size));
        let streamed = match encoding {
            LayerEncoding::Tar => self.writer.apply_layer_streaming(
                &mut range,
                output_limit,
                self.limits.max_image_entries,
                &mut self.tar_budget,
            ),
            LayerEncoding::Gzip => {
                let mut decoder = MultiGzDecoder::new(range);
                let outcome = self.writer.apply_layer_streaming(
                    &mut decoder,
                    output_limit,
                    self.limits.max_image_entries,
                    &mut self.tar_budget,
                );
                range = decoder.into_inner();
                outcome
            }
            LayerEncoding::Zstd => {
                let mut decoder = MultiZstdDecoder::new(range);
                let outcome = self.writer.apply_layer_streaming(
                    &mut decoder,
                    output_limit,
                    self.limits.max_image_entries,
                    &mut self.tar_budget,
                );
                range = decoder.into_inner();
                outcome
            }
        };
        // Check compressed SHA-256 before surfacing tar/decode errors so a
        // corrupted compressed blob is always reported as
        // `CompressedDigestMismatch`.
        let (actual_compressed_sha, remaining_limit) = range.drain_and_finalize()?;
        if remaining_limit != 0 {
            return Err(OciUnpackError::TruncatedLayer);
        }
        if actual_compressed_sha != expected_compressed_sha256 {
            return Err(OciUnpackError::CompressedDigestMismatch);
        }
        let streamed = match streamed {
            Ok(streamed) => streamed,
            Err(StreamError::Archive(ArchiveError::ExpansionLimit)) if image_is_tighter => {
                return Err(OciUnpackError::ImageExpansionLimit);
            }
            Err(StreamError::Archive(ArchiveError::ExpansionLimit)) => {
                return Err(OciUnpackError::LayerExpansionLimit);
            }
            Err(StreamError::ImageEntryCap) => return Err(OciUnpackError::ImageEntryLimit),
            Err(StreamError::Archive(error)) => return Err(OciUnpackError::from(error)),
            Err(StreamError::Consumer(error)) => return Err(OciUnpackError::from(error)),
            Err(StreamError::EntryDataNotConsumed) => {
                return Err(OciUnpackError::Apply(
                    SetupApplyError::EntryDataNotConsumed.to_string(),
                ));
            }
        };
        if streamed.digest != expected_diff_id {
            return Err(OciUnpackError::LayerDiffIdMismatch);
        }
        if self.tar_budget.entries() > self.limits.max_image_entries {
            return Err(OciUnpackError::ImageEntryLimit);
        }
        let new_total = self
            .total_uncompressed_bytes
            .checked_add(streamed.bytes)
            .filter(|total| *total <= self.limits.max_image_uncompressed_bytes)
            .ok_or(OciUnpackError::ImageExpansionLimit)?;

        self.writer.finish_layer()?;
        self.total_uncompressed_bytes = new_total;
        Ok(streamed.bytes)
    }

    /// Write `config.json` and `meta.json`, sync the filesystem, and publish
    /// `rootfs.complete` bound to `(image_disk_id, build_id)` as the final
    /// atomic commit step.
    pub fn finish(
        self,
        config_json: &[u8],
        manifest_sha256: Sha256Value,
        architecture: SetupArchitecture,
        build_id: BuildId,
    ) -> Result<Sha256Value, OciUnpackError> {
        if config_json.is_empty() || (config_json.len() as u64) > MAX_SETUP_CONFIG_BYTES {
            return Err(OciUnpackError::InvalidConfig);
        }
        ImageConfiguration::from_reader(config_json).map_err(|_| OciUnpackError::InvalidConfig)?;

        write_readonly_file(&self.image_dir.join(IMAGE_CONFIG_FILE), config_json)?;
        let meta = DiskOciMeta::for_build(manifest_sha256, architecture, build_id);
        let meta_bytes = serde_json::to_vec(&meta).map_err(|_| OciUnpackError::InvalidConfig)?;
        write_readonly_file(&self.image_dir.join(IMAGE_META_FILE), &meta_bytes)?;

        let disk_id = image_disk_id(manifest_sha256, architecture);
        self.writer.sync_and_publish_completion(disk_id, build_id)?;
        Ok(disk_id)
    }
}

/// Publish `config.json`, `meta.json` (recording ordered `erofs_layers`),
/// `syncfs`, and `rootfs.complete` onto the staging image disk when Phase-1
/// converted layers into per-layer `.erofs` blobs instead of unpacking into
/// `<image_dir>/lower`.
pub fn publish_erofs_image_metadata(
    image_dir: &Path,
    config_json: &[u8],
    manifest_sha256: Sha256Value,
    architecture: SetupArchitecture,
    build_id: BuildId,
    erofs_layers: Vec<String>,
) -> Result<Sha256Value, OciUnpackError> {
    if config_json.is_empty() || (config_json.len() as u64) > MAX_SETUP_CONFIG_BYTES {
        return Err(OciUnpackError::InvalidConfig);
    }
    if erofs_layers.is_empty()
        || erofs_layers.len() > crate::erofs_layer::MAX_EROFS_LAYER_DISKS
        || erofs_layers
            .iter()
            .any(|key| !crate::erofs_layer::is_valid_layer_digest(key))
    {
        return Err(OciUnpackError::InvalidConfig);
    }
    ImageConfiguration::from_reader(config_json).map_err(|_| OciUnpackError::InvalidConfig)?;

    let writer = ConfinedLowerWriter::begin(image_dir)?;
    write_readonly_file(&image_dir.join(IMAGE_CONFIG_FILE), config_json)?;
    let meta = DiskOciMeta::for_erofs_build(manifest_sha256, architecture, build_id, erofs_layers);
    let meta_bytes = serde_json::to_vec(&meta).map_err(|_| OciUnpackError::InvalidConfig)?;
    write_readonly_file(&image_dir.join(IMAGE_META_FILE), &meta_bytes)?;

    let disk_id = image_disk_id(manifest_sha256, architecture);
    writer.sync_and_publish_completion(disk_id, build_id)?;
    Ok(disk_id)
}

struct CompressedHashingReader<R> {
    inner: io::Take<R>,
    digest: Sha256,
}

impl<R: io::Read> CompressedHashingReader<R> {
    fn new(inner: io::Take<R>) -> Self {
        Self {
            inner,
            digest: Sha256::new(),
        }
    }

    /// Drain any remaining bytes up to `Take::limit()` (e.g. if `scan_tar`
    /// stopped early on an error or trailing bytes) and return the compressed
    /// SHA-256 along with any unconsumed limit (non-zero if the underlying
    /// file hit EOF early).
    fn drain_and_finalize(mut self) -> io::Result<(Sha256Value, u64)> {
        let mut buf = [0_u8; 64 * 1024];
        while self.inner.limit() > 0 {
            let read = self.inner.read(&mut buf)?;
            if read == 0 {
                break;
            }
            self.digest.update(&buf[..read]);
        }
        let remaining = self.inner.limit();
        Ok((
            Sha256Value::from_bytes(self.digest.finalize().into()),
            remaining,
        ))
    }
}

impl<R: io::Read> io::Read for CompressedHashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        if read > 0 {
            self.digest.update(&buf[..read]);
        }
        Ok(read)
    }
}

fn write_readonly_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let _ = std::fs::remove_file(path); // Remove stale staged copy if present.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;
    use crate::setup_apply::{COMPLETION_FILE, completion_bytes};

    fn tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let uid = u64::from(rustix::process::getuid().as_raw());
        let gid = u64::from(rustix::process::getgid().as_raw());
        let mut builder = tar::Builder::new(Vec::new());
        for (path, contents) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_path(path).unwrap();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(uid);
            header.set_gid(gid);
            header.set_mtime(1);
            header.set_size(contents.len() as u64);
            header.set_cksum();
            builder.append(&header, *contents).unwrap();
        }
        builder.finish().unwrap();
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn write_scratch(file: &mut File, bytes: &[u8]) {
        file.set_len(0).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(bytes).unwrap();
        file.flush().unwrap();
    }

    #[test]
    fn streams_gzip_and_zstd_layers_with_whiteout_and_commits_disk_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        let mut scratch = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(scratch_dir.path().join("layer.scratch"))
            .unwrap();

        let layer1_tar = tar_entries(&[("etc/hello.txt", b"old"), ("etc/remove-me.txt", b"bye")]);
        let layer1_gz = gzip(&layer1_tar);
        let layer1_diff = Sha256Value::calculate(&layer1_tar);

        let layer2_tar = tar_entries(&[
            ("etc/.wh.remove-me.txt", b""),
            ("etc/hello.txt", b"new-from-zstd"),
        ]);
        let layer2_zst = compress_to_vec(layer2_tar.as_slice(), CompressionLevel::Fastest);
        let layer2_diff = Sha256Value::calculate(&layer2_tar);

        let config = serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "Env": ["PATH=/usr/bin:/bin"] },
            "rootfs": {
                "type": "layers",
                "diff_ids": [format!("sha256:{layer1_diff}"), format!("sha256:{layer2_diff}")]
            }
        });
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let manifest = Sha256Value::calculate(b"manifest");
        let build_id = [0x42; 16];

        let mut unpacker =
            StreamingImageDiskUnpacker::begin(dir.path(), OciUnpackLimits::HOSTED_DEFAULT).unwrap();

        write_scratch(&mut scratch, &layer1_gz);
        unpacker
            .apply_verified_layer(
                &mut scratch,
                layer1_gz.len() as u64,
                Sha256Value::calculate(&layer1_gz),
                layer1_diff,
                LayerEncoding::Gzip,
            )
            .unwrap();

        // Reuse the same single-layer scratch file for layer 2.
        write_scratch(&mut scratch, &layer2_zst);
        unpacker
            .apply_verified_layer(
                &mut scratch,
                layer2_zst.len() as u64,
                Sha256Value::calculate(&layer2_zst),
                layer2_diff,
                LayerEncoding::Zstd,
            )
            .unwrap();

        let disk_id = unpacker
            .finish(&config_bytes, manifest, SetupArchitecture::Amd64, build_id)
            .unwrap();
        assert_eq!(disk_id, image_disk_id(manifest, SetupArchitecture::Amd64));
        assert_eq!(
            fs::read_to_string(dir.path().join("lower/etc/hello.txt")).unwrap(),
            "new-from-zstd"
        );
        assert!(!dir.path().join("lower/etc/remove-me.txt").exists());
        assert_eq!(
            fs::read(dir.path().join(COMPLETION_FILE)).unwrap(),
            completion_bytes(disk_id, Some(build_id))
        );
        assert_eq!(
            fs::read(dir.path().join(IMAGE_CONFIG_FILE)).unwrap(),
            config_bytes
        );
        let meta: DiskOciMeta =
            serde_json::from_slice(&fs::read(dir.path().join(IMAGE_META_FILE)).unwrap()).unwrap();
        assert_eq!(meta.manifest_sha256, manifest.to_string());
    }

    #[test]
    fn enforces_hosted_expansion_and_entry_limits_without_publishing_completion() {
        let dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        let mut scratch = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(scratch_dir.path().join("layer.scratch"))
            .unwrap();

        let big_tar = tar_entries(&[("a.bin", &vec![1_u8; 4096]), ("b.bin", &vec![2_u8; 4096])]);
        let big_zst = compress_to_vec(big_tar.as_slice(), CompressionLevel::Fastest);
        write_scratch(&mut scratch, &big_zst);

        let mut unpacker = StreamingImageDiskUnpacker::begin(
            dir.path(),
            OciUnpackLimits {
                max_layer_uncompressed_bytes: 2048,
                max_image_uncompressed_bytes: 2048,
                max_image_entries: 10,
            },
        )
        .unwrap();
        assert!(matches!(
            unpacker.apply_verified_layer(
                &mut scratch,
                big_zst.len() as u64,
                Sha256Value::calculate(&big_zst),
                Sha256Value::calculate(&big_tar),
                LayerEncoding::Zstd,
            ),
            Err(OciUnpackError::ImageExpansionLimit)
        ));
        assert!(!dir.path().join(COMPLETION_FILE).exists());

        let mut entry_capped = StreamingImageDiskUnpacker::begin(
            dir.path(),
            OciUnpackLimits {
                max_layer_uncompressed_bytes: 1024 * 1024,
                max_image_uncompressed_bytes: 1024 * 1024,
                max_image_entries: 1,
            },
        )
        .unwrap();
        assert!(matches!(
            entry_capped.apply_verified_layer(
                &mut scratch,
                big_zst.len() as u64,
                Sha256Value::calculate(&big_zst),
                Sha256Value::calculate(&big_tar),
                LayerEncoding::Zstd,
            ),
            Err(OciUnpackError::ImageEntryLimit)
        ));
        assert!(!dir.path().join(COMPLETION_FILE).exists());
    }

    #[test]
    fn inline_compressed_hash_reports_digest_mismatch_even_on_corrupt_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        let mut scratch = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(scratch_dir.path().join("corrupt.scratch"))
            .unwrap();

        let valid_tar = tar_entries(&[("etc/ok.txt", b"hello")]);
        let valid_gz = gzip(&valid_tar);
        let mut corrupt_gz = valid_gz.clone();
        corrupt_gz[0] ^= 0xff;
        corrupt_gz[1] ^= 0xff;
        write_scratch(&mut scratch, &corrupt_gz);

        let mut unpacker =
            StreamingImageDiskUnpacker::begin(dir.path(), OciUnpackLimits::HOSTED_DEFAULT).unwrap();
        assert!(matches!(
            unpacker.apply_verified_layer(
                &mut scratch,
                valid_gz.len() as u64,
                Sha256Value::calculate(&valid_gz),
                Sha256Value::calculate(&valid_tar),
                LayerEncoding::Gzip,
            ),
            Err(OciUnpackError::CompressedDigestMismatch)
        ));
    }

    #[test]
    fn single_pass_preserves_same_layer_entries_before_whiteout_and_opaque_marker() {
        let dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        let mut scratch = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(scratch_dir.path().join("layer.scratch"))
            .unwrap();

        let layer1_tar = tar_entries(&[
            ("etc/old.txt", b"lower-old"),
            ("etc/replaced.txt", b"lower-replaced"),
            ("etc/sub/stale.txt", b"lower-sub-stale"),
            ("var/drop.txt", b"lower-drop"),
            ("var/keep.txt", b"lower-keep"),
            ("opt/dir/stale.txt", b"lower-opt-stale"),
            ("opt/dir/nested/old.txt", b"lower-opt-nested"),
        ]);
        let layer1_gz = gzip(&layer1_tar);

        // Emit same-layer replacements BEFORE `.wh..wh..opq`, `.wh.<file>`,
        // and `.wh.<dir>` (directory whiteout after same-layer descendants).
        let layer2_tar = tar_entries(&[
            ("etc/replaced.txt", b"upper-replaced"),
            ("etc/sub/fresh.txt", b"upper-sub-fresh"),
            ("etc/.wh..wh..opq", b""),
            ("var/keep.txt", b"upper-keep"),
            ("var/.wh.keep.txt", b""),
            ("var/.wh.drop.txt", b""),
            ("opt/dir/fresh.txt", b"upper-opt-fresh"),
            ("opt/.wh.dir", b""),
        ]);
        let layer2_gz = gzip(&layer2_tar);

        let mut unpacker =
            StreamingImageDiskUnpacker::begin(dir.path(), OciUnpackLimits::HOSTED_DEFAULT).unwrap();

        write_scratch(&mut scratch, &layer1_gz);
        unpacker
            .apply_verified_layer(
                &mut scratch,
                layer1_gz.len() as u64,
                Sha256Value::calculate(&layer1_gz),
                Sha256Value::calculate(&layer1_tar),
                LayerEncoding::Gzip,
            )
            .unwrap();

        write_scratch(&mut scratch, &layer2_gz);
        unpacker
            .apply_verified_layer(
                &mut scratch,
                layer2_gz.len() as u64,
                Sha256Value::calculate(&layer2_gz),
                Sha256Value::calculate(&layer2_tar),
                LayerEncoding::Gzip,
            )
            .unwrap();

        assert!(!dir.path().join("lower/etc/old.txt").exists());
        assert!(!dir.path().join("lower/etc/sub/stale.txt").exists());
        assert_eq!(
            fs::read_to_string(dir.path().join("lower/etc/replaced.txt")).unwrap(),
            "upper-replaced"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("lower/etc/sub/fresh.txt")).unwrap(),
            "upper-sub-fresh"
        );
        assert!(!dir.path().join("lower/var/drop.txt").exists());
        assert_eq!(
            fs::read_to_string(dir.path().join("lower/var/keep.txt")).unwrap(),
            "upper-keep"
        );
        assert!(!dir.path().join("lower/opt/dir/stale.txt").exists());
        assert!(!dir.path().join("lower/opt/dir/nested/old.txt").exists());
        assert_eq!(
            fs::read_to_string(dir.path().join("lower/opt/dir/fresh.txt")).unwrap(),
            "upper-opt-fresh"
        );
    }

    #[test]
    fn single_pass_rejects_diff_id_mismatch_and_parent_traversal_without_completion() {
        let dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        let mut scratch = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(scratch_dir.path().join("layer.scratch"))
            .unwrap();

        let valid_tar = tar_entries(&[("etc/hello.txt", b"hello")]);
        let valid_gz = gzip(&valid_tar);
        write_scratch(&mut scratch, &valid_gz);

        let mut unpacker =
            StreamingImageDiskUnpacker::begin(dir.path(), OciUnpackLimits::HOSTED_DEFAULT).unwrap();
        assert!(matches!(
            unpacker.apply_verified_layer(
                &mut scratch,
                valid_gz.len() as u64,
                Sha256Value::calculate(&valid_gz),
                Sha256Value::calculate(b"wrong-diff-id"),
                LayerEncoding::Gzip,
            ),
            Err(OciUnpackError::LayerDiffIdMismatch)
        ));
        assert!(!dir.path().join(COMPLETION_FILE).exists());

        // Construct a raw tar header with a `..` traversal path.
        let mut raw_header = [0_u8; 512];
        let bad_name = b"etc/../escape.txt";
        raw_header[..bad_name.len()].copy_from_slice(bad_name);
        raw_header[100..108].copy_from_slice(b"0000644\0");
        raw_header[108..116].copy_from_slice(b"0000000\0");
        raw_header[116..124].copy_from_slice(b"0000000\0");
        raw_header[124..136].copy_from_slice(b"00000000000\0");
        raw_header[136..148].copy_from_slice(b"00000000001\0");
        raw_header[148..156].copy_from_slice(b"        ");
        raw_header[156] = b'0';
        raw_header[257..263].copy_from_slice(b"ustar\0");
        raw_header[263..265].copy_from_slice(b"00");
        let cksum: u32 = raw_header.iter().map(|b| u32::from(*b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        raw_header[148..156].copy_from_slice(cksum_str.as_bytes());
        let mut traversal_tar = Vec::with_capacity(1536);
        traversal_tar.extend_from_slice(&raw_header);
        traversal_tar.extend_from_slice(&[0_u8; 1024]);
        let traversal_gz = gzip(&traversal_tar);
        write_scratch(&mut scratch, &traversal_gz);

        let mut unpacker2 =
            StreamingImageDiskUnpacker::begin(dir.path(), OciUnpackLimits::HOSTED_DEFAULT).unwrap();
        assert!(matches!(
            unpacker2.apply_verified_layer(
                &mut scratch,
                traversal_gz.len() as u64,
                Sha256Value::calculate(&traversal_gz),
                Sha256Value::calculate(&traversal_tar),
                LayerEncoding::Gzip,
            ),
            Err(OciUnpackError::Archive(_))
        ));
        assert!(!dir.path().join(COMPLETION_FILE).exists());
    }

    #[test]
    fn apply_verified_layer_reader_streams_non_seekable_gzip_and_rejects_mismatch() {
        struct NonSeekable<'a>(&'a [u8]);
        impl io::Read for NonSeekable<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.0.len().min(buf.len()).min(17);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let layer_tar = tar_entries(&[("etc/streamed.txt", b"zero-scratch-zlib-rs")]);
        let layer_gz = gzip(&layer_tar);
        let mut unpacker =
            StreamingImageDiskUnpacker::begin(dir.path(), OciUnpackLimits::HOSTED_DEFAULT).unwrap();

        let bytes = unpacker
            .apply_verified_layer_reader(
                NonSeekable(&layer_gz),
                layer_gz.len() as u64,
                Sha256Value::calculate(&layer_gz),
                Sha256Value::calculate(&layer_tar),
                LayerEncoding::Gzip,
            )
            .unwrap();
        assert_eq!(bytes, layer_tar.len() as u64);
        assert_eq!(
            fs::read_to_string(dir.path().join("lower/etc/streamed.txt")).unwrap(),
            "zero-scratch-zlib-rs"
        );

        let err = unpacker
            .apply_verified_layer_reader(
                NonSeekable(&layer_gz),
                layer_gz.len() as u64,
                Sha256Value::calculate(b"wrong-compressed-sha"),
                Sha256Value::calculate(&layer_tar),
                LayerEncoding::Gzip,
            )
            .unwrap_err();
        assert!(matches!(err, OciUnpackError::CompressedDigestMismatch));
    }
}
