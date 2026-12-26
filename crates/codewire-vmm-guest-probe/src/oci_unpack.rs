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
use crate::setup_archive::{ArchiveError, TarImageBudget, scan_tar};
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

        // Hash the exact compressed byte stream inline while scanning the
        // decompressed tar archive, eliminating a redundant full-layer disk
        // read pass while preserving identical compressed-SHA-256 and diff-ID
        // verification.
        compressed.seek(SeekFrom::Start(0))?;
        let buffered =
            BufReader::with_capacity(UNPACK_READ_BUFFER_BYTES, io::Read::by_ref(compressed));
        let mut range = CompressedHashingReader::new(buffered.take(expected_compressed_size));
        let scanned = match encoding {
            LayerEncoding::Tar => scan_tar(&mut range, output_limit, &mut self.tar_budget),
            LayerEncoding::Gzip => {
                let mut decoder = MultiGzDecoder::new(range);
                let outcome = scan_tar(&mut decoder, output_limit, &mut self.tar_budget);
                range = decoder.into_inner();
                outcome
            }
            LayerEncoding::Zstd => {
                let mut decoder = MultiZstdDecoder::new(range);
                let outcome = scan_tar(&mut decoder, output_limit, &mut self.tar_budget);
                range = decoder.into_inner();
                outcome
            }
        };
        // Check compressed SHA-256 before surfacing tar/decode errors so a
        // corrupted compressed blob is always reported as
        // `CompressedDigestMismatch` (matching the prior two-pass order).
        let (actual_compressed_sha, remaining_limit) = range.drain_and_finalize()?;
        if remaining_limit != 0 {
            return Err(OciUnpackError::TruncatedLayer);
        }
        if actual_compressed_sha != expected_compressed_sha256 {
            return Err(OciUnpackError::CompressedDigestMismatch);
        }
        let scanned = match scanned {
            Ok(scanned) => scanned,
            Err(ArchiveError::ExpansionLimit) if image_is_tighter => {
                return Err(OciUnpackError::ImageExpansionLimit);
            }
            Err(ArchiveError::ExpansionLimit) => return Err(OciUnpackError::LayerExpansionLimit),
            Err(error) => return Err(OciUnpackError::from(error)),
        };
        if scanned.digest != expected_diff_id {
            return Err(OciUnpackError::LayerDiffIdMismatch);
        }
        if self.tar_budget.entries() > self.limits.max_image_entries {
            return Err(OciUnpackError::ImageEntryLimit);
        }
        let new_total = self
            .total_uncompressed_bytes
            .checked_add(scanned.bytes)
            .filter(|total| *total <= self.limits.max_image_uncompressed_bytes)
            .ok_or(OciUnpackError::ImageExpansionLimit)?;

        compressed.seek(SeekFrom::Start(0))?;
        let mut replay_reader =
            BufReader::with_capacity(UNPACK_READ_BUFFER_BYTES, io::Read::by_ref(compressed));
        self.writer.apply_layer_reader(
            &mut replay_reader,
            expected_compressed_size,
            encoding,
            expected_diff_id,
            scanned.bytes,
            &scanned.plan,
        )?;
        self.total_uncompressed_bytes = new_total;
        Ok(scanned.bytes)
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
}
