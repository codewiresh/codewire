//! Host-side local VM export archive builder and staging store
//! (`docs/journeys/local-vm-export.md`).
//!
//! Consumes the framed tar stream emitted by a read-only capture boot
//! (`codewire_vmm_guest_probe::export_capture`), verifies `tar_sha256` against
//! the guest summary frame, compresses with pure-Rust `ruzstd` into a private
//! `0600` staging file under `<native_state_root>/exports/<op_id>.tar.zst`,
//! and persists a sibling `<op_id>.json` manifest for resumable cloud uploads.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub use codewire_vmm_guest_probe::DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES;
use codewire_vmm_guest_probe::{
    ExportCaptureError, ExportCaptureSummary, FRAME_TAG_ERROR, FRAME_TAG_SUMMARY,
    FRAME_TAG_TAR_CHUNK, read_frame,
};
use ruzstd::encoding::{CompressionLevel, FrameCompressor};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::fs_clone::{CloneMode, clone_or_copy};

#[cfg(target_os = "linux")]
mod capture_linux;
#[cfg(target_os = "macos")]
mod capture_macos;

#[cfg(target_os = "linux")]
pub use capture_linux::capture_local_vm_archive;
#[cfg(target_os = "macos")]
pub use capture_macos::capture_local_vm_archive;

/// Default cap on the compressed `tar.zst` archive size (20 GiB).
pub const DEFAULT_MAX_EXPORT_COMPRESSED_BYTES: u64 = 20 * 1024 * 1024 * 1024;

/// Directory under `state_root` where staged `.tar.zst` archives, `.json`
/// manifests, and disposable capture scratch directories live.
pub fn exports_dir(state_root: &Path) -> PathBuf {
    state_root.join("exports")
}

/// Path to a local VM's persistent `state.raw` disk under `state_root`.
pub fn local_vm_state_disk_path(state_root: &Path, vm_id: Uuid) -> PathBuf {
    state_root
        .join(crate::engine_root::ENGINE_DIRECTORY)
        .join("vms")
        .join(vm_id.to_string())
        .join("disks")
        .join("state.raw")
}

/// Parameters for running a read-only local capture boot and staging its
/// compressed archive into `exports_dir`.
#[derive(Debug, Clone)]
pub struct CaptureLocalVmRequest<'a> {
    pub state_root: &'a Path,
    pub artifact_root: &'a Path,
    pub artifact_lock: &'a Path,
    pub exports_dir: &'a Path,
    pub source_state_disk: &'a Path,
    pub operation_id: Uuid,
    pub source_environment_id: Uuid,
    pub source_arch: &'a str,
    pub include_home: bool,
    pub exclude_ssh_private_keys: bool,
    pub max_compressed_bytes: u64,
    pub max_uncompressed_bytes: u64,
}

/// Durable manifest written beside `<operation_id>.tar.zst` so an interrupted
/// upload can resume without re-capturing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportArchiveManifest {
    pub operation_id: Uuid,
    pub source_environment_id: Uuid,
    pub source_arch: String,
    pub include_home: bool,
    pub archive_sha256: String,
    pub tar_sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub entry_count: u32,
    pub stripped_entries: u32,
    pub excluded_ssh_keys: Vec<String>,
    pub sensitive_warnings: Vec<String>,
    pub skipped_special_entries: u32,
    pub created_unix_ms: u64,
}

#[derive(Debug, Error)]
pub enum ExportArchiveError {
    #[error("compressed export archive exceeded limit ({limit} bytes)")]
    CompressedLimitExceeded { limit: u64 },
    #[error("uncompressed export tar exceeded limit ({limit} bytes)")]
    UncompressedLimitExceeded { limit: u64 },
    #[error("capture stream ended without a completion summary")]
    MissingSummary,
    #[error("capture stream tar digest mismatch (expected {expected}, got {actual})")]
    TarDigestMismatch { expected: String, actual: String },
    #[error("capture stream contained an unknown frame tag {0}")]
    UnknownFrameTag(u8),
    #[error("capture failed: {0}")]
    Capture(#[from] ExportCaptureError),
    #[error("invalid export archive manifest: {0}")]
    InvalidManifest(#[from] serde_json::Error),
    #[error("local VM runtime artifacts unavailable: {0}")]
    Artifact(String),
    #[error("local VM capture runtime failed: {0}")]
    Runtime(String),
    #[error("local VM archive capture is not yet supported on this platform")]
    UnsupportedPlatform,
    #[error("I/O error in export archive builder: {0}")]
    Io(#[from] io::Error),
}

/// Parameters for staging a captured archive into `exports_dir`.
#[derive(Debug, Clone)]
pub struct StageArchiveParams<'a> {
    pub exports_dir: &'a Path,
    pub operation_id: Uuid,
    pub source_environment_id: Uuid,
    pub source_arch: &'a str,
    pub include_home: bool,
    pub max_compressed_bytes: u64,
    pub max_uncompressed_bytes: u64,
}

impl Default for StageArchiveParams<'static> {
    fn default() -> Self {
        Self {
            exports_dir: Path::new(""),
            operation_id: Uuid::nil(),
            source_environment_id: Uuid::nil(),
            source_arch: "",
            include_home: true,
            max_compressed_bytes: DEFAULT_MAX_EXPORT_COMPRESSED_BYTES,
            max_uncompressed_bytes: DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES,
        }
    }
}

/// RAII owner for a disposable `0700` capture scratch directory holding a
/// CoW/reflink clone of `disks/state.raw`. Always removes the directory on drop
/// so the source VM disk is never mutated and scratch clones never leak.
pub struct CaptureScratchDir {
    dir: PathBuf,
    state_disk: PathBuf,
    clone_mode: CloneMode,
}

impl CaptureScratchDir {
    /// Clone `source_state_disk` into `<exports_dir>/capture-<operation_id>/state.raw`
    /// using reflink/APFS clone when available, falling back to a sparse copy.
    pub fn create(
        exports_dir: &Path,
        operation_id: Uuid,
        source_state_disk: &Path,
    ) -> Result<Self, ExportArchiveError> {
        ensure_private_dir(exports_dir)?;
        let dir = exports_dir.join(format!("capture-{operation_id}"));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let state_disk = dir.join("state.raw");
        let source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(source_state_disk);
        let source = match source {
            Ok(file) => file,
            Err(error) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(ExportArchiveError::Io(error));
            }
        };
        let clone_result = clone_or_copy(&source, &state_disk, |_needed_bytes| Ok(()));
        match clone_result {
            Ok((_file, clone_mode)) => Ok(Self {
                dir,
                state_disk,
                clone_mode,
            }),
            Err(error) => {
                let _ = fs::remove_dir_all(&dir);
                Err(ExportArchiveError::Io(error))
            }
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn state_disk(&self) -> &Path {
        &self.state_disk
    }

    /// `"reflink"` when the filesystem shared blocks via CoW, otherwise `"copy"`.
    pub fn clone_mode_str(&self) -> &'static str {
        self.clone_mode.as_str()
    }
}

impl Drop for CaptureScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Path of the staged compressed archive for `operation_id`.
pub fn archive_path(exports_dir: &Path, operation_id: Uuid) -> PathBuf {
    exports_dir.join(format!("{operation_id}.tar.zst"))
}

/// Path of the staged manifest JSON for `operation_id`.
pub fn manifest_path(exports_dir: &Path, operation_id: Uuid) -> PathBuf {
    exports_dir.join(format!("{operation_id}.json"))
}

/// Load a previously staged export manifest for resumable upload.
pub fn load_export_manifest(
    exports_dir: &Path,
    operation_id: Uuid,
) -> Result<ExportArchiveManifest, ExportArchiveError> {
    let bytes = fs::read(manifest_path(exports_dir, operation_id))?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Remove both the staged `.tar.zst` archive and `.json` manifest for
/// `operation_id` (missing files are ignored).
pub fn remove_export_archive(exports_dir: &Path, operation_id: Uuid) -> io::Result<()> {
    for path in [
        archive_path(exports_dir, operation_id),
        manifest_path(exports_dir, operation_id),
    ] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Read framed capture records from `framed_reader`, compress the tar stream
/// with pure-Rust `ruzstd` into `<exports_dir>/<operation_id>.tar.zst`, verify
/// the uncompressed tar SHA-256 against the guest summary frame, and persist
/// `<operation_id>.json`.
pub fn compress_framed_capture_to_file<R: Read>(
    framed_reader: R,
    params: &StageArchiveParams<'_>,
) -> Result<ExportArchiveManifest, ExportArchiveError> {
    ensure_private_dir(params.exports_dir)?;
    let final_archive = archive_path(params.exports_dir, params.operation_id);
    let staging_archive = params
        .exports_dir
        .join(format!(".{}.tar.zst.staging", params.operation_id));
    let _ = fs::remove_file(&staging_archive);

    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staging_archive)?;

    let mut source = FramedTarReader::new(framed_reader, params.max_uncompressed_bytes);
    let mut drain = BoundedHashWriter::new(file, params.max_compressed_bytes);

    let compress_result = (|| -> Result<ExportCaptureSummary, ExportArchiveError> {
        let mut compressor = FrameCompressor::new(CompressionLevel::Fastest);
        compressor.set_source(&mut source);
        compressor.set_drain(&mut drain);
        compressor.compress();
        if let Some(error) = source.take_error() {
            return Err(error);
        }
        if let Some(error) = drain.take_error() {
            return Err(error);
        }
        let summary = source
            .take_summary()
            .ok_or(ExportArchiveError::MissingSummary)?;
        let actual_tar_sha256 = source.tar_sha256();
        if actual_tar_sha256 != summary.tar_sha256 {
            return Err(ExportArchiveError::TarDigestMismatch {
                expected: summary.tar_sha256,
                actual: actual_tar_sha256,
            });
        }
        Ok(summary)
    })();

    let summary = match compress_result {
        Ok(summary) => summary,
        Err(error) => {
            drop(drain);
            let _ = fs::remove_file(&staging_archive);
            return Err(error);
        }
    };

    let (file, compressed_bytes, archive_sha256) = drain.finish()?;
    file.sync_all()?;
    drop(file);
    fs::rename(&staging_archive, &final_archive)?;

    let created_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

    let manifest = ExportArchiveManifest {
        operation_id: params.operation_id,
        source_environment_id: params.source_environment_id,
        source_arch: params.source_arch.to_owned(),
        include_home: params.include_home,
        archive_sha256,
        tar_sha256: summary.tar_sha256,
        compressed_bytes,
        uncompressed_bytes: summary.uncompressed_bytes,
        entry_count: summary.entry_count,
        stripped_entries: summary.stripped_entries,
        excluded_ssh_keys: summary.excluded_ssh_keys,
        sensitive_warnings: summary.sensitive_warnings,
        skipped_special_entries: summary.skipped_special_entries,
        created_unix_ms,
    };

    write_manifest_atomic(params.exports_dir, &manifest)?;
    Ok(manifest)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "export staging path is not a directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
        Err(error) => Err(error),
    }
}

fn write_manifest_atomic(
    exports_dir: &Path,
    manifest: &ExportArchiveManifest,
) -> Result<(), ExportArchiveError> {
    let final_path = manifest_path(exports_dir, manifest.operation_id);
    let staging = exports_dir.join(format!(".{}.json.staging", manifest.operation_id));
    let _ = fs::remove_file(&staging);
    let payload = serde_json::to_vec_pretty(manifest)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staging)?;
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&staging, &final_path)?;
    Ok(())
}

/// Adapts a framed capture stream (`FRAME_TAG_TAR_CHUNK` / `FRAME_TAG_SUMMARY`
/// / `FRAME_TAG_ERROR`) into a `Read` over raw tar bytes for `FrameCompressor`,
/// hashing every uncompressed byte and enforcing `max_uncompressed_bytes`.
struct FramedTarReader<R: Read> {
    inner: R,
    buffered: Vec<u8>,
    offset: usize,
    hasher: Sha256,
    uncompressed_bytes: u64,
    max_uncompressed_bytes: u64,
    summary: Option<ExportCaptureSummary>,
    error: Option<ExportArchiveError>,
    finished: bool,
}

impl<R: Read> FramedTarReader<R> {
    fn new(inner: R, max_uncompressed_bytes: u64) -> Self {
        Self {
            inner,
            buffered: Vec::new(),
            offset: 0,
            hasher: Sha256::new(),
            uncompressed_bytes: 0,
            max_uncompressed_bytes,
            summary: None,
            error: None,
            finished: false,
        }
    }

    fn take_error(&mut self) -> Option<ExportArchiveError> {
        self.error.take()
    }

    fn take_summary(&mut self) -> Option<ExportCaptureSummary> {
        self.summary.take()
    }

    fn tar_sha256(&self) -> String {
        hex_encode(&self.hasher.clone().finalize())
    }
}

impl<R: Read> Read for FramedTarReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.finished {
            return Ok(0);
        }
        while self.offset >= self.buffered.len() {
            match read_frame(&mut self.inner) {
                Ok(None) => {
                    self.finished = true;
                    return Ok(0);
                }
                Ok(Some((FRAME_TAG_TAR_CHUNK, payload))) => {
                    let next = self.uncompressed_bytes.saturating_add(payload.len() as u64);
                    if next > self.max_uncompressed_bytes {
                        self.error = Some(ExportArchiveError::UncompressedLimitExceeded {
                            limit: self.max_uncompressed_bytes,
                        });
                        self.finished = true;
                        return Ok(0);
                    }
                    self.uncompressed_bytes = next;
                    self.hasher.update(&payload);
                    self.buffered = payload;
                    self.offset = 0;
                }
                Ok(Some((FRAME_TAG_SUMMARY, payload))) => {
                    match serde_json::from_slice::<ExportCaptureSummary>(&payload) {
                        Ok(summary) => self.summary = Some(summary),
                        Err(err) => self.error = Some(ExportArchiveError::InvalidManifest(err)),
                    }
                    self.finished = true;
                    return Ok(0);
                }
                Ok(Some((FRAME_TAG_ERROR, payload))) => {
                    let message = String::from_utf8_lossy(&payload).into_owned();
                    self.error = Some(ExportArchiveError::Capture(ExportCaptureError::Remote(
                        message,
                    )));
                    self.finished = true;
                    return Ok(0);
                }
                Ok(Some((tag, _))) => {
                    self.error = Some(ExportArchiveError::UnknownFrameTag(tag));
                    self.finished = true;
                    return Ok(0);
                }
                Err(error) => {
                    self.error = Some(ExportArchiveError::Capture(error));
                    self.finished = true;
                    return Ok(0);
                }
            }
        }
        let available = &self.buffered[self.offset..];
        let take = available.len().min(buf.len());
        buf[..take].copy_from_slice(&available[..take]);
        self.offset += take;
        Ok(take)
    }
}

struct BoundedHashWriter {
    file: File,
    hasher: Sha256,
    written: u64,
    limit: u64,
    error: Option<ExportArchiveError>,
}

impl BoundedHashWriter {
    fn new(file: File, limit: u64) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            written: 0,
            limit,
            error: None,
        }
    }

    fn take_error(&mut self) -> Option<ExportArchiveError> {
        self.error.take()
    }

    fn finish(mut self) -> Result<(File, u64, String), ExportArchiveError> {
        self.file.flush()?;
        let digest = hex_encode(&self.hasher.finalize());
        Ok((self.file, self.written, digest))
    }
}

impl Write for BoundedHashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.error.is_some() {
            return Ok(buf.len());
        }
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.limit {
            self.error = Some(ExportArchiveError::CompressedLimitExceeded { limit: self.limit });
            return Ok(buf.len());
        }
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Cursor;

    use codewire_vmm_guest_probe::{ExportCaptureOptions, build_scrubbed_tar, write_frame};
    use ruzstd::decoding::StreamingDecoder;

    use super::*;

    fn framed_from_dir(
        workspace: &Path,
        home: Option<&Path>,
        opts: &ExportCaptureOptions,
    ) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        let summary = build_scrubbed_tar(workspace, home, opts, &mut tar_bytes).unwrap();
        let mut framed = Vec::new();
        for chunk in tar_bytes.chunks(16 * 1024) {
            write_frame(&mut framed, FRAME_TAG_TAR_CHUNK, chunk).unwrap();
        }
        let summary_json = serde_json::to_vec(&summary).unwrap();
        write_frame(&mut framed, FRAME_TAG_SUMMARY, &summary_json).unwrap();
        framed
    }

    #[test]
    fn framed_capture_compresses_to_valid_zstd_tar_with_verified_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace");
        let home = tmp.path().join("home");
        let exports = tmp.path().join("exports");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(workspace.join("hello.txt"), b"hello codewire cloud\n").unwrap();
        fs::write(home.join(".bashrc"), b"export EDITOR=vim\n").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), b"PRIVATE KEY").unwrap();
        fs::write(home.join(".ssh/id_ed25519.pub"), b"ssh-ed25519 AAA\n").unwrap();

        let opts = ExportCaptureOptions::default();
        let framed = framed_from_dir(&workspace, Some(&home), &opts);
        let op_id = Uuid::new_v4();
        let env_id = Uuid::new_v4();
        let manifest = compress_framed_capture_to_file(
            Cursor::new(framed),
            &StageArchiveParams {
                exports_dir: &exports,
                operation_id: op_id,
                source_environment_id: env_id,
                source_arch: "x86_64",
                include_home: true,
                max_compressed_bytes: 16 * 1024 * 1024,
                max_uncompressed_bytes: 16 * 1024 * 1024,
            },
        )
        .unwrap();

        assert_eq!(manifest.operation_id, op_id);
        assert_eq!(manifest.source_environment_id, env_id);
        assert_eq!(manifest.excluded_ssh_keys, vec!["home/.ssh/id_ed25519"]);
        assert!(manifest.compressed_bytes > 0);
        assert_eq!(manifest.archive_sha256.len(), 64);

        // Reload persisted manifest and verify compressed archive SHA-256.
        let reloaded = load_export_manifest(&exports, op_id).unwrap();
        assert_eq!(reloaded, manifest);
        let zst_bytes = fs::read(archive_path(&exports, op_id)).unwrap();
        assert_eq!(zst_bytes.len() as u64, manifest.compressed_bytes);
        assert_eq!(
            hex_encode(&Sha256::digest(&zst_bytes)),
            manifest.archive_sha256
        );

        // Decompress with ruzstd and verify tar contents + tar_sha256.
        let mut decoder = StreamingDecoder::new(Cursor::new(&zst_bytes)).unwrap();
        let mut decoded_tar = Vec::new();
        decoder.read_to_end(&mut decoded_tar).unwrap();
        assert_eq!(
            hex_encode(&Sha256::digest(&decoded_tar)),
            manifest.tar_sha256
        );

        let mut archive = tar::Archive::new(Cursor::new(&decoded_tar));
        let mut paths = BTreeSet::new();
        for entry in archive.entries().unwrap() {
            paths.insert(
                entry
                    .unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        assert!(paths.contains("workspace/hello.txt"));
        assert!(paths.contains("home/.bashrc"));
        assert!(paths.contains("home/.ssh/id_ed25519.pub"));
        assert!(!paths.contains("home/.ssh/id_ed25519"));

        remove_export_archive(&exports, op_id).unwrap();
        assert!(!archive_path(&exports, op_id).exists());
        assert!(!manifest_path(&exports, op_id).exists());
    }

    #[test]
    fn truncated_or_tampered_capture_fails_closed_and_leaves_no_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let exports = tmp.path().join("exports");
        let op_id = Uuid::new_v4();

        // Missing summary frame fails closed.
        let mut truncated = Vec::new();
        write_frame(&mut truncated, FRAME_TAG_TAR_CHUNK, b"partial-tar").unwrap();
        let err = compress_framed_capture_to_file(
            Cursor::new(truncated),
            &StageArchiveParams {
                exports_dir: &exports,
                operation_id: op_id,
                source_environment_id: Uuid::new_v4(),
                source_arch: "x86_64",
                include_home: false,
                max_compressed_bytes: 1024 * 1024,
                max_uncompressed_bytes: 1024 * 1024,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExportArchiveError::MissingSummary));
        assert!(!archive_path(&exports, op_id).exists());

        // Digest mismatch fails closed.
        let mut tampered = Vec::new();
        write_frame(&mut tampered, FRAME_TAG_TAR_CHUNK, b"tar-bytes").unwrap();
        let bad_summary = ExportCaptureSummary {
            uncompressed_bytes: 9,
            entry_count: 1,
            tar_sha256: "0".repeat(64),
            ..Default::default()
        };
        write_frame(
            &mut tampered,
            FRAME_TAG_SUMMARY,
            &serde_json::to_vec(&bad_summary).unwrap(),
        )
        .unwrap();
        let err = compress_framed_capture_to_file(
            Cursor::new(tampered),
            &StageArchiveParams {
                exports_dir: &exports,
                operation_id: op_id,
                source_environment_id: Uuid::new_v4(),
                source_arch: "x86_64",
                include_home: false,
                max_compressed_bytes: 1024 * 1024,
                max_uncompressed_bytes: 1024 * 1024,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExportArchiveError::TarDigestMismatch { .. }));
        assert!(!archive_path(&exports, op_id).exists());
    }

    #[test]
    fn scratch_dir_clones_state_disk_and_cleans_up_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("state.raw");
        fs::write(&source, vec![0xab_u8; 64 * 1024]).unwrap();
        let exports = tmp.path().join("exports");
        let op_id = Uuid::new_v4();

        let scratch_dir_path;
        {
            let scratch = CaptureScratchDir::create(&exports, op_id, &source).unwrap();
            scratch_dir_path = scratch.dir().to_path_buf();
            assert!(scratch.state_disk().is_file());
            assert!(matches!(scratch.clone_mode_str(), "reflink" | "copy"));
            assert_eq!(fs::read(scratch.state_disk()).unwrap().len(), 64 * 1024);
        }
        assert!(!scratch_dir_path.exists());
    }
}
