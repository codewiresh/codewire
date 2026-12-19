//! Hardened VM-side archive staging and hydration for local-to-cloud moves
//! (`docs/journeys/local-vm-export.md`).
//!
//! Runs inside the destination `standard` Sandbox VM as unprivileged UID 1000
//! (`codewire`) while the Sandbox is held in `IMPORTING` mode. Untrusted
//! archive bytes are never parsed on the host or in orchestration:
//! - Resumable parts (`<= 32 MiB`) are offset-verified and SHA-256 checked into
//!   `<workspace_root>/.codewire/import-staging/<env_id>.tar.zst`.
//! - Hydration verifies the full compressed archive SHA-256, decompresses via
//!   pure-Rust `ruzstd` under a strict decompression-bomb byte cap, validates
//!   every tar entry (rejecting traversal, escaping symlinks, hardlinks,
//!   devices/FIFOs/sockets, and stripping setuid/setgid/sticky bits), runs
//!   defense-in-depth `clear_workspace_volume` on Linux, and deletes the
//!   staged archive.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Component, Path, PathBuf};

use ruzstd::decoding::StreamingDecoder;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;

/// Maximum compressed part size accepted per `UploadImportPart` call (32 MiB,
/// safely below Cloudflare's 100 MiB proxy request-body limit).
pub const MAX_IMPORT_PART_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on tar entries extracted per import.
pub const MAX_IMPORT_ENTRIES: u32 = 500_000;
/// Maximum directory depth relative to `/workspace` or `/home/codewire`.
pub const MAX_IMPORT_PATH_DEPTH: usize = 128;
/// Maximum UTF-8 archive path byte length.
pub const MAX_IMPORT_PATH_BYTES: usize = 4_096;

#[derive(Debug, Error)]
pub enum ImportHydrateError {
    #[error("import part must be non-empty and at most {MAX_IMPORT_PART_BYTES} bytes")]
    InvalidPartSize,
    #[error("import part offset mismatch (expected {expected}, got {actual})")]
    OffsetMismatch { expected: u64, actual: u64 },
    #[error("import part SHA-256 mismatch")]
    PartSha256Mismatch,
    #[error("import archive SHA-256 mismatch (expected {expected}, got {actual})")]
    ArchiveSha256Mismatch { expected: String, actual: String },
    #[error("import archive exceeded maximum size or entry limit: {0}")]
    ArchiveLimitExceeded(&'static str),
    #[error("import archive contained an unsafe entry: {0}")]
    UnsafeArchiveEntry(&'static str),
    #[error("import archive decompression failed: {0}")]
    Decompression(String),
    #[error("defense-in-depth workspace clearing failed: {0}")]
    ClearingFailed(io::Error),
    #[error("I/O error during import hydration: {0}")]
    Io(#[from] io::Error),
}

impl ImportHydrateError {
    /// Stable machine failure code matching `EnvironmentImportStatus.failure_code`.
    #[must_use]
    pub fn failure_code(&self) -> &'static str {
        match self {
            Self::InvalidPartSize | Self::OffsetMismatch { .. } | Self::PartSha256Mismatch => {
                "invalid_part"
            }
            Self::ArchiveSha256Mismatch { .. } => "sha256_mismatch",
            Self::ArchiveLimitExceeded(_) => "archive_limit_exceeded",
            Self::UnsafeArchiveEntry(_) => "unsafe_archive_entry",
            Self::Decompression(_) => "decompression_failed",
            Self::ClearingFailed(_) => "clearing_failed",
            Self::Io(_) => "io_error",
        }
    }
}

/// Verified bounds passed from orchestration when hydrating a staged archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrateParams {
    pub archive_sha256: String,
    pub max_uncompressed_bytes: u64,
    pub max_entries: u32,
    pub include_home: bool,
}

/// Summary returned after successful VM-side extraction and clearing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HydrateReport {
    pub extracted_entries: u32,
    pub extracted_bytes: u64,
    pub logins_cleared: usize,
    pub trees_cleared: usize,
}

/// Path to the staging file for `environment_id` under `staging_dir`.
pub fn staging_archive_path(staging_dir: &Path, environment_id: &str) -> PathBuf {
    staging_dir.join(format!("{environment_id}.tar.zst"))
}

/// Append one ordered, SHA-256 verified part to `staging_path`, returning the
/// new total received byte length.
pub fn append_import_part(
    staging_path: &Path,
    expected_offset: u64,
    part_sha256: &str,
    data: &[u8],
    max_compressed_bytes: u64,
) -> Result<u64, ImportHydrateError> {
    if data.is_empty() || data.len() > MAX_IMPORT_PART_BYTES {
        return Err(ImportHydrateError::InvalidPartSize);
    }
    let expected_digest =
        decode_hex_32(part_sha256).ok_or(ImportHydrateError::PartSha256Mismatch)?;
    let actual_digest: [u8; 32] = Sha256::digest(data).into();
    if !bool::from(actual_digest.ct_eq(&expected_digest)) {
        return Err(ImportHydrateError::PartSha256Mismatch);
    }

    if let Some(parent) = staging_path.parent() {
        ensure_private_dir(parent)?;
    }

    let current_len = match fs::symlink_metadata(staging_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ImportHydrateError::UnsafeArchiveEntry(
                    "staging path is not a regular file",
                ));
            }
            meta.len()
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(ImportHydrateError::Io(error)),
    };

    if current_len != expected_offset {
        return Err(ImportHydrateError::OffsetMismatch {
            expected: current_len,
            actual: expected_offset,
        });
    }

    let new_len = current_len.saturating_add(data.len() as u64);
    if new_len > max_compressed_bytes {
        return Err(ImportHydrateError::ArchiveLimitExceeded(
            "compressed upload exceeds declared maximum",
        ));
    }

    let mut file = OpenOptions::new()
        .create(expected_offset == 0)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(staging_path)?;
    file.write_all(data)?;
    file.sync_data()?;
    Ok(new_len)
}

/// Verify the staged `.tar.zst` SHA-256, extract it under strict security and
/// decompression-bomb bounds into `workspace_root` (and `home_root` when
/// `params.include_home`), run defense-in-depth `clear_workspace_volume` on
/// Linux, and delete the staged archive.
pub fn hydrate_import_archive(
    staging_path: &Path,
    workspace_root: &Path,
    home_root: &Path,
    params: &HydrateParams,
) -> Result<HydrateReport, ImportHydrateError> {
    let result = hydrate_inner(staging_path, workspace_root, home_root, params);
    let _ = fs::remove_file(staging_path);
    result
}

fn hydrate_inner(
    staging_path: &Path,
    workspace_root: &Path,
    home_root: &Path,
    params: &HydrateParams,
) -> Result<HydrateReport, ImportHydrateError> {
    if params.max_entries > MAX_IMPORT_ENTRIES {
        return Err(ImportHydrateError::ArchiveLimitExceeded(
            "entry limit exceeds hard cap",
        ));
    }
    verify_file_sha256(staging_path, &params.archive_sha256)?;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(staging_path)?;
    let decoder = StreamingDecoder::new(file)
        .map_err(|error| ImportHydrateError::Decompression(error.to_string()))?;
    let bounded = BoundedReader::new(decoder, params.max_uncompressed_bytes);
    let mut archive = tar::Archive::new(bounded);

    let mut report = HydrateReport::default();
    let entries = archive.entries().map_err(map_extract_io_error)?;
    for entry_result in entries {
        let mut entry = entry_result.map_err(map_extract_io_error)?;
        if report.extracted_entries >= params.max_entries {
            return Err(ImportHydrateError::ArchiveLimitExceeded(
                "archive exceeded maximum entry count",
            ));
        }

        let raw_path = entry
            .path()
            .map_err(|_| ImportHydrateError::UnsafeArchiveEntry("invalid entry path"))?
            .into_owned();
        let (area_root, rel_components) =
            resolve_entry_target(&raw_path, workspace_root, home_root, params.include_home)?;
        let dest = join_components(area_root, &rel_components);
        let entry_type = entry.header().entry_type();
        let mode = entry
            .header()
            .mode()
            .map_err(|_| ImportHydrateError::UnsafeArchiveEntry("invalid entry mode"))?
            & 0o0777;

        match entry_type {
            tar::EntryType::Directory => {
                ensure_safe_ancestors(area_root, &rel_components)?;
                create_or_update_dir(&dest, mode)?;
            }
            tar::EntryType::Regular => {
                let size = entry
                    .header()
                    .size()
                    .map_err(|_| ImportHydrateError::UnsafeArchiveEntry("invalid entry size"))?;
                if report.extracted_bytes.saturating_add(size) > params.max_uncompressed_bytes {
                    return Err(ImportHydrateError::ArchiveLimitExceeded(
                        "extracted bytes exceed uncompressed limit",
                    ));
                }
                ensure_safe_ancestors(area_root, &rel_components)?;
                write_regular_entry(&dest, mode, &mut entry)?;
                report.extracted_bytes = report.extracted_bytes.saturating_add(size);
            }
            tar::EntryType::Symlink => {
                let link_target = entry
                    .link_name()
                    .map_err(|_| ImportHydrateError::UnsafeArchiveEntry("invalid symlink target"))?
                    .ok_or(ImportHydrateError::UnsafeArchiveEntry(
                        "symlink entry missing target",
                    ))?
                    .into_owned();
                let parent_comps = &rel_components[..rel_components.len().saturating_sub(1)];
                if !is_safe_relative_symlink(parent_comps, &link_target) {
                    return Err(ImportHydrateError::UnsafeArchiveEntry(
                        "symlink target escapes archive root",
                    ));
                }
                ensure_safe_ancestors(area_root, &rel_components)?;
                replace_with_symlink(&dest, &link_target)?;
            }
            tar::EntryType::Link => {
                return Err(ImportHydrateError::UnsafeArchiveEntry(
                    "hardlinks are not permitted in import archives",
                ));
            }
            _ => {
                return Err(ImportHydrateError::UnsafeArchiveEntry(
                    "unsupported tar entry type (only files, directories, and relative symlinks are allowed)",
                ));
            }
        }
        report.extracted_entries += 1;
    }

    // Defense-in-depth clearing on Linux: even if a client forged an archive
    // containing Codewire-managed logins or environment-bound trees, clear them
    // before the import hold is ever released.
    #[cfg(target_os = "linux")]
    if home_root.is_dir() {
        let cleared = crate::snapshot_clearing::clear_workspace_volume(home_root)
            .map_err(ImportHydrateError::ClearingFailed)?;
        report.logins_cleared = cleared.logins_removed;
        report.trees_cleared = cleared.trees_removed;
    }

    Ok(report)
}

fn resolve_entry_target<'a>(
    raw_path: &Path,
    workspace_root: &'a Path,
    home_root: &'a Path,
    include_home: bool,
) -> Result<(&'a Path, Vec<String>), ImportHydrateError> {
    let path_str = raw_path
        .to_str()
        .ok_or(ImportHydrateError::UnsafeArchiveEntry(
            "non-UTF-8 archive path",
        ))?;
    if path_str.is_empty()
        || path_str.len() > MAX_IMPORT_PATH_BYTES
        || path_str.starts_with('/')
        || path_str.bytes().any(|b| b == 0 || b < 0x20)
    {
        return Err(ImportHydrateError::UnsafeArchiveEntry(
            "archive path is empty, absolute, too long, or contains control bytes",
        ));
    }

    let mut comps = Vec::new();
    for comp in raw_path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_str().ok_or(ImportHydrateError::UnsafeArchiveEntry(
                    "non-UTF-8 component",
                ))?;
                comps.push(s.to_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ImportHydrateError::UnsafeArchiveEntry(
                    "archive path contains traversal or root component",
                ));
            }
        }
    }

    let (area, rest) = comps
        .split_first()
        .ok_or(ImportHydrateError::UnsafeArchiveEntry("empty archive path"))?;
    if rest.is_empty() {
        return Err(ImportHydrateError::UnsafeArchiveEntry(
            "archive entry must lie below workspace/ or home/",
        ));
    }
    if rest.len() > MAX_IMPORT_PATH_DEPTH {
        return Err(ImportHydrateError::ArchiveLimitExceeded(
            "archive path depth exceeds maximum",
        ));
    }
    if rest.len() >= 2 && rest[0] == ".codewire" && rest[1] == "import-staging" {
        return Err(ImportHydrateError::UnsafeArchiveEntry(
            "archive entry targets reserved import staging path",
        ));
    }

    match area.as_str() {
        "workspace" => Ok((workspace_root, rest.to_vec())),
        "home" if include_home => Ok((home_root, rest.to_vec())),
        "home" => Err(ImportHydrateError::UnsafeArchiveEntry(
            "archive contains home/ entry when include_home is false",
        )),
        _ => Err(ImportHydrateError::UnsafeArchiveEntry(
            "archive entry outside workspace/ and home/",
        )),
    }
}

fn is_safe_relative_symlink(parent_components: &[String], target: &Path) -> bool {
    if target.is_absolute() {
        return false;
    }
    let mut depth: isize = parent_components.len() as isize;
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

fn join_components(root: &Path, components: &[String]) -> PathBuf {
    let mut out = root.to_path_buf();
    for comp in components {
        out.push(comp);
    }
    out
}

/// Ensure every ancestor directory below `area_root` exists as a real
/// directory (never a symlink).
fn ensure_safe_ancestors(
    area_root: &Path,
    components: &[String],
) -> Result<(), ImportHydrateError> {
    let mut cur = area_root.to_path_buf();
    for comp in &components[..components.len().saturating_sub(1)] {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ImportHydrateError::UnsafeArchiveEntry(
                    "ancestor path is a symbolic link",
                ));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(ImportHydrateError::UnsafeArchiveEntry(
                    "ancestor path is not a directory",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o755).create(&cur)?;
            }
            Err(error) => return Err(ImportHydrateError::Io(error)),
        }
    }
    Ok(())
}

fn create_or_update_dir(dest: &Path, mode: u32) -> Result<(), ImportHydrateError> {
    let safe_mode = if mode == 0 { 0o755 } else { mode | 0o700 };
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ImportHydrateError::UnsafeArchiveEntry(
            "directory entry collides with symlink",
        )),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(ImportHydrateError::UnsafeArchiveEntry(
            "directory entry collides with non-directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(safe_mode).create(dest)?;
            Ok(())
        }
        Err(error) => Err(ImportHydrateError::Io(error)),
    }
}

fn write_regular_entry<R: Read>(
    dest: &Path,
    mode: u32,
    reader: &mut R,
) -> Result<(), ImportHydrateError> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            fs::remove_file(dest)?;
        } else if meta.is_dir() {
            return Err(ImportHydrateError::UnsafeArchiveEntry(
                "file entry collides with directory",
            ));
        } else {
            fs::remove_file(dest)?;
        }
    }
    let safe_mode = if mode == 0 { 0o644 } else { mode };
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(safe_mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest)?;
    io::copy(reader, &mut file).map_err(map_extract_io_error)?;
    file.set_permissions(fs::Permissions::from_mode(safe_mode))?;
    Ok(())
}

fn replace_with_symlink(dest: &Path, target: &Path) -> Result<(), ImportHydrateError> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(ImportHydrateError::UnsafeArchiveEntry(
                "symlink entry collides with directory",
            ));
        }
        fs::remove_file(dest)?;
    }
    symlink(target, dest)?;
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "staging parent is not a directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
        Err(error) => Err(error),
    }
}

fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), ImportHydrateError> {
    let expected =
        decode_hex_32(expected_hex).ok_or_else(|| ImportHydrateError::ArchiveSha256Mismatch {
            expected: expected_hex.to_owned(),
            actual: String::new(),
        })?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(ImportHydrateError::ArchiveSha256Mismatch {
            expected: expected_hex.to_owned(),
            actual: hex_encode(&actual),
        });
    }
    Ok(())
}

/// Streaming byte-limit reader that aborts immediately if decompressed output
/// exceeds `limit` bytes (defeats zstd decompression bombs).
struct BoundedReader<R: Read> {
    inner: R,
    read_bytes: u64,
    limit: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let next = self.read_bytes.saturating_add(n as u64);
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "decompressed archive exceeded maximum byte limit",
            ));
        }
        self.read_bytes = next;
        Ok(n)
    }
}

fn map_extract_io_error(error: io::Error) -> ImportHydrateError {
    if error.kind() == io::ErrorKind::FileTooLarge {
        ImportHydrateError::ArchiveLimitExceeded("decompressed stream exceeded byte cap")
    } else {
        ImportHydrateError::Io(error)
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

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[idx * 2] {
            b'0'..=b'9' => bytes[idx * 2] - b'0',
            b'a'..=b'f' => bytes[idx * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[idx * 2 + 1] {
            b'0'..=b'9' => bytes[idx * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[idx * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

    fn zstd_tar(entries: impl FnOnce(&mut tar::Builder<&mut Vec<u8>>)) -> (Vec<u8>, String) {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            entries(&mut builder);
            builder.finish().unwrap();
        }
        let zst = compress_to_vec(tar_bytes.as_slice(), CompressionLevel::Fastest);
        let sha = hex_encode(&Sha256::digest(&zst));
        (zst, sha)
    }

    fn append_file(builder: &mut tar::Builder<&mut Vec<u8>>, path: &str, mode: u32, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        builder.append_data(&mut header, path, data).unwrap();
    }

    #[test]
    fn resumable_part_staging_and_hydration_extracts_and_strips_setuid() {
        let tmp = tempfile::tempdir().unwrap();
        let staging_dir = tmp.path().join("staging");
        let workspace = tmp.path().join("workspace");
        let home = tmp.path().join("home");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&home).unwrap();

        let (zst, sha) = zstd_tar(|b| {
            append_file(b, "workspace/app/main.rs", 0o644, b"fn main() {}\n");
            append_file(b, "workspace/app/bin", 0o4755, b"#!/bin/sh\n");
            append_file(b, "home/.bashrc", 0o600, b"export FOO=bar\n");
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_mode(0o777);
            b.append_link(&mut link, "workspace/app/link.rs", "main.rs")
                .unwrap();
        });

        let staging = staging_archive_path(&staging_dir, "env_1");
        let mid = zst.len() / 2;
        let part1 = &zst[..mid];
        let part2 = &zst[mid..];

        // Wrong part digest is refused.
        assert!(matches!(
            append_import_part(&staging, 0, &"0".repeat(64), part1, 1024 * 1024),
            Err(ImportHydrateError::PartSha256Mismatch)
        ));

        let sha1 = hex_encode(&Sha256::digest(part1));
        let received = append_import_part(&staging, 0, &sha1, part1, 1024 * 1024).unwrap();
        assert_eq!(received, part1.len() as u64);

        // Wrong offset is refused with exact expected offset.
        let sha2 = hex_encode(&Sha256::digest(part2));
        assert!(matches!(
            append_import_part(&staging, 0, &sha2, part2, 1024 * 1024),
            Err(ImportHydrateError::OffsetMismatch { expected, actual: 0 }) if expected == received
        ));

        let total = append_import_part(&staging, received, &sha2, part2, 1024 * 1024).unwrap();
        assert_eq!(total, zst.len() as u64);

        let report = hydrate_import_archive(
            &staging,
            &workspace,
            &home,
            &HydrateParams {
                archive_sha256: sha,
                max_uncompressed_bytes: 1024 * 1024,
                max_entries: 100,
                include_home: true,
            },
        )
        .unwrap();

        assert_eq!(report.extracted_entries, 4);
        assert!(!staging.exists(), "staged archive must be removed");
        assert_eq!(
            fs::read_to_string(workspace.join("app/main.rs")).unwrap(),
            "fn main() {}\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".bashrc")).unwrap(),
            "export FOO=bar\n"
        );
        let bin_mode = fs::metadata(workspace.join("app/bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            bin_mode & 0o7000,
            0,
            "setuid/setgid/sticky must be stripped"
        );
        assert_eq!(
            fs::read_link(workspace.join("app/link.rs")).unwrap(),
            PathBuf::from("main.rs")
        );
    }

    #[test]
    fn decompression_bomb_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("bomb.tar.zst");
        let workspace = tmp.path().join("workspace");
        let home = tmp.path().join("home");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&home).unwrap();

        // 256 KiB of zeros compresses tiny, but cap is 32 KiB.
        let (zst, sha) = zstd_tar(|b| {
            append_file(b, "workspace/zeros.bin", 0o644, &vec![0_u8; 256 * 1024]);
        });
        fs::write(&staging, &zst).unwrap();

        let err = hydrate_import_archive(
            &staging,
            &workspace,
            &home,
            &HydrateParams {
                archive_sha256: sha,
                max_uncompressed_bytes: 32 * 1024,
                max_entries: 100,
                include_home: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.failure_code(), "archive_limit_exceeded");
        assert!(!staging.exists());
    }

    #[test]
    fn unsafe_entries_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace");
        let home = tmp.path().join("home");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&home).unwrap();

        // 1. Escaping symlink.
        let (zst, sha) = zstd_tar(|b| {
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_mode(0o777);
            b.append_link(&mut link, "workspace/evil", "../../etc/passwd")
                .unwrap();
        });
        let staging = tmp.path().join("escape.tar.zst");
        fs::write(&staging, &zst).unwrap();
        let err = hydrate_import_archive(
            &staging,
            &workspace,
            &home,
            &HydrateParams {
                archive_sha256: sha,
                max_uncompressed_bytes: 1024 * 1024,
                max_entries: 10,
                include_home: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.failure_code(), "unsafe_archive_entry");

        // 2. home/ entry when include_home = false.
        let (zst, sha) = zstd_tar(|b| {
            append_file(b, "home/.bashrc", 0o644, b"x");
        });
        let staging = tmp.path().join("home_denied.tar.zst");
        fs::write(&staging, &zst).unwrap();
        let err = hydrate_import_archive(
            &staging,
            &workspace,
            &home,
            &HydrateParams {
                archive_sha256: sha,
                max_uncompressed_bytes: 1024 * 1024,
                max_entries: 10,
                include_home: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.failure_code(), "unsafe_archive_entry");

        // 3. Hardlink entry rejected.
        let (zst, sha) = zstd_tar(|b| {
            append_file(b, "workspace/a", 0o644, b"a");
            let mut hard = tar::Header::new_gnu();
            hard.set_entry_type(tar::EntryType::Link);
            hard.set_size(0);
            hard.set_mode(0o644);
            b.append_link(&mut hard, "workspace/b", "workspace/a")
                .unwrap();
        });
        let staging = tmp.path().join("hardlink.tar.zst");
        fs::write(&staging, &zst).unwrap();
        let err = hydrate_import_archive(
            &staging,
            &workspace,
            &home,
            &HydrateParams {
                archive_sha256: sha,
                max_uncompressed_bytes: 1024 * 1024,
                max_entries: 10,
                include_home: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.failure_code(), "unsafe_archive_entry");
    }
}
