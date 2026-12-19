//! Read-only local VM export capture protocol, canonical strip list, O1/O2
//! defaults, and deterministic `pax` tar builder
//! (`docs/journeys/local-vm-export.md`).
//!
//! Capture runs inside a short-lived, network-less local VM with `CWSTATE1`
//! mounted read-only so the host never mounts or parses guest ext4. This module
//! owns:
//! - The authenticated vsock framing contract (`GUEST_EXPORT_CAPTURE_VSOCK_PORT`).
//! - The canonical strip list (parity with `codewire-daemon`'s
//!   `snapshot_clearing::standard_vm`) plus O1 (`--include-home` default) and
//!   O2 (exclude `~/.ssh/id_*` private keys by default).
//! - The pure deterministic `tar` writer used inside the capture guest and
//!   directly unit-tested on the host.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Vsock port the export-capture guest listens on for one authenticated host
/// request.
pub const GUEST_EXPORT_CAPTURE_VSOCK_PORT: u32 = 7_786;

/// Embedded in the guest init ELF so the host can verify capture-boot support
/// before launching a capture VM.
pub const GUEST_EXPORT_CAPTURE_ABI_MARKER: &[u8] = b"\0CWEXPORTCAPTUREABI\0v1\0";

/// Maximum request header length (JSON) accepted by the capture guest.
pub const MAX_EXPORT_REQUEST_BYTES: usize = 4 * 1024;
/// Maximum payload bytes per framed tar chunk over vsock.
pub const MAX_EXPORT_FRAME_BYTES: usize = 256 * 1024;
/// Default cap on uncompressed tar stream bytes (50 GiB).
pub const DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES: u64 = 50 * 1024 * 1024 * 1024;
/// Hard cap on tar entries per export archive.
pub const MAX_EXPORT_ENTRIES: u32 = 500_000;
/// Maximum directory nesting depth relative to `/workspace` or `/home/codewire`.
pub const MAX_EXPORT_PATH_DEPTH: usize = 128;
/// Maximum UTF-8 path length inside the archive.
pub const MAX_EXPORT_PATH_BYTES: usize = 4_096;

/// Framed stream record tags sent from the capture guest to the host.
pub const FRAME_TAG_TAR_CHUNK: u8 = 1;
pub const FRAME_TAG_SUMMARY: u8 = 2;
pub const FRAME_TAG_ERROR: u8 = 3;

const HMAC_DOMAIN: &[u8] = b"codewire-export-capture-v1:";
const ARCHIVE_UID: u64 = 1000;
const ARCHIVE_GID: u64 = 1000;
const ARCHIVE_USER: &str = "codewire";

type HmacSha256 = Hmac<Sha256>;

/// Owner decision O1: default `--include-home` to `true` when source and target
/// architectures match (`x86_64` -> `x86_64`), and `false` on cross-architecture
/// exports (`aarch64` -> `x86_64`) so macOS users do not carry arm64 user
/// binaries by accident.
#[must_use]
pub fn default_include_home(source_arch: &str, target_arch: &str) -> bool {
    let normalize = |arch: &str| {
        let lower = arch.trim().to_ascii_lowercase();
        match lower.as_str() {
            "amd64" | "x86_64" => "x86_64".to_owned(),
            "arm64" | "aarch64" => "aarch64".to_owned(),
            _ => lower,
        }
    };
    let src = normalize(source_arch);
    let dst = normalize(target_arch);
    !src.is_empty() && src == dst
}

/// Owner decision O2: private SSH keys under `~/.ssh/id_*` (excluding public
/// `*.pub` files) are excluded by default; Codewire's SSH credential proxy is
/// the intended path.
#[must_use]
pub fn is_ssh_private_key_name(name: &str) -> bool {
    name.starts_with("id_") && !name.ends_with(".pub")
}

/// Authenticated capture parameters sent from host to capture guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportCaptureRequest {
    pub include_home: bool,
    pub exclude_ssh_private_keys: bool,
    pub max_uncompressed_bytes: u64,
    pub max_entries: u32,
    pub dry_run: bool,
    /// Hex HMAC-SHA256 over the canonical fields using `seed.auth_token`.
    pub auth_tag: String,
}

impl ExportCaptureRequest {
    /// Construct a signed request for the capture guest.
    pub fn signed(options: &ExportCaptureOptions, auth_token: &str) -> Self {
        let mut request = Self {
            include_home: options.include_home,
            exclude_ssh_private_keys: options.exclude_ssh_private_keys,
            max_uncompressed_bytes: options.max_uncompressed_bytes,
            max_entries: options.max_entries,
            dry_run: options.dry_run,
            auth_tag: String::new(),
        };
        request.auth_tag = compute_request_tag(&request, auth_token);
        request
    }

    /// Verify `auth_tag` in constant time and validate bounds.
    pub fn verify(&self, auth_token: &str) -> Result<ExportCaptureOptions, ExportCaptureError> {
        let tag_bytes = decode_hex_32(&self.auth_tag).ok_or(ExportCaptureError::Unauthorized)?;
        let mut mac = HmacSha256::new_from_slice(auth_token.as_bytes())
            .map_err(|_| ExportCaptureError::Unauthorized)?;
        update_request_mac(&mut mac, self);
        mac.verify_slice(&tag_bytes)
            .map_err(|_| ExportCaptureError::Unauthorized)?;

        if self.max_uncompressed_bytes == 0
            || self.max_uncompressed_bytes > DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES
        {
            return Err(ExportCaptureError::InvalidOptions(
                "max_uncompressed_bytes out of bounds",
            ));
        }
        if self.max_entries == 0 || self.max_entries > MAX_EXPORT_ENTRIES {
            return Err(ExportCaptureError::InvalidOptions(
                "max_entries out of bounds",
            ));
        }
        Ok(ExportCaptureOptions {
            include_home: self.include_home,
            exclude_ssh_private_keys: self.exclude_ssh_private_keys,
            max_uncompressed_bytes: self.max_uncompressed_bytes,
            max_entries: self.max_entries,
            dry_run: self.dry_run,
        })
    }
}

fn update_request_mac(mac: &mut HmacSha256, request: &ExportCaptureRequest) {
    mac.update(HMAC_DOMAIN);
    mac.update(&[u8::from(request.include_home)]);
    mac.update(&[u8::from(request.exclude_ssh_private_keys)]);
    mac.update(&request.max_uncompressed_bytes.to_le_bytes());
    mac.update(&request.max_entries.to_le_bytes());
    mac.update(&[u8::from(request.dry_run)]);
}

fn compute_request_tag(request: &ExportCaptureRequest, auth_token: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(auth_token.as_bytes()).expect("HMAC accepts any key length");
    update_request_mac(&mut mac, request);
    hex_encode(&mac.finalize().into_bytes())
}

/// Options controlling what the capture walk includes and its hard bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportCaptureOptions {
    pub include_home: bool,
    pub exclude_ssh_private_keys: bool,
    pub max_uncompressed_bytes: u64,
    pub max_entries: u32,
    pub dry_run: bool,
}

impl Default for ExportCaptureOptions {
    fn default() -> Self {
        Self {
            include_home: true,
            exclude_ssh_private_keys: true,
            max_uncompressed_bytes: DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES,
            max_entries: MAX_EXPORT_ENTRIES,
            dry_run: false,
        }
    }
}

/// Summary emitted by the capture guest after streaming the tar (or finishing
/// a `--dry-run` inventory walk).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportCaptureSummary {
    /// Total bytes written to the uncompressed tar stream (or estimated payload
    /// bytes during `dry_run`).
    pub uncompressed_bytes: u64,
    /// Total entries included in the archive.
    pub entry_count: u32,
    /// Lowercase hex SHA-256 of the uncompressed tar stream; empty on `dry_run`.
    pub tar_sha256: String,
    /// Number of stripped Codewire login/session/temp paths skipped.
    pub stripped_entries: u32,
    /// Relative paths under `home/.ssh/` excluded by O2 (`exclude_ssh_private_keys`).
    pub excluded_ssh_keys: Vec<String>,
    /// Non-blocking sensitive-file paths detected (e.g. `.env`, `.aws/credentials`).
    pub sensitive_warnings: Vec<String>,
    /// Number of unsupported special files (sockets, FIFOs, devices) or
    /// escaping symlinks skipped.
    pub skipped_special_entries: u32,
}

/// Why a path under `/state/home` was excluded by the canonical strip list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripReason {
    CodewireLogin,
    EnvironmentBoundTree,
    SshPrivateKey,
}

#[derive(Debug, Error)]
pub enum ExportCaptureError {
    #[error("capture request authentication failed")]
    Unauthorized,
    #[error("invalid capture options: {0}")]
    InvalidOptions(&'static str),
    #[error("export archive exceeded maximum uncompressed byte limit ({limit} bytes)")]
    UncompressedLimitExceeded { limit: u64 },
    #[error("export archive exceeded maximum entry limit ({limit} entries)")]
    EntryLimitExceeded { limit: u32 },
    #[error("export archive path exceeded maximum depth ({MAX_EXPORT_PATH_DEPTH})")]
    PathDepthExceeded,
    #[error("export archive path exceeded maximum length ({MAX_EXPORT_PATH_BYTES} bytes)")]
    PathLengthExceeded,
    #[error("invalid framed capture stream: {0}")]
    InvalidFrame(&'static str),
    #[error("capture guest reported error: {0}")]
    Remote(String),
    #[error("I/O error during export capture: {0}")]
    Io(#[from] io::Error),
}

/// Canonical strip check for paths relative to `/state/home`.
///
/// Mirrors `STATE_DISK_LOGIN_DIRECTORIES` and `STATE_DISK_ENVIRONMENT_BOUND_TREES`
/// in `codewire-daemon/src/snapshot_clearing/standard_vm.rs`, plus O2 private
/// SSH key exclusion.
#[must_use]
pub fn classify_home_strip(
    components: &[&str],
    exclude_ssh_private_keys: bool,
) -> Option<StripReason> {
    match components {
        // Codewire-delivered agent sign-ins and atomic writer temporaries.
        [".codex", name] if *name == "auth.json" || name.starts_with(".auth.json.codewire.") => {
            Some(StripReason::CodewireLogin)
        }
        [".claude", name]
            if *name == ".credentials.json" || name.starts_with(".credentials.json.codewire.") =>
        {
            Some(StripReason::CodewireLogin)
        }
        [".gemini", "antigravity-cli", ..] => Some(StripReason::CodewireLogin),
        // Environment-bound trees that must never cross to a new Sandbox.
        [".codewire", "daemon", "sessions", ..]
        | [".codewire", "tmp", ..]
        | [".codewire", "import-staging", ..]
        | [
            ".local",
            "state",
            "codewire",
            "platform-managed-agents-v1",
            ..,
        ]
        | [".local", "state", "codewire", "managed-agents-v1", ..] => {
            Some(StripReason::EnvironmentBoundTree)
        }
        // O2: exclude private SSH keys by default (~/.ssh/id_* except *.pub).
        [".ssh", name] if exclude_ssh_private_keys && is_ssh_private_key_name(name) => {
            Some(StripReason::SshPrivateKey)
        }
        _ => None,
    }
}

/// Detect common user-placed sensitive files so `--dry-run` and pre-flight
/// output can warn before upload without silently blocking valid workspaces.
#[must_use]
pub fn is_sensitive_warning_path(area: &str, components: &[&str]) -> bool {
    if area == "home" && matches!(components, [".aws", "credentials"] | [".kube", "config"]) {
        return true;
    }
    if let Some(last) = components.last() {
        if *last == ".env" {
            return true;
        }
        if let Some(suffix) = last.strip_prefix(".env.") {
            let lower = suffix.to_ascii_lowercase();
            if !matches!(lower.as_str(), "example" | "sample" | "template" | "dist") {
                return true;
            }
        }
    }
    false
}

/// Write one length-prefixed capture frame (`u8 tag` + `u32 be len` + payload).
pub fn write_frame<W: Write>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
) -> Result<(), ExportCaptureError> {
    if payload.len() > MAX_EXPORT_FRAME_BYTES {
        return Err(ExportCaptureError::InvalidFrame(
            "frame payload exceeds max size",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| ExportCaptureError::InvalidFrame("frame length overflow"))?;
    let mut header = [0_u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    Ok(())
}

/// Read one length-prefixed capture frame. Returns `Ok(None)` on clean EOF at a
/// frame boundary.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<(u8, Vec<u8>)>, ExportCaptureError> {
    let mut header = [0_u8; 5];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(ExportCaptureError::Io(error)),
    }
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_EXPORT_FRAME_BYTES {
        return Err(ExportCaptureError::InvalidFrame(
            "frame payload exceeds max size",
        ));
    }
    let mut payload = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok(Some((tag, payload)))
}

/// Perform a read-only inventory walk without writing tar bytes (`--dry-run`).
pub fn scan_export_inventory(
    workspace_root: &Path,
    home_root: Option<&Path>,
    options: &ExportCaptureOptions,
) -> Result<ExportCaptureSummary, ExportCaptureError> {
    let mut sink = io::sink();
    let mut dry_opts = options.clone();
    dry_opts.dry_run = true;
    build_scrubbed_tar(workspace_root, home_root, &dry_opts, &mut sink)
}

/// Stream a deterministic, scrubbed `pax` tar archive of `workspace_root`
/// (archived under `workspace/...`) and optionally `home_root` (archived under
/// `home/...`) into `out`.
///
/// When `options.dry_run` is `true`, no tar bytes are written and `tar_sha256`
/// is left empty; `uncompressed_bytes` reports the summed regular-file payload
/// size.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn build_scrubbed_tar<W: Write>(
    workspace_root: &Path,
    home_root: Option<&Path>,
    options: &ExportCaptureOptions,
    out: &mut W,
) -> Result<ExportCaptureSummary, ExportCaptureError> {
    let mut summary = ExportCaptureSummary::default();
    let mut warnings = BTreeSet::new();
    let mut excluded_ssh = BTreeSet::new();

    if options.dry_run {
        let mut tracker = DryRunTracker {
            options,
            summary: &mut summary,
            warnings: &mut warnings,
            excluded_ssh: &mut excluded_ssh,
        };
        if workspace_root.is_dir() {
            walk_area_dry(workspace_root, workspace_root, "workspace", 0, &mut tracker)?;
        }
        if options.include_home
            && let Some(home) = home_root
            && home.is_dir()
        {
            walk_area_dry(home, home, "home", 0, &mut tracker)?;
        }
        summary.sensitive_warnings = warnings.into_iter().collect();
        summary.excluded_ssh_keys = excluded_ssh.into_iter().collect();
        return Ok(summary);
    }

    let mut hashing = CountingHashWriter {
        inner: out,
        hasher: Sha256::new(),
        bytes_written: 0,
        limit: options.max_uncompressed_bytes,
    };
    {
        let mut builder = tar::Builder::new(&mut hashing);
        builder.follow_symlinks(false);
        let mut ctx = TarEmitContext {
            options,
            summary: &mut summary,
            warnings: &mut warnings,
            excluded_ssh: &mut excluded_ssh,
        };
        if workspace_root.is_dir() {
            walk_area_tar(
                workspace_root,
                workspace_root,
                "workspace",
                0,
                &mut builder,
                &mut ctx,
            )?;
        }
        if options.include_home
            && let Some(home) = home_root
            && home.is_dir()
        {
            walk_area_tar(home, home, "home", 0, &mut builder, &mut ctx)?;
        }
        builder.finish()?;
    }
    let (total_bytes, digest) = hashing.finish();
    summary.uncompressed_bytes = total_bytes;
    summary.tar_sha256 = hex_encode(&digest);
    summary.sensitive_warnings = warnings.into_iter().collect();
    summary.excluded_ssh_keys = excluded_ssh.into_iter().collect();
    Ok(summary)
}

struct CountingHashWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
    limit: u64,
}

impl<W: Write> CountingHashWriter<W> {
    fn finish(self) -> (u64, [u8; 32]) {
        let digest: [u8; 32] = self.hasher.finalize().into();
        (self.bytes_written, digest)
    }
}

impl<W: Write> Write for CountingHashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.bytes_written.saturating_add(buf.len() as u64);
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "export archive exceeded maximum uncompressed byte limit",
            ));
        }
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct DryRunTracker<'a> {
    options: &'a ExportCaptureOptions,
    summary: &'a mut ExportCaptureSummary,
    warnings: &'a mut BTreeSet<String>,
    excluded_ssh: &'a mut BTreeSet<String>,
}

struct TarEmitContext<'a> {
    options: &'a ExportCaptureOptions,
    summary: &'a mut ExportCaptureSummary,
    warnings: &'a mut BTreeSet<String>,
    excluded_ssh: &'a mut BTreeSet<String>,
}

fn sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, ExportCaptureError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn rel_components<'a>(root: &Path, path: &'a Path) -> Option<Vec<&'a str>> {
    let rel = path.strip_prefix(root).ok()?;
    let mut out = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => out.push(part.to_str()?),
            _ => return None,
        }
    }
    Some(out)
}

fn archive_path_for(area: &str, components: &[&str]) -> Result<String, ExportCaptureError> {
    let mut path = String::from(area);
    for comp in components {
        path.push('/');
        path.push_str(comp);
    }
    if path.len() > MAX_EXPORT_PATH_BYTES {
        return Err(ExportCaptureError::PathLengthExceeded);
    }
    Ok(path)
}

/// Check that a symlink's target is relative and never escapes its area root.
fn is_safe_relative_symlink(parent_components: &[&str], target: &Path) -> bool {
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

fn bump_entries(summary: &mut ExportCaptureSummary, limit: u32) -> Result<(), ExportCaptureError> {
    if summary.entry_count >= limit {
        return Err(ExportCaptureError::EntryLimitExceeded { limit });
    }
    summary.entry_count += 1;
    Ok(())
}

fn walk_area_dry(
    area_root: &Path,
    current: &Path,
    area: &str,
    depth: usize,
    tracker: &mut DryRunTracker<'_>,
) -> Result<(), ExportCaptureError> {
    if depth > MAX_EXPORT_PATH_DEPTH {
        return Err(ExportCaptureError::PathDepthExceeded);
    }
    for (_, path) in sorted_dir_entries(current)? {
        let Some(comps) = rel_components(area_root, &path) else {
            continue;
        };
        if area == "home"
            && let Some(reason) =
                classify_home_strip(&comps, tracker.options.exclude_ssh_private_keys)
        {
            match reason {
                StripReason::SshPrivateKey => {
                    tracker
                        .excluded_ssh
                        .insert(format!("home/{}", comps.join("/")));
                }
                StripReason::CodewireLogin | StripReason::EnvironmentBoundTree => {
                    tracker.summary.stripped_entries += 1;
                }
            }
            continue;
        }
        let archive_rel = archive_path_for(area, &comps)?;
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            bump_entries(tracker.summary, tracker.options.max_entries)?;
            walk_area_dry(area_root, &path, area, depth + 1, tracker)?;
        } else if ft.is_file() {
            bump_entries(tracker.summary, tracker.options.max_entries)?;
            tracker.summary.uncompressed_bytes = tracker
                .summary
                .uncompressed_bytes
                .saturating_add(meta.len());
            if tracker.summary.uncompressed_bytes > tracker.options.max_uncompressed_bytes {
                return Err(ExportCaptureError::UncompressedLimitExceeded {
                    limit: tracker.options.max_uncompressed_bytes,
                });
            }
            if is_sensitive_warning_path(area, &comps) {
                tracker.warnings.insert(archive_rel);
            }
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?;
            let parent_comps = &comps[..comps.len().saturating_sub(1)];
            if is_safe_relative_symlink(parent_comps, &target) {
                bump_entries(tracker.summary, tracker.options.max_entries)?;
            } else {
                tracker.summary.skipped_special_entries += 1;
            }
        } else {
            tracker.summary.skipped_special_entries += 1;
        }
    }
    Ok(())
}

fn walk_area_tar<W: Write>(
    area_root: &Path,
    current: &Path,
    area: &str,
    depth: usize,
    builder: &mut tar::Builder<W>,
    ctx: &mut TarEmitContext<'_>,
) -> Result<(), ExportCaptureError> {
    if depth > MAX_EXPORT_PATH_DEPTH {
        return Err(ExportCaptureError::PathDepthExceeded);
    }
    for (_, path) in sorted_dir_entries(current)? {
        let Some(comps) = rel_components(area_root, &path) else {
            continue;
        };
        if area == "home"
            && let Some(reason) = classify_home_strip(&comps, ctx.options.exclude_ssh_private_keys)
        {
            match reason {
                StripReason::SshPrivateKey => {
                    ctx.excluded_ssh.insert(format!("home/{}", comps.join("/")));
                }
                StripReason::CodewireLogin | StripReason::EnvironmentBoundTree => {
                    ctx.summary.stripped_entries += 1;
                }
            }
            continue;
        }
        let archive_rel = archive_path_for(area, &comps)?;
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            bump_entries(ctx.summary, ctx.options.max_entries)?;
            let mut header = normalized_header(&meta, tar::EntryType::Directory, 0);
            builder
                .append_data(&mut header, &archive_rel, io::empty())
                .map_err(map_write_err(ctx.options.max_uncompressed_bytes))?;
            walk_area_tar(area_root, &path, area, depth + 1, builder, ctx)?;
        } else if ft.is_file() {
            bump_entries(ctx.summary, ctx.options.max_entries)?;
            if is_sensitive_warning_path(area, &comps) {
                ctx.warnings.insert(archive_rel.clone());
            }
            let file = File::open(&path)?;
            let len = meta.len();
            let mut header = normalized_header(&meta, tar::EntryType::Regular, len);
            builder
                .append_data(&mut header, &archive_rel, file.take(len))
                .map_err(map_write_err(ctx.options.max_uncompressed_bytes))?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?;
            let parent_comps = &comps[..comps.len().saturating_sub(1)];
            if !is_safe_relative_symlink(parent_comps, &target) {
                ctx.summary.skipped_special_entries += 1;
                continue;
            }
            bump_entries(ctx.summary, ctx.options.max_entries)?;
            let mut header = normalized_header(&meta, tar::EntryType::Symlink, 0);
            builder
                .append_link(&mut header, &archive_rel, &target)
                .map_err(map_write_err(ctx.options.max_uncompressed_bytes))?;
        } else {
            // Skip sockets, FIFOs, char/block devices.
            ctx.summary.skipped_special_entries += 1;
        }
    }
    Ok(())
}

fn normalized_header(meta: &fs::Metadata, entry_type: tar::EntryType, size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_size(size);
    // Strip setuid, setgid, and sticky bits unconditionally.
    let mode = meta.permissions().mode() & 0o0777;
    header.set_mode(mode);
    header.set_uid(ARCHIVE_UID);
    header.set_gid(ARCHIVE_GID);
    let _ = header.set_username(ARCHIVE_USER);
    let _ = header.set_groupname(ARCHIVE_USER);
    header.set_mtime(meta.mtime().max(0) as u64);
    header
}

fn map_write_err(limit: u64) -> impl FnOnce(io::Error) -> ExportCaptureError {
    move |error| {
        if error.kind() == io::ErrorKind::FileTooLarge {
            ExportCaptureError::UncompressedLimitExceeded { limit }
        } else {
            ExportCaptureError::Io(error)
        }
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
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn o1_default_include_home_matches_architecture() {
        assert!(default_include_home("x86_64", "x86_64"));
        assert!(default_include_home("amd64", "x86_64"));
        assert!(default_include_home("aarch64", "arm64"));
        assert!(!default_include_home("aarch64", "x86_64"));
        assert!(!default_include_home("arm64", "amd64"));
        assert!(!default_include_home("", "x86_64"));
    }

    #[test]
    fn o2_ssh_private_keys_excluded_while_public_keys_kept() {
        assert!(is_ssh_private_key_name("id_ed25519"));
        assert!(is_ssh_private_key_name("id_rsa"));
        assert!(!is_ssh_private_key_name("id_ed25519.pub"));
        assert!(!is_ssh_private_key_name("id_rsa.pub"));
        assert!(!is_ssh_private_key_name("config"));
        assert!(!is_ssh_private_key_name("known_hosts"));
    }

    #[test]
    fn request_hmac_authenticates_and_rejects_tampering() {
        let token = "synthetic-capture-token-0123456789abcdef";
        let opts = ExportCaptureOptions {
            include_home: true,
            exclude_ssh_private_keys: true,
            max_uncompressed_bytes: 1024 * 1024,
            max_entries: 100,
            dry_run: false,
        };
        let mut req = ExportCaptureRequest::signed(&opts, token);
        assert_eq!(req.verify(token).unwrap(), opts);

        // Wrong token fails closed.
        assert!(matches!(
            req.verify("wrong-token-0123456789abcdef0123456789"),
            Err(ExportCaptureError::Unauthorized)
        ));

        // Tampered field fails closed.
        req.exclude_ssh_private_keys = false;
        assert!(matches!(
            req.verify(token),
            Err(ExportCaptureError::Unauthorized)
        ));
    }

    #[test]
    fn scrubbed_tar_strips_logins_sessions_ssh_keys_and_escaping_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let home = dir.path().join("home");
        fs::create_dir_all(workspace.join("app")).unwrap();
        fs::write(workspace.join("app/main.rs"), b"fn main() {}\n").unwrap();
        fs::write(workspace.join("app/.env"), b"KEY=value\n").unwrap();
        fs::write(workspace.join("app/.env.example"), b"KEY=\n").unwrap();

        // Safe relative symlink inside workspace + escaping symlink.
        symlink("main.rs", workspace.join("app/link.rs")).unwrap();
        symlink("../../etc/passwd", workspace.join("app/escape")).unwrap();
        symlink("/etc/passwd", workspace.join("app/abs_escape")).unwrap();

        // Home: user dotfiles + stripped logins/sessions + O2 SSH keys.
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex/auth.json"), b"secret-token").unwrap();
        fs::write(home.join(".codex/.auth.json.codewire.tmp"), b"secret").unwrap();
        fs::write(home.join(".codex/config.toml"), b"model = \"o3\"\n").unwrap();

        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(home.join(".claude/.credentials.json"), b"secret-claude").unwrap();
        fs::write(home.join(".claude/settings.json"), b"{}\n").unwrap();

        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        fs::write(home.join(".gemini/antigravity-cli/token.json"), b"secret").unwrap();

        fs::create_dir_all(home.join(".codewire/daemon/sessions/s1")).unwrap();
        fs::write(home.join(".codewire/daemon/sessions/s1/log"), b"out").unwrap();
        fs::create_dir_all(home.join(".codewire/tmp")).unwrap();
        fs::write(home.join(".codewire/tmp/x"), b"tmp").unwrap();

        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_ed25519"), b"PRIVATE KEY").unwrap();
        fs::write(home.join(".ssh/id_ed25519.pub"), b"ssh-ed25519 AAA\n").unwrap();
        fs::write(home.join(".ssh/config"), b"Host *\n").unwrap();

        // Setuid bit on a regular file must be stripped.
        let bin = workspace.join("app/tool");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o4755)).unwrap();

        let opts = ExportCaptureOptions::default();
        let mut tar_bytes = Vec::new();
        let summary = build_scrubbed_tar(&workspace, Some(&home), &opts, &mut tar_bytes).unwrap();

        assert_eq!(summary.excluded_ssh_keys, vec!["home/.ssh/id_ed25519"]);
        assert_eq!(summary.sensitive_warnings, vec!["workspace/app/.env"]);
        assert_eq!(summary.skipped_special_entries, 2);
        assert!(summary.stripped_entries >= 5);
        assert!(!summary.tar_sha256.is_empty());

        // Inspect resulting tar entries.
        let mut archive = tar::Archive::new(Cursor::new(&tar_bytes));
        let mut paths = BTreeSet::new();
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mode = entry.header().mode().unwrap();
            assert_eq!(mode & 0o7000, 0, "special mode bits leaked on {path}");
            assert_eq!(entry.header().uid().unwrap(), ARCHIVE_UID);
            assert_eq!(entry.header().gid().unwrap(), ARCHIVE_GID);
            paths.insert(path);
        }

        assert!(paths.contains("workspace/app/main.rs"));
        assert!(paths.contains("workspace/app/link.rs"));
        assert!(paths.contains("workspace/app/.env"));
        assert!(paths.contains("workspace/app/.env.example"));
        assert!(paths.contains("home/.codex/config.toml"));
        assert!(paths.contains("home/.claude/settings.json"));
        assert!(paths.contains("home/.ssh/id_ed25519.pub"));
        assert!(paths.contains("home/.ssh/config"));

        // Must NOT contain stripped or escaping paths.
        assert!(!paths.contains("workspace/app/escape"));
        assert!(!paths.contains("workspace/app/abs_escape"));
        assert!(!paths.contains("home/.codex/auth.json"));
        assert!(!paths.contains("home/.codex/.auth.json.codewire.tmp"));
        assert!(!paths.contains("home/.claude/.credentials.json"));
        assert!(!paths.contains("home/.gemini/antigravity-cli/token.json"));
        assert!(!paths.contains("home/.codewire/daemon/sessions/s1/log"));
        assert!(!paths.contains("home/.codewire/tmp/x"));
        assert!(!paths.contains("home/.ssh/id_ed25519"));

        // Determinism: running again produces identical SHA-256.
        let mut tar_bytes_2 = Vec::new();
        let summary_2 =
            build_scrubbed_tar(&workspace, Some(&home), &opts, &mut tar_bytes_2).unwrap();
        assert_eq!(summary.tar_sha256, summary_2.tar_sha256);
        assert_eq!(tar_bytes, tar_bytes_2);
    }

    #[test]
    fn dry_run_reports_inventory_and_respects_entry_cap() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("a.txt"), b"hello").unwrap();
        fs::write(workspace.join("b.txt"), b"world!").unwrap();

        let opts = ExportCaptureOptions {
            include_home: false,
            exclude_ssh_private_keys: true,
            max_uncompressed_bytes: 1024,
            max_entries: 10,
            dry_run: true,
        };
        let summary = scan_export_inventory(&workspace, None, &opts).unwrap();
        assert_eq!(summary.entry_count, 2);
        assert_eq!(summary.uncompressed_bytes, 11);
        assert!(summary.tar_sha256.is_empty());

        let capped = ExportCaptureOptions {
            max_entries: 1,
            ..opts
        };
        assert!(matches!(
            scan_export_inventory(&workspace, None, &capped),
            Err(ExportCaptureError::EntryLimitExceeded { limit: 1 })
        ));
    }

    #[test]
    fn frame_roundtrip_and_oversized_frame_rejection() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FRAME_TAG_TAR_CHUNK, b"abc").unwrap();
        write_frame(&mut buf, FRAME_TAG_SUMMARY, b"{}").unwrap();

        let mut cursor = Cursor::new(buf);
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some((FRAME_TAG_TAR_CHUNK, b"abc".to_vec()))
        );
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some((FRAME_TAG_SUMMARY, b"{}".to_vec()))
        );
        assert_eq!(read_frame(&mut cursor).unwrap(), None);

        let oversized = vec![0_u8; MAX_EXPORT_FRAME_BYTES + 1];
        assert!(matches!(
            write_frame(&mut Vec::new(), FRAME_TAG_TAR_CHUNK, &oversized),
            Err(ExportCaptureError::InvalidFrame(_))
        ));
    }
}
