//! Guest-side helpers for booting arbitrary OCI images on hosted `standard`
//! (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Covers three boundaries kept out of the host `pod-runtime` container:
//! 1. Reading and verifying `/image/meta.json` and `/image/config.json` from a
//!    per-sandbox custom image disk inside KVM (`SetupImage::AttachFromDisk`).
//! 2. Extracting OCI `config.Labels` for `CODEWIRE_WORKSPACE_INIT=auto`.
//! 3. Ensuring uid/gid 1000 entries exist in the writable overlayfs upper's
//!    `/etc/passwd` and `/etc/group` when an arbitrary image omits them
//!    (matching `commodity`'s `ENSURE_USER_CMD`).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use oci_spec::image::ImageConfiguration;
use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
use serde::{Deserialize, Serialize};

use crate::image_disk::{BuildId, IMAGE_CONFIG_FILE, IMAGE_META_FILE, image_disk_id};
use crate::workspace_plan::WorkspaceIdentity;
use crate::{MAX_SETUP_CONFIG_BYTES, SetupArchitecture, Sha256Value};

const MAX_META_BYTES: u64 = 4096;
const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

/// Verified metadata written beside `lower/` (or EROFS layer keys) and
/// `config.json` on a custom per-sandbox image disk by the disposable Phase 1
/// pull+unpack VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiskOciMeta {
    pub schema_version: u32,
    pub manifest_sha256: String,
    pub architecture: String,
    pub image_disk_id: String,
    pub build_id: String,
    /// Ordered bottom-to-top EROFS layer cache keys (`<= 8`) attached as
    /// `CWLAYER0..CWLAYER{n-1}` when the image uses per-layer EROFS + guest
    /// overlayfs; empty for legacy single-ext4 `/image/lower` images.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erofs_layers: Vec<String>,
}

/// Verified disk metadata returned by [`read_and_verify_disk_meta_with_layers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VerifiedDiskMeta {
    pub disk_id: Sha256Value,
    pub erofs_layers: Vec<String>,
}

impl DiskOciMeta {
    pub(crate) fn for_build(
        manifest_sha256: Sha256Value,
        architecture: SetupArchitecture,
        build_id: BuildId,
    ) -> Self {
        Self::for_erofs_build(manifest_sha256, architecture, build_id, Vec::new())
    }

    pub(crate) fn for_erofs_build(
        manifest_sha256: Sha256Value,
        architecture: SetupArchitecture,
        build_id: BuildId,
        erofs_layers: Vec<String>,
    ) -> Self {
        let disk_id = image_disk_id(manifest_sha256, architecture);
        Self {
            schema_version: 1,
            manifest_sha256: manifest_sha256.to_string(),
            architecture: architecture_name(architecture).to_owned(),
            image_disk_id: disk_id.to_string(),
            build_id: format_build_id(build_id),
            erofs_layers,
        }
    }
}

/// Read and verify `/image/meta.json` inside KVM against the host-bound
/// `expected_arch` and `expected_build_id`, returning the verified
/// `image_disk_id` and any ordered EROFS layer keys.
pub(super) fn read_and_verify_disk_meta_with_layers(
    image_dir: &Path,
    expected_arch: SetupArchitecture,
    expected_build_id: BuildId,
) -> Result<VerifiedDiskMeta> {
    let bytes = read_regular_nofollow(&image_dir.join(IMAGE_META_FILE), MAX_META_BYTES)
        .context("read custom image disk metadata")?;
    let meta: DiskOciMeta =
        serde_json::from_slice(&bytes).context("decode custom image disk metadata")?;
    ensure!(
        meta.schema_version == 1,
        "unsupported custom image disk metadata schema version"
    );
    ensure!(
        meta.architecture == architecture_name(expected_arch),
        "custom image disk architecture does not match boot architecture"
    );
    ensure!(
        meta.build_id == format_build_id(expected_build_id),
        "custom image disk build id does not match setup pack"
    );
    ensure!(
        meta.erofs_layers.len() <= crate::erofs_layer::MAX_EROFS_LAYER_DISKS,
        "custom image disk declares more than {} EROFS layers",
        crate::erofs_layer::MAX_EROFS_LAYER_DISKS
    );
    ensure!(
        meta.erofs_layers
            .iter()
            .all(|key| crate::erofs_layer::is_valid_layer_digest(key)),
        "custom image disk contains an invalid EROFS layer digest"
    );
    let manifest = Sha256Value::parse_hex(&meta.manifest_sha256)
        .context("custom image disk manifest digest is invalid")?;
    let expected_disk_id = image_disk_id(manifest, expected_arch);
    let recorded_disk_id =
        Sha256Value::parse_hex(&meta.image_disk_id).context("custom image disk id is invalid")?;
    ensure!(
        recorded_disk_id == expected_disk_id,
        "custom image disk id disagrees with manifest digest and architecture"
    );
    Ok(VerifiedDiskMeta {
        disk_id: expected_disk_id,
        erofs_layers: meta.erofs_layers,
    })
}

/// Read and verify `/image/meta.json` inside KVM against the host-bound
/// `expected_arch` and `expected_build_id`, returning the verified
/// `image_disk_id` used to check `/image/rootfs.complete`.
#[cfg(test)]
pub(super) fn read_and_verify_disk_meta(
    image_dir: &Path,
    expected_arch: SetupArchitecture,
    expected_build_id: BuildId,
) -> Result<Sha256Value> {
    Ok(read_and_verify_disk_meta_with_layers(image_dir, expected_arch, expected_build_id)?.disk_id)
}

/// Read `/image/config.json` from the read-only image disk inside KVM.
pub(super) fn read_disk_oci_config(image_dir: &Path) -> Result<Vec<u8>> {
    read_regular_nofollow(&image_dir.join(IMAGE_CONFIG_FILE), MAX_SETUP_CONFIG_BYTES)
        .context("read custom image OCI config.json from image disk")
}

/// Extract `config.Labels` from an OCI `ImageConfiguration` JSON document.
pub(super) fn extract_oci_labels(config_bytes: &[u8]) -> Option<HashMap<String, String>> {
    let config = ImageConfiguration::from_reader(config_bytes).ok()?;
    config.config().as_ref()?.labels().clone()
}

/// Ensure `/etc/passwd` and `/etc/group` inside the mounted overlayfs workspace
/// root (`merged_root`) contain an entry for `identity.uid` and `identity.gid`
/// so tools such as `ssh`, `sudo`, `git`, and shells resolve the normalized
/// hosted user on minimal images (`alpine`, `python-slim`, `debian-slim`,
/// `distroless`).
///
/// Opens `etc`, `passwd`, and `group` strictly via directory-relative `openat`
/// with `O_DIRECTORY | O_NOFOLLOW` so an untrusted OCI image carrying `etc ->
/// /etc` or symlinked `etc/passwd` fails closed instead of escaping
/// `merged_root`.
pub(super) fn ensure_hosted_passwd_group(
    merged_root: &Path,
    identity: &WorkspaceIdentity,
) -> Result<()> {
    let root_fd = open(
        merged_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .context("open workspace merged root directory")?;
    let etc_fd = open_or_create_etc_dir(&root_fd)?;
    ensure_passwd_entry(&etc_fd, identity)?;
    ensure_group_entry(&etc_fd, identity)?;
    Ok(())
}

fn open_or_create_etc_dir(root_fd: impl AsFd) -> Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(&root_fd, "etc", flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::NOENT) => {
            match mkdirat(&root_fd, "etc", Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(err) => {
                    return Err(io::Error::from(err)).context("create /etc in workspace overlay");
                }
            }
            openat(&root_fd, "etc", flags, Mode::empty())
                .map_err(io::Error::from)
                .context("open /etc directory in workspace overlay without following symlinks")
        }
        Err(err) => Err(io::Error::from(err))
            .context("open /etc directory in workspace overlay without following symlinks"),
    }
}

fn ensure_passwd_entry(etc_fd: impl AsFd, identity: &WorkspaceIdentity) -> Result<()> {
    let existing = read_optional_text_at(&etc_fd, "passwd")?;
    let uid_text = identity.uid.to_string();
    let has_uid = existing.lines().any(|line| {
        let mut fields = line.split(':');
        matches!(
            (fields.next(), fields.next(), fields.next()),
            (Some(_), Some(_), Some(uid)) if uid == uid_text
        )
    });
    if has_uid {
        return Ok(());
    }
    let line = format!(
        "{}:x:{}:{}:{}:{}:{}\n",
        identity.username,
        identity.uid,
        identity.gid,
        identity.username,
        identity.home,
        identity.shell
    );
    append_entry_at(&etc_fd, "passwd", &existing, &line)
        .context("append hosted user to /etc/passwd")
}

fn ensure_group_entry(etc_fd: impl AsFd, identity: &WorkspaceIdentity) -> Result<()> {
    let existing = read_optional_text_at(&etc_fd, "group")?;
    let gid_text = identity.gid.to_string();
    let has_gid = existing.lines().any(|line| {
        let mut fields = line.split(':');
        matches!(
            (fields.next(), fields.next(), fields.next()),
            (Some(_), Some(_), Some(gid)) if gid == gid_text
        )
    });
    if has_gid {
        return Ok(());
    }
    let line = format!("{}:x:{}:\n", identity.username, identity.gid);
    append_entry_at(&etc_fd, "group", &existing, &line).context("append hosted group to /etc/group")
}

fn read_optional_text_at(etc_fd: impl AsFd, name: &str) -> Result<String> {
    let fd = match openat(
        &etc_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(String::new()),
        Err(err) => {
            return Err(io::Error::from(err))
                .with_context(|| format!("open /etc/{name} without following symlinks"));
        }
    };
    let file = File::from(fd);
    let metadata = file.metadata()?;
    ensure!(
        metadata.file_type().is_file(),
        "/etc/{name} is not a regular file"
    );
    ensure!(
        metadata.len() <= MAX_IDENTITY_FILE_BYTES,
        "/etc/{name} exceeds maximum size of {MAX_IDENTITY_FILE_BYTES} bytes"
    );
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(MAX_IDENTITY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_IDENTITY_FILE_BYTES,
        "/etc/{name} exceeded size bound while reading"
    );
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn append_entry_at(etc_fd: impl AsFd, name: &str, existing: &str, line: &str) -> Result<()> {
    let fd = openat(
        &etc_fd,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(fd);
    ensure!(
        file.metadata()?.file_type().is_file(),
        "/etc/{name} is not a regular file"
    );
    if !existing.is_empty() && !existing.ends_with('\n') {
        file.write_all(b"\n")?;
    }
    file.write_all(line.as_bytes())?;
    file.flush()?;
    Ok(())
}

fn read_regular_nofollow(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.file_type().is_file(),
        "{} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.len() <= limit,
        "{} exceeds maximum size of {limit} bytes",
        path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{} exceeded size bound while reading",
        path.display()
    );
    Ok(bytes)
}

fn architecture_name(architecture: SetupArchitecture) -> &'static str {
    match architecture {
        SetupArchitecture::Amd64 => "amd64",
        SetupArchitecture::Arm64 => "arm64",
    }
}

fn format_build_id(build_id: BuildId) -> String {
    build_id.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn verifies_disk_meta_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = Sha256Value::calculate(b"manifest");
        let build_id = [0xab; 16];
        let meta = DiskOciMeta::for_build(manifest, SetupArchitecture::Amd64, build_id);
        fs::write(
            dir.path().join(IMAGE_META_FILE),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let disk_id =
            read_and_verify_disk_meta(dir.path(), SetupArchitecture::Amd64, build_id).unwrap();
        assert_eq!(disk_id, image_disk_id(manifest, SetupArchitecture::Amd64));
        assert!(read_and_verify_disk_meta(dir.path(), SetupArchitecture::Arm64, build_id).is_err());
        assert!(
            read_and_verify_disk_meta(dir.path(), SetupArchitecture::Amd64, [0xcd; 16]).is_err()
        );
    }

    #[test]
    fn ensures_hosted_passwd_and_group_entries_idempotently() {
        let root = tempfile::tempdir().unwrap();
        let identity = WorkspaceIdentity {
            username: "codewire".to_owned(),
            home: "/home/codewire".to_owned(),
            shell: "/bin/sh".to_owned(),
            uid: 1000,
            gid: 1000,
            additional_gids: Vec::new(),
        };
        ensure_hosted_passwd_group(root.path(), &identity).unwrap();
        let passwd = fs::read_to_string(root.path().join("etc/passwd")).unwrap();
        let group = fs::read_to_string(root.path().join("etc/group")).unwrap();
        assert_eq!(
            passwd,
            "codewire:x:1000:1000:codewire:/home/codewire:/bin/sh\n"
        );
        assert_eq!(group, "codewire:x:1000:\n");

        // Running a second time (or when uid 1000 already exists under another
        // name such as `ubuntu`) does not duplicate the entry.
        ensure_hosted_passwd_group(root.path(), &identity).unwrap();
        assert_eq!(
            fs::read_to_string(root.path().join("etc/passwd")).unwrap(),
            passwd
        );
        assert_eq!(
            fs::read_to_string(root.path().join("etc/group")).unwrap(),
            group
        );
    }

    #[test]
    fn rejects_symlinked_or_non_directory_etc_and_passwd() {
        let identity = WorkspaceIdentity {
            username: "codewire".to_owned(),
            home: "/home/codewire".to_owned(),
            shell: "/bin/sh".to_owned(),
            uid: 1000,
            gid: 1000,
            additional_gids: Vec::new(),
        };

        // 1. Untrusted OCI image shipping `etc -> <outside>` must fail closed
        // without creating or modifying files in the symlink target.
        let outside = tempfile::tempdir().unwrap();
        let root_sym_etc = tempfile::tempdir().unwrap();
        symlink(outside.path(), root_sym_etc.path().join("etc")).unwrap();
        assert!(ensure_hosted_passwd_group(root_sym_etc.path(), &identity).is_err());
        assert!(!outside.path().join("passwd").exists());
        assert!(!outside.path().join("group").exists());

        // 2. Non-directory `etc` (regular file) fails closed.
        let root_file_etc = tempfile::tempdir().unwrap();
        fs::write(root_file_etc.path().join("etc"), b"not-a-dir").unwrap();
        assert!(ensure_hosted_passwd_group(root_file_etc.path(), &identity).is_err());

        // 3. Symlinked `etc/passwd` fails closed and leaves target untouched.
        let root_sym_passwd = tempfile::tempdir().unwrap();
        fs::create_dir(root_sym_passwd.path().join("etc")).unwrap();
        let outside_passwd = outside.path().join("target-passwd");
        fs::write(&outside_passwd, b"root:x:0:0:root:/root:/bin/sh\n").unwrap();
        symlink(&outside_passwd, root_sym_passwd.path().join("etc/passwd")).unwrap();
        assert!(ensure_hosted_passwd_group(root_sym_passwd.path(), &identity).is_err());
        assert_eq!(
            fs::read_to_string(&outside_passwd).unwrap(),
            "root:x:0:0:root:/root:/bin/sh\n"
        );
    }
}
