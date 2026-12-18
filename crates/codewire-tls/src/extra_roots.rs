//! Checked reader for optional extra TLS root bundles (#5039, #5061).
//!
//! Shared by both the platform DERP relay and the coordinator client so every
//! extra-roots consumer enforces the same ownership, writability and
//! containment rules on the bundle it trusts.
//!
//! For a hosted platform mount (`read_mounted_optional_roots*`), the directory
//! must be a read-only mount root (`STATX_ATTR_MOUNT_ROOT` + `ST_RDONLY`, as a
//! kubelet ConfigMap volume is; #5523). Where nothing is mounted, a plain
//! directory and file at the path are ignored and no extra roots are read. On
//! the mount, the directory is opened without following a link, owned by root
//! or this process's user (kubelet ConfigMap tmpfs mount roots carry
//! `0777`/`2777` mode bits while enforced `ST_RDONLY`), and the bundle is opened
//! beneath it with `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS |
//! RESOLVE_NO_XDEV`) so kubelet's `..data` links resolve inside the mount while
//! any link leaving the mount is refused. The opened regular file descriptor
//! must be owned by root or this process's user and not group- or
//! world-writable, and the PEM bundle is read bounded from that descriptor. A
//! kernel without `openat2` (or unknown resolve flags) reads no bundle rather
//! than falling back to a plain open.
//!
//! For an explicit non-mount directory (`read_optional_roots`, e.g. a host's
//! enrollment directory), the same reader runs without the `ST_RDONLY` mount
//! root check and additionally refuses a group- or world-writable directory.

use std::path::Path;

use rustls::pki_types::CertificateDer;

use crate::files::validate_path;
use crate::{TLS_TIMEOUT, TlsError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MountMode {
    /// Hosted ConfigMap / read-only platform mount: requires `STATX_ATTR_MOUNT_ROOT`
    /// and `ST_RDONLY` on Linux; ignores non-mount paths (#5523).
    PlatformMount,
    /// Explicit directory on a normal filesystem: requires non-writable
    /// directory and file owned by root or this process's user, with
    /// containment inside the directory.
    ContainedDirectory,
}

/// Synchronously read an optional trust bundle `file` from a read-only
/// platform mount at `mount`.
///
/// Returns `Ok(None)` when `mount` or `file` does not exist, when `mount` is
/// not a read-only mount root, or when the kernel cannot perform a contained
/// `openat2`. Returns an error on a mounted bundle that fails ownership,
/// writability, containment, file-type, size or PEM checks.
pub fn read_mounted_optional_roots_sync(
    mount: &Path,
    file: &str,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    read_checked_roots(mount, file, MountMode::PlatformMount)
}

/// Asynchronously read an optional trust bundle `file` from a read-only
/// platform mount at `mount`, bounded by [`TLS_TIMEOUT`].
pub async fn read_mounted_optional_roots(
    mount: &Path,
    file: &str,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    validate_mount_and_file(mount, file)?;
    let mount = mount.to_owned();
    let file = file.to_owned();
    run_checked_roots_job(move || read_checked_roots(&mount, &file, MountMode::PlatformMount)).await
}

/// An optional trust bundle at an explicit absolute `path`: `None` when the
/// directory or file does not exist, its certificates when it holds a valid
/// PEM bundle owned by root or this process's user with neither the directory
/// nor the file group- or world-writable and no symlink escaping the
/// directory, and an error otherwise.
pub async fn read_optional_roots(
    path: &Path,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    validate_path(path)?;
    let mount = path.parent().ok_or(TlsError::Configuration)?.to_owned();
    let file = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(TlsError::Configuration)?
        .to_owned();
    validate_mount_and_file(&mount, &file)?;
    run_checked_roots_job(move || read_checked_roots(&mount, &file, MountMode::ContainedDirectory))
        .await
}

async fn run_checked_roots_job(
    operation: impl FnOnce() -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> + Send + 'static,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    let permit = crate::files::acquire_file_job()?;
    let handle = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    });
    match tokio::time::timeout(TLS_TIMEOUT, handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(TlsError::Files),
        Err(_) => Err(TlsError::Timeout),
    }
}

fn validate_mount_and_file(mount: &Path, file: &str) -> Result<(), TlsError> {
    if !mount.is_absolute() || file.is_empty() || file.contains('/') || file == "." || file == ".."
    {
        return Err(TlsError::Configuration);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_checked_roots(
    mount: &Path,
    file: &str,
    mode: MountMode,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    linux::read_checked_roots_from(mount, file, mode, linux::platform_mount)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_checked_roots(
    mount: &Path,
    file: &str,
    mode: MountMode,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    unix_fallback::read_checked_roots(mount, file, mode)
}

#[cfg(not(unix))]
fn read_checked_roots(
    mount: &Path,
    file: &str,
    mode: MountMode,
) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    validate_mount_and_file(mount, file)?;
    match mode {
        MountMode::PlatformMount => Ok(None),
        MountMode::ContainedDirectory => Err(TlsError::Files),
    }
}

#[cfg(unix)]
fn read_bounded(file: std::os::fd::OwnedFd) -> Result<Vec<u8>, TlsError> {
    use std::io::Read as _;

    let limit = crate::files::MAX_CERTIFICATE_BYTES as u64;
    let mut bytes = Vec::new();
    std::fs::File::from(file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| TlsError::Files)?;
    if bytes.is_empty() || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(TlsError::Files);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn platform_owner(stat: &rustix::fs::Stat) -> Result<(), TlsError> {
    let owner = stat.st_uid;
    if owner != 0 && owner != rustix::process::geteuid().as_raw() {
        return Err(TlsError::Files);
    }
    Ok(())
}

#[cfg(unix)]
fn platform_owned(stat: &rustix::fs::Stat) -> Result<(), TlsError> {
    platform_owner(stat)?;
    if stat.st_mode & 0o022 != 0 {
        return Err(TlsError::Files);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use rustix::fs::{
        AtFlags, FileType, Mode, OFlags, ResolveFlags, StatVfsMountFlags, StatxAttributes,
        StatxFlags,
    };
    use rustix::io::Errno;
    use rustls::pki_types::CertificateDer;

    use super::{MountMode, platform_owned, platform_owner, read_bounded, validate_mount_and_file};
    use crate::TlsError;
    use crate::files::certificates;

    pub(super) fn read_checked_roots_from(
        mount: &Path,
        file: &str,
        mode: MountMode,
        is_platform_mount: impl FnOnce(&OwnedFd) -> Result<bool, TlsError>,
    ) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
        validate_mount_and_file(mount, file)?;
        let directory = match rustix::fs::open(
            mount,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(directory) => directory,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(TlsError::Files),
        };
        let dir_stat = rustix::fs::fstat(&directory).map_err(|_| TlsError::Files)?;
        match mode {
            MountMode::PlatformMount => {
                if !is_platform_mount(&directory)? {
                    tracing::warn!(
                        path = %mount.display(),
                        "the extra roots path is not a read-only mount of its own; nothing there is read"
                    );
                    return Ok(None);
                }
                platform_owner(&dir_stat)?;
            }
            MountMode::ContainedDirectory => {
                platform_owned(&dir_stat)?;
            }
        }
        let opened = rustix::fs::openat2(
            &directory,
            file,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
        );
        let Some(bundle) = bundle_or_none(opened).map_err(|_| TlsError::Files)? else {
            return Ok(None);
        };
        let stat = rustix::fs::fstat(&bundle).map_err(|_| TlsError::Files)?;
        if !FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(TlsError::Files);
        }
        platform_owned(&stat)?;
        let bytes = read_bounded(bundle)?;
        certificates(&bytes).map(Some)
    }

    /// What a contained open's result means: the bundle; none when it is not
    /// there, or when the kernel cannot open it contained (no `openat2`, or
    /// flags it does not know); an error for anything else, a link that leaves
    /// the mount among them.
    pub(super) fn bundle_or_none(opened: Result<OwnedFd, Errno>) -> Result<Option<OwnedFd>, Errno> {
        match opened {
            Ok(bundle) => Ok(Some(bundle)),
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::NOSYS | Errno::INVAL) => {
                tracing::warn!(
                    "the kernel cannot open the extra roots contained to their mount; none are read"
                );
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether `directory` is the root of a mount and that mount is read-only:
    /// what a ConfigMap volume is, and what a directory made in the container's
    /// own filesystem is not. A kernel that does not report mount roots answers
    /// no, so nothing is read.
    pub(super) fn platform_mount(directory: &OwnedFd) -> Result<bool, TlsError> {
        Ok(is_mount_root(directory)? && is_read_only(directory)?)
    }

    pub(super) fn is_mount_root(directory: &OwnedFd) -> Result<bool, TlsError> {
        let stat = rustix::fs::statx(directory, "", AtFlags::EMPTY_PATH, StatxFlags::empty())
            .map_err(|_| TlsError::Files)?;
        Ok(stat
            .stx_attributes_mask
            .contains(StatxAttributes::MOUNT_ROOT)
            && stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT))
    }

    pub(super) fn is_read_only(directory: &OwnedFd) -> Result<bool, TlsError> {
        Ok(rustix::fs::fstatvfs(directory)
            .map_err(|_| TlsError::Files)?
            .f_flag
            .contains(StatVfsMountFlags::RDONLY))
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod unix_fallback {
    use std::path::Path;

    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    use rustls::pki_types::CertificateDer;

    use super::{MountMode, platform_owned, read_bounded, validate_mount_and_file};
    use crate::TlsError;
    use crate::files::certificates;

    pub(super) fn read_checked_roots(
        mount: &Path,
        file: &str,
        mode: MountMode,
    ) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
        validate_mount_and_file(mount, file)?;
        if matches!(mode, MountMode::PlatformMount) {
            tracing::warn!(
                path = %mount.display(),
                "platform read-only extra-roots mounts are only supported on Linux; nothing there is read"
            );
            return Ok(None);
        }
        let directory = match rustix::fs::open(
            mount,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(directory) => directory,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(TlsError::Files),
        };
        let dir_stat = rustix::fs::fstat(&directory).map_err(|_| TlsError::Files)?;
        platform_owned(&dir_stat)?;
        let bundle = match rustix::fs::openat(
            &directory,
            file,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(bundle) => bundle,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(TlsError::Files),
        };
        let stat = rustix::fs::fstat(&bundle).map_err(|_| TlsError::Files)?;
        if !FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(TlsError::Files);
        }
        platform_owned(&stat)?;
        let bytes = read_bounded(bundle)?;
        certificates(&bytes).map(Some)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
