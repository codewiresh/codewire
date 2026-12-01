//! Fail-closed verification of single-user private groups (UPGs).
//!
//! Linux distributions with `umask 002` (such as Ubuntu and Fedora) create user
//! directories like `~/.local/bin` with mode `0775` owned by `user:user` where
//! the primary group contains only that user. A group-writable directory is
//! admitted only when owned by the current non-root user, its group is proven
//! to be a single-user private group in both `/etc/passwd`/`/etc/group` and
//! `getent` (when installed), and it carries no extended POSIX access ACL.

use std::fs::{self, File, Metadata};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::fd::AsFd;
#[cfg(target_os = "linux")]
use rustix::io::Errno;

const MAX_DATABASE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const POSIX_ACL_ACCESS_XATTR: &str = "system.posix_acl_access";

/// Return `true` only when `metadata` describes a real directory owned by the
/// non-root `owner_uid`, not world-writable, group-writable solely through
/// `owner_uid`'s verified single-user private group, and carrying no extended
/// POSIX access ACL.
pub fn is_verified_private_group_dir(path: &Path, metadata: &Metadata, owner_uid: u32) -> bool {
    is_verified_private_group_with(metadata, owner_uid, || has_no_posix_access_acl_path(path))
}

/// File-descriptor variant of [`is_verified_private_group_dir`] that checks the
/// POSIX access ACL directly on `fd`.
pub fn is_verified_private_group_dir_fd<Fd: AsFd>(
    fd: Fd,
    metadata: &Metadata,
    owner_uid: u32,
) -> bool {
    is_verified_private_group_with(metadata, owner_uid, || has_no_posix_access_acl_fd(&fd))
}

fn is_verified_private_group_with(
    metadata: &Metadata,
    owner_uid: u32,
    check_no_acl: impl FnOnce() -> bool,
) -> bool {
    if !metadata.is_dir()
        || owner_uid == 0
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o002 != 0
        || metadata.mode() & 0o020 == 0
    {
        return false;
    }
    if !check_no_acl() {
        return false;
    }
    let verified_gid = current_user_private_group_gid(owner_uid);
    admitted_private_group_mode(
        metadata.is_dir(),
        metadata.uid(),
        metadata.gid(),
        metadata.mode(),
        owner_uid,
        verified_gid,
        true,
    )
}

/// Pure permission predicate for an owner-owned group-writable UPG directory.
pub(crate) fn admitted_private_group_mode(
    is_dir: bool,
    dir_uid: u32,
    dir_gid: u32,
    mode: u32,
    owner_uid: u32,
    verified_upg_gid: Option<u32>,
    has_no_acl: bool,
) -> bool {
    is_dir
        && owner_uid != 0
        && dir_uid == owner_uid
        && mode & 0o002 == 0
        && mode & 0o020 != 0
        && has_no_acl
        && verified_upg_gid.is_some_and(|upg_gid| upg_gid != 0 && dir_gid == upg_gid)
}

/// Return the refusal reason when `path` is not a safe directory owned by
/// `owner_uid`, or `None` when it is admitted.
pub(crate) fn unsafe_owned_dir_reason(
    path: &Path,
    metadata: &Metadata,
    owner_uid: u32,
    allow_private_group: bool,
) -> Option<&'static str> {
    if !metadata.is_dir() {
        return Some("not a directory");
    }
    if metadata.uid() != owner_uid {
        return Some("owned by another user");
    }
    if !allow_private_group {
        return (metadata.mode() & 0o022 != 0).then_some("writable by group or others");
    }
    let group_writable = metadata.mode() & 0o020 != 0;
    let world_writable = metadata.mode() & 0o002 != 0;
    if world_writable && group_writable {
        Some("writable by group or others")
    } else if world_writable {
        Some("writable by others")
    } else if group_writable && !is_verified_private_group_dir(path, metadata, owner_uid) {
        Some("writable by a shared or unverified group")
    } else {
        None
    }
}

fn current_user_private_group_gid(owner_uid: u32) -> Option<u32> {
    if owner_uid == 0 {
        return None;
    }
    let egid = rustix::process::getegid().as_raw();
    if egid == 0 {
        return None;
    }
    let passwd_text = read_bounded_file(Path::new("/etc/passwd"))?;
    let group_text = read_bounded_file(Path::new("/etc/group"))?;
    let user = verify_passwd_records(&passwd_text, owner_uid, egid)?;
    if !verify_group_records(&group_text, &user, egid) {
        return None;
    }
    if let Some(getent) = trusted_getent_path()? {
        let nss_passwd = run_getent(getent, &["passwd"])?;
        if verify_passwd_records(&nss_passwd, owner_uid, egid).as_deref() != Some(user.as_str()) {
            return None;
        }
        let nss_groups = run_getent(getent, &["group"])?;
        if !verify_group_records(&nss_groups, &user, egid) {
            return None;
        }
        let gid_arg = egid.to_string();
        let nss_group_gid = run_getent(getent, &["group", &gid_arg])?;
        if !verify_group_records(&nss_group_gid, &user, egid) {
            return None;
        }
        let nss_group_name = run_getent(getent, &["group", &user])?;
        if !verify_group_records(&nss_group_name, &user, egid) {
            return None;
        }
    }
    Some(egid)
}

fn read_bounded_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_DATABASE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_DATABASE_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Locate a root-owned, non-group/world-writable system `getent` binary.
/// Returns `Ok(None)` when `getent` is not installed, `Ok(Some(path))` when
/// trusted, and `None` (fail closed) if a candidate exists with unsafe
/// ownership or permissions.
fn trusted_getent_path() -> Option<Option<&'static Path>> {
    for candidate in [Path::new("/usr/bin/getent"), Path::new("/bin/getent")] {
        match fs::symlink_metadata(candidate) {
            Ok(meta) => {
                let parent = candidate.parent()?;
                let parent_meta = fs::metadata(parent).ok()?;
                if parent_meta.is_dir()
                    && parent_meta.uid() == 0
                    && parent_meta.mode() & 0o022 == 0
                    && meta.is_file()
                    && meta.uid() == 0
                    && meta.mode() & 0o022 == 0
                {
                    return Some(Some(candidate));
                }
                return None;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    Some(None)
}

fn run_getent(getent: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(getent)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > MAX_DATABASE_BYTES {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(target_os = "linux")]
fn has_no_posix_access_acl_path(path: &Path) -> bool {
    let mut empty = [0u8; 0];
    match rustix::fs::lgetxattr(path, POSIX_ACL_ACCESS_XATTR, &mut empty) {
        Err(Errno::NODATA | Errno::NOTSUP) => true,
        Ok(_) | Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn has_no_posix_access_acl_fd<Fd: AsFd>(fd: &Fd) -> bool {
    let mut empty = [0u8; 0];
    match rustix::fs::fgetxattr(fd, POSIX_ACL_ACCESS_XATTR, &mut empty) {
        Err(Errno::NODATA | Errno::NOTSUP) => true,
        Ok(_) | Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn has_no_posix_access_acl_path(_path: &Path) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
fn has_no_posix_access_acl_fd<Fd: AsFd>(_fd: &Fd) -> bool {
    false
}

fn valid_account_name(name: &str) -> bool {
    !name.is_empty()
        && !name.bytes().any(|b| {
            matches!(
                b,
                b':' | b',' | b'\\' | b' ' | b'\t' | b'\r' | b'\n' | b'\0'
            )
        })
}

fn canonical_u32(field: &str) -> Option<u32> {
    let value: u32 = field.parse().ok()?;
    (value.to_string() == field).then_some(value)
}

/// Verify that `text` maps `uid` uniquely to one username with primary group
/// `gid`, that no other user shares `gid` or that username, and that no NIS
/// `+`/`-` wildcard lines exist.
pub(crate) fn verify_passwd_records(text: &str, uid: u32, gid: u32) -> Option<String> {
    if uid == 0 || gid == 0 {
        return None;
    }
    let mut matched_user: Option<String> = None;
    let mut other_names = Vec::new();
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with('+') || line.starts_with('-') {
            return None;
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let uid_field = fields.next()?;
        let gid_field = fields.next()?;
        let parsed_uid: u32 = uid_field.parse().ok()?;
        let parsed_gid: u32 = gid_field.parse().ok()?;
        if parsed_uid == uid || parsed_gid == gid {
            if canonical_u32(uid_field) != Some(uid)
                || canonical_u32(gid_field) != Some(gid)
                || !valid_account_name(name)
            {
                return None;
            }
            if matched_user.is_some() {
                return None;
            }
            matched_user = Some(name.to_owned());
        } else {
            other_names.push(name);
        }
    }
    let user = matched_user?;
    if other_names.iter().any(|&other| other == user) {
        return None;
    }
    Some(user)
}

/// Verify that `text` defines `user`/`gid` with no other group members, no
/// GID/name aliases, and no NIS `+`/`-` wildcard lines.
pub(crate) fn verify_group_records(text: &str, user: &str, gid: u32) -> bool {
    if gid == 0 || !valid_account_name(user) {
        return false;
    }
    let mut seen = 0usize;
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with('+') || line.starts_with('-') {
            return false;
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 4 {
            return false;
        }
        let name = fields[0];
        let gid_field = fields[2];
        let members = fields[3];
        let Ok(parsed_gid) = gid_field.parse::<u32>() else {
            return false;
        };
        if parsed_gid == gid || name == user {
            if name != user || canonical_u32(gid_field) != Some(gid) {
                return false;
            }
            seen += 1;
            for member in members.split(',') {
                if !member.is_empty() && member != user {
                    return false;
                }
            }
        }
    }
    seen >= 1
}

#[cfg(test)]
mod tests;
