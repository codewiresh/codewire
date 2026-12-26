//! Persistent volume mount contract and path validation shared between the
//! host control plane, VMM launcher, and guest PID 1.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum number of persistent volumes attached to a single Sandbox.
pub const MAX_VOLUME_MOUNTS: usize = 4;

/// Maximum length in bytes of a persistent volume container mount path.
pub const MAX_VOLUME_MOUNT_PATH_BYTES: usize = 256;

/// Deterministic virtio-blk serial numbers reserved for persistent volumes.
pub const VOLUME_DISK_SERIALS: [&str; MAX_VOLUME_MOUNTS] = ["CWVOL0", "CWVOL1", "CWVOL2", "CWVOL3"];

/// System and Codewire internal prefixes that a persistent volume must never
/// mount onto or under (preventing over-mounting `/etc`, `/proc`, `/codewire`,
/// credential/token paths, or container runtime internals).
const DENIED_PREFIXES: &[&str] = &[
    "/bin",
    "/boot",
    "/codewire",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root/.ssh",
    "/run",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
    "/var/lib/codewire",
    "/var/lib/docker",
    "/var/run",
];

/// Exact mount paths forbidden because they collide with built-in Sandbox
/// mounts (subdirectories such as `/workspace/data` remain allowed).
const DENIED_EXACT_PATHS: &[&str] = &["/workspace"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedVolumeMount {
    pub serial: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VolumeMountError {
    #[error("at most {MAX_VOLUME_MOUNTS} volumes may be attached to one sandbox")]
    TooManyVolumes,
    #[error("invalid volume disk serial {0:?}")]
    InvalidSerial(String),
    #[error("duplicate volume disk serial {0:?}")]
    DuplicateSerial(String),
    #[error("invalid volume mount path {path:?}: {reason}")]
    InvalidMountPath { path: String, reason: &'static str },
    #[error("overlapping volume mount paths {first:?} and {second:?}")]
    OverlappingMountPaths { first: String, second: String },
}

/// Returns `true` when `serial` is one of the reserved `CWVOL0..CWVOL3` names.
#[must_use]
pub fn is_valid_volume_serial(serial: &str) -> bool {
    VOLUME_DISK_SERIALS.contains(&serial)
}

/// Validates a single persistent volume container mount path.
pub fn validate_volume_mount_path(path: &str) -> Result<(), VolumeMountError> {
    let bad = |reason: &'static str| VolumeMountError::InvalidMountPath {
        path: path.to_owned(),
        reason,
    };

    if path.is_empty() || path.len() > MAX_VOLUME_MOUNT_PATH_BYTES {
        return Err(bad("must be 1..=256 bytes"));
    }
    if !path.starts_with('/') {
        return Err(bad("must be an absolute path starting with '/'"));
    }
    if path == "/" {
        return Err(bad("cannot mount over '/'"));
    }
    if path.ends_with('/') {
        return Err(bad("must not have a trailing '/'"));
    }
    if path
        .bytes()
        .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err(bad(
            "must not contain whitespace, backslashes, or control characters",
        ));
    }

    for segment in path[1..].split('/') {
        if segment.is_empty() {
            return Err(bad("must not contain empty path segments ('//')"));
        }
        if segment == "." || segment == ".." {
            return Err(bad("must not contain '.' or '..' traversal segments"));
        }
    }

    if DENIED_EXACT_PATHS.contains(&path) {
        return Err(bad("conflicts with a reserved sandbox mount point"));
    }
    for prefix in DENIED_PREFIXES {
        if path_equals_or_descends(path, prefix) || path_equals_or_descends(prefix, path) {
            return Err(bad(
                "conflicts with a protected system or Codewire control path",
            ));
        }
    }

    Ok(())
}

/// Validates a batch of persistent volume mounts for serial uniqueness, path
/// safety, and non-overlapping mount destinations.
pub fn validate_volume_mounts(mounts: &[HostedVolumeMount]) -> Result<(), VolumeMountError> {
    if mounts.len() > MAX_VOLUME_MOUNTS {
        return Err(VolumeMountError::TooManyVolumes);
    }

    let mut serials = BTreeSet::new();
    let mut paths: Vec<&str> = Vec::with_capacity(mounts.len());

    for mount in mounts {
        if !is_valid_volume_serial(&mount.serial) {
            return Err(VolumeMountError::InvalidSerial(mount.serial.clone()));
        }
        if !serials.insert(mount.serial.as_str()) {
            return Err(VolumeMountError::DuplicateSerial(mount.serial.clone()));
        }
        validate_volume_mount_path(&mount.mount_path)?;
        for existing in &paths {
            if path_equals_or_descends(&mount.mount_path, existing)
                || path_equals_or_descends(existing, &mount.mount_path)
            {
                return Err(VolumeMountError::OverlappingMountPaths {
                    first: (*existing).to_owned(),
                    second: mount.mount_path.clone(),
                });
            }
        }
        paths.push(&mount.mount_path);
    }

    Ok(())
}

fn path_equals_or_descends(candidate: &str, ancestor: &str) -> bool {
    candidate == ancestor
        || candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_common_volume_mount_paths() {
        for path in [
            "/mnt/bench-volume",
            "/mnt/data",
            "/data",
            "/volumes/cache",
            "/workspace/data",
            "/home/codewire/data",
            "/opt/models",
        ] {
            validate_volume_mount_path(path).unwrap_or_else(|err| panic!("{path} rejected: {err}"));
        }
    }

    #[test]
    fn rejects_traversal_system_and_codewire_control_paths() {
        for bad in [
            "",
            "/",
            "mnt/data",
            "/mnt/data/",
            "/mnt//data",
            "/mnt/./data",
            "/mnt/../etc/passwd",
            "/etc",
            "/etc/hosts",
            "/proc",
            "/proc/self",
            "/sys",
            "/dev",
            "/run",
            "/run/codewire",
            "/run/codewire-hosted/environment.json",
            "/codewire",
            "/codewire/run",
            "/codewire/bin/cw",
            "/root/.ssh",
            "/root/.ssh/authorized_keys",
            "/root",
            "/var",
            "/var/lib",
            "/var/lib/docker",
            "/var/lib/codewire",
            "/var/run",
            "/tmp",
            "/usr/local",
            "/workspace",
            "/mnt/has space",
            "/mnt/has\nnewline",
            "/mnt/back\\slash",
        ] {
            assert!(
                validate_volume_mount_path(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_overlapping_paths_duplicate_serials_and_excess_mounts() {
        let overlap = vec![
            HostedVolumeMount {
                serial: "CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
            },
            HostedVolumeMount {
                serial: "CWVOL1".into(),
                mount_path: "/mnt/data/sub".into(),
                read_only: false,
            },
        ];
        assert!(matches!(
            validate_volume_mounts(&overlap),
            Err(VolumeMountError::OverlappingMountPaths { .. })
        ));

        let dup_serial = vec![
            HostedVolumeMount {
                serial: "CWVOL0".into(),
                mount_path: "/mnt/a".into(),
                read_only: false,
            },
            HostedVolumeMount {
                serial: "CWVOL0".into(),
                mount_path: "/mnt/b".into(),
                read_only: false,
            },
        ];
        assert!(matches!(
            validate_volume_mounts(&dup_serial),
            Err(VolumeMountError::DuplicateSerial(_))
        ));

        let too_many = (0..5)
            .map(|i| HostedVolumeMount {
                serial: format!("CWVOL{i}"),
                mount_path: format!("/mnt/v{i}"),
                read_only: false,
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            validate_volume_mounts(&too_many),
            Err(VolumeMountError::TooManyVolumes)
        ));
    }
}
