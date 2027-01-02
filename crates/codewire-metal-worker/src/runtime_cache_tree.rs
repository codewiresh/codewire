//! Tree-collection and empty-directory digest helpers for [`super::RuntimeArtifactCache`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::{check_dir_no_symlink, validate_relative_artifact_path};
use crate::error::WorkerError;

pub(super) fn update_bundle_empty_dirs_digest(
    bundle_hasher: &mut Sha256,
    empty_dirs: &BTreeSet<PathBuf>,
) -> Result<(), WorkerError> {
    if empty_dirs.is_empty() {
        return Ok(());
    }
    // Domain-separate empty directories from regular file entries: no valid
    // relative file path has UTF-8 length `u64::MAX`. Committing leaf empty
    // directories into the bundle digest also guarantees bundles with baked
    // empty dirs (`cw-runtimes/assets`, `cw-runtimes/staging`) never collide
    // with pre-fix cache directories that dropped them.
    bundle_hasher.update(u64::MAX.to_le_bytes());
    for rel in empty_dirs {
        let rel_str = rel.to_str().ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "runtime artifact directory path {} must be valid UTF-8",
                rel.display()
            ))
        })?;
        let rel_len = u64::try_from(rel_str.len()).map_err(|_| {
            WorkerError::InvalidRequest(format!(
                "runtime artifact directory path {} is too long",
                rel.display()
            ))
        })?;
        bundle_hasher.update(rel_len.to_le_bytes());
        bundle_hasher.update(rel_str.as_bytes());
    }
    Ok(())
}

pub(super) fn validate_empty_dirs(
    files: &BTreeMap<PathBuf, PathBuf>,
    empty_dirs: &BTreeSet<PathBuf>,
) -> Result<(), WorkerError> {
    for rel in empty_dirs {
        validate_relative_artifact_path(rel)?;
        if files.keys().any(|file_rel| file_rel.starts_with(rel))
            || empty_dirs
                .iter()
                .any(|other| other != rel && other.starts_with(rel))
        {
            return Err(WorkerError::InvalidRequest(format!(
                "runtime artifact empty directory {} conflicts with another bundle entry",
                rel.display()
            )));
        }
    }
    Ok(())
}

pub(super) fn collect_bundle_tree(
    base_dir: &Path,
    rel_prefix: &Path,
    sealed: bool,
    files: &mut BTreeMap<PathBuf, PathBuf>,
    empty_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkerError> {
    let dir_path = if rel_prefix.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else {
        base_dir.join(rel_prefix)
    };
    check_dir_no_symlink(&dir_path, sealed)?;

    let mut has_children = false;
    for entry in fs::read_dir(&dir_path).map_err(|err| {
        WorkerError::Vmm(format!(
            "read runtime artifact dir {}: {err}",
            dir_path.display()
        ))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate runtime artifact dir {}: {err}",
                dir_path.display()
            ))
        })?;
        has_children = true;
        let name = entry.file_name();
        let full = dir_path.join(&name);
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let meta = fs::symlink_metadata(&full).map_err(|err| {
            WorkerError::Vmm(format!("stat runtime artifact {}: {err}", full.display()))
        })?;
        if meta.file_type().is_symlink() {
            let msg = format!("refusing symlink runtime artifact {}", full.display());
            return Err(if sealed {
                WorkerError::Vmm(msg)
            } else {
                WorkerError::InvalidRequest(msg)
            });
        }
        if meta.file_type().is_dir() {
            validate_relative_artifact_path(&rel)?;
            collect_bundle_tree(base_dir, &rel, sealed, files, empty_dirs)?;
        } else if meta.file_type().is_file() {
            validate_relative_artifact_path(&rel)?;
            files.insert(rel, full);
        } else {
            let msg = format!("refusing non-regular runtime artifact {}", full.display());
            return Err(if sealed {
                WorkerError::Vmm(msg)
            } else {
                WorkerError::InvalidRequest(msg)
            });
        }
    }
    if !has_children && !rel_prefix.as_os_str().is_empty() {
        validate_relative_artifact_path(rel_prefix)?;
        empty_dirs.insert(rel_prefix.to_path_buf());
    }
    Ok(())
}
