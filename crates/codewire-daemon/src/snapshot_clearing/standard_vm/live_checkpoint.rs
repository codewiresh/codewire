//! Verification for an intercepted live `standard` Sandbox snapshot carrying a
//! Cloud Hypervisor `vm.snapshot` checkpoint (#7242).
//!
//! Offline ext4 mutation (`e2fsck`, `debugfs`, `punch_unreadable_blocks`)
//! alters the superblock and `jbd2` journal, which would corrupt a Cloud
//! Hypervisor memory image captured over the mounted filesystem. When
//! orchestration has verified BOTH that the source Sandbox ran with
//! `interception = true` (so no real provider token ever entered the VM, #4002)
//! AND that host-observed `pod-runtime` emitted `vm-snapshot-record
//! {"event":"captured",...}`, clearing runs in `--standard-vm-live-checkpoint`
//! mode:
//! - never mutates `state.raw` (preserving ext4/page-cache consistency);
//! - refuses symlinks on every path component and verifies files via `O_NOFOLLOW` + `fstat`;
//! - removes any hibernate artifacts (`runtime/hibernate`, `checkpoints/in`) and
//!   stray `checkpoints/out-*` staging trees, rejecting any unexpected entries;
//! - verifies exact directory entry sets for `runtime/snapshot-checkpoint/`
//!   (`{record.json, generation}`) and `checkpoints/snapshot/`
//!   (`{config.json, state.json, memory-ranges}`), plus SHA-256 digests and
//!   lengths before the kept `VolumeSnapshot` is taken.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::{ClearingReport, resolve_state_disk, sync_path};
use crate::snapshot_clearing::block::BlockClearingError;
use crate::snapshot_clearing::remove_tree;

const SNAPSHOT_RECORD_DIR_COMPONENTS: [&str; 2] = ["runtime", "snapshot-checkpoint"];
const CHECKPOINTS_DIR_COMPONENTS: [&str; 4] = [
    "runtime",
    "vms",
    "5ead0001-0000-4000-8000-000000000001",
    "checkpoints",
];
const SNAPSHOT_CHECKPOINT_DIR_COMPONENTS: [&str; 5] = [
    "runtime",
    "vms",
    "5ead0001-0000-4000-8000-000000000001",
    "checkpoints",
    "snapshot",
];
const STRIPPED_HIBERNATE_TREES: [&[&str]; 2] = [
    &["runtime", "hibernate"],
    &[
        "runtime",
        "vms",
        "5ead0001-0000-4000-8000-000000000001",
        "checkpoints",
        "in",
    ],
];
const EXPECTED_RECORD_FILES: [&str; 2] = ["generation", "record.json"];
const EXPECTED_CHECKPOINT_FILES: [&str; 3] = ["config.json", "memory-ranges", "state.json"];
const CHECKPOINT_OUT_PREFIX: &str = "out-";
const MAX_RECORD_BYTES: u64 = 128 * 1024;
const MAX_VMM_METADATA_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct SnapshotCheckpointRecord {
    schema_version: u32,
    restore_generation: u64,
    config_sha256: String,
    state_sha256: String,
    memory_bytes: u64,
}

/// Verifies a live `standard` snapshot volume carrying a sealed Cloud
/// Hypervisor checkpoint without mutating `state.raw`, strips any hibernate
/// artifacts (`runtime/hibernate`, `checkpoints/in`) and stray `out-*` staging
/// trees, and enforces exact entry sets. Any missing/unexpected file, symlink,
/// or digest mismatch fails closed.
pub async fn verify_live_checkpoint_standard_vm_volume(
    root: &Path,
) -> Result<ClearingReport, BlockClearingError> {
    let state_disk = resolve_state_disk(root)?;
    let mut report = ClearingReport::default();
    for components in STRIPPED_HIBERNATE_TREES {
        if remove_tree_checked(root, components)? {
            report.trees_removed += 1;
        }
    }

    let checkpoints_dir = resolve_directory(root, &CHECKPOINTS_DIR_COMPONENTS)?;
    report.trees_removed += clean_and_validate_checkpoints_dir(root, &checkpoints_dir)?;

    let record_dir = resolve_directory(root, &SNAPSHOT_RECORD_DIR_COMPONENTS)?;
    ensure_exact_entries(&record_dir, &EXPECTED_RECORD_FILES)?;
    let record_bytes = read_regular_nofollow(&record_dir.join("record.json"), MAX_RECORD_BYTES)?;
    let record: SnapshotCheckpointRecord = serde_json::from_slice(&record_bytes)
        .map_err(|_| BlockClearingError::Undecided("snapshot checkpoint record is malformed"))?;
    if record.schema_version != 1
        || record.restore_generation == 0
        || record.memory_bytes == 0
        || !is_hex_sha256(&record.config_sha256)
        || !is_hex_sha256(&record.state_sha256)
    {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint record failed schema validation",
        ));
    }

    let gen_bytes = read_regular_nofollow(&record_dir.join("generation"), 64)?;
    let generation = std::str::from_utf8(&gen_bytes)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or(BlockClearingError::Undecided(
            "snapshot checkpoint generation guard is unreadable",
        ))?;
    if generation != record.restore_generation {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint generation guard does not match record",
        ));
    }

    let ckpt_dir = resolve_directory(root, &SNAPSHOT_CHECKPOINT_DIR_COMPONENTS)?;
    ensure_exact_entries(&ckpt_dir, &EXPECTED_CHECKPOINT_FILES)?;
    let config_sha = sha256_regular_file(&ckpt_dir.join("config.json"))?;
    let state_sha = sha256_regular_file(&ckpt_dir.join("state.json"))?;
    if config_sha != record.config_sha256 || state_sha != record.state_sha256 {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint VMM metadata digest mismatch",
        ));
    }
    let memory_file = open_regular_nofollow(&ckpt_dir.join("memory-ranges"))?;
    let memory_meta = memory_file
        .metadata()
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
    if !memory_meta.file_type().is_file() || memory_meta.len() != record.memory_bytes {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint memory-ranges size or type mismatch",
        ));
    }

    if let Some(parent) = state_disk.parent() {
        sync_path(parent)?;
    }
    sync_path(&checkpoints_dir)?;
    sync_path(&record_dir)?;
    sync_path(&ckpt_dir)?;
    Ok(report)
}

fn remove_tree_checked(root: &Path, components: &[&str]) -> Result<bool, BlockClearingError> {
    remove_tree(root, components).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            BlockClearingError::Undecided("standard VM hibernate path contains a symbolic link")
        } else {
            BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error))
        }
    })
}

fn clean_and_validate_checkpoints_dir(
    root: &Path,
    checkpoints_dir: &Path,
) -> Result<usize, BlockClearingError> {
    let mut removed = 0_usize;
    let mut saw_snapshot = false;
    let entries = fs::read_dir(checkpoints_dir)
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
    for entry in entries {
        let entry = entry
            .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| BlockClearingError::Undecided("non-UTF-8 entry in checkpoints dir"))?;
        if name == "snapshot" {
            saw_snapshot = true;
            continue;
        }
        if name.starts_with(CHECKPOINT_OUT_PREFIX) {
            let mut components = CHECKPOINTS_DIR_COMPONENTS.to_vec();
            components.push(&name);
            if remove_tree_checked(root, &components)? {
                removed += 1;
            }
            continue;
        }
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoints directory contains unexpected entry",
        ));
    }
    if !saw_snapshot {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint directory is missing",
        ));
    }
    Ok(removed)
}

fn ensure_exact_entries(dir: &Path, expected: &[&str]) -> Result<(), BlockClearingError> {
    let expected_set: BTreeSet<&str> = expected.iter().copied().collect();
    let mut seen = BTreeSet::new();
    let entries = fs::read_dir(dir)
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
    for entry in entries {
        let entry = entry
            .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| BlockClearingError::Undecided("non-UTF-8 entry in snapshot directory"))?;
        if !expected_set.contains(name.as_str()) {
            return Err(BlockClearingError::Undecided(
                "snapshot checkpoint directory contains unexpected entry",
            ));
        }
        seen.insert(name);
    }
    if seen.len() != expected_set.len() {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint directory is missing expected files",
        ));
    }
    Ok(())
}

fn resolve_directory(root: &Path, components: &[&str]) -> Result<PathBuf, BlockClearingError> {
    let mut path = root.to_path_buf();
    for component in components {
        path.push(component);
        let meta = fs::symlink_metadata(&path).map_err(|_| {
            BlockClearingError::Undecided("snapshot checkpoint directory is missing")
        })?;
        if meta.is_symlink() {
            return Err(BlockClearingError::Undecided(
                "snapshot checkpoint path contains a symbolic link",
            ));
        }
        if !meta.is_dir() {
            return Err(BlockClearingError::Undecided(
                "snapshot checkpoint path component is not a directory",
            ));
        }
    }
    Ok(path)
}

fn open_regular_nofollow(path: &Path) -> Result<File, BlockClearingError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                BlockClearingError::Undecided("snapshot checkpoint file is missing")
            } else if error.raw_os_error() == Some(libc::ELOOP) {
                BlockClearingError::Undecided("snapshot checkpoint file is a symbolic link")
            } else {
                BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
    if !meta.file_type().is_file() {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint file is not a regular file",
        ));
    }
    Ok(file)
}

fn read_regular_nofollow(path: &Path, limit: u64) -> Result<Vec<u8>, BlockClearingError> {
    let file = open_regular_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
    if meta.len() == 0 || meta.len() > limit {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint file size is out of bounds",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))?;
    let len = u64::try_from(bytes.len()).map_err(|_| {
        BlockClearingError::Undecided("snapshot checkpoint file size is out of bounds")
    })?;
    if len == 0 || len > limit {
        return Err(BlockClearingError::Undecided(
            "snapshot checkpoint file size is out of bounds",
        ));
    }
    Ok(bytes)
}

fn sha256_regular_file(path: &Path) -> Result<String, BlockClearingError> {
    let bytes = read_regular_nofollow(path, MAX_VMM_METADATA_BYTES)?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
