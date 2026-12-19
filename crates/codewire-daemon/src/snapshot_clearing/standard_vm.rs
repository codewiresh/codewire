//! Clearing a restored copy of a `standard` VM Sandbox's PVC before it is kept
//! as a snapshot (#5602, docs/dev/SECRETS-AND-CREDENTIALS.md "Hosted disk
//! snapshots").
//!
//! A `standard` Sandbox's PVC holds the VM's disk images under `runtime/vms/`,
//! not the guest's home tree directly. The guest's home and workspace live
//! inside the nested ext4 image `runtime/vms/<POD_VM_ID>/disks/state.raw`.
//! Clearing that image without mounting it follows the same four steps as
//! [`super::block::clear_block_volume`], punching free and tail blocks on the
//! regular image file (`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`) so the
//! image's inode, length, permissions and ext4 UUID stay unchanged for the
//! forked VM's revalidation.

use std::fs::{self, File};
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};

use codewire_ext4_scrub::files;
use codewire_ext4_scrub::{
    SystemTools, Tools, e2fsck, punch_unreadable_blocks, wipe_unreadable_blocks,
};

use super::block::{BlockClearingError, BlockClearingReport, clear_logins_at};
use super::{ClearingReport, LoginKind};

mod live_checkpoint;
pub use live_checkpoint::verify_live_checkpoint_standard_vm_volume;

/// Relative path from the `standard` PVC root to the VM's persistent state disk
/// (`POD_VM_ID` in `crates/codewire-local-vmm/src/pod_runtime.rs`).
const STATE_DISK_COMPONENTS: [&str; 5] = [
    "runtime",
    "vms",
    "5ead0001-0000-4000-8000-000000000001",
    "disks",
    "state.raw",
];

/// Delivered login locations inside a `standard` VM's `state.raw` (`guest.rs`
/// mounts `state.raw` at `/state`, overlayfs home upper at `/state/home`, and
/// Codex home at `/state/agent-homes/codex`).
const STATE_DISK_LOGIN_DIRECTORIES: [(&[&str], LoginKind); 4] = [
    (&["agent-homes", "codex"], LoginKind::Codex),
    (&["home", ".codex"], LoginKind::Codex),
    (&["home", ".claude"], LoginKind::Claude),
    (
        &["home", ".gemini", "antigravity-cli"],
        LoginKind::Antigravity,
    ),
];

/// Environment-bound trees inside `state.raw` that a fork must never inherit.
const STATE_DISK_ENVIRONMENT_BOUND_TREES: [&[&str]; 4] = [
    &["home", ".codewire", "daemon", "sessions"],
    &[
        "home",
        ".local",
        "state",
        "codewire",
        "platform-managed-agents-v1",
    ],
    &["home", ".codewire", "tmp"],
    &["codewire", "cw-runtime"],
];

/// Host-side hibernate and live-snapshot checkpoint artifacts on a `standard`
/// Sandbox's PVC that a disk-only snapshot or fork must never keep
/// (`docs/dev/SANDBOX-SLEEP.md`, #6647, #7242):
/// - `runtime/vms/<POD_VM_ID>/checkpoints` holds VMM memory images
///   (`in/`, `snapshot/`, and any staging tree).
/// - `runtime/hibernate` holds hibernate metadata and its generation guard.
/// - `runtime/snapshot-checkpoint` holds live-snapshot checkpoint metadata.
const STANDARD_VM_HOST_HIBERNATE_TREES: [&[&str]; 3] = [
    &[
        "runtime",
        "vms",
        "5ead0001-0000-4000-8000-000000000001",
        "checkpoints",
    ],
    &["runtime", "hibernate"],
    &["runtime", "snapshot-checkpoint"],
];

/// Clear the nested ext4 `state.raw` image on a `standard` Sandbox's mounted
/// PVC at `root`, and remove any host-side hibernate memory image or metadata
/// record so a snapshot or fork always boots clean from disk (#6647). Any
/// missing state disk, symlink, or e2fsprogs error fails closed.
pub async fn clear_standard_vm_volume(root: &Path) -> Result<ClearingReport, BlockClearingError> {
    let state_disk = resolve_state_disk(root)?;
    let mut report = clear_state_disk(&SystemTools, &state_disk).await?;
    for components in STANDARD_VM_HOST_HIBERNATE_TREES {
        let removed = super::remove_tree(root, components).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                BlockClearingError::Undecided("standard VM hibernate path contains a symbolic link")
            } else {
                BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error))
            }
        })?;
        if removed {
            report.trees_removed += 1;
        }
    }
    sync_path(&state_disk)?;
    if let Some(parent) = state_disk.parent() {
        sync_path(parent)?;
    }
    Ok(report)
}

fn resolve_state_disk(root: &Path) -> Result<PathBuf, BlockClearingError> {
    let mut path = root.to_path_buf();
    let (leaf, parents) = STATE_DISK_COMPONENTS
        .split_last()
        .expect("state disk has components");
    for component in parents {
        path.push(component);
        let metadata = fs::symlink_metadata(&path).map_err(|_| {
            BlockClearingError::Undecided("standard VM state disk directory is missing")
        })?;
        if metadata.is_symlink() {
            return Err(BlockClearingError::Undecided(
                "standard VM state disk path contains a symbolic link",
            ));
        }
        if !metadata.is_dir() {
            return Err(BlockClearingError::Undecided(
                "standard VM state disk path component is not a directory",
            ));
        }
    }
    path.push(leaf);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|_| BlockClearingError::Undecided("standard VM state disk is missing"))?;
    if metadata.is_symlink() {
        return Err(BlockClearingError::Undecided(
            "standard VM state disk is a symbolic link",
        ));
    }
    if !metadata.is_file() {
        return Err(BlockClearingError::Undecided(
            "standard VM state disk is not a regular file",
        ));
    }
    Ok(path)
}

/// Clear a raw Block PVC belonging to a `standard` Sandbox (#8023). The raw
/// block device is the VM's unified ext4 state disk (same guest directory
/// layout as `state.raw`), so this settles ext4, removes
/// [`STATE_DISK_LOGIN_DIRECTORIES`] and [`STATE_DISK_ENVIRONMENT_BOUND_TREES`]
/// through `debugfs` without mounting it, settles ext4 again, and wipes every
/// block the guest cannot read through the filesystem via `BLKDISCARD` +
/// zero-write verification.
pub async fn clear_standard_vm_block_volume(
    device: &Path,
) -> Result<BlockClearingReport, BlockClearingError> {
    let is_block_device = std::fs::metadata(device)
        .map_err(|_| BlockClearingError::NotBlockDevice)?
        .file_type()
        .is_block_device();
    if !is_block_device {
        return Err(BlockClearingError::NotBlockDevice);
    }
    let (files, _) = clear_state_disk_files(&SystemTools, device).await?;
    let wipe = wipe_unreadable_blocks(&SystemTools, device)
        .await
        .map_err(BlockClearingError::Wipe)?;
    Ok(BlockClearingReport { files, wipe })
}

async fn clear_state_disk(
    tools: &impl Tools,
    disk: &Path,
) -> Result<ClearingReport, BlockClearingError> {
    let (report, block_size) = clear_state_disk_files(tools, disk).await?;
    punch_unreadable_blocks(tools, disk, block_size)
        .await
        .map_err(BlockClearingError::Wipe)?;
    Ok(report)
}

async fn clear_state_disk_files(
    tools: &impl Tools,
    disk: &Path,
) -> Result<(ClearingReport, u64), BlockClearingError> {
    e2fsck(tools, disk)
        .await
        .map_err(BlockClearingError::Check)?;
    let block_size = files::block_size(tools, disk)
        .await
        .map_err(BlockClearingError::Files)?;
    let mut report = ClearingReport::default();
    for (directory, kind) in STATE_DISK_LOGIN_DIRECTORIES {
        report.logins_removed += clear_logins_at(tools, disk, directory, kind, block_size).await?;
    }
    for components in STATE_DISK_ENVIRONMENT_BOUND_TREES {
        if files::remove_tree(tools, disk, components)
            .await
            .map_err(BlockClearingError::Files)?
        {
            report.trees_removed += 1;
        }
    }
    e2fsck(tools, disk)
        .await
        .map_err(BlockClearingError::Check)?;
    Ok((report, block_size))
}

fn sync_path(path: &Path) -> Result<(), BlockClearingError> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| BlockClearingError::Wipe(codewire_ext4_scrub::Error::Io(error)))
}

#[cfg(test)]
mod tests;
