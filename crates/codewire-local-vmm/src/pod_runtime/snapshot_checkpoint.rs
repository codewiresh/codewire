//! Live snapshot checkpoint capture and restore for a `standard` Pod's VM
//! (#7242, `docs/journeys/snapshots-and-forks.md`).
//!
//! Layout on the Sandbox's encrypted volume under `/state/runtime/`:
//! - `vms/<POD_VM_ID>/checkpoints/snapshot/{config.json,state.json,memory-ranges}`:
//!   sealed (`0400`) Cloud Hypervisor memory and device state captured while
//!   the source VM is frozen and paused. Kept separate from `checkpoints/in` so
//!   live snapshot capture never collides with hibernate.
//! - `snapshot-checkpoint/record.json` (`0600` inside `0700`
//!   `snapshot-checkpoint/`): sibling metadata binding the memory image to
//!   `restore_generation`, `vmm_sha256`, `runtime_image_digest`,
//!   `image_disk_id`, `build_id`, VM shape, and [`crate::runner::RestoreBoot`].
//! - `snapshot-checkpoint/generation` (`0600`): external one-shot generation
//!   guard consumed and deleted BEFORE Cloud Hypervisor starts restoring on
//!   each fork's cloned PVC, enforcing restore-at-most-once per fork even
//!   across multi-fork fanout (`--count N`).

use std::fs;
use std::io;
use std::path::Path;

use super::hibernate::{
    self, FallbackReason, HIBERNATE_DIR_NAME, HibernateRecord, admit_record_in, clear_dir_nofollow,
    clear_hibernate_artifacts, now_unix_ms, sync_dir, vm_checkpoints_dir, write_record_in,
};
use super::{PodRuntimeError, PodSettings};
use crate::host::path::PrivateRoot;
use crate::state::{CHECKPOINT_IN, CHECKPOINT_SNAPSHOT, remove_checkpoint_tree};

/// Host-observed Pod log marker for live snapshot checkpoint events. Guest
/// output reaches the Pod log only escaped and prefixed with
/// [`super::guest_log::PREFIX`], so a line starting with this was written here
/// and nowhere else.
pub(super) const SNAPSHOT_RECORD_MARKER: &str = "standard runtime: vm-snapshot-record ";

/// Sibling directory under `/state/runtime` holding `record.json` and the
/// one-shot `generation` guard for a live snapshot checkpoint.
pub(super) const SNAPSHOT_CHECKPOINT_DIR_NAME: &str = "snapshot-checkpoint";

/// Which restore source is being admitted on a Pod with
/// `CODEWIRE_VM_RESTORE_GENERATION` set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RestoreKind {
    Hibernate,
    Snapshot,
}

impl RestoreKind {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Hibernate => "hibernated",
            Self::Snapshot => "snapshot-checkpoint",
        }
    }

    pub(super) fn format_restored_line(self, restore_generation: u64) -> String {
        match self {
            Self::Hibernate => hibernate::format_restored_line(restore_generation),
            Self::Snapshot => format_restored_line(restore_generation),
        }
    }

    pub(super) fn format_fallback_line(
        self,
        restore_generation: u64,
        reason: FallbackReason,
    ) -> String {
        match self {
            Self::Hibernate => hibernate::format_fallback_line(restore_generation, reason),
            Self::Snapshot => format_fallback_line(restore_generation, reason),
        }
    }
}

pub(super) fn format_captured_line(record: &HibernateRecord) -> String {
    let payload = serde_json::json!({
        "event": "captured",
        "restore_generation": record.restore_generation,
        "vmm_sha256": record.vmm_sha256,
        "runtime_image_digest": record.runtime_image_digest,
        "image_disk_id": record.image_disk_id,
        "build_id": record.build_id,
        "config_sha256": record.config_sha256,
        "state_sha256": record.state_sha256,
        "memory_bytes": record.memory_bytes,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{SNAPSHOT_RECORD_MARKER}{payload}")
}

pub(super) fn format_capture_failed_line(reason: &str) -> String {
    let payload = serde_json::json!({
        "event": "capture-failed",
        "reason": reason,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{SNAPSHOT_RECORD_MARKER}{payload}")
}

pub(super) fn format_restored_line(restore_generation: u64) -> String {
    let payload = serde_json::json!({
        "event": "restored",
        "restore_generation": restore_generation,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{SNAPSHOT_RECORD_MARKER}{payload}")
}

pub(super) fn format_fallback_line(restore_generation: u64, reason: FallbackReason) -> String {
    let payload = serde_json::json!({
        "event": "fallback",
        "restore_generation": restore_generation,
        "reason": reason.as_str(),
        "at_unix_ms": now_unix_ms(),
    });
    format!("{SNAPSHOT_RECORD_MARKER}{payload}")
}

/// Writes `record.json` and the external one-shot `generation` guard durably
/// under `engine_root/snapshot-checkpoint/` (`0700` dir, `0600` files).
pub(super) fn write_snapshot_record(
    engine_root: &Path,
    record: &HibernateRecord,
) -> Result<(), PodRuntimeError> {
    write_record_in(engine_root, SNAPSHOT_CHECKPOINT_DIR_NAME, record)
}

/// Removes live-snapshot checkpoint artifacts (`engine_root/snapshot-checkpoint/`
/// and `checkpoints/snapshot`) while preserving `checkpoints/` itself (same
/// inode for Landlock) and leaving any unrelated `checkpoints/in` untouched.
pub(super) fn clear_snapshot_artifacts(engine_root: &Path) {
    clear_dir_nofollow(
        &engine_root.join(SNAPSHOT_CHECKPOINT_DIR_NAME),
        "snapshot-checkpoint",
    );
    let checkpoints_path = vm_checkpoints_dir(engine_root);
    let Ok(checkpoints) = PrivateRoot::open(&checkpoints_path) else {
        return;
    };
    if let Err(error) = remove_checkpoint_tree(&checkpoints, CHECKPOINT_SNAPSHOT) {
        eprintln!("standard runtime: could not remove snapshot checkpoint tree: {error}");
    }
    // Best effort sync after removing the snapshot child tree.
    let _ = sync_dir(&checkpoints_path);
}

/// Removes every hibernate and live-snapshot checkpoint artifact on the volume
/// while preserving `checkpoints/` itself (same inode for Landlock).
pub(super) fn clear_all_restore_artifacts(engine_root: &Path) {
    clear_hibernate_artifacts(engine_root);
    clear_dir_nofollow(
        &engine_root.join(SNAPSHOT_CHECKPOINT_DIR_NAME),
        "snapshot-checkpoint",
    );
}

pub(super) struct RestoreAdmission<'a> {
    pub image_disk_id: &'a str,
    pub build_id: &'a str,
    pub root_generation: &'a str,
    pub expected_generation: u64,
    pub current_vmm_sha256: &'a str,
}

/// Admits either a pending hibernate restore (`hibernate/`) or a pending live
/// snapshot checkpoint restore (`snapshot-checkpoint/`) when
/// `CODEWIRE_VM_RESTORE_GENERATION` is set.
pub(super) fn admit_pending_restore(
    engine_root: &Path,
    settings: &PodSettings,
    admission: RestoreAdmission<'_>,
) -> Result<(RestoreKind, HibernateRecord), (RestoreKind, FallbackReason)> {
    let has_hibernate = path_present(&engine_root.join(HIBERNATE_DIR_NAME));
    let has_snapshot = path_present(&engine_root.join(SNAPSHOT_CHECKPOINT_DIR_NAME));
    if has_hibernate {
        return hibernate::admit_hibernate_restore(
            engine_root,
            settings,
            admission.image_disk_id,
            admission.build_id,
            admission.root_generation,
            admission.expected_generation,
            admission.current_vmm_sha256,
        )
        .map(|record| (RestoreKind::Hibernate, record))
        .map_err(|reason| {
            clear_all_restore_artifacts(engine_root);
            (RestoreKind::Hibernate, reason)
        });
    }
    if has_snapshot {
        return admit_snapshot_restore(engine_root, settings, admission)
            .map(|record| (RestoreKind::Snapshot, record))
            .map_err(|reason| {
                clear_all_restore_artifacts(engine_root);
                (RestoreKind::Snapshot, reason)
            });
    }
    clear_all_restore_artifacts(engine_root);
    Err((RestoreKind::Hibernate, FallbackReason::GenerationConsumed))
}

/// Validates and consumes a pending live snapshot checkpoint for
/// `expected_generation` BEFORE Cloud Hypervisor starts, then moves
/// `checkpoints/snapshot` into `checkpoints/in` for `start_hosted_restored`.
pub(super) fn admit_snapshot_restore(
    engine_root: &Path,
    settings: &PodSettings,
    admission: RestoreAdmission<'_>,
) -> Result<HibernateRecord, FallbackReason> {
    let record = admit_record_in(
        engine_root,
        SNAPSHOT_CHECKPOINT_DIR_NAME,
        CHECKPOINT_SNAPSHOT,
        settings,
        admission,
    )?;
    if stage_snapshot_into_input(engine_root).is_err() {
        return Err(FallbackReason::DamagedMemoryFile);
    }
    Ok(record)
}

fn stage_snapshot_into_input(engine_root: &Path) -> io::Result<()> {
    let checkpoints_path = vm_checkpoints_dir(engine_root);
    let checkpoints = PrivateRoot::open(&checkpoints_path).map_err(io::Error::other)?;
    remove_checkpoint_tree(&checkpoints, CHECKPOINT_IN).map_err(io::Error::other)?;
    checkpoints
        .move_private_directory_to(
            Path::new(CHECKPOINT_SNAPSHOT),
            &checkpoints,
            Path::new(CHECKPOINT_IN),
        )
        .map_err(io::Error::other)?;
    sync_dir(&checkpoints_path)?;
    Ok(())
}

fn path_present(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests;
