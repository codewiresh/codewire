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

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use super::hibernate::{
    self, FallbackReason, GENERATION_FILE_NAME, HIBERNATE_DIR_NAME, HibernateRecord,
    RECORD_FILE_NAME, admit_record_in, clear_dir_nofollow, clear_hibernate_artifacts, now_unix_ms,
    read_regular_nofollow, sha256_regular_file, sync_dir, vm_checkpoints_dir,
    write_record_in_with_sync,
};
use super::{POD_VM_ID, PodRuntimeError, PodSettings};
use crate::host::path::PrivateRoot;
use crate::state::{
    CHECKPOINT_IN, CHECKPOINT_OUT_PREFIX, CHECKPOINT_SNAPSHOT, CHECKPOINT_VMM_FILES,
    CHECKPOINT_VMM_OPTIONAL_FILES, remove_checkpoint_tree,
};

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

pub(super) fn format_captured_line(record: &HibernateRecord, verified_clean: bool) -> String {
    let mut payload = serde_json::json!({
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
    if verified_clean && let Some(map) = payload.as_object_mut() {
        map.insert("verified_clean".to_owned(), serde_json::Value::Bool(true));
    }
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
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn write_snapshot_record(
    engine_root: &Path,
    record: &HibernateRecord,
) -> Result<(), PodRuntimeError> {
    write_snapshot_record_with_sync(engine_root, record, true)
}

/// Like [`write_snapshot_record`], allowing local host-VFS staging to skip
/// redundant `fsync()` barriers before same-kernel `FICLONE` capture.
pub(super) fn write_snapshot_record_with_sync(
    engine_root: &Path,
    record: &HibernateRecord,
    sync: bool,
) -> Result<(), PodRuntimeError> {
    write_record_in_with_sync(engine_root, SNAPSHOT_CHECKPOINT_DIR_NAME, record, sync)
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

/// Removes only the small hibernate and live-snapshot metadata directories
/// (`runtime/hibernate` and `runtime/snapshot-checkpoint`) synchronously before
/// opening published ports; the multi-GiB `checkpoints/in/memory-ranges` tree
/// is unlinked on a tracked background task immediately after `mark_ready` so
/// thin-LVM discard latency stays off the restore TTI critical path (#7140).
pub(super) fn clear_restore_metadata(engine_root: &Path) {
    clear_dir_nofollow(&engine_root.join(HIBERNATE_DIR_NAME), "hibernate");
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

pub(super) struct AdmittedPendingRestore {
    pub kind: RestoreKind,
    pub record: HibernateRecord,
    pub state_bytes: u64,
}

/// Admits either a pending hibernate restore (`hibernate/`) or a pending live
/// snapshot checkpoint restore (`snapshot-checkpoint/`) when
/// `CODEWIRE_VM_RESTORE_GENERATION` is set.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn admit_pending_restore(
    engine_root: &Path,
    settings: &PodSettings,
    admission: RestoreAdmission<'_>,
) -> Result<(RestoreKind, HibernateRecord), (RestoreKind, FallbackReason)> {
    admit_pending_restore_with_state_bytes(engine_root, settings, admission)
        .map(|admitted| (admitted.kind, admitted.record))
}

/// Like [`admit_pending_restore`], also returning the SHA-256-verified byte
/// length of `state.json` so `restore_command` does not hash `state.json` twice.
pub(super) fn admit_pending_restore_with_state_bytes(
    engine_root: &Path,
    settings: &PodSettings,
    admission: RestoreAdmission<'_>,
) -> Result<AdmittedPendingRestore, (RestoreKind, FallbackReason)> {
    let has_hibernate = path_present(&engine_root.join(HIBERNATE_DIR_NAME));
    let has_snapshot = path_present(&engine_root.join(SNAPSHOT_CHECKPOINT_DIR_NAME));
    if has_hibernate {
        return hibernate::admit_hibernate_restore_with_state_bytes(
            engine_root,
            settings,
            admission.image_disk_id,
            admission.build_id,
            admission.root_generation,
            admission.expected_generation,
            admission.current_vmm_sha256,
        )
        .map(|(record, state_bytes)| AdmittedPendingRestore {
            kind: RestoreKind::Hibernate,
            record,
            state_bytes,
        })
        .map_err(|reason| {
            clear_all_restore_artifacts(engine_root);
            (RestoreKind::Hibernate, reason)
        });
    }
    if has_snapshot {
        return admit_snapshot_restore(engine_root, settings, admission)
            .map(|(record, state_bytes)| AdmittedPendingRestore {
                kind: RestoreKind::Snapshot,
                record,
                state_bytes,
            })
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
) -> Result<(HibernateRecord, u64), FallbackReason> {
    let (record, state_bytes) = admit_record_in(
        engine_root,
        SNAPSHOT_CHECKPOINT_DIR_NAME,
        CHECKPOINT_SNAPSHOT,
        settings,
        admission,
    )?;
    if stage_snapshot_into_input(engine_root).is_err() {
        return Err(FallbackReason::DamagedMemoryFile);
    }
    Ok((record, state_bytes))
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
    // Skip `sync_dir` on ephemeral one-boot restore staging: the directory is
    // unlinked immediately after restore and discarded on crash recovery.
    Ok(())
}

/// Strips any stale hibernate/staging trees (`runtime/hibernate`,
/// `checkpoints/in`, `checkpoints/out-*`) and enforces the exact
/// `verify_live_checkpoint_standard_vm_volume` contract while the VM is paused
/// (#7140, `docs/dev/SECRETS-AND-CREDENTIALS.md`).
///
/// Returning `Ok(())` authorizes host-observed `"verified_clean": true` on
/// `vm-snapshot-record {"event":"captured"}` so orchestration can take the kept
/// `VolumeSnapshot` directly for intercepted `standard` Sandboxes without a
/// separate Kata clearing Pod. Any unexpected file, symlink, digest mismatch,
/// or sync failure fails closed (`Err`) so capture falls back to the clearing
/// Pod path.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn verify_and_clean_for_direct_keep(
    engine_root: &Path,
    record: &HibernateRecord,
    workspace_block_device: Option<&Path>,
) -> Result<(), &'static str> {
    verify_and_clean_for_direct_keep_with_sync(engine_root, record, workspace_block_device, true)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn verify_and_clean_for_direct_keep_with_sync(
    engine_root: &Path,
    record: &HibernateRecord,
    workspace_block_device: Option<&Path>,
    sync_dirs: bool,
) -> Result<(), &'static str> {
    verify_and_clean_for_direct_keep_with_options(
        engine_root,
        record,
        workspace_block_device,
        sync_dirs,
        None,
    )
}

/// Like [`verify_and_clean_for_direct_keep_with_sync`], allowing callers that
/// just sealed (`0400`) and SHA-256 hashed `config.json` and `state.json`
/// inside the same `Suspender` pause lock hold (`verified_state_bytes = Some(len)`)
/// to verify regular-file `O_NOFOLLOW`, `0400` mode, and exact byte lengths
/// without re-hashing megabytes of `state.json` a second time.
pub(super) fn verify_and_clean_for_direct_keep_with_options(
    engine_root: &Path,
    record: &HibernateRecord,
    workspace_block_device: Option<&Path>,
    sync_dirs: bool,
    verified_state_bytes: Option<u64>,
) -> Result<(), &'static str> {
    const MAX_RECORD_BYTES: u64 = 128 * 1024;
    const EXPECTED_RECORD_FILES: [&str; 2] = [GENERATION_FILE_NAME, RECORD_FILE_NAME];

    // Verify the backing state disk without following symlinks: raw Block
    // standard Pods expose the workspace volume directly at
    // `workspace_block_device`, whereas Filesystem Pods store `state.raw`.
    let state_disk_parent = if let Some(block_device) = workspace_block_device {
        verify_block_or_regular_nofollow(block_device).map_err(|_| "state_disk_unverified")?;
        None
    } else {
        let state_disk = crate::state::state_disk_path(engine_root, POD_VM_ID);
        let state_file = open_regular_nofollow(&state_disk).map_err(|_| "state_disk_unverified")?;
        drop(state_file);
        state_disk.parent().map(Path::to_path_buf)
    };

    // Strip any stale `runtime/hibernate` directory while leaving `checkpoints/snapshot`
    // intact (`checkpoints/in` and `checkpoints/out-*` are removed selectively below).
    clear_dir_nofollow(&engine_root.join(HIBERNATE_DIR_NAME), "hibernate");
    if path_present(&engine_root.join(HIBERNATE_DIR_NAME)) {
        return Err("hibernate_dir_remained");
    }

    let checkpoints_path = vm_checkpoints_dir(engine_root);
    let checkpoints =
        PrivateRoot::open(&checkpoints_path).map_err(|_| "checkpoints_dir_unverified")?;
    let mut saw_snapshot = false;
    let entries = fs::read_dir(checkpoints.path()).map_err(|_| "checkpoints_dir_unreadable")?;
    for entry in entries {
        let entry = entry.map_err(|_| "checkpoints_entry_unreadable")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "checkpoints_non_utf8_entry")?;
        if name == CHECKPOINT_SNAPSHOT {
            saw_snapshot = true;
            continue;
        }
        if name == CHECKPOINT_IN || name.starts_with(CHECKPOINT_OUT_PREFIX) {
            remove_checkpoint_tree(&checkpoints, &name)
                .map_err(|_| "checkpoints_stale_cleanup_failed")?;
            continue;
        }
        return Err("checkpoints_unexpected_entry");
    }
    if !saw_snapshot {
        return Err("checkpoints_snapshot_missing");
    }

    let record_dir = engine_root.join(SNAPSHOT_CHECKPOINT_DIR_NAME);
    let record_root = PrivateRoot::open(&record_dir).map_err(|_| "record_dir_unverified")?;
    ensure_exact_entries(record_root.path(), &EXPECTED_RECORD_FILES)?;
    let record_bytes =
        read_regular_nofollow(&record_root.path().join(RECORD_FILE_NAME), MAX_RECORD_BYTES)
            .map_err(|_| "record_file_unreadable")?;
    let stored: HibernateRecord =
        serde_json::from_slice(&record_bytes).map_err(|_| "record_json_malformed")?;
    if stored.schema_version != record.schema_version
        || stored.restore_generation != record.restore_generation
        || stored.config_sha256 != record.config_sha256
        || stored.state_sha256 != record.state_sha256
        || stored.memory_bytes != record.memory_bytes
    {
        return Err("record_mismatch");
    }
    let gen_bytes = read_regular_nofollow(&record_root.path().join(GENERATION_FILE_NAME), 64)
        .map_err(|_| "generation_file_unreadable")?;
    let generation = std::str::from_utf8(&gen_bytes)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or("generation_file_malformed")?;
    if generation != record.restore_generation {
        return Err("generation_mismatch");
    }

    let ckpt_dir = checkpoints.path().join(CHECKPOINT_SNAPSHOT);
    let ckpt_root = PrivateRoot::open(&ckpt_dir).map_err(|_| "snapshot_dir_unverified")?;
    ensure_exact_entries_with_optional(
        ckpt_root.path(),
        &CHECKPOINT_VMM_FILES,
        &CHECKPOINT_VMM_OPTIONAL_FILES,
    )?;
    if let Some(expected_state_bytes) = verified_state_bytes {
        use std::os::unix::fs::PermissionsExt as _;

        let config_file = open_regular_nofollow(&ckpt_root.path().join("config.json"))
            .map_err(|_| "config_sha_failed")?;
        let config_meta = config_file.metadata().map_err(|_| "config_sha_failed")?;
        if !config_meta.file_type().is_file()
            || config_meta.len() == 0
            || (config_meta.permissions().mode() & 0o777) != 0o400
        {
            return Err("vmm_metadata_digest_mismatch");
        }
        let state_file = open_regular_nofollow(&ckpt_root.path().join("state.json"))
            .map_err(|_| "state_sha_failed")?;
        let state_meta = state_file.metadata().map_err(|_| "state_sha_failed")?;
        if !state_meta.file_type().is_file()
            || state_meta.len() != expected_state_bytes
            || (state_meta.permissions().mode() & 0o777) != 0o400
        {
            return Err("vmm_metadata_digest_mismatch");
        }
    } else {
        let config_sha = sha256_regular_file(&ckpt_root.path().join("config.json"))
            .map_err(|_| "config_sha_failed")?;
        let state_sha = sha256_regular_file(&ckpt_root.path().join("state.json"))
            .map_err(|_| "state_sha_failed")?;
        if config_sha != record.config_sha256 || state_sha != record.state_sha256 {
            return Err("vmm_metadata_digest_mismatch");
        }
    }
    let memory_file = open_regular_nofollow(&ckpt_root.path().join("memory-ranges"))
        .map_err(|_| "memory_ranges_unverified")?;
    let memory_meta = memory_file.metadata().map_err(|_| "memory_ranges_stat")?;
    if !memory_meta.file_type().is_file() || memory_meta.len() != record.memory_bytes {
        return Err("memory_ranges_size_mismatch");
    }

    if sync_dirs {
        if let Some(parent) = state_disk_parent.as_deref() {
            sync_dir(parent).map_err(|_| "state_dir_sync_failed")?;
        }
        sync_dir(&checkpoints_path).map_err(|_| "checkpoints_dir_sync_failed")?;
        sync_dir(record_root.path()).map_err(|_| "record_dir_sync_failed")?;
        sync_dir(ckpt_root.path()).map_err(|_| "snapshot_dir_sync_failed")?;
    }
    Ok(())
}

fn ensure_exact_entries(dir: &Path, expected: &[&str]) -> Result<(), &'static str> {
    ensure_exact_entries_with_optional(dir, expected, &[])
}

fn ensure_exact_entries_with_optional(
    dir: &Path,
    required: &[&str],
    optional: &[&str],
) -> Result<(), &'static str> {
    let required_set: BTreeSet<&str> = required.iter().copied().collect();
    let optional_set: BTreeSet<&str> = optional.iter().copied().collect();
    let mut seen_required = BTreeSet::new();
    let entries = fs::read_dir(dir).map_err(|_| "dir_unreadable")?;
    for entry in entries {
        let entry = entry.map_err(|_| "dir_entry_unreadable")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "dir_non_utf8_entry")?;
        if required_set.contains(name.as_str()) {
            seen_required.insert(name);
        } else if !optional_set.contains(name.as_str()) {
            return Err("dir_unexpected_entry");
        }
    }
    if seen_required.len() != required_set.len() {
        return Err("dir_missing_expected_entry");
    }
    Ok(())
}

fn verify_block_or_regular_nofollow(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt as _;

    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() || !(ft.is_block_device() || ft.is_file()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a block device or regular file",
        ));
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn path_present(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests;
