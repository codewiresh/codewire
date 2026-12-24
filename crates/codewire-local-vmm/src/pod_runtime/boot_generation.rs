//! Monotonic per-volume boot generation tracking for `pod-runtime` and
//! `metal-v2` hosted guests.
//!
//! `CloudHypervisorRunner` requires every boot over an existing `engine_root`
//! to carry a generation strictly greater than both `state.json`'s persisted
//! `generation` and any restored checkpoint's `source_generation`. Keeping the
//! counter in `pod-generation` synchronized with `state.json` and restore/live
//! migration floors ensures subsequent restarts (including `replace_vm` after
//! golden-snapshot boots or offline disk growth) never reuse a persisted
//! generation.

use std::fs;
use std::io;
use std::path::Path;

use super::{POD_VM_ID, PodRuntimeError};

pub(super) const GENERATION_NAME: &str = "pod-generation";

/// A boot generation the runner has not seen: strictly greater than both the
/// persisted `pod-generation` counter and any persisted `state.json`
/// generation on `engine_root`.
pub(super) fn next_generation(engine_root: &Path) -> Result<u64, PodRuntimeError> {
    next_generation_after(engine_root, 0)
}

/// Like [`next_generation`], also ensuring the returned generation is strictly
/// greater than `min_previous` (for example, a golden snapshot or hibernate
/// checkpoint's `source_generation`), and persisting that value to
/// `pod-generation` so later restarts continue monotonically.
pub(super) fn next_generation_after(
    engine_root: &Path,
    min_previous: u64,
) -> Result<u64, PodRuntimeError> {
    let counter_previous = read_counter_generation(engine_root)?;
    let persisted_previous = read_persisted_state_generation(engine_root)?;
    let previous = counter_previous.max(persisted_previous).max(min_previous);
    let next = previous
        .checked_add(1)
        .ok_or(PodRuntimeError::BootCounter)?;
    write_generation(engine_root, next)?;
    Ok(next)
}

/// Ensures an already-allocated boot generation is at least `min_generation`
/// (for example, live-migration receive's `operation_generation`) while
/// remaining strictly greater than persisted state, updating `pod-generation`
/// on disk whenever it advances.
pub(super) fn ensure_generation_at_least(
    engine_root: &Path,
    current: u64,
    min_generation: u64,
) -> Result<u64, PodRuntimeError> {
    if current >= min_generation {
        return Ok(current);
    }
    let counter_previous = read_counter_generation(engine_root)?;
    let persisted_previous = read_persisted_state_generation(engine_root)?;
    let floor = counter_previous.max(persisted_previous);
    let next = if min_generation > floor {
        min_generation
    } else {
        floor.checked_add(1).ok_or(PodRuntimeError::BootCounter)?
    };
    write_generation(engine_root, next)?;
    Ok(next)
}

fn read_counter_generation(engine_root: &Path) -> Result<u64, PodRuntimeError> {
    let path = engine_root.join(GENERATION_NAME);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => return Err(PodRuntimeError::BootCounter),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(PodRuntimeError::BootCounter),
    }
    let text = fs::read_to_string(&path).map_err(|_| PodRuntimeError::BootCounter)?;
    text.trim()
        .parse::<u64>()
        .map_err(|_| PodRuntimeError::BootCounter)
}

fn read_persisted_state_generation(engine_root: &Path) -> Result<u64, PodRuntimeError> {
    let state_file = engine_root
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("state.json");
    match fs::symlink_metadata(&state_file) {
        Ok(_) => Ok(crate::state::PersistedVmState::read(&state_file)?.generation),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

fn write_generation(engine_root: &Path, generation: u64) -> Result<(), PodRuntimeError> {
    let path = engine_root.join(GENERATION_NAME);
    let staged = engine_root.join(format!(".{GENERATION_NAME}"));
    fs::write(&staged, format!("{generation}\n"))?;
    fs::File::open(&staged)?.sync_all()?;
    fs::rename(&staged, &path)?;
    Ok(())
}
