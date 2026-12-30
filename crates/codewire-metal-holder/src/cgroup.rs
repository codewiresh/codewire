use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::HolderError;
use crate::protocol::{CgroupLimits, validate_vm_id};

const CGROUP_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const CGROUP_DRAIN_POLL: Duration = Duration::from_millis(10);

/// Create `<cgroup_root>/vm-<vm_id>` and enforce bounded `cpu.max`,
/// `memory.max`, `pids.max`, and optional `io.weight` limits.
pub fn create_vm_cgroup(
    cgroup_root: &Path,
    vm_id: &str,
    limits: &CgroupLimits,
) -> Result<PathBuf, HolderError> {
    validate_vm_id(vm_id)?;
    limits.validate()?;

    let dir = cgroup_root.join(format!("vm-{vm_id}"));
    fs::create_dir_all(&dir).map_err(|err| {
        HolderError::Cgroup(format!("create cgroup directory {}: {err}", dir.display()))
    })?;

    if let Err(err) = apply_limits(&dir, limits) {
        // Best-effort cleanup of partially initialized cgroup directory.
        let _ = fs::remove_dir(&dir);
        return Err(err);
    }
    Ok(dir)
}

fn apply_limits(dir: &Path, limits: &CgroupLimits) -> Result<(), HolderError> {
    let cpu_max = format!("{} {}\n", limits.cpu_quota_us, limits.cpu_period_us);
    fs::write(dir.join("cpu.max"), cpu_max)
        .map_err(|err| HolderError::Cgroup(format!("write cpu.max in {}: {err}", dir.display())))?;

    let mem_max = format!("{}\n", limits.memory_max_bytes);
    fs::write(dir.join("memory.max"), mem_max).map_err(|err| {
        HolderError::Cgroup(format!("write memory.max in {}: {err}", dir.display()))
    })?;

    let pids_max = format!("{}\n", limits.pids_max);
    fs::write(dir.join("pids.max"), pids_max).map_err(|err| {
        HolderError::Cgroup(format!("write pids.max in {}: {err}", dir.display()))
    })?;

    if let Some(weight) = limits.io_weight {
        let io_weight = format!("default {weight}\n");
        fs::write(dir.join("io.weight"), io_weight).map_err(|err| {
            HolderError::Cgroup(format!("write io.weight in {}: {err}", dir.display()))
        })?;
    }

    validate_vm_cgroup_limits(dir, limits)
}

/// Read back `cpu.max`, `memory.max`, and `pids.max` and verify none are
/// unbounded `"max"` and all match `limits`.
pub fn validate_vm_cgroup_limits(dir: &Path, limits: &CgroupLimits) -> Result<(), HolderError> {
    let cpu_raw = fs::read_to_string(dir.join("cpu.max"))
        .map_err(|err| HolderError::Cgroup(format!("read cpu.max in {}: {err}", dir.display())))?;
    let mut cpu_parts = cpu_raw.split_whitespace();
    let quota_str = cpu_parts
        .next()
        .ok_or_else(|| HolderError::Cgroup("empty cpu.max".to_owned()))?;
    let period_str = cpu_parts
        .next()
        .ok_or_else(|| HolderError::Cgroup("missing period in cpu.max".to_owned()))?;
    if quota_str == "max" {
        return Err(HolderError::Cgroup(
            "unbounded cpu.max ('max') is forbidden".to_owned(),
        ));
    }
    let quota: u64 = quota_str
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid cpu.max quota {quota_str:?}")))?;
    let period: u64 = period_str
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid cpu.max period {period_str:?}")))?;
    if quota != limits.cpu_quota_us || period != limits.cpu_period_us {
        return Err(HolderError::Cgroup(format!(
            "cpu.max mismatch: got {quota} {period}, expected {} {}",
            limits.cpu_quota_us, limits.cpu_period_us
        )));
    }

    let mem_raw = fs::read_to_string(dir.join("memory.max")).map_err(|err| {
        HolderError::Cgroup(format!("read memory.max in {}: {err}", dir.display()))
    })?;
    let mem_trimmed = mem_raw.trim();
    if mem_trimmed == "max" {
        return Err(HolderError::Cgroup(
            "unbounded memory.max ('max') is forbidden".to_owned(),
        ));
    }
    let mem: u64 = mem_trimmed
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid memory.max {mem_trimmed:?}")))?;
    if mem != limits.memory_max_bytes {
        return Err(HolderError::Cgroup(format!(
            "memory.max mismatch: got {mem}, expected {}",
            limits.memory_max_bytes
        )));
    }

    let pids_raw = fs::read_to_string(dir.join("pids.max"))
        .map_err(|err| HolderError::Cgroup(format!("read pids.max in {}: {err}", dir.display())))?;
    let pids_trimmed = pids_raw.trim();
    if pids_trimmed == "max" {
        return Err(HolderError::Cgroup(
            "unbounded pids.max ('max') is forbidden".to_owned(),
        ));
    }
    let pids: u32 = pids_trimmed
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid pids.max {pids_trimmed:?}")))?;
    if pids != limits.pids_max {
        return Err(HolderError::Cgroup(format!(
            "pids.max mismatch: got {pids}, expected {}",
            limits.pids_max
        )));
    }

    Ok(())
}

/// Open `<dir>/cgroup.procs` for writing so `pre_exec` can move a freshly
/// forked child into the per-VM cgroup before `exec`.
pub fn open_cgroup_procs(dir: &Path) -> Result<File, HolderError> {
    OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .map_err(|err| {
            HolderError::Cgroup(format!("open cgroup.procs in {}: {err}", dir.display()))
        })
}

/// Write `1` to `<dir>/cgroup.kill` (when present), wait briefly for
/// `cgroup.procs` to drain, and remove the cgroup directory.
///
/// Returns `Ok(true)` if `cgroup.kill` was triggered.
pub fn kill_and_remove_cgroup(dir: &Path) -> Result<bool, HolderError> {
    if !dir.exists() {
        return Ok(false);
    }

    let kill_path = dir.join("cgroup.kill");
    let killed = if kill_path.exists() {
        fs::write(&kill_path, b"1\n").map_err(|err| {
            HolderError::Cgroup(format!("write cgroup.kill in {}: {err}", dir.display()))
        })?;
        true
    } else {
        false
    };

    let procs_path = dir.join("cgroup.procs");
    if procs_path.exists() {
        let deadline = Instant::now() + CGROUP_DRAIN_TIMEOUT;
        while Instant::now() < deadline {
            match fs::read_to_string(&procs_path) {
                Ok(content) if content.trim().is_empty() => break,
                Ok(_) => thread::sleep(CGROUP_DRAIN_POLL),
                Err(_) => break,
            }
        }
    }

    if let Err(err) = fs::remove_dir(dir)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        // In non-kernel test directories, files inside the synthetic cgroup dir
        // prevent `rmdir`; real cgroupfs directories remove cleanly once empty.
        return Err(HolderError::Cgroup(format!(
            "remove cgroup directory {}: {err}",
            dir.display()
        )));
    }
    Ok(killed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::DEFAULT_CPU_PERIOD_US;

    #[test]
    fn create_and_validate_cgroup_writes_expected_control_files() {
        let root = tempfile::tempdir().expect("tempdir");
        let limits = CgroupLimits {
            cpu_quota_us: 200_000,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: 512 * 1024 * 1024,
            pids_max: 256,
            io_weight: Some(250),
        };
        let cg_dir = create_vm_cgroup(root.path(), "vm-test-1", &limits).expect("create cgroup");
        assert_eq!(cg_dir, root.path().join("vm-vm-test-1"));
        assert_eq!(
            fs::read_to_string(cg_dir.join("cpu.max")).expect("cpu.max"),
            "200000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.max")).expect("memory.max"),
            "536870912\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("pids.max")).expect("pids.max"),
            "256\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("io.weight")).expect("io.weight"),
            "default 250\n"
        );

        // Tampering with cpu.max to unbounded "max" must fail validation.
        fs::write(cg_dir.join("cpu.max"), "max 100000\n").expect("write max");
        assert!(validate_vm_cgroup_limits(&cg_dir, &limits).is_err());
    }
}
