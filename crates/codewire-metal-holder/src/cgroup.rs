use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::HolderError;
use crate::protocol::{CgroupLimits, MemoryTelemetryResponse, VmCgroupMemoryStats, validate_vm_id};

const CGROUP_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const CGROUP_DRAIN_POLL: Duration = Duration::from_millis(10);
pub(crate) const DEFAULT_CONTAINER_NS_CGROUP_ROOT: &str = "/var/lib/cw-metal-holder/cgroup";

/// Preferred Linux `oom_score_adj` for the `cw-metal-holder` supervisor process
/// so host/pod OOM kills individual guest VMs rather than the holder itself.
pub const HOLDER_OOM_SCORE_ADJ: i32 = -500;

/// Linux `oom_score_adj` applied to every per-VM child process spawned by the
/// holder so guest VMs are selected first under host/pod memory pressure.
pub const VM_OOM_SCORE_ADJ: i32 = 500;

/// Default `memory.min` protection (64 MiB) applied to the holder `supervisor`
/// cgroup so host memory reclaim does not starve the holder process.
pub const DEFAULT_SUPERVISOR_MEMORY_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// Write `score` to `/proc/self/oom_score_adj`.
pub fn set_self_oom_score_adj(score: i32) -> std::io::Result<()> {
    set_oom_score_adj_at(Path::new("/proc/self/oom_score_adj"), score)
}

/// Write `score` (clamped to `-1000..=1000`) to `path`.
pub fn set_oom_score_adj_at(path: &Path, score: i32) -> std::io::Result<()> {
    let clamped = score.clamp(-1_000, 1_000);
    fs::write(path, format!("{clamped}\n"))
}

/// Compute and apply `memory.min` on `supervisor_dir` to shield the holder
/// process from memory reclaim. Clamps below `root_dir/memory.max / 4` when a
/// small finite root limit is present.
pub fn configure_supervisor_cgroup(
    supervisor_dir: &Path,
    root_dir: &Path,
) -> Result<u64, HolderError> {
    let root_max = read_cgroup_u64_max(&root_dir.join("memory.max"));
    let target = match root_max {
        Some(max_bytes) => {
            let quarter = (max_bytes / 4) & !4095_u64;
            DEFAULT_SUPERVISOR_MEMORY_MIN_BYTES.min(quarter)
        }
        None => DEFAULT_SUPERVISOR_MEMORY_MIN_BYTES,
    };
    if target == 0 {
        return Ok(0);
    }
    fs::write(supervisor_dir.join("memory.min"), format!("{target}\n")).map_err(|err| {
        HolderError::Cgroup(format!(
            "write memory.min in {}: {err}",
            supervisor_dir.display()
        ))
    })?;
    Ok(target)
}

/// Returns `true` when `/proc/self/cgroup` indicates `cw-metal-holder` runs
/// inside a private container cgroup namespace — either at the namespace root
/// (`0::/`) before evacuation or inside `0::/supervisor` after
/// [`resolve_and_prepare_cgroup_root`] evacuates holder processes so
/// `cgroup.subtree_control` can be enabled.
pub(crate) fn is_container_cgroup_ns_entry(proc_self_cgroup: &str) -> bool {
    let trimmed = proc_self_cgroup.trim();
    trimmed == "0::/" || trimmed == "0::/supervisor"
}

/// Resolve and prepare the cgroup v2 root where per-VM leaf slices live.
///
/// Inside a Kubernetes container running in a private cgroup namespace
/// (`/proc/self/cgroup` is `0::/` or `0::/supervisor`) with a `hostPath`
/// `/sys/fs/cgroup` mounted with `nsdelegate`, creating per-VM slices under a
/// sibling host slice fails on controller delegation or `cgroup.procs` attach.
/// Mounting `cgroup2` at `<holder_state_dir>/cgroup` exposes the container's
/// own cgroup namespace root, evacuates holder PIDs into `supervisor`, and
/// enables `+cpu +memory +pids` (plus `+io` best-effort) in
/// `cgroup.subtree_control`.
pub fn resolve_and_prepare_cgroup_root(
    configured_root: &Path,
    holder_state_dir: Option<&Path>,
) -> Result<PathBuf, HolderError> {
    let in_container_cgroup_ns = configured_root.starts_with("/sys/fs/cgroup")
        && Path::new("/sys/fs/cgroup/kubepods").exists()
        && fs::read_to_string("/proc/self/cgroup")
            .map(|s| is_container_cgroup_ns_entry(&s))
            .unwrap_or(false);

    let (effective_root, supervisor_dir) = if in_container_cgroup_ns {
        let ns_root = holder_state_dir
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join("cgroup"))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTAINER_NS_CGROUP_ROOT));
        fs::create_dir_all(&ns_root).map_err(|err| {
            HolderError::Cgroup(format!(
                "create cgroup ns root {}: {err}",
                ns_root.display()
            ))
        })?;
        if !ns_root.join("cgroup.controllers").exists() {
            mount_cgroup2(&ns_root)?;
        }
        // Linux cgroup v2 forbids enabling subtree_control while processes sit
        // directly in the root cgroup; evacuate them into `supervisor`.
        let supervisor = ns_root.join("supervisor");
        fs::create_dir_all(&supervisor).map_err(|err| {
            HolderError::Cgroup(format!("create {}: {err}", supervisor.display()))
        })?;
        if let Ok(procs) = fs::read_to_string(ns_root.join("cgroup.procs")) {
            for pid in procs.lines().map(str::trim).filter(|l| !l.is_empty()) {
                // Best-effort per PID: short-lived child processes may exit
                // between reading `cgroup.procs` and migrating them.
                let _ = fs::write(supervisor.join("cgroup.procs"), format!("{pid}\n"));
            }
        }
        (ns_root, Some(supervisor))
    } else {
        fs::create_dir_all(configured_root).map_err(|err| {
            HolderError::Cgroup(format!(
                "create cgroup root {}: {err}",
                configured_root.display()
            ))
        })?;
        (configured_root.to_path_buf(), None)
    };

    enable_subtree_controllers(&effective_root)?;
    if let Some(supervisor) = &supervisor_dir
        && let Err(err) = configure_supervisor_cgroup(supervisor, &effective_root)
    {
        eprintln!("cw-metal-holder: best-effort supervisor memory.min failed: {err}");
    }
    Ok(effective_root)
}

fn enable_subtree_controllers(effective_root: &Path) -> Result<(), HolderError> {
    let subtree_control = effective_root.join("cgroup.subtree_control");
    if !subtree_control.exists() {
        return Ok(());
    }

    let current = fs::read_to_string(&subtree_control).unwrap_or_default();
    let controllers: Vec<&str> = current.split_whitespace().collect();
    let available =
        fs::read_to_string(effective_root.join("cgroup.controllers")).unwrap_or_default();
    let io_available =
        available.is_empty() || available.split_whitespace().any(|ctrl| ctrl == "io");
    let missing_core = !controllers.contains(&"cpu")
        || !controllers.contains(&"memory")
        || !controllers.contains(&"pids");
    let missing_io = io_available && !controllers.contains(&"io");

    if missing_core || missing_io {
        if io_available {
            if fs::write(&subtree_control, "+cpu +memory +pids +io\n").is_err() && missing_core {
                fs::write(&subtree_control, "+cpu +memory +pids\n").map_err(|err| {
                    HolderError::Cgroup(format!("write {}: {err}", subtree_control.display()))
                })?;
            }
        } else if missing_core {
            fs::write(&subtree_control, "+cpu +memory +pids\n").map_err(|err| {
                HolderError::Cgroup(format!("write {}: {err}", subtree_control.display()))
            })?;
        }
    }
    Ok(())
}

fn mount_cgroup2(target: &Path) -> Result<(), HolderError> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let target_cstr = CString::new(target.as_os_str().as_bytes()).map_err(|err| {
            HolderError::Cgroup(format!(
                "invalid cgroup mount target {}: {err}",
                target.display()
            ))
        })?;
        // SAFETY: `source`, `target_cstr`, and `fstype` are valid NUL-terminated
        // strings; `data` is null and flags are 0.
        let rc = unsafe {
            libc::mount(
                c"none".as_ptr(),
                target_cstr.as_ptr(),
                c"cgroup2".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(HolderError::Cgroup(format!(
                "mount cgroup2 at {}: {err}",
                target.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target;
        Err(HolderError::Cgroup(
            "cgroup2 mount is only supported on Linux".to_owned(),
        ))
    }
}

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

/// Update bounded cgroup v2 control files on an existing per-VM leaf cgroup
/// directory (`<cgroup_root>/vm-<vm_id>`), validating the applied limits.
pub fn update_vm_cgroup(
    dir: &Path,
    cgroup_limits: Option<&CgroupLimits>,
    cpu_max: Option<(u64, u64)>,
    cpu_weight: Option<u32>,
) -> Result<(), HolderError> {
    if let Some(limits) = cgroup_limits {
        limits.validate()?;
        apply_limits(dir, limits)?;
    }
    if let Some((quota_us, period_us)) = cpu_max {
        if quota_us == 0 || period_us == 0 {
            return Err(HolderError::InvalidRequest(format!(
                "cgroup cpu.max quota={quota_us} period={period_us} must both be > 0"
            )));
        }
        let cpu_max_val = format!("{quota_us} {period_us}\n");
        fs::write(dir.join("cpu.max"), cpu_max_val).map_err(|err| {
            HolderError::Cgroup(format!("write cpu.max in {}: {err}", dir.display()))
        })?;
    }
    if let Some(weight) = cpu_weight {
        if !(1..=10_000).contains(&weight) {
            return Err(HolderError::InvalidRequest(format!(
                "cgroup cpu_weight {weight} out of valid range 1..=10000"
            )));
        }
        fs::write(dir.join("cpu.weight"), format!("{weight}\n")).map_err(|err| {
            HolderError::Cgroup(format!("write cpu.weight in {}: {err}", dir.display()))
        })?;
    }
    Ok(())
}

/// Read the current `(memory.max, memory.high)` limits (in bytes, `None` if
/// `"max"` or absent) from a per-VM cgroup v2 directory.
pub fn read_vm_memory_limits(dir: &Path) -> (Option<u64>, Option<u64>) {
    (
        read_cgroup_u64_max(&dir.join("memory.max")),
        read_cgroup_u64_max(&dir.join("memory.high")),
    )
}

/// Write `(memory.max, memory.high)` on a per-VM cgroup v2 directory.
///
/// When raising limits (`new_max > old_max`), writes `memory.max` before
/// `memory.high`; when restoring/lowering limits, writes `memory.high` before
/// `memory.max` so the kernel never observes `memory.high > memory.max`.
pub fn write_vm_memory_limits(
    dir: &Path,
    memory_max_bytes: Option<u64>,
    memory_high_bytes: Option<u64>,
) -> Result<(), HolderError> {
    let current_max = read_cgroup_u64_max(&dir.join("memory.max"));
    let raising = match (current_max, memory_max_bytes) {
        (Some(cur), Some(next)) => next >= cur,
        _ => true,
    };
    let write_max = || -> Result<(), HolderError> {
        if let Some(max_bytes) = memory_max_bytes {
            fs::write(dir.join("memory.max"), format!("{max_bytes}\n")).map_err(|err| {
                HolderError::Cgroup(format!("write memory.max in {}: {err}", dir.display()))
            })?;
        }
        Ok(())
    };
    let write_high = || -> Result<(), HolderError> {
        if let Some(high_bytes) = memory_high_bytes {
            fs::write(dir.join("memory.high"), format!("{high_bytes}\n")).map_err(|err| {
                HolderError::Cgroup(format!("write memory.high in {}: {err}", dir.display()))
            })?;
        }
        Ok(())
    };
    if raising {
        write_max()?;
        write_high()?;
    } else {
        write_high()?;
        write_max()?;
    }
    Ok(())
}

fn apply_limits(dir: &Path, limits: &CgroupLimits) -> Result<(), HolderError> {
    let cpu_max = format!("{} {}\n", limits.cpu_quota_us, limits.cpu_period_us);
    fs::write(dir.join("cpu.max"), cpu_max)
        .map_err(|err| HolderError::Cgroup(format!("write cpu.max in {}: {err}", dir.display())))?;

    let mem_max = format!("{}\n", limits.memory_max_bytes);
    fs::write(dir.join("memory.max"), mem_max).map_err(|err| {
        HolderError::Cgroup(format!("write memory.max in {}: {err}", dir.display()))
    })?;

    let mem_high = format!("{}\n", limits.effective_memory_high_bytes());
    fs::write(dir.join("memory.high"), mem_high).map_err(|err| {
        HolderError::Cgroup(format!("write memory.high in {}: {err}", dir.display()))
    })?;

    fs::write(dir.join("memory.oom.group"), "1\n").map_err(|err| {
        HolderError::Cgroup(format!(
            "write memory.oom.group in {}: {err}",
            dir.display()
        ))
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

    let oom_group_raw = fs::read_to_string(dir.join("memory.oom.group")).map_err(|err| {
        HolderError::Cgroup(format!("read memory.oom.group in {}: {err}", dir.display()))
    })?;
    if oom_group_raw.trim() != "1" {
        return Err(HolderError::Cgroup(format!(
            "memory.oom.group mismatch: got {:?}, expected \"1\"",
            oom_group_raw.trim()
        )));
    }

    let mem_high_raw = fs::read_to_string(dir.join("memory.high")).map_err(|err| {
        HolderError::Cgroup(format!("read memory.high in {}: {err}", dir.display()))
    })?;
    let mem_high_trimmed = mem_high_raw.trim();
    if mem_high_trimmed == "max" {
        return Err(HolderError::Cgroup(
            "unbounded memory.high ('max') is forbidden".to_owned(),
        ));
    }
    let mem_high: u64 = mem_high_trimmed
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid memory.high {mem_high_trimmed:?}")))?;
    let expected_high = limits.effective_memory_high_bytes();
    if mem_high != expected_high {
        return Err(HolderError::Cgroup(format!(
            "memory.high mismatch: got {mem_high}, expected {expected_high}"
        )));
    }

    Ok(())
}

/// Read aggregate cgroup v2 memory telemetry (`memory.current`, `memory.max`,
/// `memory.pressure` `some`/`full` `avg10`) and per-VM `vm-*` leaf memory
/// stats from `cgroup_root`.
pub fn read_holder_memory_telemetry(cgroup_root: &Path) -> MemoryTelemetryResponse {
    let memory_current_bytes = read_cgroup_u64(&cgroup_root.join("memory.current"));
    let memory_max_bytes = read_cgroup_u64_max(&cgroup_root.join("memory.max"));
    let (memory_psi_some_avg10_bps, memory_psi_full_avg10_bps) =
        read_cgroup_psi_avg10_bps(&cgroup_root.join("memory.pressure"));

    let mut vms = Vec::new();
    if let Ok(entries) = fs::read_dir(cgroup_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(vm_id) = name.strip_prefix("vm-") else {
                continue;
            };
            if vm_id.is_empty() {
                continue;
            }
            let Some(vm_current) = read_cgroup_u64(&path.join("memory.current")) else {
                continue;
            };
            let (some_bps, full_bps) = read_cgroup_psi_avg10_bps(&path.join("memory.pressure"));
            vms.push(VmCgroupMemoryStats {
                vm_id: vm_id.to_owned(),
                memory_current_bytes: vm_current,
                memory_max_bytes: read_cgroup_u64_max(&path.join("memory.max")),
                memory_high_bytes: read_cgroup_u64_max(&path.join("memory.high")),
                memory_psi_some_avg10_bps: some_bps,
                memory_psi_full_avg10_bps: full_bps,
            });
        }
    }
    vms.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));

    MemoryTelemetryResponse {
        memory_current_bytes,
        memory_max_bytes,
        memory_psi_some_avg10_bps,
        memory_psi_full_avg10_bps,
        vms,
    }
}

fn read_cgroup_u64(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

fn read_cgroup_u64_max(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Parse `some avg10=<pct>` and `full avg10=<pct>` from Linux `memory.pressure`
/// into integer basis points (`0..=10_000`, where `10.00% = 1_000 bps`).
pub fn parse_psi_avg10_bps(raw: &str) -> (Option<u32>, Option<u32>) {
    let mut some_bps = None;
    let mut full_bps = None;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next();
        if kind != Some("some") && kind != Some("full") {
            continue;
        }
        for token in parts {
            let Some(("avg10", value)) = token.split_once('=') else {
                continue;
            };
            let Ok(pct) = value.parse::<f64>() else {
                continue;
            };
            if !pct.is_finite() || pct < 0.0 {
                continue;
            }
            let bps = (pct * 100.0).round().clamp(0.0, 10_000.0);
            // SAFETY-INVARIANT: `bps` is clamped to `0.0..=10_000.0`, which fits
            // losslessly in `u32`.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let parsed = bps as u32;
            match kind {
                Some("some") => some_bps = Some(parsed),
                Some("full") => full_bps = Some(parsed),
                _ => {}
            }
        }
    }
    (some_bps, full_bps)
}

fn read_cgroup_psi_avg10_bps(path: &Path) -> (Option<u32>, Option<u32>) {
    fs::read_to_string(path)
        .ok()
        .map(|raw| parse_psi_avg10_bps(&raw))
        .unwrap_or((None, None))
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
            memory_high_bytes: None,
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
            fs::read_to_string(cg_dir.join("memory.high")).expect("memory.high"),
            format!("{}\n", limits.effective_memory_high_bytes())
        );
        assert!(limits.effective_memory_high_bytes() < limits.memory_max_bytes);
        assert_eq!(limits.effective_memory_high_bytes() % 4096, 0);
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.oom.group")).expect("memory.oom.group"),
            "1\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("pids.max")).expect("pids.max"),
            "256\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("io.weight")).expect("io.weight"),
            "default 250\n"
        );

        // Tampering with memory.oom.group or memory.high must fail validation.
        fs::write(cg_dir.join("memory.oom.group"), "0\n").expect("write oom.group=0");
        assert!(validate_vm_cgroup_limits(&cg_dir, &limits).is_err());
        fs::write(cg_dir.join("memory.oom.group"), "1\n").expect("restore oom.group=1");

        fs::write(cg_dir.join("memory.high"), "max\n").expect("write memory.high=max");
        assert!(validate_vm_cgroup_limits(&cg_dir, &limits).is_err());
        fs::write(
            cg_dir.join("memory.high"),
            format!("{}\n", limits.effective_memory_high_bytes()),
        )
        .expect("restore memory.high");

        // Tampering with cpu.max to unbounded "max" must fail validation.
        fs::write(cg_dir.join("cpu.max"), "max 100000\n").expect("write max");
        assert!(validate_vm_cgroup_limits(&cg_dir, &limits).is_err());
    }

    #[test]
    fn configure_supervisor_cgroup_writes_memory_min_and_clamps_to_quarter_root() {
        let root = tempfile::tempdir().expect("tempdir");
        let supervisor = root.path().join("supervisor");
        fs::create_dir_all(&supervisor).expect("create supervisor");
        fs::write(root.path().join("memory.max"), "max\n").expect("write max");

        let written =
            configure_supervisor_cgroup(&supervisor, root.path()).expect("configure supervisor");
        assert_eq!(written, DEFAULT_SUPERVISOR_MEMORY_MIN_BYTES);
        assert_eq!(
            fs::read_to_string(supervisor.join("memory.min")).expect("read memory.min"),
            format!("{DEFAULT_SUPERVISOR_MEMORY_MIN_BYTES}\n")
        );

        // When root memory.max is small (128 MiB), memory.min clamps to 1/4 (32 MiB).
        let small_root_max = 128 * 1024 * 1024_u64;
        fs::write(
            root.path().join("memory.max"),
            format!("{small_root_max}\n"),
        )
        .expect("write small max");
        let clamped =
            configure_supervisor_cgroup(&supervisor, root.path()).expect("configure clamped");
        assert_eq!(clamped, 32 * 1024 * 1024);
        assert_eq!(
            fs::read_to_string(supervisor.join("memory.min")).expect("read clamped memory.min"),
            format!("{}\n", 32 * 1024 * 1024)
        );
    }

    #[test]
    fn set_oom_score_adj_at_writes_holder_and_vm_separation() {
        const { assert!(HOLDER_OOM_SCORE_ADJ == -500) };
        const { assert!(VM_OOM_SCORE_ADJ == 500) };
        const { assert!(HOLDER_OOM_SCORE_ADJ < VM_OOM_SCORE_ADJ) };

        let dir = tempfile::tempdir().expect("tempdir");
        let holder_file = dir.path().join("holder_oom_score_adj");
        let vm_file = dir.path().join("vm_oom_score_adj");

        set_oom_score_adj_at(&holder_file, HOLDER_OOM_SCORE_ADJ).expect("write holder score");
        set_oom_score_adj_at(&vm_file, VM_OOM_SCORE_ADJ).expect("write vm score");

        assert_eq!(fs::read_to_string(&holder_file).expect("read"), "-500\n");
        assert_eq!(fs::read_to_string(&vm_file).expect("read"), "500\n");
    }

    #[test]
    fn read_holder_memory_telemetry_reads_aggregate_and_per_vm_stats() {
        let root = tempfile::tempdir().expect("tempdir");
        let root_current = 10 * 1024 * 1024 * 1024_u64;
        let root_max = 16 * 1024 * 1024 * 1024_u64;
        fs::write(
            root.path().join("memory.current"),
            format!("{root_current}\n"),
        )
        .expect("write root current");
        fs::write(root.path().join("memory.max"), format!("{root_max}\n")).expect("write root max");
        fs::write(
            root.path().join("memory.pressure"),
            "some avg10=12.50 avg60=6.00 avg300=1.25 total=100\nfull avg10=3.25 avg60=1.00 avg300=0.00 total=20\n",
        )
        .expect("write root pressure");

        // Non-VM supervisor dir must not appear in per-VM stats.
        let supervisor = root.path().join("supervisor");
        fs::create_dir_all(&supervisor).expect("mkdir supervisor");
        fs::write(supervisor.join("memory.current"), "16777216\n").expect("write sup current");

        let vm_b = root.path().join("vm-beta");
        fs::create_dir_all(&vm_b).expect("mkdir vm-beta");
        fs::write(vm_b.join("memory.current"), "2147483648\n").expect("write beta current");
        fs::write(vm_b.join("memory.max"), "4294967296\n").expect("write beta max");
        fs::write(vm_b.join("memory.high"), "4080218112\n").expect("write beta high");
        fs::write(
            vm_b.join("memory.pressure"),
            "some avg10=1.75 avg60=0.50 avg300=0.00 total=5\nfull avg10=0.25 avg60=0.00 avg300=0.00 total=1\n",
        )
        .expect("write beta pressure");

        let vm_a = root.path().join("vm-alpha");
        fs::create_dir_all(&vm_a).expect("mkdir vm-alpha");
        fs::write(vm_a.join("memory.current"), "536870912\n").expect("write alpha current");

        let telemetry = read_holder_memory_telemetry(root.path());
        assert_eq!(telemetry.memory_current_bytes, Some(root_current));
        assert_eq!(telemetry.memory_max_bytes, Some(root_max));
        assert_eq!(telemetry.memory_psi_some_avg10_bps, Some(1_250));
        assert_eq!(telemetry.memory_psi_full_avg10_bps, Some(325));
        assert_eq!(telemetry.vms.len(), 2);
        assert_eq!(telemetry.vms[0].vm_id, "alpha");
        assert_eq!(telemetry.vms[0].memory_current_bytes, 536_870_912);
        assert_eq!(telemetry.vms[1].vm_id, "beta");
        assert_eq!(telemetry.vms[1].memory_current_bytes, 2_147_483_648);
        assert_eq!(telemetry.vms[1].memory_max_bytes, Some(4_294_967_296));
        assert_eq!(telemetry.vms[1].memory_high_bytes, Some(4_080_218_112));
        assert_eq!(telemetry.vms[1].memory_psi_some_avg10_bps, Some(175));
        assert_eq!(telemetry.vms[1].memory_psi_full_avg10_bps, Some(25));
    }

    #[test]
    fn container_cgroup_ns_matches_root_and_evacuated_supervisor() {
        assert!(is_container_cgroup_ns_entry("0::/\n"));
        assert!(is_container_cgroup_ns_entry("0::/supervisor\n"));
        assert!(!is_container_cgroup_ns_entry(
            "0::/kubepods.slice/kubepods-burstable.slice/pod123\n"
        ));
        assert!(!is_container_cgroup_ns_entry(""));
    }

    #[test]
    fn resolve_and_prepare_enables_subtree_controllers_when_empty() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(
            root.path().join("cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids\n",
        )
        .expect("write controllers");
        fs::write(root.path().join("cgroup.subtree_control"), "").expect("write subtree_control");

        let effective = resolve_and_prepare_cgroup_root(root.path(), None)
            .expect("resolve_and_prepare_cgroup_root");
        assert_eq!(effective, root.path());
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))
                .expect("read subtree_control"),
            "+cpu +memory +pids +io\n"
        );
    }

    #[test]
    fn enable_subtree_controllers_omits_io_when_unavailable() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(root.path().join("cgroup.controllers"), "cpu memory pids\n")
            .expect("write controllers");
        fs::write(root.path().join("cgroup.subtree_control"), "").expect("write subtree_control");

        enable_subtree_controllers(root.path()).expect("enable_subtree_controllers");
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))
                .expect("read subtree_control"),
            "+cpu +memory +pids\n"
        );
    }

    #[test]
    fn enable_subtree_controllers_is_noop_when_already_enabled() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(
            root.path().join("cgroup.controllers"),
            "cpu io memory pids\n",
        )
        .expect("write controllers");
        fs::write(
            root.path().join("cgroup.subtree_control"),
            "cpu io memory pids\n",
        )
        .expect("write subtree_control");

        enable_subtree_controllers(root.path()).expect("enable_subtree_controllers");
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))
                .expect("read subtree_control"),
            "cpu io memory pids\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_cgroup2_uses_direct_syscall_without_path_lookup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nonexistent = dir.path().join("does-not-exist");
        let err = mount_cgroup2(&nonexistent).unwrap_err().to_string();
        assert!(
            err.contains("mount cgroup2"),
            "unexpected mount_cgroup2 error: {err}"
        );
    }
}
