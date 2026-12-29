//! Automatic onlining of hotplugged vCPUs inside the guest VM.
//!
//! Cloud Hypervisor boots universal warm-pool standbys and canonical golden
//! snapshots with `boot=1,max=32` and hotplugs additional vCPUs on claim or
//! live resize via `PUT /api/v1/vm.resize`. Unlike `virtio-mem` RAM, Linux
//! never auto-onlines ACPI-hotplugged CPUs in kernel space: it registers
//! `/sys/devices/system/cpu/cpu<N>` with `online == "0"` and emits a
//! `NETLINK_KOBJECT_UEVENT` (`ACTION=add`, `SUBSYSTEM=cpu`). Because guest
//! PID 1 owns the writable `/sys` mount and no host-level `udevd` runs in the
//! VM root namespace (the workspace container mounts `/sys` read-only), this
//! module listens for kernel CPU `add` uevents and writes `"1"` to
//! `/sys/devices/system/cpu/cpu<N>/online` for every offline non-boot CPU.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;
use std::thread;

const CPU_SYSFS_DIR: &str = "/sys/devices/system/cpu";

/// Multicast group 1 on `NETLINK_KOBJECT_UEVENT` receives kernel uevents.
const NETLINK_KOBJECT_UEVENT_KERNEL_GROUP: u32 = 1;

/// Receive buffer size (256 KiB) so a burst of up to 31 simultaneous vCPU
/// hotplug uevents does not overflow the socket queue.
const UEVENT_RECV_BUF_BYTES: libc::c_int = 256 * 1024;

/// Maximum single kernel uevent payload read per `recv(2)` call.
const UEVENT_MSG_MAX_BYTES: usize = 4096;

/// Outcome of scanning a CPU sysfs directory for offline hotplugged CPUs.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct OnlineScanSummary {
    pub onlined_cpus: Vec<u32>,
    pub already_online: usize,
    pub skipped: usize,
    pub failed: usize,
}

/// Starts the background `NETLINK_KOBJECT_UEVENT` watcher that immediately
/// onlines newly hotplugged vCPUs, and performs an initial sysfs sweep.
///
/// Best-effort by design: errors are logged to stderr and never fail boot.
pub(super) fn start() {
    let initial = online_offline_cpus();
    log_scan_summary("boot", &initial);

    let socket = match open_uevent_socket() {
        Ok(fd) => fd,
        Err(error) => {
            eprintln!(
                "codewire guest: cpu hotplug uevent watcher unavailable (continuing): {error}"
            );
            return;
        }
    };

    // Sweep once more after binding the netlink socket so any CPU added
    // between the boot scan and `bind(2)` is never missed.
    let post_bind = online_offline_cpus();
    log_scan_summary("post-bind", &post_bind);

    if let Err(error) = thread::Builder::new()
        .name("codewire-cpu-hotplug".to_owned())
        .spawn(move || run_uevent_loop(socket))
    {
        eprintln!("codewire guest: failed to start cpu hotplug watcher (continuing): {error}");
    }
}

/// Scans `/sys/devices/system/cpu/cpu[1-9]*/online` and writes `"1"` to any
/// offline CPU. Never touches `cpu0` and never fails on missing or read-only
/// sysfs entries.
pub(super) fn online_offline_cpus() -> OnlineScanSummary {
    online_offline_cpus_in(Path::new(CPU_SYSFS_DIR))
}

/// Scans `cpu_sysfs_dir` for `cpu<N>` (`N >= 1`) entries and writes `"1"` to
/// `<cpu_dir>/online` whenever its trimmed content is `"0"`.
pub(super) fn online_offline_cpus_in(cpu_sysfs_dir: &Path) -> OnlineScanSummary {
    let mut summary = OnlineScanSummary::default();
    let entries = match fs::read_dir(cpu_sysfs_dir) {
        Ok(entries) => entries,
        Err(_) => return summary,
    };

    let mut candidates: Vec<(u32, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(cpu_id) = parse_hotpluggable_cpu_id(name) else {
            continue;
        };
        candidates.push((cpu_id, entry.path()));
    }
    candidates.sort_by_key(|(cpu_id, _)| *cpu_id);

    for (cpu_id, cpu_dir) in candidates {
        let online_path = cpu_dir.join("online");
        let raw = match fs::read_to_string(&online_path) {
            Ok(raw) => raw,
            Err(_) => {
                summary.skipped += 1;
                continue;
            }
        };
        match raw.trim() {
            "1" => {
                summary.already_online += 1;
            }
            "0" => match fs::write(&online_path, b"1") {
                Ok(()) => summary.onlined_cpus.push(cpu_id),
                Err(_) => summary.failed += 1,
            },
            _ => {
                summary.skipped += 1;
            }
        }
    }

    summary
}

/// Parses `cpu<N>` for non-boot CPUs (`N >= 1`). Returns `None` for `cpu0`,
/// non-numeric suffixes (such as `cpufreq` or `cpuidle`), or malformed names.
fn parse_hotpluggable_cpu_id(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix("cpu")?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = suffix.parse::<u32>().ok()?;
    (id >= 1).then_some(id)
}

/// Returns `true` when a NUL-delimited kernel uevent announces a newly added
/// CPU (`ACTION=add` and `SUBSYSTEM=cpu`). Ignores `ACTION=online`/`offline`
/// so writing `"1"` to `online` never re-triggers a scan.
fn is_cpu_add_uevent(payload: &[u8]) -> bool {
    let mut is_add = false;
    let mut is_cpu = false;
    for field in payload.split(|&b| b == 0) {
        if field == b"ACTION=add" {
            is_add = true;
        } else if field == b"SUBSYSTEM=cpu" {
            is_cpu = true;
        }
        if is_add && is_cpu {
            return true;
        }
    }
    false
}

fn open_uevent_socket() -> io::Result<OwnedFd> {
    // SAFETY: valid `AF_NETLINK` datagram socket arguments.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is a newly created, owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let buf_size = UEVENT_RECV_BUF_BYTES;
    // SAFETY: `fd` is valid and `buf_size` points to a valid `c_int`.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const buf_size).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    // SAFETY: `sockaddr_nl` is a plain C struct; zero-initialization is valid.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = NETLINK_KOBJECT_UEVENT_KERNEL_GROUP;

    // SAFETY: `fd` is valid and `addr` has the exact length of `sockaddr_nl`.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(fd)
}

fn run_uevent_loop(socket: OwnedFd) {
    let mut buf = [0_u8; UEVENT_MSG_MAX_BYTES];
    loop {
        // SAFETY: `socket` is open and `buf` is valid writable storage.
        let n = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => {
                    let summary = online_offline_cpus();
                    log_scan_summary("uevent-overflow", &summary);
                    continue;
                }
                _ => {
                    eprintln!("codewire guest: cpu hotplug uevent watcher exiting: {err}");
                    return;
                }
            }
        }
        let payload = &buf[..n as usize];
        if is_cpu_add_uevent(payload) {
            let summary = online_offline_cpus();
            log_scan_summary("uevent", &summary);
        }
    }
}

pub(super) fn log_scan_summary(trigger: &str, summary: &OnlineScanSummary) {
    if !summary.onlined_cpus.is_empty() {
        eprintln!(
            "codewire guest: onlined hotplugged vCPUs via {trigger}: {:?}",
            summary.onlined_cpus
        );
    }
    if summary.failed > 0 {
        eprintln!(
            "codewire guest: failed to online {} offline vCPU(s) via {trigger}",
            summary.failed
        );
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn parse_hotpluggable_cpu_id_skips_cpu0_and_non_cpu_entries() {
        assert_eq!(parse_hotpluggable_cpu_id("cpu0"), None);
        assert_eq!(parse_hotpluggable_cpu_id("cpu"), None);
        assert_eq!(parse_hotpluggable_cpu_id("cpufreq"), None);
        assert_eq!(parse_hotpluggable_cpu_id("cpuidle"), None);
        assert_eq!(parse_hotpluggable_cpu_id("cpu1a"), None);
        assert_eq!(parse_hotpluggable_cpu_id("online"), None);
        assert_eq!(parse_hotpluggable_cpu_id("cpu1"), Some(1));
        assert_eq!(parse_hotpluggable_cpu_id("cpu3"), Some(3));
        assert_eq!(parse_hotpluggable_cpu_id("cpu31"), Some(31));
    }

    #[test]
    fn is_cpu_add_uevent_matches_only_cpu_add_events() {
        let cpu_add = b"add@/devices/system/cpu/cpu1\0ACTION=add\0DEVPATH=/devices/system/cpu/cpu1\0SUBSYSTEM=cpu\0SEQNUM=42\0";
        assert!(is_cpu_add_uevent(cpu_add));

        let cpu_online = b"online@/devices/system/cpu/cpu1\0ACTION=online\0DEVPATH=/devices/system/cpu/cpu1\0SUBSYSTEM=cpu\0";
        assert!(!is_cpu_add_uevent(cpu_online));

        let cpu_offline = b"offline@/devices/system/cpu/cpu1\0ACTION=offline\0SUBSYSTEM=cpu\0";
        assert!(!is_cpu_add_uevent(cpu_offline));

        let block_add = b"add@/devices/pci0000:00/virtio1/block/vda\0ACTION=add\0SUBSYSTEM=block\0";
        assert!(!is_cpu_add_uevent(block_add));

        assert!(!is_cpu_add_uevent(b""));
    }

    #[test]
    fn online_offline_cpus_in_onlines_cpu1_through_cpu3_leaves_cpu0_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let cpu_root = dir.path();

        // cpu0 must never be modified even if it has an `online` file with "0".
        fs::create_dir(cpu_root.join("cpu0")).unwrap();
        fs::write(cpu_root.join("cpu0/online"), "0\n").unwrap();

        // cpu1..cpu3 are offline and must be written to "1".
        for idx in 1..=3 {
            let cpu_dir = cpu_root.join(format!("cpu{idx}"));
            fs::create_dir(&cpu_dir).unwrap();
            fs::write(cpu_dir.join("online"), "0\n").unwrap();
        }

        // cpu4 is already online and should be counted as already_online.
        fs::create_dir(cpu_root.join("cpu4")).unwrap();
        fs::write(cpu_root.join("cpu4/online"), "1\n").unwrap();

        // Non-CPU entries should be ignored.
        fs::create_dir(cpu_root.join("cpufreq")).unwrap();
        fs::write(cpu_root.join("online"), "0\n").unwrap();

        let summary = online_offline_cpus_in(cpu_root);
        assert_eq!(summary.onlined_cpus, vec![1, 2, 3]);
        assert_eq!(summary.already_online, 1);
        assert_eq!(summary.skipped, 0);
        assert_eq!(summary.failed, 0);

        // cpu0 is untouched.
        assert_eq!(
            fs::read_to_string(cpu_root.join("cpu0/online")).unwrap(),
            "0\n"
        );
        for idx in 1..=3 {
            assert_eq!(
                fs::read_to_string(cpu_root.join(format!("cpu{idx}/online"))).unwrap(),
                "1"
            );
        }
        assert_eq!(
            fs::read_to_string(cpu_root.join("cpu4/online")).unwrap(),
            "1\n"
        );

        // Second scan is a clean idempotent no-op.
        let second = online_offline_cpus_in(cpu_root);
        assert!(second.onlined_cpus.is_empty());
        assert_eq!(second.already_online, 4);
        assert_eq!(second.skipped, 0);
        assert_eq!(second.failed, 0);
    }

    #[test]
    fn online_offline_cpus_in_tolerates_missing_dir_missing_files_and_readonly_files() {
        let dir = tempfile::tempdir().unwrap();

        // Non-existent sysfs root returns empty summary without panicking.
        let missing = online_offline_cpus_in(&dir.path().join("does-not-exist"));
        assert_eq!(missing, OnlineScanSummary::default());

        let cpu_root = dir.path().join("cpu");
        fs::create_dir(&cpu_root).unwrap();

        // cpu1 has no `online` file -> skipped cleanly.
        fs::create_dir(cpu_root.join("cpu1")).unwrap();

        // cpu2 has a read-only `online` file -> fails cleanly without blocking cpu3.
        let cpu2_dir = cpu_root.join("cpu2");
        fs::create_dir(&cpu2_dir).unwrap();
        let cpu2_online = cpu2_dir.join("online");
        fs::write(&cpu2_online, "0\n").unwrap();
        fs::set_permissions(&cpu2_online, fs::Permissions::from_mode(0o444)).unwrap();

        // cpu3 is writable and offline -> still gets onlined.
        let cpu3_dir = cpu_root.join("cpu3");
        fs::create_dir(&cpu3_dir).unwrap();
        fs::write(cpu3_dir.join("online"), "0\n").unwrap();

        let summary = online_offline_cpus_in(&cpu_root);
        // Restore writable permissions so tempdir cleanup always succeeds.
        fs::set_permissions(&cpu2_online, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(summary.onlined_cpus.contains(&3));
        assert_eq!(summary.skipped, 1);
        assert_eq!(fs::read_to_string(cpu3_dir.join("online")).unwrap(), "1");
        // When running as non-root, writing the 0o444 file fails and increments
        // `failed`; when running as root (CAP_DAC_OVERRIDE), the write succeeds.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(summary.onlined_cpus, vec![3]);
            assert_eq!(summary.failed, 1);
            assert_eq!(fs::read_to_string(&cpu2_online).unwrap(), "0\n");
        }
    }
}
