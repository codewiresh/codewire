//! Per-VM Linux network namespace isolation (#8109).
//!
//! Each VM gets a dedicated network namespace (`cw-vm-<vm_id>`) and a unique
//! point-to-point guest address derived deterministically from its slot index
//! in RFC 6598 space (`100.64.<hi>.<lo>`), ensuring zero L2/L3 crosstalk
//! between VMs on the same Talos metal worker node.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate::error::WorkerError;

/// Default guest daemon and SSH ports inside the per-VM netns.
pub const GUEST_DAEMON_PORT: u16 = 7_777;
pub const GUEST_SSH_PORT: u16 = 2_222;

/// Handle to a VM's isolated Linux network namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetnsHandle {
    pub name: String,
    pub path: PathBuf,
    pub guest_ip: String,
    pub daemon_addr: String,
    pub ssh_addr: String,
}

/// Manages per-VM Linux network namespaces.
pub trait NetnsManager: Send + Sync {
    fn create(&self, vm_id: &str, slot_index: u32) -> Result<NetnsHandle, WorkerError>;
    fn destroy(&self, handle: &NetnsHandle) -> Result<(), WorkerError>;
}

/// Compute a deterministic RFC 6598 guest IP (`100.64.x.y`) for `slot_index`
/// (`0..65_000`, avoiding `.0` and `.255` host addresses).
pub fn guest_ip_for_slot(slot_index: u32) -> Result<String, WorkerError> {
    let host_offset = slot_index
        .checked_add(1)
        .ok_or_else(|| WorkerError::Netns("slot index overflow".into()))?;
    let octet3 = (host_offset / 254) + 1;
    let octet4 = (host_offset % 254) + 1;
    if octet3 > 254 {
        return Err(WorkerError::Netns(format!(
            "slot index {slot_index} exceeds RFC 6598 per-node subnet"
        )));
    }
    Ok(format!("100.64.{octet3}.{octet4}"))
}

/// Real Linux network namespace manager using direct `unshare(CLONE_NEWNET)`,
/// `mount(MS_BIND)`, and `umount2(MNT_DETACH)` syscalls inside `netns_dir`
/// (zero external binaries, zero `PATH` lookup, and avoids touching host CNI
/// `/run/netns` which Talos SELinux confines away from `pod_t`).
#[derive(Debug)]
pub struct LinuxNetnsManager {
    netns_dir: PathBuf,
}

impl LinuxNetnsManager {
    pub fn new(netns_dir: PathBuf) -> Self {
        Self { netns_dir }
    }

    pub fn netns_dir(&self) -> &Path {
        &self.netns_dir
    }
}

impl NetnsManager for LinuxNetnsManager {
    fn create(&self, vm_id: &str, slot_index: u32) -> Result<NetnsHandle, WorkerError> {
        let name = format!("cw-vm-{vm_id}");
        let guest_ip = guest_ip_for_slot(slot_index)?;
        fs::create_dir_all(&self.netns_dir).map_err(|err| {
            WorkerError::Netns(format!(
                "create netns dir {}: {err}",
                self.netns_dir.display()
            ))
        })?;
        let path = self.netns_dir.join(&name);
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|err| {
                WorkerError::Netns(format!(
                    "create netns mount point {}: {err}",
                    path.display()
                ))
            })?;
        if let Err(err) = create_persisted_netns(&path) {
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        Ok(NetnsHandle {
            name,
            path,
            daemon_addr: format!("{guest_ip}:{GUEST_DAEMON_PORT}"),
            ssh_addr: format!("{guest_ip}:{GUEST_SSH_PORT}"),
            guest_ip,
        })
    }

    fn destroy(&self, handle: &NetnsHandle) -> Result<(), WorkerError> {
        if !handle.path.exists() {
            return Ok(());
        }
        // Best-effort unmount of the bind-mounted netns file; ignore errors if
        // already unmounted during idempotent teardown.
        let _ = unmount_netns(&handle.path);
        match fs::remove_file(&handle.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(WorkerError::Netns(format!(
                "remove netns file {}: {err}",
                handle.path.display()
            ))),
        }
    }
}

/// In-memory netns manager for unit tests and throughput benchmarks.
#[derive(Debug, Default)]
pub struct InMemoryNetnsManager {
    active: Mutex<HashSet<String>>,
}

impl InMemoryNetnsManager {
    pub fn active_count(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl NetnsManager for InMemoryNetnsManager {
    fn create(&self, vm_id: &str, slot_index: u32) -> Result<NetnsHandle, WorkerError> {
        let name = format!("cw-vm-{vm_id}");
        let guest_ip = guest_ip_for_slot(slot_index)?;
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.clone());
        Ok(NetnsHandle {
            path: PathBuf::from(format!("/run/netns/{name}")),
            name,
            daemon_addr: format!("{guest_ip}:{GUEST_DAEMON_PORT}"),
            ssh_addr: format!("{guest_ip}:{GUEST_SSH_PORT}"),
            guest_ip,
        })
    }

    fn destroy(&self, handle: &NetnsHandle) -> Result<(), WorkerError> {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.name);
        Ok(())
    }
}

/// Create a new Linux network namespace on a dedicated helper thread (so the
/// caller's thread never leaves the host netns) and bind-mount
/// `/proc/thread-self/ns/net` onto `path`.
fn create_persisted_netns(path: &Path) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let target_cstr = CString::new(path.as_os_str().as_bytes()).map_err(|err| {
            WorkerError::Netns(format!("invalid netns path {}: {err}", path.display()))
        })?;
        let display = path.display().to_string();
        let handle = std::thread::Builder::new()
            .name("cw-netns-create".into())
            .spawn(move || -> Result<(), WorkerError> {
                // SAFETY: `unshare` takes an integer flag bitmask only and
                // affects only this short-lived helper thread.
                if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(WorkerError::Netns(format!(
                        "unshare(CLONE_NEWNET) for {display}: {err}"
                    )));
                }
                // SAFETY: source and target are valid NUL-terminated C strings;
                // fstype and data are null for `MS_BIND`.
                let rc = unsafe {
                    libc::mount(
                        c"/proc/thread-self/ns/net".as_ptr(),
                        target_cstr.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(WorkerError::Netns(format!(
                        "bind-mount netns at {display}: {err}"
                    )));
                }
                Ok(())
            })
            .map_err(|err| WorkerError::Netns(format!("spawn netns helper thread: {err}")))?;
        handle
            .join()
            .map_err(|_| WorkerError::Netns("netns helper thread panicked".into()))?
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(WorkerError::Netns(
            "Linux network namespaces are only supported on Linux".into(),
        ))
    }
}

pub(crate) fn unmount_netns(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let target_cstr = CString::new(path.as_os_str().as_bytes())
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        // SAFETY: `target_cstr` is a valid NUL-terminated path; `MNT_DETACH` is
        // an integer flag.
        if unsafe { libc::umount2(target_cstr.as_ptr(), libc::MNT_DETACH) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Ok(())
    }
}

/// Best-effort unmount (`MNT_DETACH`) and removal of an orphaned netns
/// bind-mount file under `<state_root>/netns/`.
pub(crate) fn unmount_and_remove_netns_path(path: &Path) -> std::io::Result<()> {
    // Ignore unmount errors (e.g. `EINVAL` for an unmounted regular file left
    // behind after a crash, or `ENOENT` if already removed).
    let _ = unmount_netns(path);
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn netns_syscalls_do_not_depend_on_path_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cw-vm-test");
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .unwrap();

        // Direct syscall fails with EPERM when unprivileged (or succeeds when
        // root/CAP_SYS_ADMIN), never with a missing-binary PATH error.
        match create_persisted_netns(&path) {
            Ok(()) => {
                let _ = unmount_netns(&path);
            }
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("unshare(CLONE_NEWNET)") || msg.contains("bind-mount netns"),
                    "expected direct syscall error, got: {msg}"
                );
            }
        }
    }
}
