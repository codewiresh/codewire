//! Per-VM Linux network namespace isolation (#8109).
//!
//! Each VM gets a dedicated network namespace (`cw-vm-<vm_id>`) and a unique
//! point-to-point guest address derived deterministically from its slot index
//! in RFC 6598 space (`100.64.<hi>.<lo>`), ensuring zero L2/L3 crosstalk
//! between VMs on the same Talos metal worker node.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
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

/// Real Linux network namespace manager using `util-linux` `unshare`/`umount`
/// inside `netns_dir` (zero custom kernel modules; avoids touching host CNI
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
        let status = Command::new("unshare")
            .arg(format!("--net={}", path.display()))
            .arg("true")
            .status()
            .map_err(|err| {
                let _ = fs::remove_file(&path);
                WorkerError::Netns(format!("spawn `unshare --net={}`: {err}", path.display()))
            })?;
        if !status.success() {
            let _ = fs::remove_file(&path);
            return Err(WorkerError::Netns(format!(
                "`unshare --net={}` exited with {status}",
                path.display()
            )));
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
        let _ = Command::new("umount").arg(&handle.path).status();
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
