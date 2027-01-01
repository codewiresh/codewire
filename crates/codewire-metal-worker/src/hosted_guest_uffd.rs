//! Bare confined Cloud Hypervisor VMM launch and teardown for
//! [`crate::hosted_guest::HostedGuestVmmBackend`] `UffdLazyWake` (#8538).
//!
//! Spawns Cloud Hypervisor with `--api-socket`, `--seccomp true`, and native
//! `--landlock` (with `SYS_userfaultfd` denied in seccomp and SEV-SNP
//! unconditionally refused fail-closed) so `MetalVmManager` can overlap
//! process setup with manifest validation / initial hot-chunk fetch, then run
//! `PUT /api/v1/vm.restore` (`memory_restore_mode = "ExternalUffd"`,
//! `uffd_socket = <vm_state_dir>/uffd.sock`) and tear down the guest
//! immediately via `FatalFaultCallback` on any unrecoverable UFFD/AEAD/R2 error.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::ch_api;
use crate::error::WorkerError;
use crate::types::LaunchMode;
use crate::vmm::{CloudHypervisorArgs, VmmHandle, VmmLaunchSpec};

/// Maximum wait for a bare Cloud Hypervisor `UffdLazyWake` VMM to bind its
/// local API socket (`ch.sock`) before failing closed.
const BARE_VMM_API_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Registry of bare confined Cloud Hypervisor child processes launched by
/// `HostedGuestVmmBackend` for `LaunchMode::UffdLazyWake`.
#[derive(Debug, Default)]
pub struct BareUffdVmmRegistry {
    children: Mutex<HashMap<String, std::process::Child>>,
}

impl BareUffdVmmRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the tracked bare VMM child PID for `vm_id`, if present.
    pub fn pid(&self, vm_id: &str) -> Option<u32> {
        self.children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(std::process::Child::id)
    }

    /// Number of currently tracked bare UFFD VMM children.
    pub fn active_count(&self) -> usize {
        self.children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Return `true` only when the tracked bare UFFD VMM child for `vm_id`
    /// matches `expected_pid` and has already exited.
    pub fn is_exited(&self, vm_id: &str, expected_pid: u32) -> bool {
        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(child) = children.get_mut(vm_id) else {
            return false;
        };
        child.id() == expected_pid && matches!(child.try_wait(), Ok(Some(_)))
    }

    #[cfg(test)]
    pub(crate) fn insert_test_child(&self, vm_id: &str, child: std::process::Child) {
        self.children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), child);
    }

    /// Spawn a bare confined Cloud Hypervisor VMM awaiting
    /// `PUT /api/v1/vm.restore` with `memory_restore_mode = "ExternalUffd"`.
    pub async fn launch_bare_uffd_vmm(
        &self,
        ch_binary: &Path,
        spec: &VmmLaunchSpec,
    ) -> Result<VmmHandle, WorkerError> {
        if spec.confidential.is_some() {
            return Err(WorkerError::Vmm(
                "confidential SEV-SNP VMs only support ColdBoot; snapshot fork, UFFD wake, and live migration are forbidden"
                    .into(),
            ));
        }
        if !matches!(spec.launch_mode, LaunchMode::UffdLazyWake { .. }) {
            return Err(WorkerError::Vmm(
                "launch_bare_uffd_vmm requires LaunchMode::UffdLazyWake".into(),
            ));
        }
        let cmd_spec = CloudHypervisorArgs::build(ch_binary, spec)?;

        #[cfg(target_os = "linux")]
        {
            let snapshot_dir = spec
                .snapshot_dir
                .as_ref()
                .ok_or_else(|| WorkerError::Vmm("UFFD lazy wake requires snapshot_dir".into()))?;
            if !snapshot_dir.exists() {
                return Err(WorkerError::NotFound(format!(
                    "snapshot directory {}",
                    snapshot_dir.display()
                )));
            }
            let handle = self.spawn_confined_linux(spec, &cmd_spec, Some(snapshot_dir))?;
            if let Err(err) =
                ch_api::wait_for_api_socket(&handle.api_socket, BARE_VMM_API_READY_TIMEOUT).await
            {
                let _ = self.teardown(&spec.vm_id, &handle).await;
                return Err(err);
            }
            Ok(handle)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cmd_spec;
            Err(WorkerError::Vmm(
                "HostedGuestVmmBackend UffdLazyWake requires Linux".into(),
            ))
        }
    }

    /// Spawn a bare confined Cloud Hypervisor VMM awaiting
    /// `PUT /api/v1/vm.receive-migration` for live migration (#8109 M2).
    pub async fn launch_bare_receive_migration_vmm(
        &self,
        ch_binary: &Path,
        spec: &VmmLaunchSpec,
    ) -> Result<VmmHandle, WorkerError> {
        if spec.confidential.is_some() {
            return Err(WorkerError::Vmm(
                "confidential SEV-SNP VMs only support ColdBoot; snapshot fork, UFFD wake, and live migration are forbidden"
                    .into(),
            ));
        }
        if !matches!(spec.launch_mode, LaunchMode::ReceiveMigration) {
            return Err(WorkerError::Vmm(
                "launch_bare_receive_migration_vmm requires LaunchMode::ReceiveMigration".into(),
            ));
        }
        let cmd_spec = CloudHypervisorArgs::build(ch_binary, spec)?;

        #[cfg(target_os = "linux")]
        {
            let handle = self.spawn_confined_linux(spec, &cmd_spec, None)?;
            if let Err(err) =
                ch_api::wait_for_api_socket(&handle.api_socket, BARE_VMM_API_READY_TIMEOUT).await
            {
                let _ = self.teardown(&spec.vm_id, &handle).await;
                return Err(err);
            }
            Ok(handle)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cmd_spec;
            Err(WorkerError::Vmm(
                "HostedGuestVmmBackend ReceiveMigration requires Linux".into(),
            ))
        }
    }

    /// Tear down a tracked bare UFFD VMM child cleanly (`vm.shutdown` +
    /// `vmm.shutdown` -> `SIGTERM` -> `SIGKILL`).
    ///
    /// Returns `true` if `vm_id` was tracked as a bare UFFD VMM child.
    pub async fn teardown(&self, vm_id: &str, handle: &VmmHandle) -> bool {
        let child = self
            .children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let Some(mut child) = child else {
            return false;
        };
        let outcome = crate::vmm_teardown::teardown_ch_child(
            &handle.api_socket,
            &mut child,
            crate::vmm_teardown::CleanTeardownTimeouts::default(),
        )
        .await;
        if matches!(
            outcome,
            crate::vmm_teardown::TeardownOutcome::KilledWithSigkill
                | crate::vmm_teardown::TeardownOutcome::TimedOutAfterSigkill
        ) {
            tracing::warn!(
                vm_id = %vm_id,
                ?outcome,
                "bare UFFD Cloud Hypervisor did not exit cleanly after vm.shutdown + SIGTERM; escalated to SIGKILL"
            );
        }
        true
    }

    #[cfg(target_os = "linux")]
    fn spawn_confined_linux(
        &self,
        spec: &VmmLaunchSpec,
        cmd_spec: &CloudHypervisorArgs,
        snapshot_dir: Option<&Path>,
    ) -> Result<VmmHandle, WorkerError> {
        use std::io;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::process::CommandExt as _;
        use std::path::PathBuf;
        use std::process::{Command, Stdio};

        use codewire_confinement::metal_vmm::{
            MetalVmmFilesystemSpec, MetalVmmIdentity, drop_to_unprivileged_identity,
            prepare_metal_vmm_filesystem_domain, prepare_metal_vmm_syscall_filter,
        };

        std::fs::create_dir_all(&spec.vm_state_dir).map_err(WorkerError::Io)?;

        let is_root = crate::fs_guard::is_effective_root();
        let netns_file = if is_root {
            match spec.netns_path.as_deref() {
                Some(netns_path) => Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_CLOEXEC)
                        .open(netns_path)
                        .map_err(|err| {
                            WorkerError::Vmm(format!(
                                "open per-VM netns {} for VM {}: {err}",
                                netns_path.display(),
                                spec.vm_id
                            ))
                        })?,
                ),
                None => None,
            }
        } else {
            None
        };
        let netns_raw_fd = netns_file.as_ref().map(|f| f.as_raw_fd());

        let cgroup_procs_file = match spec.cgroup_path.as_deref() {
            Some(cg_dir) => crate::cgroup::open_cgroup_procs_for_pre_exec(cg_dir)?,
            None => None,
        };
        let cgroup_procs_raw_fd = cgroup_procs_file.as_ref().map(|f| f.as_raw_fd());

        let identity = MetalVmmIdentity::new(spec.uid_slot.uid, spec.uid_slot.gid)
            .map_err(|err| WorkerError::Vmm(format!("invalid VMM UID/GID: {err}")))?;
        let unprivileged_netns = codewire_local_vmm::PreparedVmmNetnsIsolation::prepare();

        let mut read_only_files = vec![PathBuf::from("/dev/urandom")];
        if let Some(snap_dir) = snapshot_dir {
            read_only_files.push(snap_dir.to_path_buf());
        }
        if spec.kernel_path.exists() {
            read_only_files.push(spec.kernel_path.clone());
        }
        let mut read_write_files = Vec::new();
        if spec.disk_path.exists() {
            read_write_files.push(spec.disk_path.clone());
        }
        let fs_domain = prepare_metal_vmm_filesystem_domain(&MetalVmmFilesystemSpec {
            vm_state_dir: spec.vm_state_dir.clone(),
            executable: cmd_spec.binary.clone(),
            read_only_files,
            read_write_files,
            allow_kvm: Path::new("/dev/kvm").exists(),
            allow_tun: Path::new("/dev/net/tun").exists(),
        })
        .map_err(|err| WorkerError::Vmm(format!("prepare Landlock domain: {err}")))?;
        let mut seccomp = prepare_metal_vmm_syscall_filter();

        let stderr_path = spec.vm_state_dir.join("ch.stderr.log");
        let stderr_file = crate::fs_guard::open_create_regular_no_follow(&stderr_path, 0o600, true)
            .map_err(WorkerError::Io)?;
        crate::fs_guard::fchown_if_root(
            stderr_file.as_raw_fd(),
            spec.uid_slot.uid,
            spec.uid_slot.gid,
        )
        .map_err(WorkerError::Io)?;

        // SAFETY: `getpid` has no preconditions and cannot fail on Linux.
        let expected_parent_pid = unsafe { libc::getpid() };

        let mut command = Command::new(&cmd_spec.binary);
        command
            .env_clear()
            .args(&cmd_spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));

        // SAFETY: `pre_exec` runs between `fork` and `exec` and invokes only
        // async-signal-safe syscalls on pre-built stack values (`cgroup`,
        // `netns`, `identity`, `unprivileged_netns`, `fs_domain`, `seccomp`)
        // without allocating or acquiring any locks.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != expected_parent_pid {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                }
                if let Some(cg_fd) = cgroup_procs_raw_fd {
                    crate::cgroup::write_self_to_cgroup_procs_fd(cg_fd)?;
                    let _ = libc::close(cg_fd);
                }
                let was_root = libc::geteuid() == 0;
                if was_root {
                    if let Some(netns_fd) = netns_raw_fd {
                        if libc::setns(netns_fd, libc::CLONE_NEWNET) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        let _ = libc::close(netns_fd);
                    } else if libc::unshare(libc::CLONE_NEWNET) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                drop_to_unprivileged_identity(identity)?;
                if !was_root {
                    unprivileged_netns.enter_in_pre_exec()?;
                }
                fs_domain.restrict_self()?;
                seccomp.install()?;
                Ok(())
            });
        }

        let child = command
            .spawn()
            .map_err(|err| WorkerError::Vmm(format!("spawn bare UFFD cloud-hypervisor: {err}")))?;
        drop(cgroup_procs_file);
        drop(netns_file);

        let pid = child.id();
        self.children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), child);

        Ok(VmmHandle {
            pid,
            api_socket: cmd_spec.api_socket.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::confidential::ConfidentialVmmSpec;
    use crate::types::{LaunchMode, VmResources};
    use crate::uid_pool::UidSlot;

    fn sample_spec(launch_mode: LaunchMode) -> VmmLaunchSpec {
        VmmLaunchSpec {
            vm_id: "vm-rx-test".into(),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 512,
                disk_gib: 10,
            },
            uid_slot: UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            vm_state_dir: PathBuf::from("/tmp/vm-rx-test"),
            kernel_path: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
            disk_path: PathBuf::from("/tmp/vm-rx-test/disk.raw"),
            launch_mode,
            snapshot_dir: None,
            cgroup_path: None,
            netns_path: None,
            image_ref: None,
            inline_binding: None,
            restore_generation: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            vmm_backend: Default::default(),
        }
    }

    #[tokio::test]
    async fn receive_migration_rejects_confidential_and_wrong_launch_mode() {
        let registry = BareUffdVmmRegistry::new();
        let ch_bin = Path::new("/nonexistent/cloud-hypervisor");

        let mut conf_spec = sample_spec(LaunchMode::ReceiveMigration);
        conf_spec.confidential = Some(ConfidentialVmmSpec {
            igvm_path: PathBuf::from("/opt/codewire/stage0.igvm"),
            init_data_disk_path: PathBuf::from("/tmp/init_data.raw"),
            host_data_hex: "0".repeat(64),
        });
        let err = registry
            .launch_bare_receive_migration_vmm(ch_bin, &conf_spec)
            .await
            .expect_err("SEV-SNP live migration must be rejected");
        assert!(matches!(err, WorkerError::Vmm(_)));

        let wrong_mode = sample_spec(LaunchMode::ColdBoot);
        let err = registry
            .launch_bare_receive_migration_vmm(ch_bin, &wrong_mode)
            .await
            .expect_err("non-ReceiveMigration mode must be rejected");
        assert!(matches!(err, WorkerError::Vmm(_)));
    }
}
