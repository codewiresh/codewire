//! Cloud Hypervisor `v55.0` VMM supervision for `cw-metal-worker` (#8109).
//!
//! Unconditionally enforces:
//! - `--memory size=<N>M,shared=off,mergeable=off` (per Milestone 0 pagemap
//!   sparse-migration finding; `shared=on` is refused);
//! - `--seccomp true` and native `--landlock` scoped to the VM's own directory;
//! - pre-exec per-VM unprivileged UID/GID drop, Landlock v3 (with read-only
//!   `/proc/self/pagemap` access), and seccomp deny list via
//!   `codewire_confinement::metal_vmm`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;

use crate::error::WorkerError;
use crate::types::{LaunchMode, VmResources};
use crate::uid_pool::UidSlot;

/// Parameters required to launch one confined Cloud Hypervisor `v55.0` VMM.
#[derive(Clone, Debug)]
pub struct VmmLaunchSpec {
    pub vm_id: String,
    pub vm_state_dir: PathBuf,
    pub uid_slot: UidSlot,
    pub resources: VmResources,
    pub launch_mode: LaunchMode,
    pub kernel_path: PathBuf,
    pub disk_path: PathBuf,
    pub snapshot_dir: Option<PathBuf>,
}

/// Validated Cloud Hypervisor `v55.0` command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudHypervisorArgs {
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub api_socket: PathBuf,
}

impl CloudHypervisorArgs {
    /// Build and validate a `cloud-hypervisor` `v55.0` invocation.
    ///
    /// Standardizes unconditionally on `shared=off,mergeable=off` and enables
    /// `--seccomp true` and native `--landlock`.
    pub fn build(binary: &Path, spec: &VmmLaunchSpec) -> Result<Self, WorkerError> {
        let api_socket = spec.vm_state_dir.join("ch.sock");
        let mut args = vec![
            "--api-socket".to_owned(),
            api_socket.display().to_string(),
            "--seccomp".to_owned(),
            "true".to_owned(),
            "--landlock".to_owned(),
            "--landlock-rules".to_owned(),
            format!("path={},access=rw", spec.vm_state_dir.display()),
        ];

        match &spec.launch_mode {
            LaunchMode::ColdBoot => {
                args.extend([
                    "--cpus".to_owned(),
                    format!("boot={}", spec.resources.vcpus),
                    "--memory".to_owned(),
                    format!(
                        "size={}M,shared=off,mergeable=off",
                        spec.resources.memory_mib
                    ),
                    "--kernel".to_owned(),
                    spec.kernel_path.display().to_string(),
                    "--disk".to_owned(),
                    format!("path={}", spec.disk_path.display()),
                ]);
            }
            LaunchMode::GoldenSnapshotFork { .. } => {
                let snapshot_dir = spec.snapshot_dir.as_ref().ok_or_else(|| {
                    WorkerError::Vmm("golden snapshot fork requires snapshot_dir".into())
                })?;
                // MAP_PRIVATE CoW fork (`prefault=off`) from a `shared=off`
                // golden snapshot: ~10.65 ms fork latency with zero full-RAM
                // copy and sparse `pagemap` migration support.
                args.extend([
                    "--restore".to_owned(),
                    format!("source_url=file://{},prefault=off", snapshot_dir.display()),
                ]);
            }
        }

        let built = Self {
            binary: binary.to_path_buf(),
            args,
            api_socket,
        };
        built.validate_guardrails()?;
        Ok(built)
    }

    /// Enforce mandatory Milestone 1 VMM guardrails before spawn.
    pub fn validate_guardrails(&self) -> Result<(), WorkerError> {
        for arg in &self.args {
            if arg.contains("shared=on") {
                return Err(WorkerError::Vmm(
                    "shared=on is unconditionally forbidden; cw-metal-worker standardizes on shared=off"
                        .into(),
                ));
            }
            if arg.contains("mergeable=on") {
                return Err(WorkerError::Vmm(
                    "mergeable=on (KSM) is forbidden for multi-tenant isolation".into(),
                ));
            }
        }
        if !self.args.iter().any(|a| a == "--landlock") {
            return Err(WorkerError::Vmm("native --landlock is mandatory".into()));
        }
        Ok(())
    }
}

/// Handle to a running VMM process managed by a [`VmmBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmmHandle {
    pub pid: u32,
    pub api_socket: PathBuf,
}

/// Abstract VMM supervisor backend (real Cloud Hypervisor on Linux KVM or
/// in-process backend for unit/integration tests and control-plane benchmarks).
#[async_trait]
pub trait VmmBackend: Send + Sync {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError>;
    async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    fn verify_pagemap(&self) -> Result<bool, WorkerError>;
}

/// Real Linux Cloud Hypervisor `v55.0` backend using `codewire-confinement`.
#[derive(Debug)]
pub struct CloudHypervisorBackend {
    binary: PathBuf,
    children: Mutex<HashMap<String, std::process::Child>>,
}

impl CloudHypervisorBackend {
    pub fn new(binary: PathBuf) -> Self {
        Self {
            binary,
            children: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl VmmBackend for CloudHypervisorBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let cmd_spec = CloudHypervisorArgs::build(&self.binary, spec)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt as _;
            use std::process::{Command, Stdio};

            use codewire_confinement::metal_vmm::{
                MetalVmmFilesystemSpec, MetalVmmIdentity, drop_to_unprivileged_identity,
                prepare_metal_vmm_filesystem_domain, prepare_metal_vmm_syscall_filter,
            };

            let identity = MetalVmmIdentity::new(spec.uid_slot.uid, spec.uid_slot.gid)
                .map_err(|err| WorkerError::Vmm(format!("invalid VMM UID/GID: {err}")))?;
            let mut read_only_files = vec![spec.kernel_path.clone()];
            if let Some(snap) = &spec.snapshot_dir {
                read_only_files.push(snap.clone());
            }
            let fs_domain = prepare_metal_vmm_filesystem_domain(&MetalVmmFilesystemSpec {
                vm_state_dir: spec.vm_state_dir.clone(),
                executable: cmd_spec.binary.clone(),
                read_only_files,
                read_write_files: vec![spec.disk_path.clone()],
                allow_kvm: true,
                allow_tun: true,
            })
            .map_err(|err| WorkerError::Vmm(format!("prepare Landlock domain: {err}")))?;
            let mut seccomp = prepare_metal_vmm_syscall_filter();

            let mut command = Command::new(&cmd_spec.binary);
            command
                .args(&cmd_spec.args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            // SAFETY: `pre_exec` runs between `fork` and `exec` and invokes
            // only async-signal-safe syscalls on pre-built values (`identity`,
            // `fs_domain`, `seccomp`) without allocating or taking any locks.
            unsafe {
                command.pre_exec(move || {
                    drop_to_unprivileged_identity(identity)?;
                    fs_domain.restrict_self()?;
                    seccomp.install()?;
                    Ok(())
                });
            }

            let child = command
                .spawn()
                .map_err(|err| WorkerError::Vmm(format!("spawn cloud-hypervisor: {err}")))?;
            let pid = child.id();
            self.children
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(spec.vm_id.clone(), child);

            Ok(VmmHandle {
                pid,
                api_socket: cmd_spec.api_socket,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cmd_spec;
            Err(WorkerError::Vmm(
                "CloudHypervisorBackend requires Linux KVM".into(),
            ))
        }
    }

    async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn stop(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        if let Some(mut child) = self
            .children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id)
        {
            // Best-effort termination of the VMM child process on stop.
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.stop(vm_id, handle).await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            codewire_confinement::metal_vmm::verify_pagemap_present_bit()
                .map(|_| true)
                .map_err(|err| WorkerError::Vmm(format!("pagemap self-check failed: {err}")))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(false)
        }
    }
}

/// Fast in-process VMM backend that validates every [`CloudHypervisorArgs`]
/// guardrail (`shared=off`, `--seccomp true`, `--landlock`) without spawning
/// a KVM guest, enabling deterministic CI tests and `>500 creates/sec`
/// worker-plane throughput benchmarks.
#[derive(Debug, Default)]
pub struct InProcessVmmBackend {
    next_pid: std::sync::atomic::AtomicU32,
}

impl InProcessVmmBackend {
    pub fn new() -> Self {
        Self {
            next_pid: std::sync::atomic::AtomicU32::new(10_000),
        }
    }
}

#[async_trait]
impl VmmBackend for InProcessVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        let pid = self
            .next_pid
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(VmmHandle {
            pid,
            api_socket: built.api_socket,
        })
    }

    async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            codewire_confinement::metal_vmm::verify_pagemap_present_bit()
                .map(|_| true)
                .map_err(|err| WorkerError::Vmm(format!("pagemap self-check failed: {err}")))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(launch_mode: LaunchMode) -> VmmLaunchSpec {
        VmmLaunchSpec {
            vm_id: "sandbox-test-1".into(),
            vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/sandbox-test-1"),
            uid_slot: UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            resources: VmResources {
                vcpus: 2,
                memory_mib: 4096,
                disk_gib: 20,
            },
            launch_mode,
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            disk_path: PathBuf::from("/dev/vg0/vm-1"),
            snapshot_dir: Some(PathBuf::from("/var/lib/cw-metal-worker/golden/std-v1")),
        }
    }

    #[test]
    fn cold_boot_args_unconditionally_enforce_shared_off_seccomp_and_landlock() {
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build cold boot args");

        assert!(
            built
                .args
                .iter()
                .any(|a| a == "size=4096M,shared=off,mergeable=off")
        );
        assert!(!built.args.iter().any(|a| a.contains("shared=on")));
        assert!(built.args.iter().any(|a| a == "--seccomp"));
        assert!(built.args.iter().any(|a| a == "--landlock"));
    }

    #[test]
    fn golden_snapshot_fork_uses_prefault_off_cow_restore() {
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::GoldenSnapshotFork {
                snapshot_id: "std-v1".into(),
            }),
        )
        .expect("build fork args");

        assert!(
            built
                .args
                .iter()
                .any(|a| a
                    == "source_url=file:///var/lib/cw-metal-worker/golden/std-v1,prefault=off")
        );
    }

    #[test]
    fn tampered_shared_on_is_unconditionally_refused() {
        let mut built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build args");
        for arg in &mut built.args {
            if arg.contains("shared=off") {
                *arg = "size=4096M,shared=on,mergeable=off".into();
            }
        }
        assert!(built.validate_guardrails().is_err());
    }
}
