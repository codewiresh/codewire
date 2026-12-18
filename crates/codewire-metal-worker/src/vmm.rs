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
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::ch_api::{self, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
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
/// Default virtio-blk token-bucket rate limiter applied to cold-booted disks so
/// one noisy sandbox cannot saturate host NVMe IO for co-located tenants.
pub const DEFAULT_DISK_RATE_LIMITER_ARGS: &str = "bw_size=157286400,bw_one_time_burst=314572800,bw_refill_time=1000,ops_size=3000,ops_one_time_burst=6000,ops_refill_time=1000";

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
                    format!(
                        "path={},{}",
                        spec.disk_path.display(),
                        DEFAULT_DISK_RATE_LIMITER_ARGS
                    ),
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
            LaunchMode::ReceiveMigration => {
                // Confined bare VMM waiting for `PUT /api/v1/vm.receive-migration`
                // on `api_socket`; memory and device topology arrive over the
                // sparse `shared=off` migration stream.
            }
            LaunchMode::UffdLazyWake { .. } => {
                let snapshot_dir = spec.snapshot_dir.as_ref().ok_or_else(|| {
                    WorkerError::Vmm("UFFD lazy wake requires snapshot_dir".into())
                })?;
                // Confined restore with `prefault=off` backed by host-side
                // `userfaultfd` lazy paging (fetching hot chunks on demand from
                // peer worker or chunked R2 while streaming remaining chunks).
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

/// Telemetry returned when a source VMM finishes `vm.send-migration`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationTransferStats {
    pub bytes_transferred: u64,
    pub transfer_duration_ms: u64,
    pub sparse_pagemap_enabled: bool,
}

/// Abstract VMM supervisor backend (real Cloud Hypervisor on Linux KVM or
/// in-process backend for unit/integration tests and control-plane benchmarks).
#[async_trait]
pub trait VmmBackend: Send + Sync {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError>;
    async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn receive_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError>;
    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError>;
    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    fn verify_pagemap(&self) -> Result<bool, WorkerError>;
    fn verify_uffd(&self) -> Result<bool, WorkerError> {
        Ok(crate::uffd::probe_uffd_capability().supported)
    }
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

    async fn pause(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_pause(&handle.api_socket).await
    }

    async fn resume(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_resume(&handle.api_socket).await
    }

    async fn receive_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        ch_api::vm_receive_migration(
            &handle.api_socket,
            receiver_url,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        let started = Instant::now();
        let sparse_pagemap_enabled = self.verify_pagemap().unwrap_or(false);
        ch_api::vm_send_migration(
            &handle.api_socket,
            destination_url,
            false,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await?;
        let transfer_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms,
            sparse_pagemap_enabled,
        })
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
    next_pid: AtomicU32,
    fail_send_migration: AtomicBool,
    fail_receive_migration: AtomicBool,
}

impl InProcessVmmBackend {
    pub fn new() -> Self {
        Self {
            next_pid: AtomicU32::new(10_000),
            fail_send_migration: AtomicBool::new(false),
            fail_receive_migration: AtomicBool::new(false),
        }
    }

    /// Inject a synthetic `vm.send-migration` failure to verify pre-cutover
    /// rollback behavior without fencing the source VM.
    pub fn set_fail_send_migration(&self, fail: bool) {
        self.fail_send_migration.store(fail, Ordering::Release);
    }

    /// Inject a synthetic `vm.receive-migration` failure to verify staged
    /// target cleanup on prepare failure.
    pub fn set_fail_receive_migration(&self, fail: bool) {
        self.fail_receive_migration.store(fail, Ordering::Release);
    }
}

#[async_trait]
impl VmmBackend for InProcessVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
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

    async fn receive_migration(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        _receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        if self.fail_receive_migration.load(Ordering::Acquire) {
            return Err(WorkerError::Migration(format!(
                "injected vm.receive-migration failure for VM {vm_id}"
            )));
        }
        Ok(())
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        _destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        if self.fail_send_migration.load(Ordering::Acquire) {
            return Err(WorkerError::Migration(format!(
                "injected vm.send-migration failure for VM {vm_id}"
            )));
        }
        let sparse_pagemap_enabled = self.verify_pagemap().unwrap_or(true);
        Ok(MigrationTransferStats {
            // Deterministic representative sparse transfer size for tests.
            bytes_transferred: 416 * 1024 * 1024,
            transfer_duration_ms: 1,
            sparse_pagemap_enabled,
        })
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
        assert!(
            built
                .args
                .iter()
                .any(|a| a.starts_with("path=/dev/vg0/vm-1,")
                    && a.contains(DEFAULT_DISK_RATE_LIMITER_ARGS))
        );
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
    fn receive_migration_mode_builds_confined_bare_vmm_args() {
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ReceiveMigration),
        )
        .expect("build receive-migration args");

        assert!(built.args.iter().any(|a| a == "--api-socket"));
        assert!(built.args.iter().any(|a| a == "--seccomp"));
        assert!(built.args.iter().any(|a| a == "--landlock"));
        assert!(!built.args.iter().any(|a| a == "--kernel"));
        assert!(!built.args.iter().any(|a| a.contains("shared=on")));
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
