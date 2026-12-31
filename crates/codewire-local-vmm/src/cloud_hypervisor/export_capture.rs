//! Cloud Hypervisor command configuration for the read-only, network-less local
//! VM export capture boot (`docs/journeys/local-vm-export.md`).
//!
//! Attached disks (both read-only and distinct):
//! 1. `cw-seed` (`CWSEED1`, ro): `Seed::for_export_capture`
//! 2. `cw-state` (`CWSTATE1`, ro): CoW/reflink clone of the stopped VM's `state.raw`
//!
//! No network interface, root disk, Docker disk, setup pack, or writable disk
//! is attached.

use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::{SEED_DISK_SERIAL, STATE_DISK_SERIAL};

use super::{
    CloudHypervisorConfigError, CommandSpec, display, guest_kernel_cmdline,
    is_normal_absolute_path, push_option, validate_parameter_path, validate_sockets,
    verbose_kernel_boot_from_env,
};
use crate::artifact::AdmittedArtifacts;

/// Fixed small resource footprint for the read-only capture VM.
pub const EXPORT_CAPTURE_VCPUS: u8 = 1;
pub const EXPORT_CAPTURE_MEMORY_MIB: u32 = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportCaptureVmConfig {
    pub executable: PathBuf,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub seed_disk: PathBuf,
    pub state_disk: PathBuf,
    pub api_socket: PathBuf,
    pub vsock_socket: PathBuf,
    pub vsock_cid: u32,
    pub vcpus: u8,
    pub memory_mib: u32,
}

impl ExportCaptureVmConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifacts: &AdmittedArtifacts,
        seed_disk: PathBuf,
        state_disk: PathBuf,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
        vsock_cid: u32,
    ) -> Self {
        Self {
            executable: artifacts.cloud_hypervisor.path().to_owned(),
            kernel: artifacts.kernel.path().to_owned(),
            initramfs: artifacts.initramfs.path().to_owned(),
            seed_disk,
            state_disk,
            api_socket,
            vsock_socket,
            vsock_cid,
            vcpus: EXPORT_CAPTURE_VCPUS,
            memory_mib: EXPORT_CAPTURE_MEMORY_MIB,
        }
    }

    pub fn validate(&self) -> Result<(), CloudHypervisorConfigError> {
        if self.vsock_cid < 3 || self.vsock_cid == u32::MAX {
            return Err(CloudHypervisorConfigError::InvalidVsockCid);
        }
        if self.vcpus == 0 || self.vcpus > 8 {
            return Err(CloudHypervisorConfigError::InvalidCpuCount);
        }
        if !(128..=4_096).contains(&self.memory_mib) {
            return Err(CloudHypervisorConfigError::InvalidMemorySize);
        }
        for path in self.paths() {
            if !is_normal_absolute_path(path) {
                return Err(CloudHypervisorConfigError::NonAbsolutePath(path.to_owned()));
            }
            validate_parameter_path(path).map_err(CloudHypervisorConfigError::UnsafePath)?;
        }
        if self.seed_disk == self.state_disk {
            return Err(CloudHypervisorConfigError::AliasedDiskPaths);
        }
        validate_sockets(&self.api_socket, &self.vsock_socket, &[])
    }

    pub fn command(&self) -> Result<CommandSpec, CloudHypervisorConfigError> {
        self.validate()?;
        let mut arguments = Vec::new();
        push_option(
            &mut arguments,
            "--api-socket",
            format!("path={}", display(&self.api_socket)?),
        );
        push_option(&mut arguments, "--kernel", display(&self.kernel)?);
        push_option(&mut arguments, "--initramfs", display(&self.initramfs)?);
        push_option(
            &mut arguments,
            "--cmdline",
            guest_kernel_cmdline(verbose_kernel_boot_from_env()),
        );
        push_option(
            &mut arguments,
            "--cpus",
            format!("boot={0},max={0}", self.vcpus),
        );
        push_option(
            &mut arguments,
            "--memory",
            format!("size={}M,shared=off,mergeable=off", self.memory_mib),
        );
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=on,direct=off,id=cw-seed,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                display(&self.seed_disk)?,
                SEED_DISK_SERIAL,
            ),
        );
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=on,direct=off,id=cw-state,serial={},image_type=raw,backing_files=off,sparse=on,lock_granularity=full",
                display(&self.state_disk)?,
                STATE_DISK_SERIAL,
            ),
        );
        push_option(
            &mut arguments,
            "--vsock",
            format!(
                "cid={},socket={},id=cw-vsock",
                self.vsock_cid,
                display(&self.vsock_socket)?
            ),
        );
        push_option(&mut arguments, "--serial", "null");
        push_option(&mut arguments, "--console", "off");
        push_option(&mut arguments, "--rng", "src=/dev/urandom");
        push_option(&mut arguments, "--seccomp", "true");
        arguments.push(std::ffi::OsString::from("--landlock"));
        let command = CommandSpec {
            program: self.executable.clone(),
            arguments,
            expected_disk_count: 2,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules: Vec::new(),
            confidential_sev_snp: false,
            restore_mode: false,
        };
        command.validate_allowlist()?;
        Ok(command)
    }

    fn paths(&self) -> [&Path; 7] {
        [
            &self.executable,
            &self.kernel,
            &self.initramfs,
            &self.seed_disk,
            &self.state_disk,
            &self.api_socket,
            &self.vsock_socket,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> ExportCaptureVmConfig {
        ExportCaptureVmConfig {
            executable: PathBuf::from("/opt/codewire/cloud-hypervisor"),
            kernel: PathBuf::from("/opt/codewire/vmlinux"),
            initramfs: PathBuf::from("/opt/codewire/initramfs.cpio"),
            seed_disk: PathBuf::from("/run/cw/capture/seed.raw"),
            state_disk: PathBuf::from("/run/cw/capture/state.raw"),
            api_socket: PathBuf::from("/run/cw/capture/api/ch.sock"),
            vsock_socket: PathBuf::from("/run/cw/capture/vsock/vsock.sock"),
            vsock_cid: 42,
            vcpus: EXPORT_CAPTURE_VCPUS,
            memory_mib: EXPORT_CAPTURE_MEMORY_MIB,
        }
    }

    #[test]
    fn export_capture_vm_config_attaches_only_readonly_seed_and_state_disks() {
        let cfg = sample_config();
        let spec = cfg.command().unwrap();
        let args: Vec<String> = spec
            .arguments
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let disks: Vec<&String> = args
            .iter()
            .filter(|arg| arg.contains("id=cw-seed") || arg.contains("id=cw-state"))
            .collect();
        assert_eq!(disks.len(), 2);
        assert!(disks.iter().all(|disk| disk.contains("readonly=on")));
        assert!(!args.iter().any(|arg| arg == "--net" || arg == "--fs"));
        assert!(args.iter().any(|arg| arg == "--landlock"));
    }

    #[test]
    fn export_capture_vm_config_rejects_aliased_disks() {
        let mut cfg = sample_config();
        cfg.state_disk = cfg.seed_disk.clone();
        assert!(matches!(
            cfg.validate(),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));
    }
}
