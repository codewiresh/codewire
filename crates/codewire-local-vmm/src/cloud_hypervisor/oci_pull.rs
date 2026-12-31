//! Cloud Hypervisor command configuration for the isolated Phase 1 arbitrary-OCI
//! pull+unpack VM (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Attached disks (all distinct):
//! 1. `cw-seed` (`CWSEED1`, ro): `Seed::for_oci_pull`
//! 2. `cw-runtime` (`CWRUNTIM1`, ro): sealed `cw-runtime` catalog containing static `cw`
//! 3. `cw-image` (`CWIMAGE1`, rw, sparse): 20 GiB staging ext4 `image.raw`
//!
//! No state disk, root disk, scratch disk, Docker disk, setup pack, or
//! virtiofs share is attached. Guest networking runs exclusively over hybrid
//! vsock into the host network worker (locked to `cw-egress` alone).

use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::SEED_DISK_SERIAL;
use codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_DISK_SERIAL;
use codewire_vmm_guest_probe::hosted_control::HOSTED_BROKER_PARAMETER;
use codewire_vmm_guest_probe::image_disk::IMAGE_DISK_SERIAL;

use super::{
    CloudHypervisorConfigError, CommandSpec, display, guest_kernel_cmdline,
    is_normal_absolute_path, push_option, validate_parameter_path, validate_sockets,
    verbose_kernel_boot_from_env,
};
use crate::artifact::AdmittedArtifacts;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciPullVmConfig {
    pub executable: PathBuf,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub seed_disk: PathBuf,
    pub cw_runtime_disk: PathBuf,
    pub image_disk: PathBuf,
    pub api_socket: PathBuf,
    pub vsock_socket: PathBuf,
    pub vsock_cid: u32,
    pub vcpus: u8,
    pub memory_mib: u32,
    /// Optional snapshot output directory pre-allowed via `--landlock-rules`
    /// only when capturing a golden Phase-1 Pull VM snapshot.
    pub snapshot_dir: Option<PathBuf>,
}

impl OciPullVmConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifacts: &AdmittedArtifacts,
        seed_disk: PathBuf,
        cw_runtime_disk: PathBuf,
        image_disk: PathBuf,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
        vsock_cid: u32,
        vcpus: u8,
        memory_mib: u32,
    ) -> Self {
        Self {
            executable: artifacts.cloud_hypervisor.path().to_owned(),
            kernel: artifacts.kernel.path().to_owned(),
            initramfs: artifacts.initramfs.path().to_owned(),
            seed_disk,
            cw_runtime_disk,
            image_disk,
            api_socket,
            vsock_socket,
            vsock_cid,
            vcpus,
            memory_mib,
            snapshot_dir: None,
        }
    }

    /// Override the boot kernel path (for example, to boot a pre-extracted
    /// uncompressed x86_64 PVH `vmlinux` instead of decompressing `bzImage`).
    pub fn with_kernel(mut self, kernel: PathBuf) -> Self {
        self.kernel = kernel;
        self
    }

    /// Allow Cloud Hypervisor to write a golden snapshot into `snapshot_dir`
    /// under `--landlock`.
    pub fn with_snapshot_dir(mut self, snapshot_dir: PathBuf) -> Self {
        self.snapshot_dir = Some(snapshot_dir);
        self
    }

    pub fn validate(&self) -> Result<(), CloudHypervisorConfigError> {
        if self.vsock_cid < 3 || self.vsock_cid == u32::MAX {
            return Err(CloudHypervisorConfigError::InvalidVsockCid);
        }
        if self.vcpus == 0 || self.vcpus > 32 {
            return Err(CloudHypervisorConfigError::InvalidCpuCount);
        }
        if !(128..=65_536).contains(&self.memory_mib) {
            return Err(CloudHypervisorConfigError::InvalidMemorySize);
        }
        for path in self.paths() {
            if !is_normal_absolute_path(path) {
                return Err(CloudHypervisorConfigError::NonAbsolutePath(path.to_owned()));
            }
            validate_parameter_path(path).map_err(CloudHypervisorConfigError::UnsafePath)?;
        }
        if let Some(dir) = &self.snapshot_dir {
            if !is_normal_absolute_path(dir) {
                return Err(CloudHypervisorConfigError::NonAbsolutePath(dir.to_owned()));
            }
            validate_parameter_path(dir).map_err(CloudHypervisorConfigError::UnsafePath)?;
        }
        let disks = [&self.seed_disk, &self.cw_runtime_disk, &self.image_disk];
        for (i, left) in disks.iter().enumerate() {
            for right in &disks[i + 1..] {
                if left == right {
                    return Err(CloudHypervisorConfigError::AliasedDiskPaths);
                }
            }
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
            format!(
                "{} {HOSTED_BROKER_PARAMETER}",
                guest_kernel_cmdline(verbose_kernel_boot_from_env())
            ),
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
                "path={},readonly=on,direct=off,id=cw-runtime,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                display(&self.cw_runtime_disk)?,
                CW_RUNTIME_DISK_SERIAL,
            ),
        );
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=off,direct=off,id=cw-image,serial={},image_type=raw,backing_files=off,sparse=on,lock_granularity=full",
                display(&self.image_disk)?,
                IMAGE_DISK_SERIAL,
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
        let mut landlock_rules = Vec::new();
        if let Some(dir) = &self.snapshot_dir {
            let rule = format!("path={},access=rw", display(dir)?);
            push_option(&mut arguments, "--landlock-rules", &rule);
            landlock_rules.push(rule);
        }
        let command = CommandSpec {
            program: self.executable.clone(),
            arguments,
            expected_disk_count: 3,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules,
            confidential_sev_snp: false,
            restore_mode: false,
        };
        command.validate_allowlist()?;
        Ok(command)
    }

    fn paths(&self) -> [&Path; 8] {
        [
            &self.executable,
            &self.kernel,
            &self.initramfs,
            &self.seed_disk,
            &self.cw_runtime_disk,
            &self.image_disk,
            &self.api_socket,
            &self.vsock_socket,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> OciPullVmConfig {
        OciPullVmConfig {
            executable: PathBuf::from("/opt/codewire/cloud-hypervisor"),
            kernel: PathBuf::from("/opt/codewire/vmlinux"),
            initramfs: PathBuf::from("/opt/codewire/initramfs.cpio"),
            seed_disk: PathBuf::from("/state/runtime/oci-pull/seed.raw"),
            cw_runtime_disk: PathBuf::from("/opt/codewire/runtime/cw-runtime.raw"),
            image_disk: PathBuf::from("/state/runtime/oci-pull/image.raw"),
            api_socket: PathBuf::from("/run/codewire/pull-api/api.sock"),
            vsock_socket: PathBuf::from("/run/codewire/pull-vsock/vsock.sock"),
            vsock_cid: 42,
            vcpus: 2,
            memory_mib: 1024,
            snapshot_dir: None,
        }
    }

    fn values<'a>(arguments: &'a [std::ffi::OsString], flag: &str) -> Vec<&'a str> {
        arguments
            .windows(2)
            .filter(|pair| pair[0] == flag)
            .map(|pair| pair[1].to_str().unwrap())
            .collect()
    }

    #[test]
    fn oci_pull_vm_attaches_only_three_expected_disks_and_broker_cmdline() {
        let command = config().command().unwrap();
        let arguments = command.arguments();
        let disks = values(arguments, "--disk");
        assert_eq!(disks.len(), 3);
        assert!(disks[0].contains("id=cw-seed") && disks[0].contains("readonly=on"));
        assert!(disks[1].contains("id=cw-runtime") && disks[1].contains("readonly=on"));
        assert!(
            disks[2].contains("id=cw-image")
                && disks[2].contains("readonly=off")
                && disks[2].contains(&format!("serial={IMAGE_DISK_SERIAL}"))
        );
        let cmdline = values(arguments, "--cmdline");
        assert_eq!(cmdline.len(), 1);
        assert!(cmdline[0].starts_with(guest_kernel_cmdline(verbose_kernel_boot_from_env())));
        assert!(cmdline[0].contains(HOSTED_BROKER_PARAMETER));
        for flag in ["--net", "--fs", "--restore", "--landlock-rules"] {
            assert!(values(arguments, flag).is_empty(), "unexpected {flag}");
        }
    }

    #[test]
    fn oci_pull_vm_refuses_aliased_disks() {
        let mut aliased = config();
        aliased.cw_runtime_disk = aliased.image_disk.clone();
        assert!(matches!(
            aliased.command(),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));
    }

    #[test]
    fn oci_pull_vm_with_kernel_overrides_kernel_path() {
        let pvh = PathBuf::from("/var/lib/cw-metal-worker/pvh-kernel/vmlinux");
        let command = config().with_kernel(pvh.clone()).command().unwrap();
        assert_eq!(
            values(command.arguments(), "--kernel"),
            vec![pvh.to_str().unwrap()]
        );
    }

    #[test]
    fn oci_pull_vm_with_snapshot_dir_adds_bounded_landlock_rule() {
        let snap = PathBuf::from("/state/runtime/oci-pull/snapshot");
        let command = config().with_snapshot_dir(snap).command().unwrap();
        assert_eq!(
            values(command.arguments(), "--landlock-rules"),
            vec!["path=/state/runtime/oci-pull/snapshot,access=rw"]
        );
    }
}
