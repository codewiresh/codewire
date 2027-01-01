//! Cloud Hypervisor `v55.0` KVM AMD SEV-SNP command configuration (`For #76`).
//!
//! Confidential sandboxes run on the same `pod-runtime` Cloud Hypervisor
//! supervisor as `standard`, with hardware-encrypted guest memory, measured
//! IGVM boot (`stage0.igvm`), and AMD Secure Processor `HOST_DATA` bound to
//! `SHA-256(raw_init_data_toml)`.
//!
//! Security invariants enforced by [`ConfidentialSnpVmConfig::validate`] and
//! [`validate_allowlist`]:
//! - `--platform sev_snp=on`, `--igvm <bare-path>`, `--fw-cfg-config`
//!   (singular `acpi_table=on`), and 64-lowercase-hex `--host-data` are all
//!   required.
//! - `--memory` mandates `shared=off,mergeable=off` (`guest_memfd` requirement)
//!   and forbids hotplug or hugepages.
//! - `--net`, `--fs`, `--restore`, `--firmware`, `--landlock-rules`, and all
//!   passthrough device flags are forbidden: the untrusted host cannot attach
//!   virtio-fs shares, host network interfaces, or checkpoint restore paths.
//! - Attached disks are strictly `CWCONFWS` (raw `virtio-blk`, `direct=on`),
//!   `CWINITDT` (read-only `CWINITD1`-framed `init_data`), plus optional
//!   read-only `CWRUNTM1` and `CWIMAGE1`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::SEED_DISK_SERIAL;
pub use codewire_vmm_guest_probe::confidential::{
    CONFIDENTIAL_WORKSPACE_DISK_SERIAL, INIT_DATA_DISK_SERIAL,
};
use codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_DISK_SERIAL;
use codewire_vmm_guest_probe::hosted_control::{HOSTED_BROKER_PARAMETER, HostedWorkspaceInit};
use codewire_vmm_guest_probe::image_disk::IMAGE_DISK_SERIAL;

use super::{
    CloudHypervisorConfigError, CommandSpec, FORBIDDEN_FLAGS, display, is_normal_absolute_path,
    push_option, validate_parameter_path, validate_sockets,
};

/// Base Linux guest kernel command line for measured AMD SEV-SNP VMs.
///
/// Kept separate from [`super::GUEST_KERNEL_CMDLINE`] because `stage0.igvm`
/// verifies the exact kernel cmdline SHA-256 digest during measured boot;
/// changing this string requires updating the IGVM/RVPS reference values in
/// lockstep (#8532).
pub const SEV_SNP_GUEST_KERNEL_CMDLINE: &str = "console=ttyS0 rdinit=/init panic=-1";

/// Kernel command-line marker enabling the confidential SEV-SNP boot path in
/// `codewire-vmm-guest-probe`.
pub const CONFIDENTIAL_KERNEL_PARAMETER: &str = "codewire.confidential=1";

/// Kernel command-line parameter blacklisting the `vmgenid` platform driver
/// initcall on AMD SEV-SNP guests. Under Cloud Hypervisor `v55.0` SEV-SNP,
/// `vmgenid_add` reads an unvalidated ACPI page and stalls PID 1 during early
/// boot; confidential SEV-SNP VMs never snapshot or fork, so `vmgenid` is
/// unused. Both upstream spellings (`plaform` typo in Linux 6.18 and fixed
/// `platform`) are listed.
pub const CONFIDENTIAL_VMGENID_BLACKLIST_PARAMETER: &str =
    "initcall_blacklist=vmgenid_plaform_driver_init,vmgenid_platform_driver_init";

/// Exact Cloud Hypervisor `v55.0` `--platform` value for KVM AMD SEV-SNP.
pub const SEV_SNP_PLATFORM_VALUE: &str = "sev_snp=on";

/// Exact Cloud Hypervisor `v55.0` `--fw-cfg-config` value for IGVM + Linux
/// direct boot (note singular `acpi_table=on` per CH `v55.0` `vmm/src/config.rs`).
pub const SEV_SNP_FW_CFG_VALUE: &str = "e820=on,kernel=on,cmdline=on,initramfs=on,acpi_table=on";

/// Maximum vCPU count matching the Trustee RVPS launch-measurement range.
pub const MAX_SEV_SNP_VCPUS: u8 = 128;

/// Minimum guest memory in MiB for an encrypted SEV-SNP sandbox guest.
pub const MIN_SEV_SNP_MEMORY_MIB: u32 = 256;

/// Maximum guest memory in MiB admitted by this command builder.
pub const MAX_SEV_SNP_MEMORY_MIB: u32 = 65_536;

/// Expected length of `--host-data` (SHA-256 hex digest, lowercase ASCII).
pub const HOST_DATA_HEX_LEN: usize = 64;

const CONFIDENTIAL_FORBIDDEN_FLAGS: &[&str] = &["--balloon", "--fs", "--landlock-rules"];

const CONFIDENTIAL_ALLOWED_FLAG_COUNTS: &[(&str, usize)] = &[
    ("--api-socket", 1),
    ("--platform", 1),
    ("--igvm", 1),
    ("--kernel", 1),
    ("--initramfs", 1),
    ("--cmdline", 1),
    ("--fw-cfg-config", 1),
    ("--host-data", 1),
    ("--cpus", 1),
    ("--memory", 1),
    ("--disk", 2),
    ("--vsock", 1),
    ("--serial", 1),
    ("--console", 1),
    ("--rng", 1),
    ("--seccomp", 1),
    ("--landlock", 1),
];

/// Validated Cloud Hypervisor `v55.0` SEV-SNP VM launch specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialSnpVmConfig {
    pub executable: PathBuf,
    /// Measured IGVM firmware image (`stage0.igvm`). Passed as a bare path to
    /// `--igvm <path>`.
    pub igvm: PathBuf,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    /// Lowercase 64-hex SHA-256 digest of the raw `init_data` TOML bytes bound
    /// into AMD SP `HOST_DATA` via `--host-data`.
    pub host_data_hex: String,
    /// Raw block device (e.g. `/dev/codewire-workspace`) attached `direct=on`
    /// with serial [`CONFIDENTIAL_WORKSPACE_DISK_SERIAL`].
    pub workspace_block_device: PathBuf,
    /// Read-only `CWINITD1`-framed raw disk image carrying the unmodified
    /// `init_data` TOML bytes with serial [`INIT_DATA_DISK_SERIAL`].
    pub init_data_disk: PathBuf,
    /// Optional read-only `CWSEED1` disk carrying untrusted host-guest vsock
    /// framing metadata (never trusted for any binary, rootfs, CA, or key).
    pub seed_disk: Option<PathBuf>,
    /// Optional read-only sealed `cw-runtime` disk (`CWRUNTM1`).
    pub cw_runtime_disk: Option<PathBuf>,
    /// Optional read-only published `dm-verity` workspace image disk (`CWIMAGE1`).
    pub image_disk: Option<PathBuf>,
    /// Workspace container init mode (`image` or `systemd`). `auto` is refused
    /// because confidential Pods never run Phase-1 host OCI pulls.
    pub hosted_workspace_init: Option<HostedWorkspaceInit>,
    pub api_socket: PathBuf,
    pub vsock_socket: PathBuf,
    pub vsock_cid: u32,
    pub vcpus: u8,
    pub memory_mib: u32,
}

impl ConfidentialSnpVmConfig {
    /// Validates all parameters, paths, disk distinctness, and socket bounds
    /// before building a Cloud Hypervisor command line.
    pub fn validate(&self) -> Result<(), CloudHypervisorConfigError> {
        if self.vsock_cid < 3 || self.vsock_cid == u32::MAX {
            return Err(CloudHypervisorConfigError::InvalidVsockCid);
        }
        if self.vcpus == 0 || self.vcpus > MAX_SEV_SNP_VCPUS {
            return Err(CloudHypervisorConfigError::InvalidCpuCount);
        }
        if !(MIN_SEV_SNP_MEMORY_MIB..=MAX_SEV_SNP_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(CloudHypervisorConfigError::InvalidMemorySize);
        }
        if !is_valid_host_data_hex(&self.host_data_hex) {
            return Err(CloudHypervisorConfigError::InvalidHostData);
        }
        if matches!(self.hosted_workspace_init, Some(HostedWorkspaceInit::Auto)) {
            return Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--cmdline" });
        }
        for path in self.paths() {
            if !is_normal_absolute_path(path) {
                return Err(CloudHypervisorConfigError::NonAbsolutePath(path.to_owned()));
            }
            validate_parameter_path(path).map_err(CloudHypervisorConfigError::UnsafePath)?;
        }
        self.validate_distinct_disks()?;
        validate_sockets(&self.api_socket, &self.vsock_socket, &[])
    }

    /// Builds and allowlist-validates the Cloud Hypervisor `v55.0` SEV-SNP
    /// command specification.
    pub fn command(&self) -> Result<CommandSpec, CloudHypervisorConfigError> {
        self.validate()?;
        let mut arguments = Vec::<OsString>::new();
        push_option(
            &mut arguments,
            "--api-socket",
            format!("path={}", display(&self.api_socket)?),
        );
        push_option(&mut arguments, "--platform", SEV_SNP_PLATFORM_VALUE);
        // CH v55.0 `--igvm` takes a bare file path, not `path=...`.
        push_option(&mut arguments, "--igvm", display(&self.igvm)?);
        push_option(&mut arguments, "--kernel", display(&self.kernel)?);
        push_option(&mut arguments, "--initramfs", display(&self.initramfs)?);
        push_option(&mut arguments, "--cmdline", self.cmdline());
        push_option(&mut arguments, "--fw-cfg-config", SEV_SNP_FW_CFG_VALUE);
        push_option(&mut arguments, "--host-data", &self.host_data_hex);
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
        let disk_queues = super::virtio_blk_num_queues(self.vcpus);
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=off,direct=on,num_queues={disk_queues},id=cw-confidential-workspace,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full,{}",
                display(&self.workspace_block_device)?,
                CONFIDENTIAL_WORKSPACE_DISK_SERIAL,
                super::DEFAULT_DISK_RATE_LIMITER_ARGS,
            ),
        );
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=on,direct=off,id=cw-init-data,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                display(&self.init_data_disk)?,
                INIT_DATA_DISK_SERIAL,
            ),
        );
        if let Some(seed_disk) = &self.seed_disk {
            push_option(
                &mut arguments,
                "--disk",
                format!(
                    "path={},readonly=on,direct=off,id=cw-seed,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                    display(seed_disk)?,
                    SEED_DISK_SERIAL,
                ),
            );
        }
        if let Some(cw_runtime_disk) = &self.cw_runtime_disk {
            push_option(
                &mut arguments,
                "--disk",
                format!(
                    "path={},readonly=on,direct=off,id=cw-runtime,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                    display(cw_runtime_disk)?,
                    CW_RUNTIME_DISK_SERIAL,
                ),
            );
        }
        if let Some(image_disk) = &self.image_disk {
            push_option(
                &mut arguments,
                "--disk",
                format!(
                    "path={},readonly=on,direct=off,id=cw-image,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                    display(image_disk)?,
                    IMAGE_DISK_SERIAL,
                ),
            );
        }
        push_option(
            &mut arguments,
            "--vsock",
            format!(
                "cid={},socket={},id=cw-vsock",
                self.vsock_cid,
                display(&self.vsock_socket)?
            ),
        );
        // Write serial output to Cloud Hypervisor's piped stdout (drained into
        // an in-memory bounded ring buffer by the supervisor, never a host
        // file) so firmware and kernel boot failures remain diagnosable.
        push_option(&mut arguments, "--serial", "tty");
        push_option(&mut arguments, "--console", "off");
        push_option(&mut arguments, "--rng", "src=/dev/urandom");
        push_option(&mut arguments, "--seccomp", "true");
        arguments.push(OsString::from("--landlock"));

        let expected_disk_count = 2
            + usize::from(self.seed_disk.is_some())
            + usize::from(self.cw_runtime_disk.is_some())
            + usize::from(self.image_disk.is_some());
        let command = CommandSpec {
            program: self.executable.clone(),
            arguments,
            expected_disk_count,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules: Vec::new(),
            confidential_sev_snp: true,
            restore_mode: false,
        };
        command.validate_allowlist()?;
        Ok(command)
    }

    fn cmdline(&self) -> String {
        let mut cmdline = format!(
            "{SEV_SNP_GUEST_KERNEL_CMDLINE} {HOSTED_BROKER_PARAMETER} {CONFIDENTIAL_KERNEL_PARAMETER} {CONFIDENTIAL_VMGENID_BLACKLIST_PARAMETER}"
        );
        if let Some(init) = self.hosted_workspace_init {
            cmdline.push(' ');
            cmdline.push_str(init.parameter());
        }
        cmdline
    }

    fn validate_distinct_disks(&self) -> Result<(), CloudHypervisorConfigError> {
        let mut disks = vec![
            self.workspace_block_device.as_path(),
            self.init_data_disk.as_path(),
        ];
        if let Some(disk) = &self.seed_disk {
            disks.push(disk.as_path());
        }
        if let Some(disk) = &self.cw_runtime_disk {
            disks.push(disk.as_path());
        }
        if let Some(disk) = &self.image_disk {
            disks.push(disk.as_path());
        }
        disks.sort();
        if disks.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CloudHypervisorConfigError::AliasedDiskPaths);
        }
        Ok(())
    }

    fn paths(&self) -> Vec<&Path> {
        let mut paths = vec![
            self.executable.as_path(),
            self.igvm.as_path(),
            self.kernel.as_path(),
            self.initramfs.as_path(),
            self.workspace_block_device.as_path(),
            self.init_data_disk.as_path(),
            self.api_socket.as_path(),
            self.vsock_socket.as_path(),
        ];
        if let Some(disk) = &self.seed_disk {
            paths.push(disk.as_path());
        }
        if let Some(disk) = &self.cw_runtime_disk {
            paths.push(disk.as_path());
        }
        if let Some(disk) = &self.image_disk {
            paths.push(disk.as_path());
        }
        paths
    }
}

/// Returns `true` iff `value` is exactly 64 lowercase ASCII hex digits.
pub fn is_valid_host_data_hex(value: &str) -> bool {
    value.len() == HOST_DATA_HEX_LEN
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strict allowlist validator for confidential SEV-SNP [`CommandSpec`]s.
pub(super) fn validate_allowlist(spec: &CommandSpec) -> Result<(), CloudHypervisorConfigError> {
    if spec.expected_fs_count != 0 || !spec.landlock_rules.is_empty() {
        return Err(CloudHypervisorConfigError::ForbiddenDevice(
            "--landlock-rules".to_owned(),
        ));
    }
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut index = 0;
    while index < spec.arguments.len() {
        let flag = spec.arguments[index]
            .to_str()
            .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
        let Some((allowed, _)) = CONFIDENTIAL_ALLOWED_FLAG_COUNTS
            .iter()
            .find(|(allowed, _)| *allowed == flag)
        else {
            if FORBIDDEN_FLAGS.contains(&flag) || CONFIDENTIAL_FORBIDDEN_FLAGS.contains(&flag) {
                return Err(CloudHypervisorConfigError::ForbiddenDevice(flag.to_owned()));
            }
            return Err(CloudHypervisorConfigError::UnexpectedFlag(flag.to_owned()));
        };
        *counts.entry(*allowed).or_default() += 1;
        index += 1;
        if flag != "--landlock" {
            let value = spec
                .arguments
                .get(index)
                .and_then(|argument| argument.to_str())
                .filter(|value| !value.starts_with("--"))
                .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
            if value.is_empty() {
                return Err(CloudHypervisorConfigError::InvalidArgumentStructure);
            }
            validate_flag_value(allowed, value)?;
            index += 1;
        }
    }
    for (required, expected_count) in CONFIDENTIAL_ALLOWED_FLAG_COUNTS {
        let expected = match *required {
            "--disk" => spec.expected_disk_count,
            _ => *expected_count,
        };
        let actual = counts.get(required).copied().unwrap_or_default();
        if actual != expected {
            return Err(CloudHypervisorConfigError::FlagCount {
                flag: required,
                expected,
                actual,
            });
        }
    }
    Ok(())
}

fn validate_flag_value(flag: &'static str, value: &str) -> Result<(), CloudHypervisorConfigError> {
    match flag {
        "--platform" if value != SEV_SNP_PLATFORM_VALUE => {
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag })
        }
        "--fw-cfg-config" if value != SEV_SNP_FW_CFG_VALUE => {
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag })
        }
        "--igvm" if value.starts_with("path=") || !value.starts_with('/') => {
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag })
        }
        "--host-data" if !is_valid_host_data_hex(value) => {
            Err(CloudHypervisorConfigError::InvalidHostData)
        }
        "--memory"
            if !value.contains("shared=off,mergeable=off")
                || value.contains("shared=on")
                || value.contains("hotplug")
                || value.contains("hugepages") =>
        {
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag })
        }
        "--cmdline" => {
            let tokens: Vec<&str> = value.split_whitespace().collect();
            if !tokens.contains(&CONFIDENTIAL_KERNEL_PARAMETER)
                || !tokens.contains(&HOSTED_BROKER_PARAMETER)
                || !tokens.contains(&CONFIDENTIAL_VMGENID_BLACKLIST_PARAMETER)
            {
                return Err(CloudHypervisorConfigError::InvalidFlagValue { flag });
            }
            Ok(())
        }
        "--serial" if value != "tty" => Err(CloudHypervisorConfigError::InvalidFlagValue { flag }),
        "--console" if value != "off" => Err(CloudHypervisorConfigError::InvalidFlagValue { flag }),
        "--rng" if value != "src=/dev/urandom" => {
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag })
        }
        "--seccomp" if value != "true" => Err(CloudHypervisorConfigError::InvalidSeccompValue),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HOST_DATA: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn config() -> ConfidentialSnpVmConfig {
        ConfidentialSnpVmConfig {
            executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
            igvm: PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"),
            kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinuz"),
            initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
            host_data_hex: SAMPLE_HOST_DATA.to_owned(),
            workspace_block_device: PathBuf::from("/dev/codewire-workspace"),
            init_data_disk: PathBuf::from("/codewire/run/init-data.raw"),
            seed_disk: Some(PathBuf::from("/codewire/run/seed.raw")),
            cw_runtime_disk: Some(PathBuf::from("/opt/codewire/runtime/cw-runtime.raw")),
            image_disk: Some(PathBuf::from("/image/image.raw")),
            hosted_workspace_init: Some(HostedWorkspaceInit::Image),
            api_socket: PathBuf::from("/run/codewire/api/api.sock"),
            vsock_socket: PathBuf::from("/run/codewire/vsock/vsock.sock"),
            vsock_cid: 42,
            vcpus: 4,
            memory_mib: 4096,
        }
    }

    fn values<'a>(arguments: &'a [OsString], flag: &str) -> Vec<&'a str> {
        arguments
            .windows(2)
            .filter(|pair| pair[0] == flag)
            .map(|pair| pair[1].to_str().unwrap())
            .collect()
    }

    #[test]
    fn confidential_command_emits_exact_ch_v55_sev_snp_flags() {
        let command = config().command().unwrap();
        let args = command.arguments();
        assert_eq!(values(args, "--platform"), vec!["sev_snp=on"]);
        assert_eq!(
            values(args, "--igvm"),
            vec!["/opt/codewire/runtime/artifacts/stage0.igvm"]
        );
        assert_eq!(
            values(args, "--fw-cfg-config"),
            vec!["e820=on,kernel=on,cmdline=on,initramfs=on,acpi_table=on"]
        );
        assert_eq!(values(args, "--host-data"), vec![SAMPLE_HOST_DATA]);
        assert_eq!(
            values(args, "--memory"),
            vec!["size=4096M,shared=off,mergeable=off"]
        );
        assert_eq!(values(args, "--cpus"), vec!["boot=4,max=4"]);
        assert_eq!(values(args, "--serial"), vec!["tty"]);
        assert_eq!(values(args, "--console"), vec!["off"]);
        let cmdline = values(args, "--cmdline")[0];
        assert!(cmdline.contains("codewire.hosted_broker=1"));
        assert!(cmdline.contains("codewire.confidential=1"));
        assert!(cmdline.contains(CONFIDENTIAL_VMGENID_BLACKLIST_PARAMETER));
        assert!(cmdline.contains("codewire.workspace_init=image"));

        let disks = values(args, "--disk");
        assert_eq!(disks.len(), 5);
        assert!(disks[0].contains("path=/dev/codewire-workspace"));
        assert!(disks[0].contains("readonly=off,direct=on"));
        assert!(disks[0].contains("serial=CWCONFWS"));
        assert!(disks[1].contains("readonly=on,direct=off"));
        assert!(disks[1].contains("serial=CWINITDT"));
        assert!(
            disks[2].contains(&format!("serial={SEED_DISK_SERIAL}"))
                && disks[2].contains("readonly=on")
        );
        assert!(
            disks[3].contains(&format!("serial={CW_RUNTIME_DISK_SERIAL}"))
                && disks[3].contains("readonly=on")
        );
        assert!(
            disks[4].contains(&format!("serial={IMAGE_DISK_SERIAL}"))
                && disks[4].contains("readonly=on")
        );

        assert!(args.iter().any(|arg| arg == "--landlock"));
        for forbidden in [
            "--net",
            "--fs",
            "--restore",
            "--firmware",
            "--landlock-rules",
            "--pmem",
            "--device",
        ] {
            assert!(values(args, forbidden).is_empty(), "{forbidden}");
        }
    }

    #[test]
    fn minimal_two_disk_boot_without_optional_disks_is_accepted() {
        let mut minimal = config();
        minimal.seed_disk = None;
        minimal.cw_runtime_disk = None;
        minimal.image_disk = None;
        minimal.hosted_workspace_init = None;
        let command = minimal.command().unwrap();
        assert_eq!(values(command.arguments(), "--disk").len(), 2);
    }

    #[test]
    fn invalid_host_data_is_refused() {
        for bad in [
            "",
            "0123",
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
        ] {
            let mut cfg = config();
            cfg.host_data_hex = bad.to_owned();
            assert!(
                matches!(
                    cfg.command(),
                    Err(CloudHypervisorConfigError::InvalidHostData)
                ),
                "expected InvalidHostData for {bad:?}"
            );
        }
    }

    #[test]
    fn allowlist_refuses_forbidden_flags_and_tampered_values() {
        let valid = config().command().unwrap();

        for forbidden in [
            "--balloon",
            "--net",
            "--fs",
            "--restore",
            "--firmware",
            "--landlock-rules",
        ] {
            let mut tampered = valid.clone();
            tampered.arguments.push(OsString::from(forbidden));
            tampered.arguments.push(OsString::from("bad"));
            assert!(
                matches!(
                    tampered.validate_allowlist(),
                    Err(CloudHypervisorConfigError::ForbiddenDevice(ref flag)) if flag == forbidden
                ),
                "expected ForbiddenDevice for {forbidden}"
            );
        }

        // Tampering `--memory` to `shared=on` must fail allowlist validation.
        let mut shared_mem = valid.clone();
        let mem_idx = shared_mem
            .arguments
            .iter()
            .position(|arg| arg == "--memory")
            .unwrap()
            + 1;
        shared_mem.arguments[mem_idx] = OsString::from("size=4096M,shared=on,mergeable=off");
        assert!(matches!(
            shared_mem.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--memory" })
        ));

        // Tampering `--serial` to a host file sink must fail allowlist validation.
        let mut serial_file = valid.clone();
        let serial_idx = serial_file
            .arguments
            .iter()
            .position(|arg| arg == "--serial")
            .unwrap()
            + 1;
        serial_file.arguments[serial_idx] = OsString::from("file=/tmp/serial.log");
        assert!(matches!(
            serial_file.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--serial" })
        ));

        // Tampering `--igvm` to `path=...` must fail allowlist validation.
        let mut prefixed_igvm = valid;
        let igvm_idx = prefixed_igvm
            .arguments
            .iter()
            .position(|arg| arg == "--igvm")
            .unwrap()
            + 1;
        prefixed_igvm.arguments[igvm_idx] =
            OsString::from("path=/opt/codewire/runtime/artifacts/stage0.igvm");
        assert!(matches!(
            prefixed_igvm.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--igvm" })
        ));
    }

    #[test]
    fn sev_snp_cmdline_remains_isolated_from_standard_psi_change() {
        assert_eq!(
            SEV_SNP_GUEST_KERNEL_CMDLINE,
            "console=ttyS0 rdinit=/init panic=-1"
        );

        let command = config().command().unwrap();
        let cmdline = values(command.arguments(), "--cmdline")[0];
        assert_eq!(
            cmdline,
            format!(
                "{SEV_SNP_GUEST_KERNEL_CMDLINE} {HOSTED_BROKER_PARAMETER} {CONFIDENTIAL_KERNEL_PARAMETER} {CONFIDENTIAL_VMGENID_BLACKLIST_PARAMETER} codewire.workspace_init=image"
            )
        );
        assert!(
            !cmdline
                .split_whitespace()
                .any(|token| matches!(token, "psi=1" | "quiet"))
        );

        let mut without_init = config();
        without_init.hosted_workspace_init = None;
        let without_init_cmd = without_init.command().unwrap();
        assert_eq!(
            values(without_init_cmd.arguments(), "--cmdline")[0],
            format!(
                "{SEV_SNP_GUEST_KERNEL_CMDLINE} {HOSTED_BROKER_PARAMETER} {CONFIDENTIAL_KERNEL_PARAMETER} {CONFIDENTIAL_VMGENID_BLACKLIST_PARAMETER}"
            )
        );
    }

    #[test]
    fn auto_workspace_init_and_aliased_disks_are_refused() {
        let mut auto_init = config();
        auto_init.hosted_workspace_init = Some(HostedWorkspaceInit::Auto);
        assert!(matches!(
            auto_init.command(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--cmdline" })
        ));

        let mut aliased = config();
        aliased.init_data_disk = aliased.workspace_block_device.clone();
        assert!(matches!(
            aliased.command(),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));
    }
}
