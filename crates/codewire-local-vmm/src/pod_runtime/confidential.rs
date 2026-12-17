//! Host-side untrusted-host policy and `init_data` disk staging for
//! confidential AMD SEV-SNP sandboxes running inside `pod-runtime` (`For #76`).
//!
//! Under confidential mode (`CODEWIRE_VM_CONFIDENTIAL=sev-snp`), the host Pod
//! process is outside the AMD SEV-SNP trust boundary:
//! - Host-terminated tailnet, host API proxy, VM snapshot/hibernate/suspend,
//!   and host-side OCI image pulls are unconditionally refused.
//! - The host reads the raw `init_data` TOML bytes mounted into the Pod without
//!   mutating them, computes `SHA-256(raw_bytes)` for `--host-data`, and writes
//!   a read-only `0400` sector-aligned `CWINITD1` disk image for the guest.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest as _, Sha256};

pub use codewire_vmm_guest_probe::confidential::init_data::{
    INIT_DATA_DISK_HEADER_LEN, INIT_DATA_DISK_MAGIC, INIT_DATA_DISK_SECTOR_BYTES,
    MAX_INIT_DATA_BYTES,
};

use super::settings::{EgressMode, PodImageSource};
use crate::artifact::AdmittedArtifacts;
use crate::cloud_hypervisor::{CloudHypervisorConfigError, ConfidentialSnpVmConfig};

/// Environment variable selecting confidential VM mode (`"sev-snp"`).
pub const CODEWIRE_VM_CONFIDENTIAL_ENV: &str = "CODEWIRE_VM_CONFIDENTIAL";

/// Environment variable pointing to the mounted raw `init_data` TOML file.
pub const CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV: &str = "CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH";

/// Environment variable pointing to the raw Block PVC device node
/// (`linstor-confidential`, e.g. `/dev/codewire-workspace`).
pub const CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV: &str =
    "CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE";

#[derive(Debug, thiserror::Error)]
pub enum ConfidentialRuntimeError {
    #[error("invalid or missing confidential Pod setting {0}")]
    InvalidSetting(&'static str),
    #[error("confidential Pod path {0} must be a normal absolute path: {1}")]
    NonAbsolutePath(&'static str, PathBuf),
    #[error("confidential untrusted-host policy violation: {0}")]
    PolicyViolation(&'static str),
    #[error("confidential SEV-SNP boot requires an admitted IGVM firmware artifact")]
    MissingIgvmArtifact,
    #[error("init_data payload is empty")]
    InitDataEmpty,
    #[error("init_data payload ({bytes} bytes) exceeds maximum {max} bytes")]
    InitDataTooLarge { bytes: usize, max: usize },
    #[error("invalid Cloud Hypervisor SEV-SNP configuration: {0}")]
    VmConfig(#[from] CloudHypervisorConfigError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Hardware confidential computing mode for a `pod-runtime` sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfidentialMode {
    /// AMD SEV-SNP via Cloud Hypervisor `v55.0` KVM + measured IGVM firmware.
    SevSnp,
}

/// Environment-derived confidential Pod settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodConfidentialSettings {
    pub mode: ConfidentialMode,
    pub init_data_path: PathBuf,
    pub workspace_block_device: PathBuf,
}

/// Host capabilities inspected before booting a confidential SEV-SNP VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedHostCapabilities {
    pub egress_mode: EgressMode,
    pub host_tailnet_enabled: bool,
    pub host_api_proxy_enabled: bool,
    pub restore_generation: Option<u64>,
    pub hibernate_or_suspend_enabled: bool,
    pub live_migration_enabled: bool,
    pub image_source: PodImageSource,
}

/// Result of framing raw `init_data` TOML bytes into a read-only `CWINITDT`
/// disk image on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedInitDataDisk {
    pub disk_path: PathBuf,
    /// Lowercase 64-hex `SHA-256` of the exact unmodified `init_data` bytes,
    /// passed directly to Cloud Hypervisor `--host-data`.
    pub host_data_hex: String,
    pub raw_len: usize,
    pub disk_len: usize,
}

impl PodConfidentialSettings {
    /// Parses confidential Pod settings from the environment.
    ///
    /// Returns `Ok(None)` when `CODEWIRE_VM_CONFIDENTIAL` is unset or empty,
    /// failing closed if either auxiliary confidential variable is set without
    /// enabling confidential mode.
    pub fn from_environment(
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ConfidentialRuntimeError> {
        let mode_raw = variable(CODEWIRE_VM_CONFIDENTIAL_ENV);
        let init_data_raw = variable(CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV);
        let block_device_raw = variable(CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV);

        let mode = match mode_raw.as_deref() {
            None | Some("") => {
                if init_data_raw.as_deref().is_some_and(|v| !v.is_empty()) {
                    return Err(ConfidentialRuntimeError::InvalidSetting(
                        CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
                    ));
                }
                if block_device_raw.as_deref().is_some_and(|v| !v.is_empty()) {
                    return Err(ConfidentialRuntimeError::InvalidSetting(
                        CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV,
                    ));
                }
                return Ok(None);
            }
            Some("sev-snp") => ConfidentialMode::SevSnp,
            Some(_) => {
                return Err(ConfidentialRuntimeError::InvalidSetting(
                    CODEWIRE_VM_CONFIDENTIAL_ENV,
                ));
            }
        };

        let init_data_path = parse_normal_absolute_path(
            CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
            init_data_raw.as_deref(),
        )?;
        let workspace_block_device = parse_normal_absolute_path(
            CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV,
            block_device_raw.as_deref(),
        )?;
        if init_data_path == workspace_block_device {
            return Err(ConfidentialRuntimeError::InvalidSetting(
                CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV,
            ));
        }

        Ok(Some(Self {
            mode,
            init_data_path,
            workspace_block_device,
        }))
    }

    /// Enforces the untrusted-host boundary for confidential SEV-SNP sandboxes.
    ///
    /// Every check here must hold before launching Cloud Hypervisor:
    /// - Egress must be [`EgressMode::Broker`] (L4 raw TCP passthrough over
    ///   vsock so the guest can dial Trustee KBS and `cw-egress` without
    ///   exposing plaintext to the host).
    /// - Host-terminated tailnet must be disabled (WireGuard terminates inside
    ///   the SEV-SNP guest).
    /// - Host-side sandbox API proxy must be disabled.
    /// - VM snapshot restore, hibernate, and suspend must be disabled (hardware
    ///   SEV-SNP forbids VM memory snapshot/restore).
    /// - Image source must be a published measured disk, never host-side
    ///   `OciPull`.
    pub fn validate_untrusted_host_policy(
        &self,
        capabilities: &UntrustedHostCapabilities,
    ) -> Result<(), ConfidentialRuntimeError> {
        match self.mode {
            ConfidentialMode::SevSnp => {}
        }
        if capabilities.egress_mode != EgressMode::Broker {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "confidential sandboxes require broker egress mode",
            ));
        }
        if capabilities.host_tailnet_enabled {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "host-terminated tailnet is forbidden in confidential mode",
            ));
        }
        if capabilities.host_api_proxy_enabled {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "host sandbox API proxy is forbidden in confidential mode",
            ));
        }
        if capabilities.restore_generation.is_some() {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "VM checkpoint restore is forbidden in confidential SEV-SNP mode",
            ));
        }
        if capabilities.hibernate_or_suspend_enabled {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "VM hibernate and suspend are forbidden in confidential SEV-SNP mode",
            ));
        }
        if capabilities.live_migration_enabled {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "VM live migration is forbidden in confidential SEV-SNP mode",
            ));
        }
        if matches!(capabilities.image_source, PodImageSource::OciPull) {
            return Err(ConfidentialRuntimeError::PolicyViolation(
                "host-side OCI pull is forbidden in confidential mode",
            ));
        }
        Ok(())
    }
}

/// Encodes raw `init_data` bytes into the `CWINITD1` sector-aligned disk image
/// and returns `(disk_bytes, host_data_hex)`.
///
/// The raw bytes are hashed and framed verbatim without whitespace or newline
/// normalization so `SHA-256(guest_read_bytes) == HOST_DATA`.
pub fn encode_init_data_disk(
    raw_bytes: &[u8],
) -> Result<(Vec<u8>, String), ConfidentialRuntimeError> {
    if raw_bytes.is_empty() {
        return Err(ConfidentialRuntimeError::InitDataEmpty);
    }
    if raw_bytes.len() > MAX_INIT_DATA_BYTES {
        return Err(ConfidentialRuntimeError::InitDataTooLarge {
            bytes: raw_bytes.len(),
            max: MAX_INIT_DATA_BYTES,
        });
    }
    let digest = Sha256::digest(raw_bytes);
    let host_data_hex = hex_encode_lower(&digest);

    let payload_len =
        u32::try_from(raw_bytes.len()).map_err(|_| ConfidentialRuntimeError::InitDataTooLarge {
            bytes: raw_bytes.len(),
            max: MAX_INIT_DATA_BYTES,
        })?;
    let unpadded = INIT_DATA_DISK_HEADER_LEN + raw_bytes.len();
    let disk_len = unpadded.div_ceil(INIT_DATA_DISK_SECTOR_BYTES) * INIT_DATA_DISK_SECTOR_BYTES;
    let mut disk = vec![0u8; disk_len];
    disk[..8].copy_from_slice(&INIT_DATA_DISK_MAGIC);
    disk[8..12].copy_from_slice(&payload_len.to_le_bytes());
    disk[INIT_DATA_DISK_HEADER_LEN..unpadded].copy_from_slice(raw_bytes);
    Ok((disk, host_data_hex))
}

/// Reads the raw `init_data` TOML from `source_toml_path` (bounded to
/// [`MAX_INIT_DATA_BYTES`]), computes `HOST_DATA`, and atomically writes the
/// read-only (`0400`) `CWINITD1` disk image to `destination_disk_path`.
pub fn prepare_init_data_disk(
    source_toml_path: &Path,
    destination_disk_path: &Path,
) -> Result<PreparedInitDataDisk, ConfidentialRuntimeError> {
    let file = File::open(source_toml_path)?;
    let mut raw_bytes = Vec::new();
    let max_plus_one = (MAX_INIT_DATA_BYTES as u64) + 1;
    file.take(max_plus_one).read_to_end(&mut raw_bytes)?;
    let (disk_bytes, host_data_hex) = encode_init_data_disk(&raw_bytes)?;

    let parent = destination_disk_path.parent().ok_or_else(|| {
        ConfidentialRuntimeError::NonAbsolutePath(
            "init_data destination",
            destination_disk_path.to_owned(),
        )
    })?;
    let file_name = destination_disk_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ConfidentialRuntimeError::NonAbsolutePath(
                "init_data destination",
                destination_disk_path.to_owned(),
            )
        })?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let write_result = (|| -> io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        tmp_file.write_all(&disk_bytes)?;
        tmp_file.sync_all()?;
        tmp_file.set_permissions(fs::Permissions::from_mode(0o400))?;
        drop(tmp_file);
        fs::rename(&tmp_path, destination_disk_path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        // Best-effort cleanup of temp file if staging failed before rename.
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfidentialRuntimeError::Io(err));
    }

    Ok(PreparedInitDataDisk {
        disk_path: destination_disk_path.to_owned(),
        host_data_hex,
        raw_len: raw_bytes.len(),
        disk_len: disk_bytes.len(),
    })
}

/// Parameters for building a validated confidential SEV-SNP VM configuration
/// inside `pod-runtime`.
#[derive(Clone, Debug)]
pub struct ConfidentialVmLaunchInputs {
    pub init_data_disk_destination: PathBuf,
    pub seed_disk: Option<PathBuf>,
    pub cw_runtime_disk: Option<PathBuf>,
    pub image_disk: Option<PathBuf>,
    pub hosted_workspace_init:
        Option<codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit>,
    pub api_socket: PathBuf,
    pub vsock_socket: PathBuf,
    pub vsock_cid: u32,
    pub vcpus: u8,
    pub memory_mib: u32,
}

impl PodConfidentialSettings {
    /// Validates the untrusted-host policy, verifies an admitted IGVM firmware
    /// artifact is present, stages the `0400` `CWINITD1` disk image, and
    /// returns the allowlist-checked [`ConfidentialSnpVmConfig`] + staged
    /// [`PreparedInitDataDisk`].
    pub fn build_vm_config(
        &self,
        artifacts: &AdmittedArtifacts,
        capabilities: &UntrustedHostCapabilities,
        inputs: ConfidentialVmLaunchInputs,
    ) -> Result<(ConfidentialSnpVmConfig, PreparedInitDataDisk), ConfidentialRuntimeError> {
        self.validate_untrusted_host_policy(capabilities)?;
        let igvm = artifacts
            .igvm
            .as_ref()
            .ok_or(ConfidentialRuntimeError::MissingIgvmArtifact)?;
        let staged =
            prepare_init_data_disk(&self.init_data_path, &inputs.init_data_disk_destination)?;
        let config = ConfidentialSnpVmConfig {
            executable: artifacts.cloud_hypervisor.path().to_owned(),
            igvm: igvm.path().to_owned(),
            kernel: artifacts.kernel.path().to_owned(),
            initramfs: artifacts.initramfs.path().to_owned(),
            host_data_hex: staged.host_data_hex.clone(),
            workspace_block_device: self.workspace_block_device.clone(),
            init_data_disk: staged.disk_path.clone(),
            seed_disk: inputs.seed_disk,
            cw_runtime_disk: inputs.cw_runtime_disk,
            image_disk: inputs.image_disk,
            hosted_workspace_init: inputs.hosted_workspace_init,
            api_socket: inputs.api_socket,
            vsock_socket: inputs.vsock_socket,
            vsock_cid: inputs.vsock_cid,
            vcpus: inputs.vcpus,
            memory_mib: inputs.memory_mib,
        };
        config.validate()?;
        Ok((config, staged))
    }
}

fn parse_normal_absolute_path(
    name: &'static str,
    raw: Option<&str>,
) -> Result<PathBuf, ConfidentialRuntimeError> {
    let raw = raw
        .filter(|value| !value.is_empty())
        .ok_or(ConfidentialRuntimeError::InvalidSetting(name))?;
    let path = PathBuf::from(raw);
    if !is_normal_absolute_path(&path) {
        return Err(ConfidentialRuntimeError::NonAbsolutePath(name, path));
    }
    Ok(path)
}

fn is_normal_absolute_path(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::RootDir))
        && components.clone().next().is_some()
        && components.all(|component| matches!(component, Component::Normal(_)))
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    fn valid_capabilities() -> UntrustedHostCapabilities {
        UntrustedHostCapabilities {
            egress_mode: EgressMode::Broker,
            host_tailnet_enabled: false,
            host_api_proxy_enabled: false,
            restore_generation: None,
            hibernate_or_suspend_enabled: false,
            live_migration_enabled: false,
            image_source: PodImageSource::ImageDisk {
                image_disk_id: "img-1".to_owned(),
                build_id: "build-1".to_owned(),
            },
        }
    }

    #[test]
    fn unset_confidential_env_returns_none() {
        let parsed = PodConfidentialSettings::from_environment(env_map(&[])).unwrap();
        assert_eq!(parsed, None);
    }

    #[test]
    fn half_configured_confidential_env_fails_closed() {
        let err = PodConfidentialSettings::from_environment(env_map(&[(
            CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
            "/etc/codewire/init-data.toml",
        )]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfidentialRuntimeError::InvalidSetting(CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV)
        ));

        let err = PodConfidentialSettings::from_environment(env_map(&[
            (CODEWIRE_VM_CONFIDENTIAL_ENV, "sev-snp"),
            (
                CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
                "/etc/codewire/init-data.toml",
            ),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfidentialRuntimeError::InvalidSetting(
                CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV
            )
        ));
    }

    #[test]
    fn parses_sev_snp_settings_and_rejects_traversal_paths() {
        let parsed = PodConfidentialSettings::from_environment(env_map(&[
            (CODEWIRE_VM_CONFIDENTIAL_ENV, "sev-snp"),
            (
                CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
                "/etc/codewire/init-data.toml",
            ),
            (
                CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV,
                "/dev/codewire-workspace",
            ),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(parsed.mode, ConfidentialMode::SevSnp);
        assert_eq!(
            parsed.init_data_path,
            PathBuf::from("/etc/codewire/init-data.toml")
        );
        assert_eq!(
            parsed.workspace_block_device,
            PathBuf::from("/dev/codewire-workspace")
        );

        let err = PodConfidentialSettings::from_environment(env_map(&[
            (CODEWIRE_VM_CONFIDENTIAL_ENV, "sev-snp"),
            (
                CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
                "/etc/codewire/../init-data.toml",
            ),
            (
                CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV,
                "/dev/codewire-workspace",
            ),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfidentialRuntimeError::NonAbsolutePath(CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV, _)
        ));
    }

    #[test]
    fn untrusted_host_policy_accepts_locked_config_and_refuses_violations() {
        let settings = PodConfidentialSettings {
            mode: ConfidentialMode::SevSnp,
            init_data_path: PathBuf::from("/etc/codewire/init-data.toml"),
            workspace_block_device: PathBuf::from("/dev/codewire-workspace"),
        };
        settings
            .validate_untrusted_host_policy(&valid_capabilities())
            .unwrap();

        let mut guest_carried = valid_capabilities();
        guest_carried.egress_mode = EgressMode::GuestCarried;
        assert!(matches!(
            settings.validate_untrusted_host_policy(&guest_carried),
            Err(ConfidentialRuntimeError::PolicyViolation(_))
        ));

        let mut host_tailnet = valid_capabilities();
        host_tailnet.host_tailnet_enabled = true;
        assert!(matches!(
            settings.validate_untrusted_host_policy(&host_tailnet),
            Err(ConfidentialRuntimeError::PolicyViolation(_))
        ));

        let mut host_proxy = valid_capabilities();
        host_proxy.host_api_proxy_enabled = true;
        assert!(matches!(
            settings.validate_untrusted_host_policy(&host_proxy),
            Err(ConfidentialRuntimeError::PolicyViolation(_))
        ));

        let mut restore = valid_capabilities();
        restore.restore_generation = Some(1);
        assert!(matches!(
            settings.validate_untrusted_host_policy(&restore),
            Err(ConfidentialRuntimeError::PolicyViolation(_))
        ));

        let mut hibernate = valid_capabilities();
        hibernate.hibernate_or_suspend_enabled = true;
        assert!(matches!(
            settings.validate_untrusted_host_policy(&hibernate),
            Err(ConfidentialRuntimeError::PolicyViolation(_))
        ));

        let mut oci_pull = valid_capabilities();
        oci_pull.image_source = PodImageSource::OciPull;
        assert!(matches!(
            settings.validate_untrusted_host_policy(&oci_pull),
            Err(ConfidentialRuntimeError::PolicyViolation(_))
        ));
    }

    #[test]
    fn prepare_init_data_disk_writes_sector_aligned_0400_image_and_exact_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("init-data.toml");
        let dst = dir.path().join("init-data.raw");
        let raw = b"version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\nk = \"v\"\n";
        fs::write(&src, raw).unwrap();

        let prepared = prepare_init_data_disk(&src, &dst).unwrap();
        assert_eq!(prepared.raw_len, raw.len());
        assert_eq!(prepared.disk_len, INIT_DATA_DISK_SECTOR_BYTES);
        assert_eq!(prepared.host_data_hex.len(), 64);

        let expected_hash = hex_encode_lower(&Sha256::digest(raw));
        assert_eq!(prepared.host_data_hex, expected_hash);

        let meta = fs::metadata(&dst).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o400);

        let disk = fs::read(&dst).unwrap();
        assert_eq!(disk.len(), INIT_DATA_DISK_SECTOR_BYTES);
        assert_eq!(&disk[..8], &INIT_DATA_DISK_MAGIC);
        let stored_len = u32::from_le_bytes(disk[8..12].try_into().unwrap()) as usize;
        assert_eq!(stored_len, raw.len());
        assert_eq!(&disk[12..12 + stored_len], raw);
        assert!(disk[12 + stored_len..].iter().all(|&b| b == 0));
    }

    #[test]
    fn prepare_init_data_disk_rejects_empty_and_oversized_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.toml");
        let big = dir.path().join("big.toml");
        let dst = dir.path().join("out.raw");
        fs::write(&empty, b"").unwrap();
        fs::write(&big, vec![b'a'; MAX_INIT_DATA_BYTES + 1]).unwrap();

        assert!(matches!(
            prepare_init_data_disk(&empty, &dst),
            Err(ConfidentialRuntimeError::InitDataEmpty)
        ));
        assert!(matches!(
            prepare_init_data_disk(&big, &dst),
            Err(ConfidentialRuntimeError::InitDataTooLarge { .. })
        ));
    }
}
