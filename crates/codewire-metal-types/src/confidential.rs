//! Confidential AMD SEV-SNP wire types and pure validation helpers (#8399).

use std::path::{Component, Path, PathBuf};

pub use codewire_vmm_guest_probe::confidential::init_data::{
    INIT_DATA_DISK_HEADER_LEN, INIT_DATA_DISK_MAGIC, INIT_DATA_DISK_SECTOR_BYTES,
    MAX_INIT_DATA_BYTES,
};
pub use codewire_vmm_guest_probe::confidential::{
    CONFIDENTIAL_WORKSPACE_DISK_SERIAL, INIT_DATA_DISK_SERIAL,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::types::VmResources;

/// Exact Cloud Hypervisor `v55.0` `--platform` value for KVM AMD SEV-SNP.
pub const SEV_SNP_PLATFORM_VALUE: &str = "sev_snp=on";

/// Exact Cloud Hypervisor `v55.0` `--fw-cfg-config` value for IGVM + Linux
/// direct boot.
pub const SEV_SNP_FW_CFG_VALUE: &str = "e820=on,kernel=on,cmdline=on,initramfs=on,acpi_table=on";

/// Maximum vCPU count matching the Trustee RVPS launch-measurement range.
pub const MAX_SEV_SNP_VCPUS: u32 = 128;

/// Minimum guest memory in MiB for an encrypted SEV-SNP sandbox guest.
pub const MIN_SEV_SNP_MEMORY_MIB: u32 = 256;

/// Maximum guest memory in MiB admitted for an SEV-SNP sandbox guest.
pub const MAX_SEV_SNP_MEMORY_MIB: u32 = 65_536;

/// Expected length of `--host-data` (SHA-256 hex digest, lowercase ASCII).
pub const HOST_DATA_HEX_LEN: usize = 64;

/// Filename of the staged read-only `CWINITD1` disk inside a VM's state dir.
pub const INIT_DATA_DISK_FILENAME: &str = "init_data.raw";

/// Filename of the staged read-only raw `init_data.toml` inside a confidential
/// hosted-guest VM's private `engine_root`.
pub const INIT_DATA_TOML_FILENAME: &str = "init_data.toml";

/// Linux sysfs module parameter indicating whether KVM AMD SEV-SNP is enabled
/// by the host kernel and BIOS.
pub const KVM_AMD_SEV_SNP_PARAM_PATH: &str = "/sys/module/kvm_amd/parameters/sev_snp";

/// Secret markers that must never appear in host-staged confidential
/// `init_data.toml` payloads (DEKs, private keys, host-relayed inline bindings,
/// or credential-proxy `cwp1_` placeholders).
const FORBIDDEN_INIT_DATA_SECRET_MARKERS: &[&str] = &[
    "cwp1_",
    "PRIVATE KEY-----",
    "inline_binding",
    "workspace_luks_dek",
    "codewire_luks_key",
];

/// Assert that a confidential `init_data.toml` payload contains zero host-side
/// secret material (DEKs, private keys, inline binding tokens, or `cwp1_`
/// credential-proxy placeholders).
pub fn assert_init_data_contains_no_host_secrets(init_data_toml: &str) -> Result<(), String> {
    for marker in FORBIDDEN_INIT_DATA_SECRET_MARKERS {
        if init_data_toml.contains(marker) {
            return Err(format!(
                "confidential init_data_toml contains forbidden secret material ({marker})"
            ));
        }
    }
    Ok(())
}

/// Confidential AMD SEV-SNP launch parameters carried on `CreateVmRequest`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialLaunchSpec {
    /// Lowercase 64-hex `SHA-256` digest of `init_data_toml`, bound into AMD
    /// Secure Processor `HOST_DATA` via Cloud Hypervisor `--host-data`.
    pub host_data_hex: String,
    /// Unmodified `init_data` TOML payload staged into the read-only `CWINITD1`
    /// disk image so the guest verifies `SHA-256(init_data) == HOST_DATA`.
    pub init_data_toml: String,
    /// Optional node-local IGVM firmware path (`stage0.igvm`). When omitted,
    /// the worker uses its configured admitted IGVM firmware path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igvm_path: Option<String>,
}

impl std::fmt::Debug for ConfidentialLaunchSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfidentialLaunchSpec")
            .field("host_data_hex", &"[REDACTED]")
            .field(
                "init_data_toml",
                &format!("[REDACTED {} bytes]", self.init_data_toml.len()),
            )
            .field("igvm_path", &self.igvm_path)
            .finish()
    }
}

impl ConfidentialLaunchSpec {
    /// Build a validated [`ConfidentialLaunchSpec`] directly from raw
    /// `init_data` TOML bytes, computing `host_data_hex = SHA-256(init_data)`.
    pub fn from_init_data(
        init_data_toml: String,
        igvm_path: Option<String>,
    ) -> Result<Self, String> {
        let host_data_hex = sha256_hex_lower(init_data_toml.as_bytes());
        let spec = Self {
            host_data_hex,
            init_data_toml,
            igvm_path,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validate `init_data_toml` bounds, `host_data_hex` format and cryptographic
    /// match, and optional `igvm_path` safety.
    pub fn validate(&self) -> Result<(), String> {
        let raw = self.init_data_toml.as_bytes();
        if raw.is_empty() {
            return Err("confidential init_data_toml must not be empty".into());
        }
        if raw.len() > MAX_INIT_DATA_BYTES {
            return Err(format!(
                "confidential init_data_toml ({} bytes) exceeds maximum {MAX_INIT_DATA_BYTES} bytes",
                raw.len()
            ));
        }
        if !is_valid_host_data_hex(&self.host_data_hex) {
            return Err(
                "confidential host_data_hex must be 64 lowercase hexadecimal characters".into(),
            );
        }
        let expected = sha256_hex_lower(raw);
        if !bool::from(expected.as_bytes().ct_eq(self.host_data_hex.as_bytes())) {
            return Err("confidential host_data_hex does not match SHA-256(init_data_toml)".into());
        }
        assert_init_data_contains_no_host_secrets(&self.init_data_toml)?;
        if let Some(igvm) = &self.igvm_path {
            validate_normal_absolute_path_str(igvm, "igvm_path")?;
        }
        Ok(())
    }
}

/// Staged, node-local confidential SEV-SNP parameters passed to `VmmLaunchSpec`.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfidentialVmmSpec {
    pub igvm_path: PathBuf,
    pub host_data_hex: String,
    pub init_data_disk_path: PathBuf,
}

impl std::fmt::Debug for ConfidentialVmmSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfidentialVmmSpec")
            .field("igvm_path", &self.igvm_path)
            .field("host_data_hex", &"[REDACTED]")
            .field("init_data_disk_path", &self.init_data_disk_path)
            .finish()
    }
}

/// Return `true` when `value` is exactly 64 lowercase ASCII hex characters.
pub fn is_valid_host_data_hex(value: &str) -> bool {
    value.len() == HOST_DATA_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate resource bounds for an AMD SEV-SNP confidential VM.
pub fn validate_sev_snp_resources(resources: VmResources) -> Result<(), String> {
    resources.validate()?;
    if resources.vcpus == 0 || resources.vcpus > MAX_SEV_SNP_VCPUS {
        return Err(format!(
            "confidential SEV-SNP vcpus {} must be in 1..={MAX_SEV_SNP_VCPUS}",
            resources.vcpus
        ));
    }
    if !(MIN_SEV_SNP_MEMORY_MIB..=MAX_SEV_SNP_MEMORY_MIB).contains(&resources.memory_mib) {
        return Err(format!(
            "confidential SEV-SNP memory_mib {} must be in {MIN_SEV_SNP_MEMORY_MIB}..={MAX_SEV_SNP_MEMORY_MIB}",
            resources.memory_mib
        ));
    }
    Ok(())
}

/// Validate that a path string is absolute, normal, and free of traversal or
/// Cloud Hypervisor CLI delimiters.
pub fn validate_normal_absolute_path_str(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.contains(',')
        || raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
    {
        return Err(format!("{label} contains disallowed characters"));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(format!("{label} must not contain traversal segments"));
        }
    }
    Ok(())
}

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(HOST_DATA_HEX_LEN);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
