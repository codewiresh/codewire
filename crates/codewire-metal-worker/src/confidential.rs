//! Confidential AMD SEV-SNP primitives, `CWINITD1` `init_data` disk staging,
//! and host hardware capability probing for `cw-metal-worker` (#8399).
//!
//! Security invariants:
//! - Raw `init_data` TOML bytes are never mutated; `SHA-256(init_data_toml)`
//!   must match `host_data_hex` (64 lowercase ASCII hex chars) before staging.
//! - The staged `CWINITD1` disk image is written atomically with mode `0400`,
//!   sector-aligned to 512 bytes, and owned by the VM's dedicated unprivileged
//!   `uid_slot`.
//! - Host SEV-SNP capability fails closed (`false`) unless both `/dev/kvm` and
//!   `/dev/sev` are present character devices accessible for read/write.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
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

use crate::credentials::chown_if_root;
use crate::error::WorkerError;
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

/// Staged, node-local confidential SEV-SNP parameters passed to [`crate::vmm::VmmLaunchSpec`].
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

/// Encode unmodified `init_data` bytes into a sector-aligned `CWINITD1` disk
/// image and return `(disk_bytes, host_data_hex)`.
pub fn encode_init_data_disk(raw_bytes: &[u8]) -> Result<(Vec<u8>, String), WorkerError> {
    if raw_bytes.is_empty() {
        return Err(WorkerError::InvalidRequest(
            "confidential init_data payload is empty".into(),
        ));
    }
    if raw_bytes.len() > MAX_INIT_DATA_BYTES {
        return Err(WorkerError::InvalidRequest(format!(
            "confidential init_data payload ({} bytes) exceeds maximum {MAX_INIT_DATA_BYTES} bytes",
            raw_bytes.len()
        )));
    }
    let host_data_hex = sha256_hex_lower(raw_bytes);
    let payload_len = u32::try_from(raw_bytes.len()).map_err(|_| {
        WorkerError::InvalidRequest(format!(
            "confidential init_data payload ({} bytes) exceeds u32 length",
            raw_bytes.len()
        ))
    })?;
    let unpadded = INIT_DATA_DISK_HEADER_LEN + raw_bytes.len();
    let disk_len = unpadded.div_ceil(INIT_DATA_DISK_SECTOR_BYTES) * INIT_DATA_DISK_SECTOR_BYTES;
    let mut disk = vec![0u8; disk_len];
    disk[..8].copy_from_slice(&INIT_DATA_DISK_MAGIC);
    disk[8..12].copy_from_slice(&payload_len.to_le_bytes());
    disk[INIT_DATA_DISK_HEADER_LEN..unpadded].copy_from_slice(raw_bytes);
    Ok((disk, host_data_hex))
}

/// Validate `spec` and atomically stage the read-only (`0400`) `CWINITD1`
/// disk image at `<vm_state_dir>/init_data.raw`, owned by `(uid, gid)`.
pub fn stage_init_data_disk(
    vm_state_dir: &Path,
    spec: &ConfidentialLaunchSpec,
    uid: u32,
    gid: u32,
) -> Result<PathBuf, WorkerError> {
    spec.validate().map_err(WorkerError::InvalidRequest)?;
    let (disk_bytes, computed_hex) = encode_init_data_disk(spec.init_data_toml.as_bytes())?;
    if !bool::from(computed_hex.as_bytes().ct_eq(spec.host_data_hex.as_bytes())) {
        return Err(WorkerError::InvalidRequest(
            "confidential host_data_hex does not match staged init_data digest".into(),
        ));
    }

    let final_path = vm_state_dir.join(INIT_DATA_DISK_FILENAME);
    let tmp_path = vm_state_dir.join(format!(".{INIT_DATA_DISK_FILENAME}.tmp"));
    let _ = fs::remove_file(&tmp_path);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = opts.open(&tmp_path).map_err(WorkerError::Io)?;
    if let Err(err) = file.write_all(&disk_bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WorkerError::Io(err));
    }
    drop(file);

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o400)).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        WorkerError::Io(err)
    })?;
    chown_if_root(&tmp_path, uid, gid)?;
    fs::rename(&tmp_path, &final_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        WorkerError::Io(err)
    })?;
    Ok(final_path)
}

/// Enforce fail-closed confidential launch contract on `start_vm`:
/// - non-confidential VMs must not receive a [`ConfidentialLaunchSpec`];
/// - confidential SEV-SNP VMs must receive a fresh RVPS-authorized
///   [`ConfidentialLaunchSpec`] rather than reusing a prior boot's revoked
///   `init_data.raw` / `host_data_hex`.
pub(crate) fn resolve_confidential_start_spec(
    is_confidential: bool,
    confidential_override: Option<ConfidentialLaunchSpec>,
    vm_state_dir: &Path,
    uid: u32,
    gid: u32,
    default_igvm_path: Option<&Path>,
    previous_igvm_path: Option<&Path>,
) -> Result<Option<ConfidentialVmmSpec>, WorkerError> {
    match (is_confidential, confidential_override) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(WorkerError::InvalidRequest(
            "cannot supply confidential launch spec when starting a non-confidential VM".into(),
        )),
        (true, None) => Err(WorkerError::InvalidRequest(
            "confidential SEV-SNP start requires a freshly authorized confidential launch spec"
                .into(),
        )),
        (true, Some(conf)) => {
            let igvm_path = conf
                .igvm_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| default_igvm_path.map(Path::to_path_buf))
                .or_else(|| previous_igvm_path.map(Path::to_path_buf))
                .ok_or_else(|| {
                    WorkerError::InvalidRequest(
                        "confidential SEV-SNP start requires an admitted IGVM firmware path".into(),
                    )
                })?;
            let init_data_disk_path = stage_init_data_disk(vm_state_dir, &conf, uid, gid)?;
            Ok(Some(ConfidentialVmmSpec {
                igvm_path,
                host_data_hex: conf.host_data_hex,
                init_data_disk_path,
            }))
        }
    }
}

/// Read and verify a staged `CWINITD1` disk image, returning the exact
/// unmodified raw `init_data.toml` bytes after proving `SHA-256(raw) ==
/// expected_host_data_hex` in constant time.
pub fn decode_init_data_disk(
    disk_path: &Path,
    expected_host_data_hex: &str,
) -> Result<Vec<u8>, WorkerError> {
    if !is_valid_host_data_hex(expected_host_data_hex) {
        return Err(WorkerError::InvalidRequest(
            "confidential host_data_hex must be 64 lowercase hexadecimal characters".into(),
        ));
    }
    let meta = fs::symlink_metadata(disk_path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(WorkerError::InvalidRequest(
            "staged init_data disk must be a regular file".into(),
        ));
    }
    let max_disk_bytes = (INIT_DATA_DISK_HEADER_LEN + MAX_INIT_DATA_BYTES)
        .div_ceil(INIT_DATA_DISK_SECTOR_BYTES)
        * INIT_DATA_DISK_SECTOR_BYTES;
    if usize::try_from(meta.len()).is_err_and(|_| true)
        || meta.len() < INIT_DATA_DISK_HEADER_LEN as u64
        || meta.len() > max_disk_bytes as u64
    {
        return Err(WorkerError::InvalidRequest(
            "staged init_data disk size is out of bounds".into(),
        ));
    }
    let bytes = fs::read(disk_path)?;
    if bytes.len() < INIT_DATA_DISK_HEADER_LEN || bytes[..8] != INIT_DATA_DISK_MAGIC {
        return Err(WorkerError::InvalidRequest(
            "staged init_data disk has invalid CWINITD1 header".into(),
        ));
    }
    let payload_len = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| WorkerError::InvalidRequest("invalid init_data length".into()))?,
    ) as usize;
    if payload_len == 0
        || payload_len > MAX_INIT_DATA_BYTES
        || INIT_DATA_DISK_HEADER_LEN + payload_len > bytes.len()
    {
        return Err(WorkerError::InvalidRequest(
            "staged init_data payload length is out of bounds".into(),
        ));
    }
    let raw = &bytes[INIT_DATA_DISK_HEADER_LEN..INIT_DATA_DISK_HEADER_LEN + payload_len];
    let actual_hex = sha256_hex_lower(raw);
    if !bool::from(
        actual_hex
            .as_bytes()
            .ct_eq(expected_host_data_hex.as_bytes()),
    ) {
        return Err(WorkerError::InvalidRequest(
            "staged init_data digest does not match host_data_hex".into(),
        ));
    }
    Ok(raw.to_vec())
}

/// Atomically stage unmodified `init_data.toml` bytes at
/// `<dir>/init_data.toml` with mode `0400`, owned by `(uid, gid)`, after
/// verifying `SHA-256(raw_bytes) == expected_host_data_hex`.
pub fn stage_raw_init_data_toml(
    dir: &Path,
    raw_bytes: &[u8],
    expected_host_data_hex: &str,
    uid: u32,
    gid: u32,
) -> Result<PathBuf, WorkerError> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_INIT_DATA_BYTES {
        return Err(WorkerError::InvalidRequest(
            "confidential init_data payload size is out of bounds".into(),
        ));
    }
    let actual_hex = sha256_hex_lower(raw_bytes);
    if !bool::from(
        actual_hex
            .as_bytes()
            .ct_eq(expected_host_data_hex.as_bytes()),
    ) {
        return Err(WorkerError::InvalidRequest(
            "confidential init_data digest does not match host_data_hex".into(),
        ));
    }
    let raw_str = std::str::from_utf8(raw_bytes).map_err(|_| {
        WorkerError::InvalidRequest("confidential init_data payload must be valid UTF-8".into())
    })?;
    assert_init_data_contains_no_host_secrets(raw_str).map_err(WorkerError::InvalidRequest)?;
    let final_path = dir.join(INIT_DATA_TOML_FILENAME);
    let tmp_path = dir.join(format!(
        ".{INIT_DATA_TOML_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)?;
    if let Err(err) = file.write_all(raw_bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WorkerError::Io(err));
    }
    drop(file);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o400)).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        WorkerError::Io(err)
    })?;
    chown_if_root(&tmp_path, uid, gid)?;
    fs::rename(&tmp_path, &final_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        WorkerError::Io(err)
    })?;
    Ok(final_path)
}

/// Probe whether `/dev/kvm` and `/dev/sev` exist as accessible character
/// devices on this host and, when `/sys/module/kvm_amd/parameters/sev_snp` is
/// readable, require `Y`/`1`. Fails closed to `false` on any missing device,
/// non-character file, permission error, or disabled KVM SNP parameter.
pub fn probe_host_sev_snp() -> bool {
    probe_sev_snp_devices_with_param(
        Path::new("/dev/kvm"),
        Path::new("/dev/sev"),
        Path::new(KVM_AMD_SEV_SNP_PARAM_PATH),
    )
}

/// Probe custom device paths for KVM + AMD SEV-SNP availability.
pub fn probe_sev_snp_devices(kvm_path: &Path, sev_path: &Path) -> bool {
    is_rw_char_device(kvm_path) && is_rw_char_device(sev_path)
}

/// Probe custom device paths plus an optional `kvm_amd` `sev_snp` sysfs
/// parameter file for KVM + AMD SEV-SNP availability.
pub fn probe_sev_snp_devices_with_param(
    kvm_path: &Path,
    sev_path: &Path,
    kvm_amd_sev_snp_param_path: &Path,
) -> bool {
    probe_sev_snp_devices(kvm_path, sev_path)
        && is_kvm_amd_sev_snp_param_enabled(kvm_amd_sev_snp_param_path)
}

/// Check `/sys/module/kvm_amd/parameters/sev_snp` (or a custom test path).
///
/// Where readable, requires `Y`/`y`/`1`; any other value (`N`, `0`, empty)
/// fails closed to `false`. When the sysfs parameter file is absent or
/// unreadable in a confined container that mounts only `/dev/kvm` + `/dev/sev`,
/// returns `true` so device-gated hosts remain functional.
pub fn is_kvm_amd_sev_snp_param_enabled(param_path: &Path) -> bool {
    match fs::read_to_string(param_path) {
        Ok(raw) => matches!(raw.trim(), "Y" | "y" | "1"),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            true
        }
        Err(_) => false,
    }
}

fn is_rw_char_device(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.file_type().is_char_device() {
            return false;
        }
        OpenOptions::new().read(true).write(true).open(path).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

pub(crate) fn validate_normal_absolute_path_str(raw: &str, label: &str) -> Result<(), String> {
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

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(HOST_DATA_HEX_LEN);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidential_spec_validates_digest_and_redacts_debug() {
        let toml = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\nsecret = \"top-secret\"\n";
        let spec = ConfidentialLaunchSpec::from_init_data(toml.into(), None).unwrap();
        assert_eq!(spec.host_data_hex.len(), HOST_DATA_HEX_LEN);
        assert!(spec.validate().is_ok());

        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("top-secret"));
        assert!(!dbg.contains(&spec.host_data_hex));
        assert!(dbg.contains("[REDACTED"));

        let mut tampered = spec.clone();
        tampered.init_data_toml.push(' ');
        assert!(tampered.validate().is_err());

        let mut bad_hex = spec;
        bad_hex.host_data_hex = bad_hex.host_data_hex.to_uppercase();
        assert!(bad_hex.validate().is_err());
    }

    #[test]
    fn stage_init_data_disk_writes_sector_aligned_readonly_image() {
        let dir = tempfile::tempdir().unwrap();
        let toml = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n";
        let spec = ConfidentialLaunchSpec::from_init_data(toml.into(), None).unwrap();
        let disk_path = stage_init_data_disk(dir.path(), &spec, 200_000, 200_000).unwrap();

        let bytes = fs::read(&disk_path).unwrap();
        assert_eq!(bytes.len() % INIT_DATA_DISK_SECTOR_BYTES, 0);
        assert_eq!(&bytes[..8], &INIT_DATA_DISK_MAGIC);
        let len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        assert_eq!(len, toml.len());
        assert_eq!(
            &bytes[INIT_DATA_DISK_HEADER_LEN..INIT_DATA_DISK_HEADER_LEN + len],
            toml.as_bytes()
        );
        let mode = fs::metadata(&disk_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
    }

    #[test]
    fn probe_sev_snp_devices_fails_closed_on_missing_or_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let fake_kvm = dir.path().join("kvm");
        let fake_sev = dir.path().join("sev");
        assert!(!probe_sev_snp_devices(&fake_kvm, &fake_sev));

        fs::write(&fake_kvm, b"").unwrap();
        fs::write(&fake_sev, b"").unwrap();
        // Regular files are not character devices, so probe must fail closed.
        assert!(!probe_sev_snp_devices(&fake_kvm, &fake_sev));
    }

    #[test]
    fn kvm_amd_sev_snp_param_requires_y_or_1_when_readable() {
        let dir = tempfile::tempdir().unwrap();
        let param = dir.path().join("sev_snp");

        // Missing sysfs file (e.g., confined container without /sys/module)
        // does not falsely block char-device-verified nodes.
        assert!(is_kvm_amd_sev_snp_param_enabled(&param));

        for enabled in ["Y\n", "y", "1\n", " 1 "] {
            fs::write(&param, enabled).unwrap();
            assert!(
                is_kvm_amd_sev_snp_param_enabled(&param),
                "expected {enabled:?} to be treated as enabled"
            );
        }

        for disabled in ["N\n", "n", "0\n", "", "yes"] {
            fs::write(&param, disabled).unwrap();
            assert!(
                !is_kvm_amd_sev_snp_param_enabled(&param),
                "expected {disabled:?} to fail closed"
            );
        }
    }

    #[test]
    fn init_data_rejects_host_secret_markers_and_allows_public_certs() {
        let valid_toml = "\
version = \"0.1.0\"
algorithm = \"sha256\"
[data]
codewire_kbs_url = \"https://10.44.0.45:8080\"
codewire_kbs_ca_pem = \"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\"
codewire_workspace_storage_key_id = \"3d6bb495-efac-419f-bf3a-91696e7c7ca4\"
";
        assert!(ConfidentialLaunchSpec::from_init_data(valid_toml.into(), None).is_ok());

        let bad_pem = format!(
            "version = \"0.1.0\"\n[data]\nkey = \"{}PRIVATE KEY-----\\nABC\"\n",
            "-----BEGIN "
        );
        for bad in [
            "version = \"0.1.0\"\n[data]\ntoken = \"cwp1_secret_placeholder\"\n",
            bad_pem.as_str(),
            "version = \"0.1.0\"\n[data]\ninline_binding = \"forbidden\"\n",
            "version = \"0.1.0\"\n[data]\nworkspace_luks_dek = \"deadbeef\"\n",
        ] {
            let err = ConfidentialLaunchSpec::from_init_data(bad.into(), None)
                .expect_err("forbidden secret marker in init_data must fail closed");
            assert!(
                err.contains("forbidden secret material"),
                "unexpected error: {err}"
            );
        }
    }
}
