//! Measured `init_data` TOML codec and read-only `CWINITDT` disk framing.
//!
//! Under AMD SEV-SNP, the untrusted host passes `SHA-256(raw_toml_bytes)` to
//! Cloud Hypervisor (`--host-data`), which the AMD Secure Processor binds into
//! `HOST_DATA` inside the signed attestation report. The guest reads the exact
//! raw TOML bytes from the read-only `CWINITDT` disk and sends them to Trustee
//! KBS during `/kbs/v0/attest`; Trustee verifies `SHA-256(body) == HOST_DATA`
//! before releasing any secret.

use std::collections::BTreeMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// 8-byte framing magic at offset 0 of the read-only `CWINITDT` disk image.
pub const INIT_DATA_DISK_MAGIC: [u8; 8] = *b"CWINITD1";
/// Framing header size: 8-byte magic + 4-byte little-endian payload length.
pub const INIT_DATA_DISK_HEADER_LEN: usize = 12;
/// Sector alignment for the read-only `CWINITDT` raw disk image.
pub const INIT_DATA_DISK_SECTOR_BYTES: usize = 4096;
/// Upper bound on raw `init_data` TOML size (256 KiB).
pub const MAX_INIT_DATA_BYTES: usize = 256 * 1024;
/// Supported CoCo / Trustee `init_data` schema version.
pub const INIT_DATA_VERSION: &str = "0.1.0";
/// Supported `init_data` hash algorithm.
pub const INIT_DATA_ALGORITHM: &str = "sha256";

#[derive(Debug, thiserror::Error)]
pub enum InitDataError {
    #[error("init_data payload is empty or exceeds {MAX_INIT_DATA_BYTES} bytes")]
    InvalidSize,
    #[error("init_data disk framing is invalid or truncated")]
    InvalidDiskFraming,
    #[error("init_data TOML is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("parse init_data TOML: {0}")]
    ParseToml(#[from] toml::de::Error),
    #[error("unsupported init_data version {0:?} (expected {INIT_DATA_VERSION:?})")]
    UnsupportedVersion(String),
    #[error("unsupported init_data algorithm {0:?} (expected {INIT_DATA_ALGORITHM:?})")]
    UnsupportedAlgorithm(String),
    #[error("missing or invalid required init_data field {0}")]
    InvalidField(&'static str),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInitDataToml {
    version: String,
    algorithm: String,
    data: BTreeMap<String, String>,
}

/// Validated `dm-verity` pin for a published workspace disk, bound into
/// measured `init_data` so an untrusted host cannot swap the workspace root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasuredWorkspaceVerity {
    pub root_hash: String,
    pub salt: String,
    /// Exact count of 4096-byte ext4 data blocks preceding the appended
    /// SHA-256 `dm-verity` Merkle hash tree on `CWIMAGE1`.
    pub data_blocks: u64,
}

impl MeasuredWorkspaceVerity {
    /// Logical length of the verified ext4 device in 512-byte sectors.
    #[must_use]
    pub fn data_sectors(&self) -> u64 {
        self.data_blocks.saturating_mul(8)
    }

    /// Formats the Linux `dm-verity` v1 single-device target parameters
    /// (`hash_start_block == data_blocks`, 4096-byte data and hash blocks,
    /// `sha256`, `restart_on_corruption` disabled so I/O fails closed).
    #[must_use]
    pub fn dm_verity_params(&self, backing_device: &str) -> String {
        format!(
            "1 {backing_device} {backing_device} 4096 4096 {blocks} {blocks} sha256 {root} {salt}",
            blocks = self.data_blocks,
            root = self.root_hash,
            salt = self.salt,
        )
    }
}

/// Typed, validated confidential guest configuration parsed from raw
/// `init_data` TOML bytes while preserving the exact bytes for `HOST_DATA`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialInitData {
    raw_toml: String,
    host_data: [u8; 32],
    pub kbs_url: String,
    pub kbs_ca_pem: String,
    pub environment_id: Uuid,
    pub storage_manifest_tag: String,
    pub binding_url: String,
    pub measured_binding_roots: String,
    pub workspace_verity: Option<MeasuredWorkspaceVerity>,
    pub registry_auth_uri: Option<String>,
    /// Optional 64-lowercase-hex SHA-256 pinning the read-only `CWRUNTM1`
    /// catalog inside measured `init_data` so an untrusted host cannot swap
    /// `cw` or `codewire-daemon` inside a confidential SEV-SNP VM.
    pub cw_runtime_catalog_sha256: Option<String>,
}

impl ConfidentialInitData {
    /// Parses raw `init_data` TOML bytes and computes the exact 32-byte
    /// `HOST_DATA` SHA-256 digest over those unmodified bytes.
    pub fn parse_raw(raw_bytes: &[u8]) -> Result<Self, InitDataError> {
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_INIT_DATA_BYTES {
            return Err(InitDataError::InvalidSize);
        }
        let raw_toml = std::str::from_utf8(raw_bytes)?;
        let parsed: RawInitDataToml = toml::from_str(raw_toml)?;
        if parsed.version != INIT_DATA_VERSION {
            return Err(InitDataError::UnsupportedVersion(parsed.version));
        }
        if parsed.algorithm != INIT_DATA_ALGORITHM {
            return Err(InitDataError::UnsupportedAlgorithm(parsed.algorithm));
        }

        let required = |key: &'static str| -> Result<String, InitDataError> {
            parsed
                .data
                .get(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .ok_or(InitDataError::InvalidField(key))
        };

        let kbs_url = required("codewire_kbs_url")?;
        if !kbs_url.starts_with("https://") {
            return Err(InitDataError::InvalidField("codewire_kbs_url"));
        }
        let kbs_ca_pem = required("codewire_kbs_ca_pem")?;
        if !kbs_ca_pem.contains("BEGIN CERTIFICATE") {
            return Err(InitDataError::InvalidField("codewire_kbs_ca_pem"));
        }
        let env_id_raw = required("codewire_workspace_storage_key_id")?;
        let environment_id = Uuid::parse_str(&env_id_raw)
            .map_err(|_| InitDataError::InvalidField("codewire_workspace_storage_key_id"))?;
        let storage_manifest_tag = required("codewire_workspace_storage_manifest_tag")?;
        if !is_sha256_tag(&storage_manifest_tag) {
            return Err(InitDataError::InvalidField(
                "codewire_workspace_storage_manifest_tag",
            ));
        }
        let binding_url = required("codewire_workspace_binding_url")?;
        if !binding_url.starts_with("https://") {
            return Err(InitDataError::InvalidField(
                "codewire_workspace_binding_url",
            ));
        }
        let measured_binding_roots = required("codewire_measured_binding_roots")?;
        if !measured_binding_roots.contains("BEGIN CERTIFICATE") {
            return Err(InitDataError::InvalidField(
                "codewire_measured_binding_roots",
            ));
        }

        let verity_root = parsed
            .data
            .get("codewire_workspace_verity_root_hash")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let verity_salt = parsed
            .data
            .get("codewire_workspace_verity_salt")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let verity_blocks = parsed
            .data
            .get("codewire_workspace_verity_data_blocks")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let workspace_verity = match (verity_root, verity_salt, verity_blocks) {
            (None, None, None) => None,
            (Some(root_hash), Some(salt), Some(blocks_raw))
                if is_lower_hex(&root_hash, 64) && is_lower_hex(&salt, 32) =>
            {
                let data_blocks = blocks_raw.parse::<u64>().map_err(|_| {
                    InitDataError::InvalidField("codewire_workspace_verity_data_blocks")
                })?;
                if data_blocks == 0 || data_blocks.checked_mul(8).is_none() {
                    return Err(InitDataError::InvalidField(
                        "codewire_workspace_verity_data_blocks",
                    ));
                }
                Some(MeasuredWorkspaceVerity {
                    root_hash,
                    salt,
                    data_blocks,
                })
            }
            _ => {
                return Err(InitDataError::InvalidField(
                    "codewire_workspace_verity_root_hash",
                ));
            }
        };

        let registry_auth_uri = parsed
            .data
            .get("codewire_image_registry_auth_uri")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if registry_auth_uri
            .as_deref()
            .is_some_and(|uri| !uri.starts_with("kbs:///"))
        {
            return Err(InitDataError::InvalidField(
                "codewire_image_registry_auth_uri",
            ));
        }

        let cw_runtime_catalog_sha256 = parsed
            .data
            .get("codewire_cw_runtime_catalog_sha256")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if cw_runtime_catalog_sha256
            .as_deref()
            .is_some_and(|hex| !is_lower_hex(hex, 64))
        {
            return Err(InitDataError::InvalidField(
                "codewire_cw_runtime_catalog_sha256",
            ));
        }

        let host_data: [u8; 32] = Sha256::digest(raw_bytes).into();
        Ok(Self {
            raw_toml: raw_toml.to_owned(),
            host_data,
            kbs_url,
            kbs_ca_pem,
            environment_id,
            storage_manifest_tag,
            binding_url,
            measured_binding_roots,
            workspace_verity,
            registry_auth_uri,
            cw_runtime_catalog_sha256,
        })
    }

    /// Exact unmodified TOML document passed to Trustee `/kbs/v0/attest`.
    #[must_use]
    pub fn raw_toml(&self) -> &str {
        &self.raw_toml
    }

    /// 32-byte `SHA-256(raw_toml)` bound into AMD SEV-SNP `HOST_DATA`.
    #[must_use]
    pub fn host_data_bytes(&self) -> [u8; 32] {
        self.host_data
    }

    /// 64 lowercase hex characters passed to Cloud Hypervisor `--host-data`.
    #[must_use]
    pub fn host_data_hex(&self) -> String {
        encode_lower_hex(&self.host_data)
    }

    /// Trustee KBS resource path for the schema-3/profile-1 storage manifest.
    #[must_use]
    pub fn storage_manifest_resource_path(&self) -> String {
        format!(
            "default/codewire-storage-manifests/{}",
            self.storage_manifest_tag
        )
    }

    /// Trustee KBS resource path for this environment's 32-byte LUKS key.
    #[must_use]
    pub fn storage_key_resource_path(&self) -> String {
        format!("default/codewire-workspace-luks/{}", self.environment_id)
    }

    pub fn binding_secret_resource_path(&self) -> String {
        format!("default/codewire-workspace-binding/{}", self.environment_id)
    }
}

/// Encodes raw `init_data` TOML bytes into a sector-aligned read-only disk
/// image (`CWINITDT`) with an 8-byte magic header and 4-byte LE byte length.
pub fn encode_init_data_disk(raw_toml: &[u8]) -> Result<Vec<u8>, InitDataError> {
    if raw_toml.is_empty() || raw_toml.len() > MAX_INIT_DATA_BYTES {
        return Err(InitDataError::InvalidSize);
    }
    let payload_len = u32::try_from(raw_toml.len()).map_err(|_| InitDataError::InvalidSize)?;
    let total_len =
        (INIT_DATA_DISK_HEADER_LEN + raw_toml.len()).next_multiple_of(INIT_DATA_DISK_SECTOR_BYTES);
    let mut disk = vec![0u8; total_len];
    disk[0..8].copy_from_slice(&INIT_DATA_DISK_MAGIC);
    disk[8..12].copy_from_slice(&payload_len.to_le_bytes());
    disk[INIT_DATA_DISK_HEADER_LEN..INIT_DATA_DISK_HEADER_LEN + raw_toml.len()]
        .copy_from_slice(raw_toml);
    Ok(disk)
}

/// Extracts exact raw `init_data` TOML bytes from a framed `CWINITDT` disk image.
pub fn decode_init_data_disk(disk_bytes: &[u8]) -> Result<&[u8], InitDataError> {
    if disk_bytes.len() < INIT_DATA_DISK_HEADER_LEN || disk_bytes[0..8] != INIT_DATA_DISK_MAGIC {
        return Err(InitDataError::InvalidDiskFraming);
    }
    let payload_len = usize::try_from(u32::from_le_bytes([
        disk_bytes[8],
        disk_bytes[9],
        disk_bytes[10],
        disk_bytes[11],
    ]))
    .map_err(|_| InitDataError::InvalidDiskFraming)?;
    if payload_len == 0 || payload_len > MAX_INIT_DATA_BYTES {
        return Err(InitDataError::InvalidDiskFraming);
    }
    let end = INIT_DATA_DISK_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(InitDataError::InvalidDiskFraming)?;
    if end > disk_bytes.len() {
        return Err(InitDataError::InvalidDiskFraming);
    }
    Ok(&disk_bytes[INIT_DATA_DISK_HEADER_LEN..end])
}

pub(crate) fn is_sha256_tag(value: &str) -> bool {
    value
        .strip_prefix("sha256-")
        .is_some_and(|hex| is_lower_hex(hex, 64))
}

pub(crate) fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_toml() -> String {
        format!(
            concat!(
                "version = \"0.1.0\"\n",
                "algorithm = \"sha256\"\n",
                "[data]\n",
                "codewire_kbs_url = \"https://10.44.0.45:8080\"\n",
                "codewire_kbs_ca_pem = \"-----BEGIN CERTIFICATE-----\\nTEST\\n-----END CERTIFICATE-----\\n\"\n",
                "codewire_workspace_storage_key_id = \"550e8400-e29b-41d4-a716-446655440000\"\n",
                "codewire_workspace_storage_manifest_tag = \"sha256-{manifest}\"\n",
                "codewire_workspace_binding_url = \"https://10.44.0.50:8087\"\n",
                "codewire_measured_binding_roots = \"-----BEGIN CERTIFICATE-----\\nROOT\\n-----END CERTIFICATE-----\\n\"\n",
                "codewire_workspace_verity_root_hash = \"{root}\"\n",
                "codewire_workspace_verity_salt = \"{salt}\"\n",
                "codewire_workspace_verity_data_blocks = \"1024\"\n",
            ),
            manifest = "a".repeat(64),
            root = "b".repeat(64),
            salt = "c".repeat(32),
        )
    }

    #[test]
    fn round_trips_disk_framing_and_preserves_exact_host_data_digest() {
        let raw = sample_toml();
        let disk = encode_init_data_disk(raw.as_bytes()).unwrap();
        assert_eq!(disk.len() % INIT_DATA_DISK_SECTOR_BYTES, 0);

        let decoded = decode_init_data_disk(&disk).unwrap();
        assert_eq!(decoded, raw.as_bytes());

        let parsed = ConfidentialInitData::parse_raw(decoded).unwrap();
        let expected_hash: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        assert_eq!(parsed.host_data_bytes(), expected_hash);
        assert_eq!(parsed.host_data_hex().len(), 64);
        assert_eq!(
            parsed.storage_key_resource_path(),
            "default/codewire-workspace-luks/550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(
            parsed.storage_manifest_resource_path(),
            format!(
                "default/codewire-storage-manifests/sha256-{}",
                "a".repeat(64)
            )
        );
        assert_eq!(
            parsed.workspace_verity,
            Some(MeasuredWorkspaceVerity {
                root_hash: "b".repeat(64),
                salt: "c".repeat(32),
                data_blocks: 1024,
            })
        );
        let verity = parsed.workspace_verity.as_ref().unwrap();
        assert_eq!(verity.data_sectors(), 8192);
        assert_eq!(
            verity.dm_verity_params("/dev/vdc"),
            format!(
                "1 /dev/vdc /dev/vdc 4096 4096 1024 1024 sha256 {} {}",
                "b".repeat(64),
                "c".repeat(32)
            )
        );
    }

    #[test]
    fn rejects_non_https_kbs_url_or_partial_verity_fields() {
        let bad_url = sample_toml().replace("https://10.44.0.45:8080", "http://10.44.0.45:8080");
        assert!(matches!(
            ConfidentialInitData::parse_raw(bad_url.as_bytes()),
            Err(InitDataError::InvalidField("codewire_kbs_url"))
        ));

        let missing_salt = sample_toml()
            .lines()
            .filter(|line| !line.starts_with("codewire_workspace_verity_salt"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(matches!(
            ConfidentialInitData::parse_raw(missing_salt.as_bytes()),
            Err(InitDataError::InvalidField(
                "codewire_workspace_verity_root_hash"
            ))
        ));
    }

    #[test]
    fn rejects_corrupted_or_truncated_disk_framing() {
        let mut disk = encode_init_data_disk(sample_toml().as_bytes()).unwrap();
        disk[0] = b'X';
        assert!(matches!(
            decode_init_data_disk(&disk),
            Err(InitDataError::InvalidDiskFraming)
        ));

        let truncated = encode_init_data_disk(sample_toml().as_bytes()).unwrap();
        assert!(matches!(
            decode_init_data_disk(&truncated[..16]),
            Err(InitDataError::InvalidDiskFraming)
        ));
    }
}
