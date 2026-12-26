//! Pure-Rust Codewire schema-3/profile-1 confidential storage manifest
//! verification, crash-tolerant `COCOPV` dual-slot HMAC metadata, HKDF key
//! derivation, and `dm-integrity` + `dm-crypt` (`aes-xts-plain64`) table
//! construction.

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::init_data::{encode_lower_hex, is_lower_hex};

type HmacSha256 = Hmac<Sha256>;

/// Exact manifest schema version emitted by `codewire-orchestration-core`.
pub const STORAGE_MANIFEST_SCHEMA_VERSION: i32 = 3;
/// Exact protection profile version for authenticated read-write workspaces.
pub const STORAGE_PROFILE_VERSION: i32 = 1;
/// Exact protection type identifier in `StorageManifest`.
pub const STORAGE_PROTECTION_TYPE: &str = "luks2-integrity-rw";
/// Exact access mode identifier in `StorageManifest`.
pub const STORAGE_ACCESS_READ_WRITE: &str = "readWrite";
/// Exact KBS recovery key length in bytes (256-bit master key).
pub const STORAGE_MASTER_KEY_BYTES: usize = 32;
/// Sector size in bytes for `dm-integrity` and `dm-crypt` (4 KiB).
pub const STORAGE_SECTOR_SIZE: u32 = 4096;
/// 512-byte kernel device-mapper sector unit.
pub const DM_SECTOR_BYTES: u64 = 512;

/// Reserved header region before the dual crash-tolerant metadata slots (16 MiB).
pub const METADATA_OFFSET_BYTES: u64 = 16 * 1024 * 1024;
/// Size of each crash-tolerant state record slot (4 KiB).
pub const METADATA_SLOT_BYTES: usize = 4096;
/// Number of alternating state record slots (2 = 8 KiB).
pub const METADATA_SLOT_COUNT: usize = 2;
/// Byte offset where the `dm-integrity` encrypted payload begins (16 MiB + 8 KiB).
pub const DATA_OFFSET_BYTES: u64 =
    METADATA_OFFSET_BYTES + (METADATA_SLOT_BYTES * METADATA_SLOT_COUNT) as u64;
/// 512-byte sector offset of the `dm-integrity` backing area.
pub const DATA_OFFSET_SECTORS: u64 = DATA_OFFSET_BYTES / DM_SECTOR_BYTES;

/// 8-byte magic for Codewire's authenticated confidential volume metadata record.
pub const METADATA_MAGIC: [u8; 8] = *b"COCOPV\0\0";
/// Record format version for pure-Rust `pod-runtime` dm-integrity+dm-crypt volumes.
pub const METADATA_RECORD_VERSION: u16 = 3;

const DOMAIN_RECORD_AUTH_KEY: &[u8] = b"codewire-confidential-storage-record-auth-v3";
const DOMAIN_RECORD_MAC: &[u8] = b"codewire-confidential-storage-record-mac-v3";
const DOMAIN_DATA_KEY: &[u8] = b"codewire-confidential-storage-xts-data-key-v3";
const DOMAIN_INTEGRITY_KEY: &[u8] = b"codewire-confidential-storage-hmac-integrity-key-v3";
const DOMAIN_MAPPER_NAME: &[u8] = b"codewire-confidential-storage-mapper-v3";

const RECORD_LEN: usize = 160;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("parse confidential storage manifest JSON: {0}")]
    ParseManifest(#[from] serde_json::Error),
    #[error("invalid confidential storage manifest field {0}")]
    InvalidManifest(&'static str),
    #[error("storage master key must be {STORAGE_MASTER_KEY_BYTES} bytes (got {0})")]
    InvalidKeyLength(usize),
    #[error("storage master key SHA-256 does not match manifest keySha256")]
    KeyDigestMismatch,
    #[error("block device size {actual} bytes does not match manifest deviceSizeBytes {expected}")]
    DeviceSizeMismatch { actual: u64, expected: u64 },
    #[error("block device is too small for confidential storage metadata ({0} bytes)")]
    DeviceTooSmall(u64),
    #[error("confidential volume metadata MAC verification failed or record is corrupt")]
    MetadataAuthFailed,
    #[error("confidential volume metadata identity does not match manifest")]
    MetadataIdentityMismatch,
}

/// Schema-3/profile-1 confidential storage manifest fetched from Trustee KBS.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageManifest {
    pub schema_version: i32,
    pub volume_id: String,
    pub volume_version: String,
    pub device_size_bytes: u64,
    pub access: String,
    pub protection: StorageProtection,
}

/// Protection block of a schema-3/profile-1 [`StorageManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageProtection {
    #[serde(rename = "type")]
    pub protection_type: String,
    pub profile_version: i32,
    pub key_uri: String,
    pub key_sha256: String,
    pub luks_uuid: String,
}

impl StorageManifest {
    /// Parses and strictly validates a raw KBS storage manifest JSON payload
    /// against Codewire's schema-3/profile-1 contract.
    pub fn parse_and_validate(
        raw_bytes: &[u8],
        expected_manifest_tag: &str,
        expected_key_uri: &str,
    ) -> Result<(Self, [u8; 32]), StorageError> {
        let actual_digest: [u8; 32] = Sha256::digest(raw_bytes).into();
        let actual_tag = format!("sha256-{}", encode_lower_hex(&actual_digest));
        if actual_tag != expected_manifest_tag {
            return Err(StorageError::InvalidManifest("manifestTag"));
        }

        let manifest: Self = serde_json::from_slice(raw_bytes)?;
        if manifest.schema_version != STORAGE_MANIFEST_SCHEMA_VERSION {
            return Err(StorageError::InvalidManifest("schemaVersion"));
        }
        if manifest.volume_id.is_empty() || manifest.volume_id.len() > 256 {
            return Err(StorageError::InvalidManifest("volumeId"));
        }
        if manifest.volume_version.is_empty() || manifest.volume_version.len() > 256 {
            return Err(StorageError::InvalidManifest("volumeVersion"));
        }
        if manifest.access != STORAGE_ACCESS_READ_WRITE {
            return Err(StorageError::InvalidManifest("access"));
        }
        if manifest.device_size_bytes <= DATA_OFFSET_BYTES
            || !manifest
                .device_size_bytes
                .is_multiple_of(u64::from(STORAGE_SECTOR_SIZE))
        {
            return Err(StorageError::InvalidManifest("deviceSizeBytes"));
        }
        if manifest.protection.protection_type != STORAGE_PROTECTION_TYPE {
            return Err(StorageError::InvalidManifest("protection.type"));
        }
        if manifest.protection.profile_version != STORAGE_PROFILE_VERSION {
            return Err(StorageError::InvalidManifest("protection.profileVersion"));
        }
        if manifest.protection.key_uri != expected_key_uri {
            return Err(StorageError::InvalidManifest("protection.keyUri"));
        }
        if !is_lower_hex(&manifest.protection.key_sha256, 64) {
            return Err(StorageError::InvalidManifest("protection.keySha256"));
        }
        if Uuid::parse_str(&manifest.protection.luks_uuid).is_err() {
            return Err(StorageError::InvalidManifest("protection.luksUuid"));
        }
        Ok((manifest, actual_digest))
    }

    /// Verifies that the KBS-released master key is 32 bytes and matches
    /// `protection.keySha256`.
    pub fn verify_master_key(
        &self,
        key: &[u8],
    ) -> Result<[u8; STORAGE_MASTER_KEY_BYTES], StorageError> {
        let key_arr: [u8; STORAGE_MASTER_KEY_BYTES] = key
            .try_into()
            .map_err(|_| StorageError::InvalidKeyLength(key.len()))?;
        let digest: [u8; 32] = Sha256::digest(key_arr).into();
        if encode_lower_hex(&digest) != self.protection.key_sha256 {
            return Err(StorageError::KeyDigestMismatch);
        }
        Ok(key_arr)
    }

    /// Deterministic device-mapper name base derived from `volume_id` so raw
    /// guest device paths never leak into mapper identifiers.
    #[must_use]
    pub fn mapper_base_name(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_MAPPER_NAME);
        hasher.update(self.volume_id.as_bytes());
        let digest = hasher.finalize();
        format!("cw-conf-{}", encode_lower_hex(&digest[..12]))
    }

    /// Available 512-byte sectors after the 16 MiB + 8 KiB metadata region.
    pub fn backing_sectors(&self, actual_device_bytes: u64) -> Result<u64, StorageError> {
        if actual_device_bytes != self.device_size_bytes {
            return Err(StorageError::DeviceSizeMismatch {
                actual: actual_device_bytes,
                expected: self.device_size_bytes,
            });
        }
        if actual_device_bytes <= DATA_OFFSET_BYTES {
            return Err(StorageError::DeviceTooSmall(actual_device_bytes));
        }
        Ok((actual_device_bytes - DATA_OFFSET_BYTES) / DM_SECTOR_BYTES)
    }
}

/// Domain-separated cryptographic keys derived from the 32-byte KBS master key
/// and bound to the manifest's `volume_id` and `luks_uuid`.
pub struct DerivedVolumeKeys {
    pub record_auth_key: Zeroizing<[u8; 32]>,
    pub xts_data_key: Zeroizing<[u8; 64]>,
    pub integrity_hmac_key: Zeroizing<[u8; 32]>,
}

impl DerivedVolumeKeys {
    /// Derives all domain-separated keys via RFC 5869 HKDF-SHA256.
    #[must_use]
    pub fn derive(master_key: &[u8; 32], manifest: &StorageManifest) -> Self {
        let salt = format!("{}:{}", manifest.volume_id, manifest.protection.luks_uuid);
        let prk = hkdf_extract(salt.as_bytes(), master_key);
        let record_auth_key = hkdf_expand_32(&prk, DOMAIN_RECORD_AUTH_KEY);
        let integrity_hmac_key = hkdf_expand_32(&prk, DOMAIN_INTEGRITY_KEY);
        let mut xts = Zeroizing::new([0u8; 64]);
        xts[..32].copy_from_slice(&hkdf_expand_32(&prk, &[DOMAIN_DATA_KEY, b"-0"].concat())[..]);
        xts[32..].copy_from_slice(&hkdf_expand_32(&prk, &[DOMAIN_DATA_KEY, b"-1"].concat())[..]);
        Self {
            record_auth_key,
            xts_data_key: xts,
            integrity_hmac_key,
        }
    }

    /// Builds the Linux `dm-integrity` target parameter line for existing
    /// volumes (mode `J`, 4096-byte sectors, 32-byte `hmac(sha256)` tags).
    ///
    /// Deliberately omits `recalculate` and `legacy_recalculate` so an
    /// untrusted host can never abuse `SB_FLAG_RECALCULATING` or reset
    /// `recalc_sector` to forge tags on a previously initialized volume.
    #[must_use]
    pub fn dm_integrity_params(&self, backing_device: &str) -> Zeroizing<String> {
        let hmac_hex = Zeroizing::new(encode_lower_hex(self.integrity_hmac_key.as_slice()));
        Zeroizing::new(format!(
            "{backing_device} {DATA_OFFSET_SECTORS} 32 J 2 block_size:{STORAGE_SECTOR_SIZE} internal_hash:hmac(sha256):{}",
            hmac_hex.as_str()
        ))
    }

    /// Builds the Linux `dm-integrity` target parameter line for fresh
    /// first-boot initialization only, enabling background tag recalculation
    /// (`recalculate` + `legacy_recalculate`).
    ///
    /// Modern Linux kernels (`dm_integrity_disable_recalculate`) reject
    /// `recalculate` with a keyed `hmac(sha256)` internal hash unless
    /// `legacy_recalculate` is also passed. Callers must use this only after
    /// verifying both `COCOPV` metadata slots are all-zero; existing volumes
    /// must always open with [`Self::dm_integrity_params`].
    #[must_use]
    pub fn dm_integrity_fresh_params(&self, backing_device: &str) -> Zeroizing<String> {
        let hmac_hex = Zeroizing::new(encode_lower_hex(self.integrity_hmac_key.as_slice()));
        Zeroizing::new(format!(
            "{backing_device} {DATA_OFFSET_SECTORS} 32 J 4 block_size:{STORAGE_SECTOR_SIZE} internal_hash:hmac(sha256):{} recalculate legacy_recalculate",
            hmac_hex.as_str()
        ))
    }

    /// Builds the Linux `dm-crypt` target parameter line (`capi:xts(aes)-plain64`
    /// with 4096-byte sectors over the `dm-integrity` device).
    #[must_use]
    pub fn dm_crypt_params(&self, integrity_device: &str) -> Zeroizing<String> {
        let key_hex = Zeroizing::new(encode_lower_hex(self.xts_data_key.as_slice()));
        Zeroizing::new(format!(
            "capi:xts(aes)-plain64 {} 0 {integrity_device} 0 1 sector_size:{STORAGE_SECTOR_SIZE}",
            key_hex.as_str()
        ))
    }
}

/// Authenticated crash-tolerant metadata record stored in the two alternating
/// 4 KiB slots at offset 16 MiB (`METADATA_OFFSET_BYTES`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeMetadataRecord {
    pub generation: u64,
    pub volume_id_digest: [u8; 32],
    pub volume_version_digest: [u8; 32],
    pub manifest_digest: [u8; 32],
    pub profile_version: u32,
    pub data_sectors: u64,
}

impl VolumeMetadataRecord {
    /// Creates a new record bound to `manifest` and `manifest_digest`.
    #[must_use]
    pub fn new(
        generation: u64,
        manifest: &StorageManifest,
        manifest_digest: [u8; 32],
        data_sectors: u64,
    ) -> Self {
        Self {
            generation,
            volume_id_digest: Sha256::digest(manifest.volume_id.as_bytes()).into(),
            volume_version_digest: Sha256::digest(manifest.volume_version.as_bytes()).into(),
            manifest_digest,
            profile_version: u32::try_from(manifest.protection.profile_version).unwrap_or(0),
            data_sectors,
        }
    }

    /// Encodes and HMAC-authenticates this record into a 4096-byte disk slot.
    #[must_use]
    pub fn encode_slot(&self, auth_key: &[u8; 32]) -> [u8; METADATA_SLOT_BYTES] {
        let mut slot = [0u8; METADATA_SLOT_BYTES];
        slot[0..8].copy_from_slice(&METADATA_MAGIC);
        slot[8..10].copy_from_slice(&METADATA_RECORD_VERSION.to_le_bytes());
        slot[12..20].copy_from_slice(&self.generation.to_le_bytes());
        slot[20..52].copy_from_slice(&self.volume_id_digest);
        slot[52..84].copy_from_slice(&self.volume_version_digest);
        slot[84..116].copy_from_slice(&self.manifest_digest);
        slot[116..120].copy_from_slice(&self.profile_version.to_le_bytes());
        slot[120..128].copy_from_slice(&self.data_sectors.to_le_bytes());
        let mac = compute_record_mac(auth_key, &slot[0..128]);
        slot[128..RECORD_LEN].copy_from_slice(&mac);
        slot
    }

    /// Verifies the HMAC-SHA256 tag and decodes a 4096-byte slot.
    pub fn decode_slot(slot: &[u8], auth_key: &[u8; 32]) -> Result<Self, StorageError> {
        if slot.len() < RECORD_LEN || slot[0..8] != METADATA_MAGIC {
            return Err(StorageError::MetadataAuthFailed);
        }
        let version = u16::from_le_bytes([slot[8], slot[9]]);
        if version != METADATA_RECORD_VERSION {
            return Err(StorageError::MetadataAuthFailed);
        }
        let expected_mac = compute_record_mac(auth_key, &slot[0..128]);
        let mut diff = 0u8;
        for (lhs, rhs) in expected_mac.iter().zip(&slot[128..RECORD_LEN]) {
            diff |= lhs ^ rhs;
        }
        if diff != 0 {
            return Err(StorageError::MetadataAuthFailed);
        }
        let mut volume_id_digest = [0u8; 32];
        let mut volume_version_digest = [0u8; 32];
        let mut manifest_digest = [0u8; 32];
        volume_id_digest.copy_from_slice(&slot[20..52]);
        volume_version_digest.copy_from_slice(&slot[52..84]);
        manifest_digest.copy_from_slice(&slot[84..116]);
        Ok(Self {
            generation: u64::from_le_bytes(slot[12..20].try_into().unwrap_or([0u8; 8])),
            volume_id_digest,
            volume_version_digest,
            manifest_digest,
            profile_version: u32::from_le_bytes(slot[116..120].try_into().unwrap_or([0u8; 4])),
            data_sectors: u64::from_le_bytes(slot[120..128].try_into().unwrap_or([0u8; 8])),
        })
    }

    /// Verifies this record belongs to `manifest` and `manifest_digest`.
    pub fn verify_identity(
        &self,
        manifest: &StorageManifest,
        manifest_digest: [u8; 32],
    ) -> Result<(), StorageError> {
        let expected_vol: [u8; 32] = Sha256::digest(manifest.volume_id.as_bytes()).into();
        let expected_ver: [u8; 32] = Sha256::digest(manifest.volume_version.as_bytes()).into();
        let expected_profile = u32::try_from(manifest.protection.profile_version).unwrap_or(0);
        if self.volume_id_digest != expected_vol
            || self.volume_version_digest != expected_ver
            || self.manifest_digest != manifest_digest
            || self.profile_version != expected_profile
        {
            return Err(StorageError::MetadataIdentityMismatch);
        }
        Ok(())
    }
}

/// Selects the highest-generation authenticated record across both crash-tolerant
/// slots, ignoring a half-written/corrupt sibling slot.
pub fn select_latest_valid_record(
    slot0: &[u8],
    slot1: &[u8],
    auth_key: &[u8; 32],
) -> Result<VolumeMetadataRecord, StorageError> {
    let rec0 = VolumeMetadataRecord::decode_slot(slot0, auth_key).ok();
    let rec1 = VolumeMetadataRecord::decode_slot(slot1, auth_key).ok();
    match (rec0, rec1) {
        (Some(a), Some(b)) => Ok(if b.generation >= a.generation { b } else { a }),
        (Some(a), None) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err(StorageError::MetadataAuthFailed),
    }
}

fn compute_record_mac(auth_key: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(auth_key).expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(DOMAIN_RECORD_MAC);
    mac.update(body);
    mac.finalize().into_bytes().into()
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC-SHA256 accepts any salt length");
    mac.update(ikm);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC-SHA256 accepts any 32-byte PRK");
    mac.update(info);
    mac.update(&[1u8]);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest_bytes(key: &[u8; 32]) -> (Vec<u8>, String) {
        let key_sha = encode_lower_hex(&Sha256::digest(key));
        let json = serde_json::json!({
            "schemaVersion": 3,
            "volumeId": "env-550e8400-e29b-41d4-a716-446655440000",
            "volumeVersion": "v1",
            "deviceSizeBytes": 1024 * 1024 * 1024_u64,
            "access": "readWrite",
            "protection": {
                "type": "luks2-integrity-rw",
                "profileVersion": 1,
                "keyUri": "kbs:///default/codewire-workspace-luks/550e8400-e29b-41d4-a716-446655440000",
                "keySha256": key_sha,
                "luksUuid": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            }
        });
        let raw = serde_json::to_vec(&json).unwrap();
        let tag = format!("sha256-{}", encode_lower_hex(&Sha256::digest(&raw)));
        (raw, tag)
    }

    #[test]
    fn validates_manifest_verifies_key_and_builds_dm_tables() {
        let master_key = [0x5au8; 32];
        let (raw, tag) = sample_manifest_bytes(&master_key);
        let key_uri = "kbs:///default/codewire-workspace-luks/550e8400-e29b-41d4-a716-446655440000";
        let (manifest, digest) = StorageManifest::parse_and_validate(&raw, &tag, key_uri).unwrap();
        let verified_key = manifest.verify_master_key(&master_key).unwrap();
        assert_eq!(verified_key, master_key);
        assert!(manifest.mapper_base_name().starts_with("cw-conf-"));

        let sectors = manifest.backing_sectors(1024 * 1024 * 1024).unwrap();
        assert_eq!(sectors, (1024 * 1024 * 1024 - DATA_OFFSET_BYTES) / 512);

        let keys = DerivedVolumeKeys::derive(&verified_key, &manifest);
        assert_ne!(
            keys.record_auth_key.as_slice(),
            keys.integrity_hmac_key.as_slice()
        );
        let integrity = keys.dm_integrity_params("/dev/vdb");
        assert!(integrity.contains(" 32 J 2 "));
        assert!(integrity.contains("internal_hash:hmac(sha256):"));
        assert!(integrity.contains("block_size:4096"));
        assert!(!integrity.contains("recalculate"));
        assert!(!integrity.contains("legacy_recalculate"));

        let fresh_integrity = keys.dm_integrity_fresh_params("/dev/vdb");
        assert!(fresh_integrity.contains(" 32 J 4 "));
        assert!(fresh_integrity.contains("internal_hash:hmac(sha256):"));
        assert!(fresh_integrity.contains("block_size:4096"));
        assert!(fresh_integrity.ends_with(" recalculate legacy_recalculate"));
        assert_eq!(
            fresh_integrity.as_str(),
            format!(
                "{} recalculate legacy_recalculate",
                integrity.replacen(" 32 J 2 ", " 32 J 4 ", 1)
            )
        );

        let crypt = keys.dm_crypt_params("/dev/mapper/cw-conf-int");
        assert!(crypt.starts_with("capi:xts(aes)-plain64 "));
        assert!(crypt.contains("sector_size:4096"));

        let rec1 = VolumeMetadataRecord::new(1, &manifest, digest, sectors);
        let rec2 = VolumeMetadataRecord::new(2, &manifest, digest, sectors);
        let slot0 = rec1.encode_slot(&keys.record_auth_key);
        let slot1 = rec2.encode_slot(&keys.record_auth_key);
        let latest = select_latest_valid_record(&slot0, &slot1, &keys.record_auth_key).unwrap();
        assert_eq!(latest, rec2);
        latest.verify_identity(&manifest, digest).unwrap();

        // Corrupt slot1 (simulating torn write) -> falls back to slot0.
        let mut corrupt_slot1 = slot1;
        corrupt_slot1[130] ^= 0xff;
        let recovered =
            select_latest_valid_record(&slot0, &corrupt_slot1, &keys.record_auth_key).unwrap();
        assert_eq!(recovered, rec1);
    }

    #[test]
    fn rejects_wrong_key_digest_and_tampered_slots() {
        let master_key = [0x11u8; 32];
        let (raw, tag) = sample_manifest_bytes(&master_key);
        let key_uri = "kbs:///default/codewire-workspace-luks/550e8400-e29b-41d4-a716-446655440000";
        let (manifest, _) = StorageManifest::parse_and_validate(&raw, &tag, key_uri).unwrap();

        assert!(matches!(
            manifest.verify_master_key(&[0x22u8; 32]),
            Err(StorageError::KeyDigestMismatch)
        ));
        assert!(matches!(
            manifest.backing_sectors(512 * 1024 * 1024),
            Err(StorageError::DeviceSizeMismatch { .. })
        ));
        assert!(matches!(
            select_latest_valid_record(&[0u8; 4096], &[0u8; 4096], &[0x33u8; 32]),
            Err(StorageError::MetadataAuthFailed)
        ));
    }
}
