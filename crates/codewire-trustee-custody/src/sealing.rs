//! AMD SEV-SNP `MSG_KEY_REQ` (`SNP_GET_DERIVED_KEY`) local sealing for
//! bare-metal Trustee `TMWK` persistence across reboots.
//!
//! Bare-metal SEV-SNP Trustee nodes derive a hardware-bound 32-byte sealing key
//! from the AMD Secure Processor bound to `VCEK`, exact launch `MEASUREMENT`,
//! guest `POLICY`, and `TCB_VERSION` at `VMPL 0`. Neither the sealing key nor
//! plaintext `TMWK` ever leaves SEV-SNP RAM; only the AES-256-GCM sealed blob
//! is written to local disk.

use std::path::Path;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::tmwk::{GCM_NONCE_BYTES, GCM_TAG_BYTES, TMWK_BYTES, Tmwk};

/// Current schema version for `MSG_KEY_REQ`-sealed `TMWK` blobs on bare-metal
/// Trustee disks.
pub const SEALED_TMWK_SCHEMA_VERSION: u32 = 1;

/// AMD SEV-SNP ABI `MSG_KEY_REQ` `ROOT_KEY_SELECT = 0` (VCEK-derived).
pub const SNP_ROOT_KEY_VCEK: u32 = 0;

/// AMD SEV-SNP ABI `GUEST_FIELD_SELECT` bitmask:
/// - Bit 0 (`0x01`): `GUEST_POLICY`
/// - Bit 3 (`0x08`): `MEASUREMENT`
/// - Bit 5 (`0x20`): `TCB_VERSION`
pub const SNP_FIELD_POLICY: u64 = 1 << 0;
pub const SNP_FIELD_MEASUREMENT: u64 = 1 << 3;
pub const SNP_FIELD_TCB_VERSION: u64 = 1 << 5;
pub const DEFAULT_SEALING_FIELD_SELECT: u64 =
    SNP_FIELD_POLICY | SNP_FIELD_MEASUREMENT | SNP_FIELD_TCB_VERSION;

#[derive(Debug, thiserror::Error)]
pub enum SealingError {
    #[error("measurement must be 96 lowercase hex characters (48 bytes)")]
    InvalidMeasurement,
    #[error("unsupported sealed TMWK schema version {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("sealed TMWK measurement mismatch: local {local} != blob {blob}")]
    MeasurementMismatch { local: String, blob: String },
    #[error("insecure sealing policy: {0}")]
    InsecureSealingPolicy(&'static str),
    #[error("sealed TMWK field {0} is malformed")]
    MalformedField(&'static str),
    #[error("hardware key derivation failed: {0}")]
    HardwareDerivation(String),
    #[error("AEAD seal failed")]
    SealFailed,
    #[error("AEAD unseal failed (wrong CPU VCEK, measurement, or tampered blob)")]
    UnsealFailed,
    #[error("sealed blob I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sealed blob JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Parameters for AMD SEV-SNP `MSG_KEY_REQ` hardware key derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealingKeyRequest {
    pub root_key_select: u32,
    pub guest_field_select: u64,
    pub vmpl: u32,
    pub guest_svn: u32,
    pub tcb_version: u64,
}

impl Default for SealingKeyRequest {
    fn default() -> Self {
        Self {
            root_key_select: SNP_ROOT_KEY_VCEK,
            guest_field_select: DEFAULT_SEALING_FIELD_SELECT,
            vmpl: 0,
            guest_svn: 0,
            tcb_version: 0,
        }
    }
}

/// Abstraction over AMD SEV-SNP `SNP_GET_DERIVED_KEY` so bare-metal nodes use
/// `/dev/sev-guest` while tests can exercise deterministic hardware keys.
pub trait HardwareSealer: Send + Sync {
    fn derive_sealing_key(
        &self,
        request: &SealingKeyRequest,
    ) -> Result<Zeroizing<[u8; 32]>, SealingError>;
}

/// Versioned on-disk representation of a `MSG_KEY_REQ`-sealed `TMWK`.
///
/// Bare-metal nodes keep `v1` sealed blobs alongside `v2` blobs during an
/// upgrade rollout until `v2` is verified healthy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedTmwkBlob {
    pub schema_version: u32,
    pub measurement_hex: String,
    pub tmwk_generation: u32,
    pub root_key_select: u32,
    pub guest_field_select: u64,
    pub vmpl: u32,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub tag_b64: String,
}

/// Validates a 48-byte SEV-SNP launch measurement in lowercase hex (96 chars).
pub fn validate_measurement_hex(value: &str) -> Result<(), SealingError> {
    if value.len() != 96
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(SealingError::InvalidMeasurement);
    }
    Ok(())
}

fn validate_sealing_policy(
    root_key_select: u32,
    guest_field_select: u64,
    vmpl: u32,
) -> Result<(), SealingError> {
    if root_key_select != SNP_ROOT_KEY_VCEK {
        return Err(SealingError::InsecureSealingPolicy(
            "root_key_select must be VCEK (0)",
        ));
    }
    if (guest_field_select & DEFAULT_SEALING_FIELD_SELECT) != DEFAULT_SEALING_FIELD_SELECT {
        return Err(SealingError::InsecureSealingPolicy(
            "guest_field_select must bind POLICY, MEASUREMENT, and TCB_VERSION",
        ));
    }
    if vmpl != 0 {
        return Err(SealingError::InsecureSealingPolicy("vmpl must be 0"));
    }
    Ok(())
}

/// Seals `tmwk` under the SEV-SNP hardware-derived key bound to
/// `local_measurement_hex` and `request`.
pub fn seal_tmwk(
    sealer: &dyn HardwareSealer,
    local_measurement_hex: &str,
    tmwk: &Tmwk,
    request: SealingKeyRequest,
) -> Result<SealedTmwkBlob, SealingError> {
    validate_measurement_hex(local_measurement_hex)?;
    validate_sealing_policy(
        request.root_key_select,
        request.guest_field_select,
        request.vmpl,
    )?;
    let sealing_key = sealer.derive_sealing_key(&request)?;
    let aad = sealed_tmwk_aad(
        local_measurement_hex,
        tmwk.generation(),
        request.root_key_select,
        request.guest_field_select,
        request.vmpl,
    );
    let mut nonce = [0u8; GCM_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let cipher =
        Aes256Gcm::new_from_slice(sealing_key.as_slice()).map_err(|_| SealingError::SealFailed)?;
    let mut ciphertext = tmwk.as_bytes().to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_bytes(), &mut ciphertext)
        .map_err(|_| SealingError::SealFailed)?;

    Ok(SealedTmwkBlob {
        schema_version: SEALED_TMWK_SCHEMA_VERSION,
        measurement_hex: local_measurement_hex.to_owned(),
        tmwk_generation: tmwk.generation(),
        root_key_select: request.root_key_select,
        guest_field_select: request.guest_field_select,
        vmpl: request.vmpl,
        nonce_b64: STANDARD.encode(nonce),
        ciphertext_b64: STANDARD.encode(ciphertext),
        tag_b64: STANDARD.encode(tag),
    })
}

/// Unseals a previously persisted [`SealedTmwkBlob`] inside SEV-SNP RAM.
///
/// Refuses to unseal if `blob.measurement_hex != local_measurement_hex` or if
/// the hardware-derived key cannot authenticate the AEAD tag.
pub fn unseal_tmwk(
    sealer: &dyn HardwareSealer,
    local_measurement_hex: &str,
    blob: &SealedTmwkBlob,
) -> Result<Tmwk, SealingError> {
    validate_measurement_hex(local_measurement_hex)?;
    validate_measurement_hex(&blob.measurement_hex)?;
    if blob.schema_version != SEALED_TMWK_SCHEMA_VERSION {
        return Err(SealingError::UnsupportedSchemaVersion(blob.schema_version));
    }
    validate_sealing_policy(blob.root_key_select, blob.guest_field_select, blob.vmpl)?;
    if blob.measurement_hex != local_measurement_hex {
        return Err(SealingError::MeasurementMismatch {
            local: local_measurement_hex.to_owned(),
            blob: blob.measurement_hex.clone(),
        });
    }
    let nonce: [u8; GCM_NONCE_BYTES] = STANDARD
        .decode(&blob.nonce_b64)
        .map_err(|_| SealingError::MalformedField("nonce_b64"))?
        .try_into()
        .map_err(|_| SealingError::MalformedField("nonce_b64"))?;
    let tag: [u8; GCM_TAG_BYTES] = STANDARD
        .decode(&blob.tag_b64)
        .map_err(|_| SealingError::MalformedField("tag_b64"))?
        .try_into()
        .map_err(|_| SealingError::MalformedField("tag_b64"))?;
    let mut plaintext = Zeroizing::new(
        STANDARD
            .decode(&blob.ciphertext_b64)
            .map_err(|_| SealingError::MalformedField("ciphertext_b64"))?,
    );
    if plaintext.len() != TMWK_BYTES {
        return Err(SealingError::MalformedField("ciphertext_b64"));
    }

    let request = SealingKeyRequest {
        root_key_select: blob.root_key_select,
        guest_field_select: blob.guest_field_select,
        vmpl: blob.vmpl,
        guest_svn: 0,
        tcb_version: 0,
    };
    let sealing_key = sealer.derive_sealing_key(&request)?;
    let aad = sealed_tmwk_aad(
        local_measurement_hex,
        blob.tmwk_generation,
        blob.root_key_select,
        blob.guest_field_select,
        blob.vmpl,
    );
    let cipher = Aes256Gcm::new_from_slice(sealing_key.as_slice())
        .map_err(|_| SealingError::UnsealFailed)?;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            aad.as_bytes(),
            plaintext.as_mut_slice(),
            Tag::from_slice(&tag),
        )
        .map_err(|_| SealingError::UnsealFailed)?;

    let mut raw = Zeroizing::new([0u8; TMWK_BYTES]);
    raw.copy_from_slice(plaintext.as_slice());
    Ok(Tmwk::from_zeroizing(raw, blob.tmwk_generation))
}

/// Atomically writes a [`SealedTmwkBlob`] to disk with mode `0600`.
pub fn write_sealed_blob(path: &Path, blob: &SealedTmwkBlob) -> Result<(), SealingError> {
    let encoded = serde_json::to_vec_pretty(blob)?;
    let tmp_path = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, &encoded)?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Reads a [`SealedTmwkBlob`] from disk.
pub fn read_sealed_blob(path: &Path) -> Result<SealedTmwkBlob, SealingError> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn sealed_tmwk_aad(
    measurement_hex: &str,
    tmwk_generation: u32,
    root_key_select: u32,
    guest_field_select: u64,
    vmpl: u32,
) -> String {
    format!(
        "codewire-sev-snp-sealed-tmwk-v1:{measurement_hex}:{tmwk_generation}:{root_key_select}:{guest_field_select:016x}:{vmpl}"
    )
}

/// Linux `/dev/sev-guest` `SNP_GET_DERIVED_KEY` hardware sealer.
#[cfg(target_os = "linux")]
pub struct SevSnpMsgKeyReqSealer {
    device_path: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl Default for SevSnpMsgKeyReqSealer {
    fn default() -> Self {
        Self {
            device_path: std::path::PathBuf::from(
                codewire_vmm_guest_probe::confidential::sev_guest::SEV_GUEST_DEVICE_PATH,
            ),
        }
    }
}

#[cfg(target_os = "linux")]
impl HardwareSealer for SevSnpMsgKeyReqSealer {
    fn derive_sealing_key(
        &self,
        request: &SealingKeyRequest,
    ) -> Result<Zeroizing<[u8; 32]>, SealingError> {
        use std::fs::OpenOptions;
        use std::os::fd::AsRawFd as _;

        // Linux UAPI `<linux/sev-guest.h>`:
        // `#define SNP_GET_DERIVED_KEY _IOWR('S', 0x1, struct snp_guest_request_ioctl)`
        // sizeof(snp_guest_request_ioctl) == 32 bytes -> 0xC020_5301.
        const SNP_GET_DERIVED_KEY: libc::Ioctl = 0xC020_5301_u32 as libc::Ioctl;

        #[repr(C)]
        struct SnpDerivedKeyReq {
            root_key_select: u32,
            rsvd: u32,
            guest_field_select: u64,
            vmpl: u32,
            guest_svn: u32,
            tcb_version: u64,
        }

        #[repr(C)]
        struct SnpDerivedKeyResp {
            status: u32,
            rsvd: [u8; 28],
            data: [u8; 32],
        }

        #[repr(C)]
        struct SnpGuestRequestIoctl {
            msg_version: u8,
            pad: [u8; 7],
            req_data: u64,
            resp_data: u64,
            exitinfo: u64,
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.device_path)
            .map_err(|err| SealingError::HardwareDerivation(format!("open device: {err}")))?;

        let req = SnpDerivedKeyReq {
            root_key_select: request.root_key_select,
            rsvd: 0,
            guest_field_select: request.guest_field_select,
            vmpl: request.vmpl,
            guest_svn: request.guest_svn,
            tcb_version: request.tcb_version,
        };
        let mut resp = SnpDerivedKeyResp {
            status: 0,
            rsvd: [0u8; 28],
            data: [0u8; 32],
        };
        let mut ioctl_arg = SnpGuestRequestIoctl {
            msg_version: 1,
            pad: [0u8; 7],
            req_data: (&raw const req) as usize as u64,
            resp_data: (&raw mut resp) as usize as u64,
            exitinfo: 0,
        };

        // SAFETY: `file` is an open `/dev/sev-guest` descriptor; `ioctl_arg`
        // matches the Linux `snp_guest_request_ioctl` C ABI layout; `req` (32B)
        // and `resp` (64B) are stack-allocated, properly aligned, and disjoint.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), SNP_GET_DERIVED_KEY, &mut ioctl_arg) };
        if rc != 0 {
            return Err(SealingError::HardwareDerivation(format!(
                "SNP_GET_DERIVED_KEY ioctl failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if ioctl_arg.exitinfo != 0 || resp.status != 0 {
            return Err(SealingError::HardwareDerivation(format!(
                "AMD SP returned exitinfo={:#x} status={:#x}",
                ioctl_arg.exitinfo, resp.status
            )));
        }
        if resp.data.iter().all(|&b| b == 0) {
            return Err(SealingError::HardwareDerivation(
                "AMD SP returned all-zero derived key".to_owned(),
            ));
        }
        let derived = Zeroizing::new(resp.data);
        resp.data.zeroize();
        Ok(derived)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    struct SimulatedSevHardware {
        vcek_seed: [u8; 32],
        measurement_hex: String,
    }

    impl HardwareSealer for SimulatedSevHardware {
        fn derive_sealing_key(
            &self,
            request: &SealingKeyRequest,
        ) -> Result<Zeroizing<[u8; 32]>, SealingError> {
            let mut hasher = Sha256::new();
            hasher.update(self.vcek_seed);
            hasher.update(self.measurement_hex.as_bytes());
            hasher.update(request.root_key_select.to_le_bytes());
            hasher.update(request.guest_field_select.to_le_bytes());
            hasher.update(request.vmpl.to_le_bytes());
            let digest: [u8; 32] = hasher.finalize().into();
            Ok(Zeroizing::new(digest))
        }
    }

    fn meas(ch: char) -> String {
        std::iter::repeat_n(ch, 96).collect()
    }

    #[test]
    fn seal_unseal_round_trip_and_disk_persistence() {
        let m_v1 = meas('a');
        let hw = SimulatedSevHardware {
            vcek_seed: [0x11; 32],
            measurement_hex: m_v1.clone(),
        };
        let tmwk = Tmwk::generate(1);
        let blob = seal_tmwk(&hw, &m_v1, &tmwk, SealingKeyRequest::default()).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tmwk-v1.sealed.json");
        write_sealed_blob(&path, &blob).unwrap();
        let loaded = read_sealed_blob(&path).unwrap();

        let unsealed = unseal_tmwk(&hw, &m_v1, &loaded).unwrap();
        assert_eq!(unsealed.generation(), 1);
        assert_eq!(unsealed.as_bytes(), tmwk.as_bytes());
    }

    #[test]
    fn unseal_refuses_different_measurement_or_different_cpu_vcek() {
        let m_v1 = meas('a');
        let m_v2 = meas('b');
        let hw_v1 = SimulatedSevHardware {
            vcek_seed: [0x11; 32],
            measurement_hex: m_v1.clone(),
        };
        let tmwk = Tmwk::generate(1);
        let blob = seal_tmwk(&hw_v1, &m_v1, &tmwk, SealingKeyRequest::default()).unwrap();

        // Different measurement is rejected before key derivation.
        let hw_v2 = SimulatedSevHardware {
            vcek_seed: [0x11; 32],
            measurement_hex: m_v2.clone(),
        };
        assert!(matches!(
            unseal_tmwk(&hw_v2, &m_v2, &blob),
            Err(SealingError::MeasurementMismatch { .. })
        ));

        // Same measurement on a different CPU (different VCEK) fails AEAD tag.
        let other_cpu = SimulatedSevHardware {
            vcek_seed: [0x22; 32],
            measurement_hex: m_v1.clone(),
        };
        assert!(matches!(
            unseal_tmwk(&other_cpu, &m_v1, &blob),
            Err(SealingError::UnsealFailed)
        ));
    }

    #[test]
    fn unseal_refuses_weakened_root_key_field_select_or_nonzero_vmpl() {
        let m_v1 = meas('a');
        let hw = SimulatedSevHardware {
            vcek_seed: [0x11; 32],
            measurement_hex: m_v1.clone(),
        };
        let tmwk = Tmwk::generate(1);
        let valid_blob = seal_tmwk(&hw, &m_v1, &tmwk, SealingKeyRequest::default()).unwrap();

        let mut bad_root = valid_blob.clone();
        bad_root.root_key_select = 1; // VMRK instead of VCEK
        assert!(matches!(
            unseal_tmwk(&hw, &m_v1, &bad_root),
            Err(SealingError::InsecureSealingPolicy(_))
        ));

        let mut bad_fields = valid_blob.clone();
        bad_fields.guest_field_select = SNP_FIELD_POLICY; // missing MEASUREMENT & TCB
        assert!(matches!(
            unseal_tmwk(&hw, &m_v1, &bad_fields),
            Err(SealingError::InsecureSealingPolicy(_))
        ));

        let mut bad_vmpl = valid_blob;
        bad_vmpl.vmpl = 1;
        assert!(matches!(
            unseal_tmwk(&hw, &m_v1, &bad_vmpl),
            Err(SealingError::InsecureSealingPolicy(_))
        ));
    }
}
