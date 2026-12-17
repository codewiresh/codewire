//! In-TEE Trustee Master Wrapping Key (`TMWK`) and workspace LUKS DEK custody.
//!
//! Raw 32-byte workspace LUKS DEKs are generated strictly inside SEV-SNP RAM,
//! AEAD-wrapped under `TMWK` (`AES-256-GCM`) with AAD bound to the canonical
//! environment UUID, key version, and `TMWK` generation, and persisted only as
//! ciphertext in untrusted Postgres/OpenBao storage.

use std::fmt;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Exact byte length of the Trustee Master Wrapping Key (`TMWK`).
pub const TMWK_BYTES: usize = 32;
/// Exact byte length of a workspace LUKS2 data encryption key (`DEK`).
pub const DEK_BYTES: usize = 32;
/// AES-256-GCM 96-bit nonce length.
pub const GCM_NONCE_BYTES: usize = 12;
/// AES-256-GCM 128-bit authentication tag length.
pub const GCM_TAG_BYTES: usize = 16;
/// Current schema version for AEAD-wrapped DEK envelopes.
pub const WRAPPED_DEK_SCHEMA_VERSION: u32 = 1;
/// Canonical KBS resource prefix for workspace LUKS keys.
pub const KBS_DEK_RESOURCE_PREFIX: &str = "default/codewire-workspace-luks";

#[derive(Debug, thiserror::Error)]
pub enum CustodyCryptoError {
    #[error("environment ID must be a canonical lowercase UUID")]
    InvalidEnvironmentId,
    #[error("unsupported wrapped DEK schema version {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("TMWK generation mismatch: expected {expected}, envelope carries {actual}")]
    GenerationMismatch { expected: u32, actual: u32 },
    #[error("wrapped DEK envelope field {0} is malformed")]
    MalformedField(&'static str),
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD decryption or authentication failed")]
    DecryptFailed,
    #[error("unwrapped DEK length must be {DEK_BYTES} bytes")]
    InvalidDekLength,
    #[error("unwrapped DEK SHA-256 digest does not match envelope fingerprint")]
    FingerprintMismatch,
}

/// 32-byte Trustee Master Wrapping Key held strictly inside SEV-SNP RAM.
///
/// Implements redacted [`fmt::Debug`] so key bytes can never be logged.
#[derive(Clone)]
pub struct Tmwk {
    bytes: Zeroizing<[u8; TMWK_BYTES]>,
    generation: u32,
}

impl fmt::Debug for Tmwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tmwk")
            .field("generation", &self.generation)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl Tmwk {
    /// Generates a fresh 32-byte `TMWK` inside SEV-SNP RAM from the OS CSPRNG.
    pub fn generate(generation: u32) -> Self {
        let mut raw = Zeroizing::new([0u8; TMWK_BYTES]);
        rand::rngs::OsRng.fill_bytes(raw.as_mut());
        Self {
            bytes: raw,
            generation,
        }
    }

    /// Reconstructs a `TMWK` from decrypted key bytes (unsealed via
    /// `MSG_KEY_REQ` or received over RA-TLS peer join).
    pub fn from_bytes(bytes: [u8; TMWK_BYTES], generation: u32) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            generation,
        }
    }

    /// Reconstructs a `TMWK` from an already-`Zeroizing` 32-byte buffer without
    /// introducing an unzeroized stack copy.
    pub fn from_zeroizing(bytes: Zeroizing<[u8; TMWK_BYTES]>, generation: u32) -> Self {
        Self { bytes, generation }
    }

    /// Monotonic generation identifier for rotation and upgrade tracking.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Raw key slice for in-TEE cryptographic operations only.
    pub(crate) fn as_bytes(&self) -> &[u8; TMWK_BYTES] {
        &self.bytes
    }

    /// Generates a fresh 32-byte workspace LUKS DEK in SEV-SNP RAM, computes
    /// its public SHA-256 fingerprint, wraps it under `TMWK` using AES-256-GCM,
    /// and zeroizes the plaintext DEK before returning only public metadata
    /// and the ciphertext envelope.
    pub fn generate_and_wrap_dek(
        &self,
        environment_id: &str,
        key_version: u32,
    ) -> Result<GeneratedDekResult, CustodyCryptoError> {
        validate_canonical_uuid(environment_id)?;
        let mut dek = Zeroizing::new([0u8; DEK_BYTES]);
        rand::rngs::OsRng.fill_bytes(dek.as_mut());
        let envelope = self.wrap_existing_dek(environment_id, key_version, &dek)?;
        let key_uri = format!("kbs:///{KBS_DEK_RESOURCE_PREFIX}/{environment_id}");
        Ok(GeneratedDekResult {
            key_uri,
            key_sha256: envelope.key_sha256.clone(),
            wrapped_dek: envelope,
        })
    }

    /// Wraps a 32-byte DEK in SEV-SNP RAM under `TMWK` with AAD bound to
    /// `(environment_id, key_version, tmwk_generation)`.
    pub fn wrap_existing_dek(
        &self,
        environment_id: &str,
        key_version: u32,
        dek: &[u8; DEK_BYTES],
    ) -> Result<WrappedDekEnvelope, CustodyCryptoError> {
        validate_canonical_uuid(environment_id)?;
        let key_sha256 = hex_sha256(dek);
        let aad = dek_aad(environment_id, key_version, self.generation);
        let mut nonce = [0u8; GCM_NONCE_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let cipher = Aes256Gcm::new_from_slice(self.bytes.as_slice())
            .map_err(|_| CustodyCryptoError::EncryptFailed)?;
        let mut ciphertext = dek.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_bytes(), &mut ciphertext)
            .map_err(|_| CustodyCryptoError::EncryptFailed)?;

        Ok(WrappedDekEnvelope {
            schema_version: WRAPPED_DEK_SCHEMA_VERSION,
            environment_id: environment_id.to_owned(),
            key_version,
            tmwk_generation: self.generation,
            key_sha256,
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(&ciphertext),
            tag_b64: STANDARD.encode(tag),
        })
    }

    /// Unwraps an AEAD-protected DEK inside SEV-SNP RAM, verifying the
    /// authentication tag, AAD binding, and constant-time SHA-256 fingerprint.
    pub fn unwrap_dek(
        &self,
        envelope: &WrappedDekEnvelope,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, CustodyCryptoError> {
        if envelope.schema_version != WRAPPED_DEK_SCHEMA_VERSION {
            return Err(CustodyCryptoError::UnsupportedSchemaVersion(
                envelope.schema_version,
            ));
        }
        validate_canonical_uuid(&envelope.environment_id)?;
        if envelope.tmwk_generation != self.generation {
            return Err(CustodyCryptoError::GenerationMismatch {
                expected: self.generation,
                actual: envelope.tmwk_generation,
            });
        }
        let nonce: [u8; GCM_NONCE_BYTES] = STANDARD
            .decode(&envelope.nonce_b64)
            .map_err(|_| CustodyCryptoError::MalformedField("nonce_b64"))?
            .try_into()
            .map_err(|_| CustodyCryptoError::MalformedField("nonce_b64"))?;
        let tag: [u8; GCM_TAG_BYTES] = STANDARD
            .decode(&envelope.tag_b64)
            .map_err(|_| CustodyCryptoError::MalformedField("tag_b64"))?
            .try_into()
            .map_err(|_| CustodyCryptoError::MalformedField("tag_b64"))?;
        let mut plaintext = Zeroizing::new(
            STANDARD
                .decode(&envelope.ciphertext_b64)
                .map_err(|_| CustodyCryptoError::MalformedField("ciphertext_b64"))?,
        );
        if plaintext.len() != DEK_BYTES {
            return Err(CustodyCryptoError::InvalidDekLength);
        }

        let aad = dek_aad(
            &envelope.environment_id,
            envelope.key_version,
            envelope.tmwk_generation,
        );
        let cipher = Aes256Gcm::new_from_slice(self.bytes.as_slice())
            .map_err(|_| CustodyCryptoError::DecryptFailed)?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                aad.as_bytes(),
                plaintext.as_mut_slice(),
                Tag::from_slice(&tag),
            )
            .map_err(|_| CustodyCryptoError::DecryptFailed)?;

        let mut dek = Zeroizing::new([0u8; DEK_BYTES]);
        dek.copy_from_slice(plaintext.as_slice());

        let computed = hex_sha256(dek.as_slice());
        if computed
            .as_bytes()
            .ct_eq(envelope.key_sha256.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(CustodyCryptoError::FingerprintMismatch);
        }
        Ok(dek)
    }
}

/// Ciphertext-only wrapped workspace DEK persisted in untrusted Postgres or
/// OpenBao storage. Contains zero plaintext key bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedDekEnvelope {
    pub schema_version: u32,
    pub environment_id: String,
    pub key_version: u32,
    pub tmwk_generation: u32,
    pub key_sha256: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub tag_b64: String,
}

/// Public response returned by Trustee to `codewire-orchestration` after
/// generating a workspace LUKS DEK inside SEV-SNP RAM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedDekResult {
    pub key_uri: String,
    pub key_sha256: String,
    pub wrapped_dek: WrappedDekEnvelope,
}

pub(crate) fn validate_canonical_uuid(value: &str) -> Result<(), CustodyCryptoError> {
    let parsed = Uuid::parse_str(value).map_err(|_| CustodyCryptoError::InvalidEnvironmentId)?;
    if parsed.to_string() != value {
        return Err(CustodyCryptoError::InvalidEnvironmentId);
    }
    Ok(())
}

pub(crate) fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn dek_aad(environment_id: &str, key_version: u32, tmwk_generation: u32) -> String {
    format!("codewire-tmwk-dek-v1:{environment_id}:{key_version}:{tmwk_generation}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV_A: &str = "550e8400-e29b-41d4-a716-446655440000";
    const ENV_B: &str = "660e8400-e29b-41d4-a716-446655440001";

    #[test]
    fn generate_wrap_and_unwrap_round_trip() {
        let tmwk = Tmwk::generate(1);
        let generated = tmwk.generate_and_wrap_dek(ENV_A, 1).unwrap();
        assert_eq!(
            generated.key_uri,
            format!("kbs:///default/codewire-workspace-luks/{ENV_A}")
        );
        assert_eq!(generated.key_sha256.len(), 64);
        assert_eq!(generated.wrapped_dek.schema_version, 1);

        let unwrapped = tmwk.unwrap_dek(&generated.wrapped_dek).unwrap();
        assert_eq!(hex_sha256(unwrapped.as_slice()), generated.key_sha256);
    }

    #[test]
    fn rejects_cross_environment_substitution_and_ciphertext_tampering() {
        let tmwk = Tmwk::generate(1);
        let generated = tmwk.generate_and_wrap_dek(ENV_A, 1).unwrap();

        let mut swapped_env = generated.wrapped_dek.clone();
        swapped_env.environment_id = ENV_B.to_owned();
        assert!(matches!(
            tmwk.unwrap_dek(&swapped_env),
            Err(CustodyCryptoError::DecryptFailed)
        ));

        let mut bad_ct = generated.wrapped_dek.clone();
        let mut ct_bytes = STANDARD.decode(&bad_ct.ciphertext_b64).unwrap();
        ct_bytes[0] ^= 0x80;
        bad_ct.ciphertext_b64 = STANDARD.encode(ct_bytes);
        assert!(matches!(
            tmwk.unwrap_dek(&bad_ct),
            Err(CustodyCryptoError::DecryptFailed)
        ));

        let wrong_tmwk = Tmwk::generate(1);
        assert!(matches!(
            wrong_tmwk.unwrap_dek(&generated.wrapped_dek),
            Err(CustodyCryptoError::DecryptFailed)
        ));
    }

    #[test]
    fn rejects_wrong_generation_and_non_canonical_uuid() {
        let tmwk = Tmwk::generate(2);
        assert!(matches!(
            tmwk.generate_and_wrap_dek("not-a-uuid", 1),
            Err(CustodyCryptoError::InvalidEnvironmentId)
        ));
        let generated = tmwk.generate_and_wrap_dek(ENV_A, 1).unwrap();
        let old_tmwk = Tmwk::from_bytes(*tmwk.as_bytes(), 1);
        assert!(matches!(
            old_tmwk.unwrap_dek(&generated.wrapped_dek),
            Err(CustodyCryptoError::GenerationMismatch {
                expected: 1,
                actual: 2
            })
        ));
    }
}
