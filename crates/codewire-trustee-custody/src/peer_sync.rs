//! RA-TLS peer join (`M_v1 <-> M_v1`) and signed upgrade handoff (`M_v1 -> M_v2`).
//!
//! Peers prove their SEV-SNP hardware identity by placing
//! `SHA-256("codewire-trustee-ra-tls-v1" || ephemeral_p256_pubkey)` in
//! `REPORT_DATA[0..32]` and a single-use server challenge nonce in
//! `REPORT_DATA[32..64]`. After verifying `policy_debug_allowed == false`,
//! `policy_migrate_ma == false`, `vmpl == 0`, the AMD VCEK report signature
//! chain, and either exact measurement equality (`M_v1 == M_v1`) or an M-of-N
//! maintainer-signed [`UpgradeManifest`] (`M_v1 -> M_v2`), the donor encrypts
//! `TMWK` directly to the peer's attested ephemeral P-256 key via ECDH-ES +
//! AES-256-GCM so `TMWK` enters peer SEV-SNP RAM without ever leaving TEE RAM.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
pub use codewire_vmm_guest_probe::confidential::sev_guest::{SNP_REPORT_LEN, SnpAttestationReport};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{PublicKey, SecretKey};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::sealing::validate_measurement_hex;
use crate::tmwk::{GCM_NONCE_BYTES, GCM_TAG_BYTES, TMWK_BYTES, Tmwk};

/// Domain-separation prefix hashed with the peer's ephemeral P-256 public key
/// into SEV-SNP `REPORT_DATA[0..32]`.
pub const RA_TLS_PUBKEY_DOMAIN: &[u8] = b"codewire-trustee-ra-tls-v1";
/// AMD SEV-SNP Guest Policy bit 19 (`DEBUG` allowed). Must be 0.
pub const SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;
/// AMD SEV-SNP Guest Policy bit 18 (`MIGRATE_MA` allowed). Must be 0.
pub const SNP_POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;
/// Default challenge nonce lifetime (seconds).
pub const CHALLENGE_TTL_SECS: u64 = 60;
/// Maximum number of pending peer join challenges kept in RAM.
pub const MAX_PENDING_CHALLENGES: usize = 256;
/// Current schema version for signed upgrade manifests.
pub const UPGRADE_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum PeerSyncError {
    #[error("ephemeral P-256 key error: {0}")]
    KeyPair(&'static str),
    #[error("invalid peer challenge nonce")]
    InvalidChallenge,
    #[error("peer challenge expired or already consumed")]
    ChallengeUnknownOrExpired,
    #[error("invalid SEV-SNP attestation report: {0}")]
    InvalidReport(String),
    #[error("SEV-SNP guest policy forbids debug and migration (policy={0:#x})")]
    ForbiddenGuestPolicy(u64),
    #[error("SEV-SNP report_data does not match attested ephemeral pubkey and challenge")]
    ReportDataMismatch,
    #[error("AMD VCEK signature verification failed: {0}")]
    VcekVerificationFailed(String),
    #[error("peer measurement {peer} does not match local measurement {local}")]
    MeasurementMismatch { local: String, peer: String },
    #[error("upgrade manifest rejected: {0}")]
    UpgradeRejected(String),
    #[error("TMWK peer transfer encryption failed")]
    TransferEncryptFailed,
    #[error("TMWK peer transfer decryption failed")]
    TransferDecryptFailed,
}

/// Ephemeral P-256 keypair held strictly inside SEV-SNP RAM for receiving
/// `TMWK` over RA-TLS peer join or upgrade handoff.
pub struct EphemeralPeerKeypair {
    secret: SecretKey,
}

impl EphemeralPeerKeypair {
    /// Generates a fresh ephemeral P-256 keypair from the guest CSPRNG.
    pub fn generate() -> Result<Self, PeerSyncError> {
        let mut scalar = Zeroizing::new([0u8; 32]);
        for _ in 0..16 {
            rand::rngs::OsRng.fill_bytes(scalar.as_mut());
            if let Ok(secret) = SecretKey::from_slice(scalar.as_slice()) {
                return Ok(Self { secret });
            }
        }
        Err(PeerSyncError::KeyPair("failed to generate P-256 scalar"))
    }

    /// Exports the uncompressed SEC1 public key bytes (65 bytes: `0x04 || x || y`).
    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.secret
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Computes the 64-byte SEV-SNP `REPORT_DATA` binding this keypair and a
    /// donor-issued 32-byte challenge nonce.
    pub fn report_data_for_challenge(&self, challenge_nonce: &[u8; 32]) -> [u8; 64] {
        compute_peer_report_data(&self.public_key_sec1(), challenge_nonce)
    }

    /// Decrypts a [`PeerTmwkTransfer`] payload directly into SEV-SNP RAM.
    pub fn decrypt_tmwk_transfer(
        &self,
        transfer: &PeerTmwkTransfer,
        expected_donor_measurement: &str,
        expected_peer_measurement: &str,
        challenge_nonce: &[u8; 32],
    ) -> Result<Tmwk, PeerSyncError> {
        if transfer.donor_measurement_hex != expected_donor_measurement
            || transfer.peer_measurement_hex != expected_peer_measurement
        {
            return Err(PeerSyncError::TransferDecryptFailed);
        }
        let donor_pub_bytes = STANDARD
            .decode(&transfer.donor_ephemeral_pubkey_b64)
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?;
        let donor_pub = decode_p256_sec1(&donor_pub_bytes)?;
        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), donor_pub.as_affine());
        let kek = derive_peer_transfer_key(
            shared.raw_secret_bytes().as_slice(),
            expected_donor_measurement,
            expected_peer_measurement,
            challenge_nonce,
            transfer.tmwk_generation,
        );

        let nonce: [u8; GCM_NONCE_BYTES] = STANDARD
            .decode(&transfer.nonce_b64)
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?
            .try_into()
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?;
        let tag: [u8; GCM_TAG_BYTES] = STANDARD
            .decode(&transfer.tag_b64)
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?
            .try_into()
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?;
        let mut plaintext = Zeroizing::new(
            STANDARD
                .decode(&transfer.ciphertext_b64)
                .map_err(|_| PeerSyncError::TransferDecryptFailed)?,
        );
        if plaintext.len() != TMWK_BYTES {
            return Err(PeerSyncError::TransferDecryptFailed);
        }

        let aad = transfer_aad(
            expected_donor_measurement,
            expected_peer_measurement,
            challenge_nonce,
            transfer.tmwk_generation,
        );
        let cipher = Aes256Gcm::new_from_slice(kek.as_slice())
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                aad.as_bytes(),
                plaintext.as_mut_slice(),
                Tag::from_slice(&tag),
            )
            .map_err(|_| PeerSyncError::TransferDecryptFailed)?;

        let mut raw = Zeroizing::new([0u8; TMWK_BYTES]);
        raw.copy_from_slice(plaintext.as_slice());
        Ok(Tmwk::from_zeroizing(raw, transfer.tmwk_generation))
    }
}

/// Computes `REPORT_DATA[0..32] = SHA-256(RA_TLS_PUBKEY_DOMAIN || pubkey_sec1)`
/// and `REPORT_DATA[32..64] = challenge_nonce`.
pub fn compute_peer_report_data(pubkey_sec1: &[u8], challenge_nonce: &[u8; 32]) -> [u8; 64] {
    let mut hasher = Sha256::new();
    hasher.update(RA_TLS_PUBKEY_DOMAIN);
    hasher.update(pubkey_sec1);
    let pubkey_hash: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&pubkey_hash);
    out[32..64].copy_from_slice(challenge_nonce);
    out
}

/// Cryptographic verifier for AMD SEV-SNP VCEK certificate chains and report
/// signatures.
pub trait SnpVcekVerifier: Send + Sync {
    fn verify_vcek_signature(
        &self,
        raw_report: &[u8; SNP_REPORT_LEN],
        parsed: &SnpAttestationReport,
    ) -> Result<(), PeerSyncError>;
}

/// Request sent by a joining peer (`M_v1`) to receive `TMWK` over RA-TLS.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerJoinRequest {
    pub challenge_id: String,
    pub peer_ephemeral_pubkey_b64: String,
    pub snp_report_b64: String,
}

/// Request sent by a newer release (`M_v2`) to receive `TMWK` during a signed
/// upgrade handoff (`M_v1 -> M_v2`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeHandoffRequest {
    pub join: PeerJoinRequest,
    pub upgrade_bundle: SignedUpgradeBundle,
}

/// Encrypted `TMWK` transfer payload returned by the donor Trustee node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerTmwkTransfer {
    pub donor_measurement_hex: String,
    pub peer_measurement_hex: String,
    pub tmwk_generation: u32,
    pub donor_ephemeral_pubkey_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub tag_b64: String,
}

/// Canonical upgrade authorization manifest signed by M-of-N maintainers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeManifest {
    pub schema_version: u32,
    pub from_measurement: String,
    pub to_measurement: String,
    pub release_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tcb_fmc: Option<u8>,
    pub min_tcb_bootloader: u8,
    pub min_tcb_tee: u8,
    pub min_tcb_snp: u8,
    pub min_tcb_microcode: u8,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
}

impl UpgradeManifest {
    /// Deterministic canonical JSON bytes covered by maintainer signatures.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PeerSyncError> {
        serde_json::to_vec(self)
            .map_err(|err| PeerSyncError::UpgradeRejected(format!("serialize manifest: {err}")))
    }
}

/// Individual maintainer Ed25519 signature over [`UpgradeManifest::canonical_bytes`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintainerSignature {
    pub key_id: String,
    pub signature_b64: String,
}

/// Upgrade manifest paired with M-of-N maintainer Ed25519 signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedUpgradeBundle {
    pub manifest: UpgradeManifest,
    pub signatures: Vec<MaintainerSignature>,
}

/// Pinned maintainer trust policy baked into the read-only Trustee VM image.
#[derive(Clone, Debug)]
pub struct UpgradeTrustPolicy {
    pub maintainer_pubkeys: BTreeMap<String, [u8; 32]>,
    pub threshold: usize,
}

impl UpgradeTrustPolicy {
    /// Verifies that `bundle` carries at least `self.threshold` distinct valid
    /// maintainer signatures over `bundle.manifest`, is currently valid, binds
    /// `local_measurement -> peer_measurement`, and that the peer's reported
    /// SEV-SNP TCB meets the manifest's minimum floor.
    pub fn verify_upgrade(
        &self,
        bundle: &SignedUpgradeBundle,
        local_measurement: &str,
        peer_report: &SnpAttestationReport,
        now_unix: i64,
    ) -> Result<(), PeerSyncError> {
        if self.threshold == 0 || self.threshold > self.maintainer_pubkeys.len() {
            return Err(PeerSyncError::UpgradeRejected(
                "invalid upgrade threshold policy".to_owned(),
            ));
        }
        let manifest = &bundle.manifest;
        if manifest.schema_version != UPGRADE_MANIFEST_SCHEMA_VERSION {
            return Err(PeerSyncError::UpgradeRejected(format!(
                "unsupported upgrade manifest schema {}",
                manifest.schema_version
            )));
        }
        validate_measurement_hex(&manifest.from_measurement)
            .map_err(|err| PeerSyncError::UpgradeRejected(err.to_string()))?;
        validate_measurement_hex(&manifest.to_measurement)
            .map_err(|err| PeerSyncError::UpgradeRejected(err.to_string()))?;

        if manifest.from_measurement != local_measurement {
            return Err(PeerSyncError::UpgradeRejected(
                "manifest from_measurement does not match local Trustee measurement".to_owned(),
            ));
        }
        let peer_measurement = hex_encode(&peer_report.measurement);
        if manifest.to_measurement != peer_measurement {
            return Err(PeerSyncError::UpgradeRejected(
                "manifest to_measurement does not match peer SEV-SNP measurement".to_owned(),
            ));
        }
        if manifest.expires_at_unix <= manifest.issued_at_unix {
            return Err(PeerSyncError::UpgradeRejected(
                "manifest expiry must be after issued_at".to_owned(),
            ));
        }
        if now_unix < manifest.issued_at_unix || now_unix >= manifest.expires_at_unix {
            return Err(PeerSyncError::UpgradeRejected(
                "upgrade manifest is not active at current time".to_owned(),
            ));
        }
        let tcb = peer_report.reported_tcb;
        if let Some(min_fmc) = manifest.min_tcb_fmc
            && tcb.fmc.is_none_or(|peer_fmc| peer_fmc < min_fmc)
        {
            return Err(PeerSyncError::UpgradeRejected(
                "peer SEV-SNP reported fmcSPL is missing or below manifest minimum".to_owned(),
            ));
        }
        if tcb.bootloader < manifest.min_tcb_bootloader
            || tcb.tee < manifest.min_tcb_tee
            || tcb.snp < manifest.min_tcb_snp
            || tcb.microcode < manifest.min_tcb_microcode
        {
            return Err(PeerSyncError::UpgradeRejected(
                "peer SEV-SNP reported TCB is below manifest minimum".to_owned(),
            ));
        }

        let payload = manifest.canonical_bytes()?;
        let mut valid_signers = BTreeSet::new();
        for entry in &bundle.signatures {
            if valid_signers.contains(&entry.key_id) {
                continue;
            }
            let Some(pubkey_bytes) = self.maintainer_pubkeys.get(&entry.key_id) else {
                continue;
            };
            let Ok(verifying_key) = VerifyingKey::from_bytes(pubkey_bytes) else {
                continue;
            };
            let Ok(sig_bytes) = STANDARD.decode(&entry.signature_b64) else {
                continue;
            };
            let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
                continue;
            };
            let signature = Signature::from_bytes(&sig_arr);
            if verifying_key.verify(&payload, &signature).is_ok() {
                valid_signers.insert(entry.key_id.clone());
            }
        }

        if valid_signers.len() < self.threshold {
            return Err(PeerSyncError::UpgradeRejected(format!(
                "insufficient valid maintainer signatures: got {}, need {}",
                valid_signers.len(),
                self.threshold
            )));
        }
        Ok(())
    }
}

/// Fresh single-use challenge issued by a donor Trustee node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerChallenge {
    pub challenge_id: String,
    pub nonce_b64: String,
    pub expires_in_secs: u64,
}

struct PendingChallenge {
    nonce: [u8; 32],
    expires_at: Instant,
}

/// Bounded in-RAM store of single-use peer join challenges.
pub struct PeerChallengeStore {
    ttl: Duration,
    entries: Mutex<BTreeMap<String, PendingChallenge>>,
}

impl Default for PeerChallengeStore {
    fn default() -> Self {
        Self::new(Duration::from_secs(CHALLENGE_TTL_SECS))
    }
}

impl PeerChallengeStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Issues a fresh single-use 32-byte challenge nonce.
    pub fn issue(&self) -> PeerChallenge {
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let challenge_id = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, pending| pending.expires_at > now);
        while guard.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest_key) = guard.keys().next().cloned() {
                guard.remove(&oldest_key);
            } else {
                break;
            }
        }
        guard.insert(
            challenge_id.clone(),
            PendingChallenge {
                nonce,
                expires_at: now + self.ttl,
            },
        );
        PeerChallenge {
            challenge_id,
            nonce_b64: STANDARD.encode(nonce),
            expires_in_secs: self.ttl.as_secs(),
        }
    }

    /// Atomically consumes a pending challenge nonce (single-use).
    pub fn consume(&self, challenge_id: &str) -> Result<[u8; 32], PeerSyncError> {
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, pending| pending.expires_at > now);
        let Some(entry) = guard.remove(challenge_id) else {
            return Err(PeerSyncError::ChallengeUnknownOrExpired);
        };
        if entry.expires_at <= now {
            return Err(PeerSyncError::ChallengeUnknownOrExpired);
        }
        Ok(entry.nonce)
    }
}

/// Verifies a peer's SEV-SNP report, guest policy (`policy_debug_allowed == false`,
/// `policy_migrate_ma == false`), VCEK signature chain, and `REPORT_DATA`
/// binding, returning the parsed report and peer public key.
pub fn verify_peer_attestation(
    request: &PeerJoinRequest,
    challenge_nonce: &[u8; 32],
    vcek_verifier: &dyn SnpVcekVerifier,
) -> Result<(SnpAttestationReport, PublicKey), PeerSyncError> {
    let pubkey_bytes = STANDARD
        .decode(&request.peer_ephemeral_pubkey_b64)
        .map_err(|_| PeerSyncError::KeyPair("malformed base64 peer pubkey"))?;
    let peer_pubkey = decode_p256_sec1(&pubkey_bytes)?;

    let report_vec = STANDARD
        .decode(&request.snp_report_b64)
        .map_err(|_| PeerSyncError::InvalidReport("malformed base64 SNP report".to_owned()))?;
    let raw_report: [u8; SNP_REPORT_LEN] = report_vec.try_into().map_err(|vec: Vec<u8>| {
        PeerSyncError::InvalidReport(format!(
            "SNP report must be {SNP_REPORT_LEN} bytes (got {})",
            vec.len()
        ))
    })?;
    let parsed = SnpAttestationReport::from_raw_bytes(&raw_report)
        .map_err(|err| PeerSyncError::InvalidReport(err.to_string()))?;

    // Defense-in-depth: explicitly enforce VMPL 0 at the peer attestation boundary.
    if parsed.vmpl != 0 {
        return Err(PeerSyncError::InvalidReport(format!(
            "SEV-SNP peer report VMPL must be 0 (got {})",
            parsed.vmpl
        )));
    }

    // Hard fail-closed policy invariants: debug and migration must be disabled.
    if (parsed.policy & (SNP_POLICY_DEBUG_BIT | SNP_POLICY_MIGRATE_MA_BIT)) != 0 {
        return Err(PeerSyncError::ForbiddenGuestPolicy(parsed.policy));
    }

    let expected_report_data = compute_peer_report_data(&pubkey_bytes, challenge_nonce);
    if parsed.report_data.ct_eq(&expected_report_data).unwrap_u8() != 1 {
        return Err(PeerSyncError::ReportDataMismatch);
    }

    vcek_verifier.verify_vcek_signature(&raw_report, &parsed)?;
    Ok((parsed, peer_pubkey))
}

/// Processes a same-version RA-TLS peer join (`M_v1 <-> M_v1`) and returns the
/// ECDH-ES encrypted `TMWK` transfer payload.
pub fn authorize_same_version_peer_join(
    local_measurement_hex: &str,
    tmwk: &Tmwk,
    request: &PeerJoinRequest,
    challenge_nonce: &[u8; 32],
    vcek_verifier: &dyn SnpVcekVerifier,
) -> Result<PeerTmwkTransfer, PeerSyncError> {
    let (report, peer_pubkey) = verify_peer_attestation(request, challenge_nonce, vcek_verifier)?;
    let peer_measurement_hex = hex_encode(&report.measurement);
    if peer_measurement_hex != local_measurement_hex {
        return Err(PeerSyncError::MeasurementMismatch {
            local: local_measurement_hex.to_owned(),
            peer: peer_measurement_hex,
        });
    }
    encrypt_tmwk_for_peer(
        local_measurement_hex,
        &peer_measurement_hex,
        tmwk,
        &peer_pubkey,
        challenge_nonce,
    )
}

/// Processes a signed upgrade handoff (`M_v1 -> M_v2`), requiring M-of-N
/// maintainer signatures over the upgrade manifest in addition to peer SEV-SNP
/// attestation.
pub fn authorize_signed_upgrade_handoff(
    local_measurement_hex: &str,
    tmwk: &Tmwk,
    request: &UpgradeHandoffRequest,
    challenge_nonce: &[u8; 32],
    vcek_verifier: &dyn SnpVcekVerifier,
    upgrade_policy: &UpgradeTrustPolicy,
    now_unix: i64,
) -> Result<PeerTmwkTransfer, PeerSyncError> {
    let (report, peer_pubkey) =
        verify_peer_attestation(&request.join, challenge_nonce, vcek_verifier)?;
    upgrade_policy.verify_upgrade(
        &request.upgrade_bundle,
        local_measurement_hex,
        &report,
        now_unix,
    )?;
    let peer_measurement_hex = hex_encode(&report.measurement);
    encrypt_tmwk_for_peer(
        local_measurement_hex,
        &peer_measurement_hex,
        tmwk,
        &peer_pubkey,
        challenge_nonce,
    )
}

fn encrypt_tmwk_for_peer(
    donor_measurement_hex: &str,
    peer_measurement_hex: &str,
    tmwk: &Tmwk,
    peer_pubkey: &PublicKey,
    challenge_nonce: &[u8; 32],
) -> Result<PeerTmwkTransfer, PeerSyncError> {
    let donor_ephemeral = EphemeralPeerKeypair::generate()?;
    let shared = p256::ecdh::diffie_hellman(
        donor_ephemeral.secret.to_nonzero_scalar(),
        peer_pubkey.as_affine(),
    );
    let kek = derive_peer_transfer_key(
        shared.raw_secret_bytes().as_slice(),
        donor_measurement_hex,
        peer_measurement_hex,
        challenge_nonce,
        tmwk.generation(),
    );
    let mut nonce = [0u8; GCM_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let aad = transfer_aad(
        donor_measurement_hex,
        peer_measurement_hex,
        challenge_nonce,
        tmwk.generation(),
    );
    let cipher = Aes256Gcm::new_from_slice(kek.as_slice())
        .map_err(|_| PeerSyncError::TransferEncryptFailed)?;
    let mut ciphertext = tmwk.as_bytes().to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_bytes(), &mut ciphertext)
        .map_err(|_| PeerSyncError::TransferEncryptFailed)?;

    Ok(PeerTmwkTransfer {
        donor_measurement_hex: donor_measurement_hex.to_owned(),
        peer_measurement_hex: peer_measurement_hex.to_owned(),
        tmwk_generation: tmwk.generation(),
        donor_ephemeral_pubkey_b64: STANDARD.encode(donor_ephemeral.public_key_sec1()),
        nonce_b64: STANDARD.encode(nonce),
        ciphertext_b64: STANDARD.encode(ciphertext),
        tag_b64: STANDARD.encode(tag),
    })
}

fn decode_p256_sec1(bytes: &[u8]) -> Result<PublicKey, PeerSyncError> {
    let point = p256::elliptic_curve::sec1::Sec1Point::<p256::NistP256>::from_bytes(bytes)
        .map_err(|_| PeerSyncError::KeyPair("invalid SEC1 P-256 public key"))?;
    Option::<PublicKey>::from(PublicKey::from_sec1_point(&point))
        .ok_or(PeerSyncError::KeyPair("point not on P-256 curve"))
}

fn derive_peer_transfer_key(
    shared_secret: &[u8],
    donor_measurement_hex: &str,
    peer_measurement_hex: &str,
    challenge_nonce: &[u8; 32],
    tmwk_generation: u32,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"codewire-trustee-tmwk-transfer-v1");
    hasher.update(shared_secret);
    hasher.update(donor_measurement_hex.as_bytes());
    hasher.update(peer_measurement_hex.as_bytes());
    hasher.update(challenge_nonce);
    hasher.update(tmwk_generation.to_be_bytes());
    let key: [u8; 32] = hasher.finalize().into();
    Zeroizing::new(key)
}

fn transfer_aad(
    donor_measurement_hex: &str,
    peer_measurement_hex: &str,
    challenge_nonce: &[u8; 32],
    tmwk_generation: u32,
) -> String {
    format!(
        "codewire-tmwk-transfer-v1:{donor_measurement_hex}:{peer_measurement_hex}:{}:{tmwk_generation}",
        hex_encode(challenge_nonce)
    )
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    struct AcceptAllVcek;

    impl SnpVcekVerifier for AcceptAllVcek {
        fn verify_vcek_signature(
            &self,
            _raw_report: &[u8; SNP_REPORT_LEN],
            _parsed: &SnpAttestationReport,
        ) -> Result<(), PeerSyncError> {
            Ok(())
        }
    }

    fn make_report_bytes(
        measurement: [u8; 48],
        report_data: [u8; 64],
        policy: u64,
        tcb: [u8; 4],
    ) -> [u8; SNP_REPORT_LEN] {
        let mut raw = [0u8; SNP_REPORT_LEN];
        raw[0x000..0x004].copy_from_slice(&5u32.to_le_bytes());
        raw[0x008..0x010].copy_from_slice(&policy.to_le_bytes());
        raw[0x030..0x034].copy_from_slice(&0u32.to_le_bytes()); // vmpl 0
        raw[0x050..0x090].copy_from_slice(&report_data);
        raw[0x090..0x0c0].copy_from_slice(&measurement);
        // Genoa reported_tcb layout: [bootloader, tee, 0,0,0,0, snp, microcode]
        raw[0x180] = tcb[0];
        raw[0x181] = tcb[1];
        raw[0x186] = tcb[2];
        raw[0x187] = tcb[3];
        raw[0x188] = 0x19; // Genoa family
        raw
    }

    #[test]
    fn same_version_ra_tls_peer_join_transfers_tmwk_into_ram() {
        let m_v1 = [0xaa; 48];
        let m_v1_hex = hex_encode(&m_v1);
        let donor_tmwk = Tmwk::generate(1);
        let challenges = PeerChallengeStore::default();
        let challenge = challenges.issue();
        let nonce: [u8; 32] = STANDARD
            .decode(&challenge.nonce_b64)
            .unwrap()
            .try_into()
            .unwrap();

        let peer_kp = EphemeralPeerKeypair::generate().unwrap();
        let report_data = peer_kp.report_data_for_challenge(&nonce);
        let report_bytes = make_report_bytes(m_v1, report_data, 0x30000, [4, 2, 12, 99]);

        let req = PeerJoinRequest {
            challenge_id: challenge.challenge_id.clone(),
            peer_ephemeral_pubkey_b64: STANDARD.encode(peer_kp.public_key_sec1()),
            snp_report_b64: STANDARD.encode(report_bytes),
        };
        let consumed = challenges.consume(&req.challenge_id).unwrap();
        let transfer = authorize_same_version_peer_join(
            &m_v1_hex,
            &donor_tmwk,
            &req,
            &consumed,
            &AcceptAllVcek,
        )
        .unwrap();

        let received = peer_kp
            .decrypt_tmwk_transfer(&transfer, &m_v1_hex, &m_v1_hex, &nonce)
            .unwrap();
        assert_eq!(received.as_bytes(), donor_tmwk.as_bytes());
        assert_eq!(received.generation(), donor_tmwk.generation());

        // Replaying the same challenge ID fails closed.
        assert!(matches!(
            challenges.consume(&req.challenge_id),
            Err(PeerSyncError::ChallengeUnknownOrExpired)
        ));
    }

    #[test]
    fn rejects_debug_enabled_guest_and_measurement_mismatch() {
        let m_v1 = [0xaa; 48];
        let m_v2 = [0xbb; 48];
        let m_v1_hex = hex_encode(&m_v1);
        let donor_tmwk = Tmwk::generate(1);
        let nonce = [0x55; 32];
        let peer_kp = EphemeralPeerKeypair::generate().unwrap();
        let report_data = peer_kp.report_data_for_challenge(&nonce);

        // policy_debug_allowed = true (bit 19 set) must be refused.
        let debug_report = make_report_bytes(
            m_v1,
            report_data,
            0x30000 | SNP_POLICY_DEBUG_BIT,
            [4, 2, 12, 99],
        );
        let req_debug = PeerJoinRequest {
            challenge_id: "c1".to_owned(),
            peer_ephemeral_pubkey_b64: STANDARD.encode(peer_kp.public_key_sec1()),
            snp_report_b64: STANDARD.encode(debug_report),
        };
        assert!(matches!(
            authorize_same_version_peer_join(
                &m_v1_hex,
                &donor_tmwk,
                &req_debug,
                &nonce,
                &AcceptAllVcek
            ),
            Err(PeerSyncError::ForbiddenGuestPolicy(_))
        ));

        // Different measurement without signed upgrade bundle must be refused.
        let m2_report = make_report_bytes(m_v2, report_data, 0x30000, [4, 2, 12, 99]);
        let req_m2 = PeerJoinRequest {
            challenge_id: "c2".to_owned(),
            peer_ephemeral_pubkey_b64: STANDARD.encode(peer_kp.public_key_sec1()),
            snp_report_b64: STANDARD.encode(m2_report),
        };
        assert!(matches!(
            authorize_same_version_peer_join(
                &m_v1_hex,
                &donor_tmwk,
                &req_m2,
                &nonce,
                &AcceptAllVcek
            ),
            Err(PeerSyncError::MeasurementMismatch { .. })
        ));

        // Non-zero VMPL must be refused.
        let mut nonzero_vmpl = make_report_bytes(m_v1, report_data, 0x30000, [4, 2, 12, 99]);
        nonzero_vmpl[0x030..0x034].copy_from_slice(&1u32.to_le_bytes());
        let req_vmpl = PeerJoinRequest {
            challenge_id: "c3".to_owned(),
            peer_ephemeral_pubkey_b64: STANDARD.encode(peer_kp.public_key_sec1()),
            snp_report_b64: STANDARD.encode(nonzero_vmpl),
        };
        assert!(matches!(
            authorize_same_version_peer_join(
                &m_v1_hex,
                &donor_tmwk,
                &req_vmpl,
                &nonce,
                &AcceptAllVcek
            ),
            Err(PeerSyncError::InvalidReport(_))
        ));
    }

    #[test]
    fn signed_upgrade_handoff_enforces_m_of_n_threshold_and_expiry() {
        let m_v1 = [0xaa; 48];
        let m_v2 = [0xbb; 48];
        let m_v1_hex = hex_encode(&m_v1);
        let m_v2_hex = hex_encode(&m_v2);
        let donor_tmwk = Tmwk::generate(1);
        let nonce = [0x77; 32];
        let peer_kp = EphemeralPeerKeypair::generate().unwrap();
        let report_data = peer_kp.report_data_for_challenge(&nonce);
        let report_bytes = make_report_bytes(m_v2, report_data, 0x30000, [4, 2, 12, 99]);

        let k1 = SigningKey::from_bytes(&[1u8; 32]);
        let k2 = SigningKey::from_bytes(&[2u8; 32]);
        let k3 = SigningKey::from_bytes(&[3u8; 32]);
        let mut pubkeys = BTreeMap::new();
        pubkeys.insert("m1".to_owned(), k1.verifying_key().to_bytes());
        pubkeys.insert("m2".to_owned(), k2.verifying_key().to_bytes());
        pubkeys.insert("m3".to_owned(), k3.verifying_key().to_bytes());
        let policy = UpgradeTrustPolicy {
            maintainer_pubkeys: pubkeys,
            threshold: 2,
        };

        let manifest = UpgradeManifest {
            schema_version: 1,
            from_measurement: m_v1_hex.clone(),
            to_measurement: m_v2_hex.clone(),
            release_version: "v2.0.0".to_owned(),
            min_tcb_fmc: None,
            min_tcb_bootloader: 4,
            min_tcb_tee: 2,
            min_tcb_snp: 12,
            min_tcb_microcode: 90,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
        };
        let payload = manifest.canonical_bytes().unwrap();
        let sig1 = MaintainerSignature {
            key_id: "m1".to_owned(),
            signature_b64: STANDARD.encode(k1.sign(&payload).to_bytes()),
        };
        let sig2 = MaintainerSignature {
            key_id: "m2".to_owned(),
            signature_b64: STANDARD.encode(k2.sign(&payload).to_bytes()),
        };

        let join = PeerJoinRequest {
            challenge_id: "u1".to_owned(),
            peer_ephemeral_pubkey_b64: STANDARD.encode(peer_kp.public_key_sec1()),
            snp_report_b64: STANDARD.encode(report_bytes),
        };

        // Duplicate signature from the same maintainer does NOT satisfy 2-of-3.
        let dup_req = UpgradeHandoffRequest {
            join: join.clone(),
            upgrade_bundle: SignedUpgradeBundle {
                manifest: manifest.clone(),
                signatures: vec![sig1.clone(), sig1.clone()],
            },
        };
        assert!(matches!(
            authorize_signed_upgrade_handoff(
                &m_v1_hex,
                &donor_tmwk,
                &dup_req,
                &nonce,
                &AcceptAllVcek,
                &policy,
                1_700_000_100,
            ),
            Err(PeerSyncError::UpgradeRejected(_))
        ));

        // Expired manifest is rejected.
        let valid_req = UpgradeHandoffRequest {
            join,
            upgrade_bundle: SignedUpgradeBundle {
                manifest,
                signatures: vec![sig1, sig2],
            },
        };
        assert!(matches!(
            authorize_signed_upgrade_handoff(
                &m_v1_hex,
                &donor_tmwk,
                &valid_req,
                &nonce,
                &AcceptAllVcek,
                &policy,
                1_700_086_401,
            ),
            Err(PeerSyncError::UpgradeRejected(_))
        ));

        // Valid 2-of-3 active manifest transfers TMWK cleanly into v2 RAM.
        let transfer = authorize_signed_upgrade_handoff(
            &m_v1_hex,
            &donor_tmwk,
            &valid_req,
            &nonce,
            &AcceptAllVcek,
            &policy,
            1_700_000_100,
        )
        .unwrap();
        let received = peer_kp
            .decrypt_tmwk_transfer(&transfer, &m_v1_hex, &m_v2_hex, &nonce)
            .unwrap();
        assert_eq!(received.as_bytes(), donor_tmwk.as_bytes());
    }

    #[test]
    fn upgrade_trust_policy_enforces_turin_min_tcb_fmc() {
        let m_v1 = [0x11u8; 48];
        let m_v2 = [0x22u8; 48];
        let m_v1_hex = hex_encode(&m_v1);
        let m_v2_hex = hex_encode(&m_v2);

        let k1 = SigningKey::from_bytes(&[1u8; 32]);
        let mut pubkeys = BTreeMap::new();
        pubkeys.insert("m1".to_owned(), k1.verifying_key().to_bytes());
        let policy = UpgradeTrustPolicy {
            maintainer_pubkeys: pubkeys,
            threshold: 1,
        };

        let manifest = UpgradeManifest {
            schema_version: 1,
            from_measurement: m_v1_hex.clone(),
            to_measurement: m_v2_hex,
            release_version: "v2.1.0".to_owned(),
            min_tcb_fmc: Some(2),
            min_tcb_bootloader: 4,
            min_tcb_tee: 2,
            min_tcb_snp: 12,
            min_tcb_microcode: 90,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
        };
        let payload = manifest.canonical_bytes().unwrap();
        let sig1 = MaintainerSignature {
            key_id: "m1".to_owned(),
            signature_b64: STANDARD.encode(k1.sign(&payload).to_bytes()),
        };
        let bundle = SignedUpgradeBundle {
            manifest,
            signatures: vec![sig1],
        };

        // 1. Non-Turin report (fmc = None) fails closed when min_tcb_fmc is set.
        let genoa_raw = make_report_bytes(m_v2, [0u8; 64], 0x30000, [4, 2, 12, 99]);
        let genoa_report = SnpAttestationReport::from_raw_bytes(&genoa_raw).unwrap();
        assert!(matches!(
            policy.verify_upgrade(&bundle, &m_v1_hex, &genoa_report, 1_700_000_100),
            Err(PeerSyncError::UpgradeRejected(_))
        ));

        // 2. Turin report with fmc = 1 (< min_tcb_fmc = 2) fails closed.
        let mut turin_low_raw = [0u8; SNP_REPORT_LEN];
        turin_low_raw[0x000..0x004].copy_from_slice(&3u32.to_le_bytes());
        turin_low_raw[0x008..0x010].copy_from_slice(&0x30000u64.to_le_bytes());
        turin_low_raw[0x090..0x0c0].copy_from_slice(&m_v2);
        turin_low_raw[0x180] = 1; // fmc
        turin_low_raw[0x181] = 4; // bl
        turin_low_raw[0x182] = 2; // tee
        turin_low_raw[0x183] = 12; // snp
        turin_low_raw[0x187] = 99; // ucode
        turin_low_raw[0x188] = 0x1a; // Turin
        let turin_low_report = SnpAttestationReport::from_raw_bytes(&turin_low_raw).unwrap();
        assert_eq!(turin_low_report.reported_tcb.fmc, Some(1));
        assert!(matches!(
            policy.verify_upgrade(&bundle, &m_v1_hex, &turin_low_report, 1_700_000_100),
            Err(PeerSyncError::UpgradeRejected(_))
        ));

        // 3. Turin report with fmc = 2 (>= min_tcb_fmc = 2) succeeds.
        turin_low_raw[0x180] = 2;
        let turin_ok_report = SnpAttestationReport::from_raw_bytes(&turin_low_raw).unwrap();
        assert_eq!(turin_ok_report.reported_tcb.fmc, Some(2));
        policy
            .verify_upgrade(&bundle, &m_v1_hex, &turin_ok_report, 1_700_000_100)
            .unwrap();
    }
}
