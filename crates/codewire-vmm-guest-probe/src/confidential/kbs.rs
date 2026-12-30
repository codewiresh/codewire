//! Pure-Rust Trustee KBS RCAR v0 protocol client with `ECDH-ES+A256KW`
//! (`P-256`) + `A256GCM` JWE key unwrapping.
//!
//! Ephemeral P-256 private keys stay strictly inside guest RAM and are zeroized
//! on drop, so even an untrusted or external HTTPS transport never sees
//! unwrapped KBS secrets.

use aes::Aes256;
use aes::cipher::{BlockDecrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::elliptic_curve::sec1::{FromSec1Point, Sec1Point, ToSec1Point};
use p256::{NistP256, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use super::init_data::ConfidentialInitData;
use super::sev_guest::{SnpAttestationReport, SnpReportMetadata};

/// KBS protocol version spoken with Trustee (`kbs/v0`).
pub const KBS_PROTOCOL_VERSION: &str = "0.4.0";
/// JWE key-management algorithm negotiated with Trustee KBS (`ECDH-ES+A256KW`).
pub const JWE_ALG_ECDH_ES_A256KW: &str = "ECDH-ES+A256KW";
/// JWE content encryption algorithm (`A256GCM`).
pub const JWE_ENC_A256GCM: &str = "A256GCM";
/// RFC 3394 default initial value (`0xA6A6A6A6A6A6A6A6`).
const AES_KW_DEFAULT_IV: [u8; 8] = [0xA6; 8];
/// Empty `additional_evidence` JSON string carried in `CompositeEvidence` and
/// embedded verbatim into Trustee KBS's `primary_runtime_data` JSON map.
const ADDITIONAL_EVIDENCE_EMPTY: &str = "{}";

#[derive(Debug, thiserror::Error)]
pub enum KbsError {
    #[error("KBS transport error during {stage}: {message}")]
    Transport {
        stage: &'static str,
        message: String,
    },
    #[error("KBS rejected {stage} with HTTP status {status}")]
    HttpStatus { stage: &'static str, status: u16 },
    #[error("KBS auth response omitted session cookie")]
    MissingSessionCookie,
    #[error("invalid KBS JSON during {stage}: {source}")]
    Json {
        stage: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported KBS challenge hash algorithm {0:?}")]
    UnsupportedHashAlgorithm(String),
    #[error("failed to obtain SEV-SNP report: {0}")]
    Report(String),
    #[error("SEV-SNP report HOST_DATA does not match measured init_data")]
    HostDataMismatch,
    #[error("invalid JWE payload: {0}")]
    InvalidJwe(&'static str),
    #[error("AES-256 key unwrap integrity check failed")]
    KeyUnwrapFailed,
    #[error("AES-256-GCM payload decryption failed")]
    DecryptFailed,
}

/// Hash algorithm selected by Trustee's `/kbs/v0/auth` challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeDataHashAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl RuntimeDataHashAlgorithm {
    fn from_challenge_extra_params(extra_params: &serde_json::Value) -> Result<Self, KbsError> {
        let alg = extra_params
            .get("hash_algorithm")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("sha384");
        match alg {
            "sha256" => Ok(Self::Sha256),
            "sha384" => Ok(Self::Sha384),
            "sha512" => Ok(Self::Sha512),
            other => Err(KbsError::UnsupportedHashAlgorithm(other.to_owned())),
        }
    }

    fn digest_to_report_data(self, payload: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        match self {
            Self::Sha256 => {
                let hash = Sha256::digest(payload);
                out[..32].copy_from_slice(&hash);
            }
            Self::Sha384 => {
                let hash = Sha384::digest(payload);
                out[..48].copy_from_slice(&hash);
            }
            Self::Sha512 => {
                let hash = Sha512::digest(payload);
                out.copy_from_slice(&hash);
            }
        }
        out
    }
}

/// Ephemeral P-256 keypair held strictly inside SEV-SNP guest memory for
/// Trustee KBS JWE (`ECDH-ES+A256KW`) resource wrapping.
pub struct TeeKeyPair {
    secret: SecretKey,
}

impl TeeKeyPair {
    /// Generates a fresh ephemeral P-256 keypair from OS/guest CSPRNG.
    pub fn generate() -> Result<Self, KbsError> {
        let mut scalar_bytes = Zeroizing::new([0u8; 32]);
        for _ in 0..16 {
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, scalar_bytes.as_mut());
            if let Ok(secret) = SecretKey::from_slice(scalar_bytes.as_slice()) {
                return Ok(Self { secret });
            }
        }
        Err(KbsError::InvalidJwe("failed to generate P-256 keypair"))
    }

    /// Exports the public key in Trustee `kbs-types::TeePubKey::EC` JSON form.
    pub fn export_pubkey(&self) -> Result<TeePubKey, KbsError> {
        let point = self.secret.public_key().to_sec1_point(false);
        let x = point
            .x()
            .ok_or(KbsError::InvalidJwe("missing P-256 x coordinate"))?;
        let y = point
            .y()
            .ok_or(KbsError::InvalidJwe("missing P-256 y coordinate"))?;
        Ok(TeePubKey {
            kty: "EC".to_owned(),
            alg: JWE_ALG_ECDH_ES_A256KW.to_owned(),
            crv: "P-256".to_owned(),
            x: URL_SAFE_NO_PAD.encode(x),
            y: URL_SAFE_NO_PAD.encode(y),
        })
    }

    /// Unwraps a Trustee KBS JWE `Response` (`ECDH-ES+A256KW` + `A256GCM`) in
    /// guest memory.
    pub fn unwrap_jwe(
        &self,
        response: &KbsResourceResponse,
    ) -> Result<Zeroizing<Vec<u8>>, KbsError> {
        let protected_bytes = URL_SAFE_NO_PAD
            .decode(&response.protected)
            .map_err(|_| KbsError::InvalidJwe("malformed base64url protected header"))?;
        let header: JweProtectedHeader = serde_json::from_slice(&protected_bytes)
            .map_err(|_| KbsError::InvalidJwe("malformed protected header JSON"))?;
        if header.alg != JWE_ALG_ECDH_ES_A256KW || header.enc != JWE_ENC_A256GCM {
            return Err(KbsError::InvalidJwe("unsupported JWE alg or enc"));
        }
        if header.epk.kty != "EC" || header.epk.crv != "P-256" {
            return Err(KbsError::InvalidJwe("unsupported JWE epk curve"));
        }
        let epk_x: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&header.epk.x)
            .map_err(|_| KbsError::InvalidJwe("malformed epk.x"))?
            .try_into()
            .map_err(|_| KbsError::InvalidJwe("invalid epk.x length"))?;
        let epk_y: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&header.epk.y)
            .map_err(|_| KbsError::InvalidJwe("malformed epk.y"))?
            .try_into()
            .map_err(|_| KbsError::InvalidJwe("invalid epk.y length"))?;
        let epk_point =
            Sec1Point::<NistP256>::from_affine_coordinates(&epk_x.into(), &epk_y.into(), false);
        let epk_public = Option::<PublicKey>::from(PublicKey::from_sec1_point(&epk_point))
            .ok_or(KbsError::InvalidJwe("epk is not on P-256 curve"))?;

        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), epk_public.as_affine());
        let shared_z = Zeroizing::new(shared.raw_secret_bytes().to_vec());
        let kek = concat_kdf_sha256(JWE_ALG_ECDH_ES_A256KW, 32, &shared_z);

        let encrypted_key = URL_SAFE_NO_PAD
            .decode(&response.encrypted_key)
            .map_err(|_| KbsError::InvalidJwe("malformed encrypted_key"))?;
        let cek = aes256_key_unwrap(&kek, &encrypted_key)?;

        let iv_bytes: [u8; 12] = URL_SAFE_NO_PAD
            .decode(&response.iv)
            .map_err(|_| KbsError::InvalidJwe("malformed iv"))?
            .try_into()
            .map_err(|_| KbsError::InvalidJwe("invalid GCM iv length"))?;
        let tag_bytes: [u8; 16] = URL_SAFE_NO_PAD
            .decode(&response.tag)
            .map_err(|_| KbsError::InvalidJwe("malformed tag"))?
            .try_into()
            .map_err(|_| KbsError::InvalidJwe("invalid GCM tag length"))?;
        let mut plaintext = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&response.ciphertext)
                .map_err(|_| KbsError::InvalidJwe("malformed ciphertext"))?,
        );

        let cipher =
            Aes256Gcm::new_from_slice(cek.as_slice()).map_err(|_| KbsError::DecryptFailed)?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&iv_bytes),
                response.protected.as_bytes(),
                plaintext.as_mut_slice(),
                Tag::from_slice(&tag_bytes),
            )
            .map_err(|_| KbsError::DecryptFailed)?;
        Ok(plaintext)
    }
}

/// NIST SP 800-56A Concat KDF (SHA-256), matching `trustee/kbs/src/jwe.rs`.
pub(crate) fn concat_kdf_sha256(alg: &str, target_len: usize, z: &[u8]) -> Zeroizing<[u8; 32]> {
    debug_assert_eq!(target_len, 32);
    let alg_len_bytes = u32::try_from(alg.len()).unwrap_or(0).to_be_bytes();
    let target_bits = u32::try_from(target_len * 8).unwrap_or(256).to_be_bytes();
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(z);
    hasher.update(alg_len_bytes);
    hasher.update(alg.as_bytes());
    hasher.update(0u32.to_be_bytes());
    hasher.update(0u32.to_be_bytes());
    hasher.update(target_bits);
    let digest: [u8; 32] = hasher.finalize().into();
    Zeroizing::new(digest)
}

/// RFC 3394 AES-256 Key Unwrap for a 32-byte CEK (40-byte wrapped ciphertext).
pub(crate) fn aes256_key_unwrap(
    kek: &[u8; 32],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KbsError> {
    if wrapped.len() != 40 {
        return Err(KbsError::InvalidJwe("wrapped CEK must be 40 bytes"));
    }
    let cipher = Aes256::new_from_slice(kek).map_err(|_| KbsError::KeyUnwrapFailed)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[0..8]);
    let mut r = [[0u8; 8]; 4];
    for (idx, slot) in r.iter_mut().enumerate() {
        let start = 8 + idx * 8;
        slot.copy_from_slice(&wrapped[start..start + 8]);
    }

    let n: u64 = 4;
    for j in (0u64..6).rev() {
        for i in (1u64..=n).rev() {
            let t = n * j + i;
            let mut a_xor = u64::from_be_bytes(a) ^ t;
            let mut block = [0u8; 16];
            block[0..8].copy_from_slice(&a_xor.to_be_bytes());
            let r_idx = usize::try_from(i - 1).map_err(|_| KbsError::KeyUnwrapFailed)?;
            block[8..16].copy_from_slice(&r[r_idx]);
            cipher.decrypt_block((&mut block).into());
            a.copy_from_slice(&block[0..8]);
            r[r_idx].copy_from_slice(&block[8..16]);
            a_xor = 0;
            let _ = a_xor;
        }
    }

    // Constant-time compare of the 8-byte RFC 3394 integrity check value.
    let mut diff = 0u8;
    for (lhs, rhs) in a.iter().zip(AES_KW_DEFAULT_IV.iter()) {
        diff |= lhs ^ rhs;
    }
    if diff != 0 {
        return Err(KbsError::KeyUnwrapFailed);
    }

    let mut cek = Zeroizing::new([0u8; 32]);
    for (idx, slot) in r.iter().enumerate() {
        cek[idx * 8..(idx + 1) * 8].copy_from_slice(slot);
    }
    Ok(cek)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeePubKey {
    pub kty: String,
    pub alg: String,
    pub crv: String,
    pub x: String,
    pub y: String,
}

#[derive(Clone, Debug, Serialize)]
struct AuthRequest {
    version: &'static str,
    tee: &'static str,
    #[serde(rename = "extra-params")]
    extra_params: &'static str,
}

#[derive(Clone, Debug, Deserialize)]
struct AuthChallenge {
    nonce: String,
    #[serde(rename = "extra-params", default)]
    extra_params: serde_json::Value,
}

#[derive(Clone, Debug, Serialize)]
struct RuntimeDataPayload<'a> {
    nonce: &'a str,
    #[serde(rename = "tee-pubkey")]
    tee_pubkey: &'a TeePubKey,
}

#[derive(Clone, Debug, Serialize)]
struct InitDataPayload<'a> {
    format: &'static str,
    body: &'a str,
}

#[derive(Clone, Debug, Serialize)]
struct SnpEvidencePayload<'a> {
    attestation_report: &'a SnpAttestationReport,
    cert_chain: Option<()>,
}

#[derive(Clone, Debug, Serialize)]
struct CompositeEvidencePayload<'a> {
    primary_evidence: SnpEvidencePayload<'a>,
    additional_evidence: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
struct AttestRequest<'a> {
    init_data: InitDataPayload<'a>,
    runtime_data: RuntimeDataPayload<'a>,
    tee_evidence: CompositeEvidencePayload<'a>,
}

#[derive(Clone, Debug, Deserialize)]
struct JweEpk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

#[derive(Clone, Debug, Deserialize)]
struct JweProtectedHeader {
    alg: String,
    enc: String,
    epk: JweEpk,
}

/// Wire format of Trustee KBS `GET /kbs/v0/resource/...` JWE response.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KbsResourceResponse {
    pub protected: String,
    pub encrypted_key: String,
    pub iv: String,
    pub ciphertext: String,
    pub tag: String,
}

/// Raw HTTP response returned by a [`KbsTransport`] implementation.
#[derive(Clone, Debug)]
pub struct KbsHttpResponse {
    pub status: u16,
    pub cookie: Option<String>,
    pub body: Vec<u8>,
}

/// HTTPS transport abstraction for Trustee KBS calls (allows TLS-pinned client
/// in production and deterministic mock Trustee tests without sockets).
pub trait KbsTransport {
    fn post_json(
        &mut self,
        url: &str,
        cookie: Option<&str>,
        body: &[u8],
    ) -> Result<KbsHttpResponse, KbsError>;

    fn get(&mut self, url: &str, cookie: &str) -> Result<KbsHttpResponse, KbsError>;
}

/// Computes the 64-byte SEV-SNP `report_data` expected by Trustee KBS for the
/// RCAR handshake: canonical JSON of
/// `{"additional-evidence":"{}","nonce":...,"tee-pubkey":...}` hashed with the
/// challenge's `hash_algorithm`.
///
/// Trustee KBS (`kbs/src/attestation/backend.rs`) builds `primary_runtime_data`
/// with `"additional-evidence": attestation.tee_evidence.additional_evidence`,
/// which is the JSON-encoded string `"{}"` (not a JSON object `{}`).
pub fn compute_rcar_report_data(
    nonce: &str,
    tee_pubkey: &TeePubKey,
    algorithm: RuntimeDataHashAlgorithm,
) -> Result<[u8; 64], KbsError> {
    // Keys are emitted in strict lexicographical order (canonical JSON):
    // `additional-evidence`, `nonce`, `tee-pubkey` (with sorted subkeys
    // `alg`, `crv`, `kty`, `x`, `y`).
    let canonical = serde_json::json!({
        "additional-evidence": ADDITIONAL_EVIDENCE_EMPTY,
        "nonce": nonce,
        "tee-pubkey": {
            "alg": tee_pubkey.alg,
            "crv": tee_pubkey.crv,
            "kty": tee_pubkey.kty,
            "x": tee_pubkey.x,
            "y": tee_pubkey.y,
        },
    });
    let serialized = serde_json::to_vec(&canonical).map_err(|source| KbsError::Json {
        stage: "canonical-runtime-data",
        source,
    })?;
    Ok(algorithm.digest_to_report_data(&serialized))
}

/// Attestation receipt captured from Trustee KBS `POST /kbs/v0/attest` and
/// the guest's hardware SEV-SNP report, delivered once to orchestration's
/// `WorkspaceBindingService` for cryptographic EAR verification (#76, #2321).
pub struct ConfidentialAttestationReceipt {
    ear_token: Zeroizing<String>,
    report_metadata: SnpReportMetadata,
}

impl std::fmt::Debug for ConfidentialAttestationReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfidentialAttestationReceipt")
            .field("ear_token", &"<redacted>")
            .field("report_metadata", &self.report_metadata)
            .finish()
    }
}

impl ConfidentialAttestationReceipt {
    pub fn ear_token(&self) -> &str {
        self.ear_token.as_str()
    }

    pub fn report_metadata(&self) -> &SnpReportMetadata {
        &self.report_metadata
    }

    /// Encodes the receipt as JSON in a zeroizing buffer for the read-only
    /// guest-to-daemon tmpfs handoff.
    pub fn encode_json(&self) -> Result<Zeroizing<Vec<u8>>, KbsError> {
        #[derive(Serialize)]
        struct Wire<'a> {
            ear_token: &'a str,
            report_metadata: &'a SnpReportMetadata,
        }
        serde_json::to_vec(&Wire {
            ear_token: self.ear_token.as_str(),
            report_metadata: &self.report_metadata,
        })
        .map(Zeroizing::new)
        .map_err(|source| KbsError::Json {
            stage: "attestation-receipt",
            source,
        })
    }
}

#[derive(Deserialize)]
struct AttestResponse {
    #[serde(default)]
    token: Option<String>,
}

/// Authenticated Trustee KBS session holding the ephemeral P-256 private key
/// and session cookie in guest RAM.
pub struct KbsSession<T: KbsTransport> {
    base_url: String,
    transport: T,
    keypair: TeeKeyPair,
    cookie: String,
    attestation_receipt: Option<ConfidentialAttestationReceipt>,
}

impl<T: KbsTransport> KbsSession<T> {
    /// Runs the full Trustee KBS RCAR v0 handshake (`POST /kbs/v0/auth` ->
    /// hardware SNP report -> `POST /kbs/v0/attest`).
    pub fn attest_snp<F>(
        mut transport: T,
        init_data: &ConfidentialInitData,
        fetch_report: F,
    ) -> Result<Self, KbsError>
    where
        F: FnOnce([u8; 64]) -> Result<SnpAttestationReport, KbsError>,
    {
        let base_url = init_data.kbs_url.trim_end_matches('/').to_owned();
        let auth_url = format!("{base_url}/kbs/v0/auth");
        let auth_body = serde_json::to_vec(&AuthRequest {
            version: KBS_PROTOCOL_VERSION,
            tee: "snp",
            extra_params: "",
        })
        .map_err(|source| KbsError::Json {
            stage: "auth-request",
            source,
        })?;

        let auth_resp = transport.post_json(&auth_url, None, &auth_body)?;
        if auth_resp.status != 200 {
            return Err(KbsError::HttpStatus {
                stage: "auth",
                status: auth_resp.status,
            });
        }
        let mut cookie = auth_resp.cookie.ok_or(KbsError::MissingSessionCookie)?;
        let challenge: AuthChallenge =
            serde_json::from_slice(&auth_resp.body).map_err(|source| KbsError::Json {
                stage: "auth-challenge",
                source,
            })?;

        let algorithm =
            RuntimeDataHashAlgorithm::from_challenge_extra_params(&challenge.extra_params)?;
        let keypair = TeeKeyPair::generate()?;
        let tee_pubkey = keypair.export_pubkey()?;
        let report_data = compute_rcar_report_data(&challenge.nonce, &tee_pubkey, algorithm)?;
        let report = fetch_report(report_data)?;
        if !report.matches_host_data(&init_data.host_data_bytes()) {
            return Err(KbsError::HostDataMismatch);
        }

        let attest_url = format!("{base_url}/kbs/v0/attest");
        let attest_body = serde_json::to_vec(&AttestRequest {
            init_data: InitDataPayload {
                format: "toml",
                body: init_data.raw_toml(),
            },
            runtime_data: RuntimeDataPayload {
                nonce: &challenge.nonce,
                tee_pubkey: &tee_pubkey,
            },
            tee_evidence: CompositeEvidencePayload {
                primary_evidence: SnpEvidencePayload {
                    attestation_report: &report,
                    cert_chain: None,
                },
                additional_evidence: ADDITIONAL_EVIDENCE_EMPTY,
            },
        })
        .map_err(|source| KbsError::Json {
            stage: "attest-request",
            source,
        })?;

        let attest_resp = transport.post_json(&attest_url, Some(&cookie), &attest_body)?;
        if attest_resp.status != 200 {
            return Err(KbsError::HttpStatus {
                stage: "attest",
                status: attest_resp.status,
            });
        }
        if let Some(updated_cookie) = attest_resp.cookie {
            cookie = updated_cookie;
        }
        let attestation_receipt = serde_json::from_slice::<AttestResponse>(&attest_resp.body)
            .ok()
            .and_then(|parsed| parsed.token)
            .map(|token| token.trim().to_owned())
            .filter(|token| !token.is_empty())
            .map(|token| ConfidentialAttestationReceipt {
                ear_token: Zeroizing::new(token),
                report_metadata: report.to_sanitized_metadata(),
            });
        Ok(Self {
            base_url,
            transport,
            keypair,
            cookie,
            attestation_receipt,
        })
    }

    /// Takes the Trustee EAR attestation receipt captured during `attest_snp`,
    /// leaving `None` in the session.
    pub fn take_attestation_receipt(&mut self) -> Option<ConfidentialAttestationReceipt> {
        self.attestation_receipt.take()
    }

    /// Fetches and decrypts a JWE-wrapped KBS resource (`<repo>/<type>/<tag>`).
    pub fn get_resource(&mut self, resource_path: &str) -> Result<Zeroizing<Vec<u8>>, KbsError> {
        let trimmed = resource_path.trim_start_matches('/');
        let url = format!("{}/kbs/v0/resource/{trimmed}", self.base_url);
        let resp = self.transport.get(&url, &self.cookie)?;
        if resp.status != 200 {
            return Err(KbsError::HttpStatus {
                stage: "get-resource",
                status: resp.status,
            });
        }
        let jwe: KbsResourceResponse =
            serde_json::from_slice(&resp.body).map_err(|source| KbsError::Json {
                stage: "resource-jwe",
                source,
            })?;
        self.keypair.unwrap_jwe(&jwe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

    fn aes256_key_wrap_for_test(kek: &[u8; 32], cek: &[u8; 32]) -> Vec<u8> {
        let cipher = Aes256::new_from_slice(kek).unwrap();
        let mut a = AES_KW_DEFAULT_IV;
        let mut r = [[0u8; 8]; 4];
        for (idx, slot) in r.iter_mut().enumerate() {
            slot.copy_from_slice(&cek[idx * 8..(idx + 1) * 8]);
        }
        for j in 0u64..6 {
            for i in 1u64..=4 {
                let mut block = [0u8; 16];
                block[0..8].copy_from_slice(&a);
                block[8..16].copy_from_slice(&r[usize::try_from(i - 1).unwrap()]);
                cipher.encrypt_block((&mut block).into());
                let t = 4 * j + i;
                let msb = u64::from_be_bytes(block[0..8].try_into().unwrap()) ^ t;
                a = msb.to_be_bytes();
                r[usize::try_from(i - 1).unwrap()].copy_from_slice(&block[8..16]);
            }
        }
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&a);
        for slot in &r {
            out.extend_from_slice(slot);
        }
        out
    }

    fn encrypt_trustee_jwe(pubkey: &TeePubKey, payload: &[u8]) -> KbsResourceResponse {
        let x: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&pubkey.x)
            .unwrap()
            .try_into()
            .unwrap();
        let y: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&pubkey.y)
            .unwrap()
            .try_into()
            .unwrap();
        let client_point =
            Sec1Point::<NistP256>::from_affine_coordinates(&x.into(), &y.into(), false);
        let client_pub = PublicKey::from_sec1_point(&client_point).unwrap();

        let epk_secret = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let shared =
            p256::ecdh::diffie_hellman(epk_secret.to_nonzero_scalar(), client_pub.as_affine());
        let kek = concat_kdf_sha256(
            JWE_ALG_ECDH_ES_A256KW,
            32,
            shared.raw_secret_bytes().as_slice(),
        );

        let cek = [0x42u8; 32];
        let encrypted_key = aes256_key_wrap_for_test(&kek, &cek);

        let epk_point = epk_secret.public_key().to_sec1_point(false);
        let protected_json = serde_json::json!({
            "alg": JWE_ALG_ECDH_ES_A256KW,
            "enc": JWE_ENC_A256GCM,
            "epk": {
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(epk_point.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(epk_point.y().unwrap()),
            }
        });
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected_json).unwrap());
        let iv = [0x13u8; 12];
        let mut ciphertext = payload.to_vec();
        let cipher = Aes256Gcm::new_from_slice(&cek).unwrap();
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&iv),
                protected.as_bytes(),
                &mut ciphertext,
            )
            .unwrap();
        KbsResourceResponse {
            protected,
            encrypted_key: URL_SAFE_NO_PAD.encode(encrypted_key),
            iv: URL_SAFE_NO_PAD.encode(iv),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
            tag: URL_SAFE_NO_PAD.encode(tag),
        }
    }

    struct MockTrustee {
        expected_host_data: [u8; 32],
        client_pubkey: Option<TeePubKey>,
        secret_payload: Vec<u8>,
        deny_resource: bool,
    }

    impl KbsTransport for MockTrustee {
        fn post_json(
            &mut self,
            url: &str,
            cookie: Option<&str>,
            body: &[u8],
        ) -> Result<KbsHttpResponse, KbsError> {
            if url.ends_with("/kbs/v0/auth") {
                return Ok(KbsHttpResponse {
                    status: 200,
                    cookie: Some("kbs-session-id=test-session".to_owned()),
                    body: serde_json::to_vec(&serde_json::json!({
                        "nonce": "nonce-1234",
                        "extra-params": { "hash_algorithm": "sha384" }
                    }))
                    .unwrap(),
                });
            }
            if url.ends_with("/kbs/v0/attest") {
                assert_eq!(cookie, Some("kbs-session-id=test-session"));
                let parsed: serde_json::Value = serde_json::from_slice(body).unwrap();
                let pubkey: TeePubKey =
                    serde_json::from_value(parsed["runtime-data"]["tee-pubkey"].clone()).unwrap();
                let init_body = parsed["init-data"]["body"].as_str().unwrap();
                let init_hash: [u8; 32] = Sha256::digest(init_body.as_bytes()).into();
                assert_eq!(init_hash, self.expected_host_data);
                let additional_evidence = parsed["tee-evidence"]["additional_evidence"]
                    .as_str()
                    .unwrap();
                assert_eq!(additional_evidence, ADDITIONAL_EVIDENCE_EMPTY);
                let expected_runtime_data = serde_json::json!({
                    "additional-evidence": additional_evidence,
                    "nonce": parsed["runtime-data"]["nonce"].as_str().unwrap(),
                    "tee-pubkey": parsed["runtime-data"]["tee-pubkey"].clone(),
                });
                let expected_digest =
                    Sha384::digest(serde_json::to_vec(&expected_runtime_data).unwrap());
                let mut expected_report_data = [0u8; 64];
                expected_report_data[..48].copy_from_slice(&expected_digest);
                let report_data_bytes: Vec<u8> =
                    parsed["tee-evidence"]["primary_evidence"]["attestation_report"]["report_data"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| u8::try_from(v.as_u64().unwrap()).unwrap())
                        .collect();
                assert_eq!(
                    report_data_bytes.as_slice(),
                    expected_report_data.as_slice()
                );
                self.client_pubkey = Some(pubkey);
                return Ok(KbsHttpResponse {
                    status: 200,
                    cookie: Some("kbs-session-id=attested-session".to_owned()),
                    body: br#"{"token":"ear-jwt"}"#.to_vec(),
                });
            }
            unreachable!("unexpected POST {url}");
        }

        fn get(&mut self, url: &str, cookie: &str) -> Result<KbsHttpResponse, KbsError> {
            assert_eq!(cookie, "kbs-session-id=attested-session");
            if self.deny_resource {
                return Ok(KbsHttpResponse {
                    status: 403,
                    cookie: None,
                    body: Vec::new(),
                });
            }
            assert!(url.contains("/kbs/v0/resource/"));
            let jwe =
                encrypt_trustee_jwe(self.client_pubkey.as_ref().unwrap(), &self.secret_payload);
            Ok(KbsHttpResponse {
                status: 200,
                cookie: None,
                body: serde_json::to_vec(&jwe).unwrap(),
            })
        }
    }

    fn sample_init_data() -> ConfidentialInitData {
        let toml = format!(
            concat!(
                "version = \"0.1.0\"\n",
                "algorithm = \"sha256\"\n",
                "[data]\n",
                "codewire_kbs_url = \"https://10.44.0.45:8080\"\n",
                "codewire_kbs_ca_pem = \"-----BEGIN CERTIFICATE-----\\nTEST\\n-----END CERTIFICATE-----\\n\"\n",
                "codewire_workspace_storage_key_id = \"550e8400-e29b-41d4-a716-446655440000\"\n",
                "codewire_workspace_storage_manifest_tag = \"sha256-{}\"\n",
                "codewire_workspace_binding_url = \"https://10.44.0.50:8087\"\n",
                "codewire_measured_binding_roots = \"-----BEGIN CERTIFICATE-----\\nROOT\\n-----END CERTIFICATE-----\\n\"\n",
            ),
            "a".repeat(64)
        );
        ConfidentialInitData::parse_raw(toml.as_bytes()).unwrap()
    }

    fn synthetic_report(report_data: [u8; 64], host_data: [u8; 32]) -> SnpAttestationReport {
        let mut raw = [0u8; super::super::sev_guest::SNP_REPORT_LEN];
        raw[0..4].copy_from_slice(&5u32.to_le_bytes());
        raw[0x050..0x090].copy_from_slice(&report_data);
        raw[0x0c0..0x0e0].copy_from_slice(&host_data);
        SnpAttestationReport::from_raw_bytes(&raw).unwrap()
    }

    #[test]
    fn rcar_handshake_and_ecdh_es_a256kw_jwe_unwrap_round_trip() {
        let init_data = sample_init_data();
        let expected_secret = b"32-byte-luks-volume-key-material".to_vec();
        let transport = MockTrustee {
            expected_host_data: init_data.host_data_bytes(),
            client_pubkey: None,
            secret_payload: expected_secret.clone(),
            deny_resource: false,
        };
        let host_data = init_data.host_data_bytes();
        let mut session = KbsSession::attest_snp(transport, &init_data, |report_data| {
            Ok(synthetic_report(report_data, host_data))
        })
        .unwrap();

        let unwrapped = session
            .get_resource(&init_data.storage_key_resource_path())
            .unwrap();
        assert_eq!(unwrapped.as_slice(), expected_secret.as_slice());
    }

    #[test]
    fn jwe_unwrap_rejects_tampered_ciphertext_tag_or_wrapped_key() {
        let keypair = TeeKeyPair::generate().unwrap();
        let pubkey = keypair.export_pubkey().unwrap();
        let valid = encrypt_trustee_jwe(&pubkey, b"secret");
        assert_eq!(keypair.unwrap_jwe(&valid).unwrap().as_slice(), b"secret");

        let mut bad_tag = valid.clone();
        let mut tag = URL_SAFE_NO_PAD.decode(&bad_tag.tag).unwrap();
        tag[0] ^= 0xff;
        bad_tag.tag = URL_SAFE_NO_PAD.encode(tag);
        assert!(matches!(
            keypair.unwrap_jwe(&bad_tag),
            Err(KbsError::DecryptFailed)
        ));

        let mut bad_key = valid;
        let mut wrapped = URL_SAFE_NO_PAD.decode(&bad_key.encrypted_key).unwrap();
        wrapped[0] ^= 0xff;
        bad_key.encrypted_key = URL_SAFE_NO_PAD.encode(wrapped);
        assert!(matches!(
            keypair.unwrap_jwe(&bad_key),
            Err(KbsError::KeyUnwrapFailed)
        ));
    }

    #[test]
    fn kbs_resource_refusal_propagates_http_status() {
        let init_data = sample_init_data();
        let transport = MockTrustee {
            expected_host_data: init_data.host_data_bytes(),
            client_pubkey: None,
            secret_payload: Vec::new(),
            deny_resource: true,
        };
        let host_data = init_data.host_data_bytes();
        let mut session = KbsSession::attest_snp(transport, &init_data, |report_data| {
            Ok(synthetic_report(report_data, host_data))
        })
        .unwrap();

        assert!(matches!(
            session.get_resource("default/codewire-workspace-luks/other"),
            Err(KbsError::HttpStatus {
                stage: "get-resource",
                status: 403
            })
        ));
    }

    #[test]
    fn attest_snp_rejects_mismatched_hardware_host_data() {
        let init_data = sample_init_data();
        let transport = MockTrustee {
            expected_host_data: init_data.host_data_bytes(),
            client_pubkey: None,
            secret_payload: Vec::new(),
            deny_resource: false,
        };
        let mut forged_host_data = init_data.host_data_bytes();
        forged_host_data[0] ^= 0x01;
        let err = KbsSession::attest_snp(transport, &init_data, |report_data| {
            Ok(synthetic_report(report_data, forged_host_data))
        })
        .err()
        .expect("mismatched hardware HOST_DATA must fail closed");
        assert!(matches!(err, KbsError::HostDataMismatch));
    }
}
