//! Cryptographic verification and sanitized persistence model for Trustee AS
//! EAR JWTs and AMD SEV-SNP attestation evidence (#76, #2321).
//!
//! Security invariants:
//! - Every submitted EAR JWT is verified against the pinned Trustee AS X.509
//!   certificate chain (`CONFIDENTIAL_TRUSTEE_TOKEN_CERT_CHAIN_PATH`) using
//!   `ring` (`ES256` / `ES384`). Algorithm confusion and unsigned tokens fail
//!   closed.
//! - The verified EAR appraisal must have `ear.status == "affirming"`,
//!   `ear.appraisal-policy-id == "codewire-cpv-v2"`, `executables == 3`,
//!   `hardware == 2`, `configuration == 2`, and `init_data` / `init_data_claims`
//!   matching the exact `(environment_id, manifest_sha256_fingerprint,
//!   init_data_sha256)` authorized by orchestration for this sandbox.
//! - Sensitive fields (`ear_token`, raw SEV-SNP reports, `measurement`,
//!   `chip_id`, `report_id`, `host_data`, `signature`) are never persisted,
//!   logged, or exposed in API responses.

use std::{collections::BTreeMap, path::Path};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use x509_parser::{
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384},
    prelude::{FromDer as _, X509Certificate},
};
use zeroize::Zeroizing;

/// Env var pointing to the pinned Trustee AS token verification PEM certificate
/// chain (`token-cert-chain.pem`). When unset or empty, attestation verification
/// fails closed so no sandbox is ever falsely marked verified.
pub const TRUSTEE_TOKEN_CERT_CHAIN_PATH_ENV: &str = "CONFIDENTIAL_TRUSTEE_TOKEN_CERT_CHAIN_PATH";

/// Env var distinguishing dev vs production trust roots (`"dev"` or
/// `"production"`). Defaults to `"dev"` so `production_verified` never turns
/// true without explicit production trust-root configuration.
pub const ATTESTATION_TRUST_ROOT_TIER_ENV: &str = "CONFIDENTIAL_ATTESTATION_TRUST_ROOT_TIER";

pub const EXPECTED_EAR_POLICY_ID: &str = "codewire-cpv-v2";
pub const EXPECTED_EAR_STATUS: &str = "affirming";
const MAX_CERT_CHAIN_BYTES: usize = 64 * 1024;
const MAX_EAR_TOKEN_BYTES: usize = 32 * 1024;
const CLOCK_SKEW_SECS: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustRootTier {
    Dev,
    Production,
}

impl TrustRootTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Production => "production",
        }
    }

    pub fn from_env() -> anyhow::Result<Self> {
        match std::env::var(ATTESTATION_TRUST_ROOT_TIER_ENV) {
            Err(std::env::VarError::NotPresent) => Ok(Self::Dev),
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{ATTESTATION_TRUST_ROOT_TIER_ENV} must be valid UTF-8")
            }
            Ok(raw) => Self::parse(&raw),
        }
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim() {
            "" | "dev" => Ok(Self::Dev),
            "production" => Ok(Self::Production),
            other => anyhow::bail!(
                "{ATTESTATION_TRUST_ROOT_TIER_ENV} must be `dev` or `production`, got {other:?}"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeafAlgorithm {
    Es256,
    Es384,
}

/// Pinned Trustee AS public key verified from its X.509 certificate chain.
#[derive(Clone)]
pub struct TrusteeTokenVerifier {
    algorithm: LeafAlgorithm,
    leaf_pubkey: Vec<u8>,
    trust_root_tier: TrustRootTier,
}

impl std::fmt::Debug for TrusteeTokenVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrusteeTokenVerifier")
            .field("algorithm", &self.algorithm)
            .field("trust_root_tier", &self.trust_root_tier)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AttestationVerifyError {
    #[error("attestation verifier is not configured")]
    Unconfigured,
    #[error("invalid attestation input: {0}")]
    InvalidInput(&'static str),
    #[error("attestation cryptographic verification failed: {0}")]
    VerificationFailed(&'static str),
}

/// Sanitized TCB version components (no secrets).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedTcbVersion {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

/// Sanitized hardware metadata submitted alongside the EAR JWT and
/// cross-checked against Trustee's signed claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmittedSnpMetadata {
    pub report_version: u32,
    pub vmpl: u32,
    pub guest_svn: u32,
    pub sig_algo: u32,
    pub policy: u64,
    pub plat_info: u64,
    pub cpuid_family: Option<u8>,
    pub cpuid_model: Option<u8>,
    pub cpuid_stepping: Option<u8>,
    pub firmware_current: String,
    pub firmware_committed: String,
    pub reported_tcb: SanitizedTcbVersion,
    pub current_tcb: SanitizedTcbVersion,
    pub committed_tcb: SanitizedTcbVersion,
}

/// Expected per-environment confidential binding authorized by orchestration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedAttestationBinding<'a> {
    pub environment_id: &'a str,
    pub manifest_sha256_fingerprint: &'a str,
    pub init_data_sha256: &'a str,
}

/// Deployment-pinned runtime provenance snapshot persisted alongside the
/// verified Pod attestation row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialProvenanceSnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cw_runtime_catalog_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_disk_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dm_verity_root_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_kernel_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_initrd_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_igvm_sha256: Option<String>,
}

/// Sanitized, cryptographically verified per-Pod attestation record ready for
/// Postgres persistence and Trust Report serving. Contains zero secrets,
/// zero raw tokens, zero launch measurements, and zero chip IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedConfidentialAttestation {
    pub attested_at: OffsetDateTime,
    pub tee: String,
    pub report_version: i32,
    pub vmpl: i32,
    pub sig_algo: i32,
    pub cpuid_family: Option<i32>,
    pub cpuid_model: Option<i32>,
    pub cpuid_stepping: Option<i32>,
    pub firmware_current: String,
    pub firmware_committed: String,
    pub reported_tcb: SanitizedTcbVersion,
    pub policy_debug_allowed: bool,
    pub policy_migrate_ma: bool,
    pub policy_smt_allowed: bool,
    pub policy_single_socket: bool,
    pub policy_abi_major: i32,
    pub policy_abi_minor: i32,
    pub platform_smt_enabled: bool,
    pub platform_tsme_enabled: bool,
    pub ear_status: String,
    pub ear_policy_id: String,
    pub ear_trustworthiness: BTreeMap<String, i64>,
    pub trust_root_tier: String,
    pub provenance: ConfidentialProvenanceSnapshot,
}

impl TrusteeTokenVerifier {
    /// Loads the verifier from `CONFIDENTIAL_TRUSTEE_TOKEN_CERT_CHAIN_PATH`
    /// when configured and the file exists; returns `Ok(None)` when unconfigured
    /// or the optional ConfigMap mount is absent so non-confidential deployments
    /// start cleanly while confidential verification stays fail-closed.
    pub fn from_env_optional() -> anyhow::Result<Option<Self>> {
        let trust_root_tier = TrustRootTier::from_env()?;
        let path = match std::env::var(TRUSTEE_TOKEN_CERT_CHAIN_PATH_ENV) {
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{TRUSTEE_TOKEN_CERT_CHAIN_PATH_ENV} must be valid UTF-8")
            }
            Ok(raw) => raw.trim().to_owned(),
        };
        if path.is_empty() {
            return Ok(None);
        }
        let path = Path::new(&path);
        match std::fs::read(path) {
            Ok(pem) => Ok(Some(Self::from_pem_chain(
                &pem,
                trust_root_tier,
                OffsetDateTime::now_utc(),
            )?)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(anyhow::Error::new(err).context(format!(
                "read {TRUSTEE_TOKEN_CERT_CHAIN_PATH_ENV} at {}",
                path.display()
            ))),
        }
    }

    /// Parses and validates a PEM certificate chain in either `[leaf, ..., root]`
    /// or `[root, ..., leaf]` order and extracts the leaf ECDSA public key.
    pub fn from_pem_chain(
        pem_bytes: &[u8],
        trust_root_tier: TrustRootTier,
        now: OffsetDateTime,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !pem_bytes.is_empty() && pem_bytes.len() <= MAX_CERT_CHAIN_BYTES,
            "Trustee AS certificate chain length is invalid"
        );
        let ders = decode_pem_certificates(pem_bytes)?;
        anyhow::ensure!(
            !ders.is_empty(),
            "Trustee AS certificate chain contains no CERTIFICATE blocks"
        );
        let mut parsed = Vec::with_capacity(ders.len());
        for der in &ders {
            let (rest, cert) = X509Certificate::from_der(der)
                .map_err(|_| anyhow::anyhow!("invalid DER certificate in Trustee AS chain"))?;
            anyhow::ensure!(
                rest.is_empty(),
                "trailing bytes after DER certificate in Trustee AS chain"
            );
            let now_asn1 = x509_parser::time::ASN1Time::from_timestamp(now.unix_timestamp())
                .map_err(|_| anyhow::anyhow!("invalid current timestamp"))?;
            anyhow::ensure!(
                cert.validity().is_valid_at(now_asn1),
                "Trustee AS certificate is outside its validity window"
            );
            parsed.push(cert);
        }
        // Accept both [leaf, ..., root] and [root, ..., leaf] PEM ordering
        // (Trustee's AS_TOKEN_VERIFICATION_PUBLIC_KEY_CERT_CHAIN emits root
        // before leaf) while enforcing full adjacent signature chaining and
        // root CA self-signature in either orientation.
        if parsed.len() >= 2 && verify_leaf_to_root_chain(&parsed).is_err() {
            parsed.reverse();
            verify_leaf_to_root_chain(&parsed)?;
        }

        let leaf = &parsed[0];
        let spki = leaf.public_key();
        anyhow::ensure!(
            spki.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY,
            "Trustee AS leaf certificate must use an EC public key"
        );
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|any| any.as_oid().ok())
            .ok_or_else(|| anyhow::anyhow!("Trustee AS EC key is missing curve OID"))?;
        let (algorithm, expected_len) = if curve_oid == OID_EC_P256 {
            (LeafAlgorithm::Es256, 65)
        } else if curve_oid == OID_NIST_EC_P384 {
            (LeafAlgorithm::Es384, 97)
        } else {
            anyhow::bail!("unsupported Trustee AS EC curve OID {curve_oid}");
        };
        let pubkey = spki.subject_public_key.data.as_ref();
        anyhow::ensure!(
            pubkey.len() == expected_len && pubkey[0] == 0x04,
            "Trustee AS EC public key must be uncompressed SEC1 point"
        );

        Ok(Self {
            algorithm,
            leaf_pubkey: pubkey.to_vec(),
            trust_root_tier,
        })
    }

    pub fn trust_root_tier(&self) -> TrustRootTier {
        self.trust_root_tier
    }

    /// Cryptographically verifies `ear_token` (zeroizing its buffer) and
    /// cross-checks all security-relevant claims against `expected` and
    /// `metadata`.
    pub fn verify_ear_and_metadata(
        &self,
        ear_token: Zeroizing<String>,
        metadata: &SubmittedSnpMetadata,
        expected: ExpectedAttestationBinding<'_>,
        provenance: ConfidentialProvenanceSnapshot,
        now: OffsetDateTime,
    ) -> Result<VerifiedConfidentialAttestation, AttestationVerifyError> {
        let token = ear_token.trim();
        if token.is_empty() || token.len() > MAX_EAR_TOKEN_BYTES {
            return Err(AttestationVerifyError::InvalidInput("ear token size"));
        }
        validate_submitted_metadata(metadata)?;
        if !is_lower_hex_64(expected.manifest_sha256_fingerprint)
            || !is_lower_hex_64(expected.init_data_sha256)
        {
            return Err(AttestationVerifyError::VerificationFailed(
                "missing authorized confidential storage digests",
            ));
        }

        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AttestationVerifyError::InvalidInput(
                "compact jws structure",
            ));
        };

        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| AttestationVerifyError::InvalidInput("jws header base64"))?;
        let header: JwsHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| AttestationVerifyError::InvalidInput("jws header json"))?;

        let (ring_alg, expected_sig_len) = match (self.algorithm, header.alg.as_str()) {
            (LeafAlgorithm::Es256, "ES256") => (&ring::signature::ECDSA_P256_SHA256_FIXED, 64),
            (LeafAlgorithm::Es384, "ES384") => (&ring::signature::ECDSA_P384_SHA384_FIXED, 96),
            _ => {
                return Err(AttestationVerifyError::VerificationFailed(
                    "jws alg does not match pinned Trustee AS key",
                ));
            }
        };

        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AttestationVerifyError::InvalidInput("jws signature base64"))?;
        if sig_bytes.len() != expected_sig_len {
            return Err(AttestationVerifyError::VerificationFailed(
                "jws signature length",
            ));
        }

        let signing_input = format!("{header_b64}.{payload_b64}");
        let verifier = ring::signature::UnparsedPublicKey::new(ring_alg, &self.leaf_pubkey);
        verifier
            .verify(signing_input.as_bytes(), &sig_bytes)
            .map_err(|_| AttestationVerifyError::VerificationFailed("jws signature"))?;

        let payload_bytes = Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload_b64)
                .map_err(|_| AttestationVerifyError::InvalidInput("jws payload base64"))?,
        );
        let claims: EarClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AttestationVerifyError::InvalidInput("ear claims json"))?;

        let now_ts = now.unix_timestamp();
        let iat = claims
            .iat
            .ok_or(AttestationVerifyError::VerificationFailed("missing iat"))?;
        if iat > now_ts + CLOCK_SKEW_SECS {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear iat in future",
            ));
        }
        if let Some(nbf) = claims.nbf
            && nbf > now_ts + CLOCK_SKEW_SECS
        {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear token not yet valid",
            ));
        }
        let exp = claims
            .exp
            .ok_or(AttestationVerifyError::VerificationFailed("missing exp"))?;
        if exp <= now_ts - CLOCK_SKEW_SECS {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear token expired",
            ));
        }
        let attested_at = crate::time_util::from_unix_timestamp_parts(iat, 0)
            .ok_or(AttestationVerifyError::VerificationFailed("invalid iat"))?;

        if claims.submods.is_empty() {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear submods empty",
            ));
        }
        for appraisal in claims.submods.values() {
            if appraisal.status != EXPECTED_EAR_STATUS {
                return Err(AttestationVerifyError::VerificationFailed(
                    "ear status is not affirming",
                ));
            }
            if appraisal.appraisal_policy_id != EXPECTED_EAR_POLICY_ID {
                return Err(AttestationVerifyError::VerificationFailed(
                    "ear appraisal policy id mismatch",
                ));
            }
        }
        let cpu0 = claims
            .submods
            .get("cpu0")
            .ok_or(AttestationVerifyError::VerificationFailed(
                "ear missing cpu0 submod",
            ))?;
        let executables = cpu0
            .trustworthiness_vector
            .get("executables")
            .copied()
            .unwrap_or_default();
        let hardware = cpu0
            .trustworthiness_vector
            .get("hardware")
            .copied()
            .unwrap_or_default();
        let configuration = cpu0
            .trustworthiness_vector
            .get("configuration")
            .copied()
            .unwrap_or_default();
        if executables != 3 || hardware != 2 || configuration != 2 {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear trustworthiness vector not affirming",
            ));
        }

        let evidence = &cpu0.annotated_evidence;
        if evidence.init_data != expected.init_data_sha256 {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear init_data digest does not match authorized boot",
            ));
        }
        if evidence.init_data_claims.codewire_workspace_storage_key_id != expected.environment_id {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear environment id does not match bound sandbox",
            ));
        }
        let expected_manifest_tag = format!("sha256-{}", expected.manifest_sha256_fingerprint);
        if evidence
            .init_data_claims
            .codewire_workspace_storage_manifest_tag
            != expected_manifest_tag
        {
            return Err(AttestationVerifyError::VerificationFailed(
                "ear storage manifest tag does not match environment",
            ));
        }

        let snp = &evidence.snp;
        // Cross-check hardware report metadata against Trustee's signed SNP
        // claims so no untrusted claim can disagree with the signed EAR token.
        let expected_reported_tcb = SanitizedTcbVersion {
            fmc: snp.reported_tcb_fmc,
            bootloader: snp.reported_tcb_bootloader,
            tee: snp.reported_tcb_tee,
            snp: snp.reported_tcb_snp,
            microcode: snp.reported_tcb_microcode,
        };
        if metadata.reported_tcb != expected_reported_tcb {
            return Err(AttestationVerifyError::VerificationFailed(
                "reported TCB does not match signed EAR claims",
            ));
        }
        let policy_abi_minor = (metadata.policy & 0xff) as u8;
        let policy_abi_major = ((metadata.policy >> 8) & 0xff) as u8;
        let policy_smt_allowed = (metadata.policy & (1 << 16)) != 0;
        let policy_migrate_ma = (metadata.policy & (1 << 18)) != 0;
        let policy_debug_allowed = (metadata.policy & (1 << 19)) != 0;
        let policy_single_socket = (metadata.policy & (1 << 20)) != 0;
        let platform_smt_enabled = (metadata.plat_info & 1) != 0;
        let platform_tsme_enabled = (metadata.plat_info & (1 << 1)) != 0;
        if policy_debug_allowed != snp.policy_debug_allowed
            || policy_migrate_ma != snp.policy_migrate_ma
            || policy_smt_allowed != snp.policy_smt_allowed
            || policy_single_socket != snp.policy_single_socket
            || policy_abi_major != snp.policy_abi_major
            || policy_abi_minor != snp.policy_abi_minor
            || platform_smt_enabled != snp.platform_smt_enabled
            || platform_tsme_enabled != snp.platform_tsme_enabled
        {
            return Err(AttestationVerifyError::VerificationFailed(
                "SNP policy/platform bits do not match signed EAR claims",
            ));
        }
        if snp.policy_debug_allowed || snp.policy_migrate_ma {
            return Err(AttestationVerifyError::VerificationFailed(
                "SNP policy allows debug or migration",
            ));
        }

        // Retain only the closed trustworthiness vector keys.
        let mut ear_trustworthiness = BTreeMap::new();
        for key in [
            "executables",
            "hardware",
            "configuration",
            "file-system",
            "instance-identity",
            "runtime-opaque",
            "storage-opaque",
            "sourced-data",
        ] {
            if let Some(&val) = cpu0.trustworthiness_vector.get(key) {
                ear_trustworthiness.insert(key.to_owned(), val);
            }
        }

        Ok(VerifiedConfidentialAttestation {
            attested_at,
            tee: "sev-snp".to_owned(),
            report_version: metadata.report_version as i32,
            vmpl: metadata.vmpl as i32,
            sig_algo: metadata.sig_algo as i32,
            cpuid_family: metadata.cpuid_family.map(i32::from),
            cpuid_model: metadata.cpuid_model.map(i32::from),
            cpuid_stepping: metadata.cpuid_stepping.map(i32::from),
            firmware_current: metadata.firmware_current.clone(),
            firmware_committed: metadata.firmware_committed.clone(),
            reported_tcb: expected_reported_tcb,
            policy_debug_allowed: snp.policy_debug_allowed,
            policy_migrate_ma: snp.policy_migrate_ma,
            policy_smt_allowed: snp.policy_smt_allowed,
            policy_single_socket: snp.policy_single_socket,
            policy_abi_major: i32::from(snp.policy_abi_major),
            policy_abi_minor: i32::from(snp.policy_abi_minor),
            platform_smt_enabled: snp.platform_smt_enabled,
            platform_tsme_enabled: snp.platform_tsme_enabled,
            ear_status: cpu0.status.clone(),
            ear_policy_id: cpu0.appraisal_policy_id.clone(),
            ear_trustworthiness,
            trust_root_tier: self.trust_root_tier.as_str().to_owned(),
            provenance,
        })
    }
}

fn validate_submitted_metadata(
    metadata: &SubmittedSnpMetadata,
) -> Result<(), AttestationVerifyError> {
    if !(2..=5).contains(&metadata.report_version) {
        return Err(AttestationVerifyError::InvalidInput("report_version"));
    }
    if metadata.vmpl != 0 {
        return Err(AttestationVerifyError::InvalidInput("vmpl must be 0"));
    }
    if !is_firmware_triple(&metadata.firmware_current)
        || !is_firmware_triple(&metadata.firmware_committed)
    {
        return Err(AttestationVerifyError::InvalidInput("firmware version"));
    }
    Ok(())
}

fn is_firmware_triple(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    a.parse::<u8>().is_ok() && b.parse::<u8>().is_ok() && c.parse::<u8>().is_ok()
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_pem_certificates(pem_bytes: &[u8]) -> anyhow::Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| anyhow::anyhow!("Trustee AS certificate chain must be UTF-8 PEM"))?;
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            anyhow::ensure!(!in_block, "nested BEGIN CERTIFICATE in Trustee AS PEM");
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            anyhow::ensure!(in_block, "stray END CERTIFICATE in Trustee AS PEM");
            in_block = false;
            let der = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .map_err(|_| anyhow::anyhow!("invalid base64 in Trustee AS PEM"))?;
            certs.push(der);
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    anyhow::ensure!(
        !in_block,
        "unterminated CERTIFICATE block in Trustee AS PEM"
    );
    Ok(certs)
}

fn verify_leaf_to_root_chain(chain: &[X509Certificate<'_>]) -> anyhow::Result<()> {
    for pair in chain.windows(2) {
        pair[0]
            .verify_signature(Some(pair[1].public_key()))
            .map_err(|_| anyhow::anyhow!("Trustee AS certificate chain signature invalid"))?;
    }
    if let Some(root) = chain.last()
        && chain.len() >= 2
    {
        root.verify_signature(Some(root.public_key()))
            .map_err(|_| anyhow::anyhow!("Trustee AS root CA self-signature invalid"))?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
}

#[derive(Deserialize)]
struct EarClaims {
    iat: Option<i64>,
    nbf: Option<i64>,
    exp: Option<i64>,
    #[serde(default)]
    submods: BTreeMap<String, EarAppraisal>,
}

#[derive(Deserialize)]
struct EarAppraisal {
    #[serde(rename = "ear.status")]
    status: String,
    #[serde(rename = "ear.appraisal-policy-id")]
    appraisal_policy_id: String,
    #[serde(rename = "ear.trustworthiness-vector", default)]
    trustworthiness_vector: BTreeMap<String, i64>,
    #[serde(rename = "ear.veraison.annotated-evidence")]
    annotated_evidence: EarAnnotatedEvidence,
}

#[derive(Deserialize)]
struct EarAnnotatedEvidence {
    init_data: String,
    init_data_claims: EarInitDataClaims,
    snp: EarSnpClaims,
}

#[derive(Deserialize)]
struct EarInitDataClaims {
    codewire_workspace_storage_key_id: String,
    codewire_workspace_storage_manifest_tag: String,
}

#[derive(Deserialize)]
struct EarSnpClaims {
    #[serde(default)]
    reported_tcb_fmc: Option<u8>,
    reported_tcb_bootloader: u8,
    reported_tcb_tee: u8,
    reported_tcb_snp: u8,
    reported_tcb_microcode: u8,
    policy_debug_allowed: bool,
    policy_migrate_ma: bool,
    policy_smt_allowed: bool,
    policy_single_socket: bool,
    policy_abi_major: u8,
    policy_abi_minor: u8,
    platform_smt_enabled: bool,
    platform_tsme_enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };

    const ENV_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
    const MANIFEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const INIT_DATA_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sample_metadata() -> SubmittedSnpMetadata {
        // ABI 1.52, SMT allowed (bit 16), reserved bit 17 = 1, debug=0, migrate_ma=0, single_socket=0
        let policy = 52_u64 | (1_u64 << 8) | (1_u64 << 16) | (1_u64 << 17);
        let plat_info = 1_u64; // SMT enabled, TSME disabled
        let tcb = SanitizedTcbVersion {
            fmc: None,
            bootloader: 7,
            tee: 0,
            snp: 24,
            microcode: 115,
        };
        SubmittedSnpMetadata {
            report_version: 5,
            vmpl: 0,
            guest_svn: 0,
            sig_algo: 1,
            policy,
            plat_info,
            cpuid_family: Some(25),
            cpuid_model: Some(17),
            cpuid_stepping: Some(1),
            firmware_current: "1.58.1".to_owned(),
            firmware_committed: "1.58.1".to_owned(),
            reported_tcb: tcb,
            current_tcb: tcb,
            committed_tcb: tcb,
        }
    }

    fn sign_es256_jwt(
        keypair: &EcdsaKeyPair,
        header: &serde_json::Value,
        payload: &serde_json::Value,
    ) -> String {
        let rng = SystemRandom::new();
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(header).unwrap());
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = keypair.sign(&rng, signing_input.as_bytes()).unwrap();
        let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{s}")
    }

    fn test_verifier_and_key() -> (TrusteeTokenVerifier, EcdsaKeyPair) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let keypair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let pubkey = keypair.public_key().as_ref().to_vec();
        (
            TrusteeTokenVerifier {
                algorithm: LeafAlgorithm::Es256,
                leaf_pubkey: pubkey,
                trust_root_tier: TrustRootTier::Dev,
            },
            keypair,
        )
    }

    fn sample_ear_payload(now: OffsetDateTime) -> serde_json::Value {
        serde_json::json!({
            "iat": now.unix_timestamp() - 5,
            "exp": now.unix_timestamp() + 300,
            "submods": {
                "cpu0": {
                    "ear.status": "affirming",
                    "ear.appraisal-policy-id": "codewire-cpv-v2",
                    "ear.trustworthiness-vector": {
                        "executables": 3,
                        "hardware": 2,
                        "configuration": 2
                    },
                    "ear.veraison.annotated-evidence": {
                        "init_data": INIT_DATA_SHA,
                        "init_data_claims": {
                            "codewire_workspace_storage_key_id": ENV_ID,
                            "codewire_workspace_storage_manifest_tag": format!("sha256-{MANIFEST_SHA}")
                        },
                        "snp": {
                            "measurement": "deadbeef".repeat(12),
                            "reported_tcb_bootloader": 7,
                            "reported_tcb_tee": 0,
                            "reported_tcb_snp": 24,
                            "reported_tcb_microcode": 115,
                            "policy_debug_allowed": false,
                            "policy_migrate_ma": false,
                            "policy_smt_allowed": true,
                            "policy_single_socket": false,
                            "policy_abi_major": 1,
                            "policy_abi_minor": 52,
                            "platform_smt_enabled": true,
                            "platform_tsme_enabled": false
                        }
                    }
                }
            }
        })
    }

    #[test]
    fn valid_es256_ear_jwt_verifies_and_strips_sensitive_fields() {
        let now = OffsetDateTime::now_utc();
        let (verifier, keypair) = test_verifier_and_key();
        let payload = sample_ear_payload(now);
        let jwt = sign_es256_jwt(&keypair, &serde_json::json!({"alg": "ES256"}), &payload);

        let verified = verifier
            .verify_ear_and_metadata(
                Zeroizing::new(jwt),
                &sample_metadata(),
                ExpectedAttestationBinding {
                    environment_id: ENV_ID,
                    manifest_sha256_fingerprint: MANIFEST_SHA,
                    init_data_sha256: INIT_DATA_SHA,
                },
                ConfidentialProvenanceSnapshot::default(),
                now,
            )
            .unwrap();

        assert_eq!(verified.tee, "sev-snp");
        assert_eq!(verified.vmpl, 0);
        assert_eq!(verified.ear_status, "affirming");
        assert_eq!(verified.ear_policy_id, "codewire-cpv-v2");
        assert_eq!(verified.reported_tcb.bootloader, 7);
        assert_eq!(verified.firmware_current, "1.58.1");
        let debug_repr = format!("{verified:?}");
        assert!(!debug_repr.contains("deadbeef"));
        assert!(!debug_repr.contains(INIT_DATA_SHA));
    }

    #[test]
    fn tampered_signature_or_wrong_key_is_refused() {
        let now = OffsetDateTime::now_utc();
        let (verifier, _) = test_verifier_and_key();
        let (_, other_key) = test_verifier_and_key();
        let jwt = sign_es256_jwt(
            &other_key,
            &serde_json::json!({"alg": "ES256"}),
            &sample_ear_payload(now),
        );
        let err = verifier
            .verify_ear_and_metadata(
                Zeroizing::new(jwt),
                &sample_metadata(),
                ExpectedAttestationBinding {
                    environment_id: ENV_ID,
                    manifest_sha256_fingerprint: MANIFEST_SHA,
                    init_data_sha256: INIT_DATA_SHA,
                },
                ConfidentialProvenanceSnapshot::default(),
                now,
            )
            .unwrap_err();
        assert!(matches!(err, AttestationVerifyError::VerificationFailed(_)));
    }

    #[test]
    fn mismatched_environment_or_policy_or_tcb_is_refused() {
        let now = OffsetDateTime::now_utc();
        let (verifier, keypair) = test_verifier_and_key();
        let jwt = sign_es256_jwt(
            &keypair,
            &serde_json::json!({"alg": "ES256"}),
            &sample_ear_payload(now),
        );

        // Wrong environment ID
        assert!(
            verifier
                .verify_ear_and_metadata(
                    Zeroizing::new(jwt.clone()),
                    &sample_metadata(),
                    ExpectedAttestationBinding {
                        environment_id: "00000000-0000-4000-8000-000000000001",
                        manifest_sha256_fingerprint: MANIFEST_SHA,
                        init_data_sha256: INIT_DATA_SHA,
                    },
                    ConfidentialProvenanceSnapshot::default(),
                    now,
                )
                .is_err()
        );

        // Mismatched TCB in submitted metadata
        let mut bad_meta = sample_metadata();
        bad_meta.reported_tcb.bootloader = 99;
        assert!(
            verifier
                .verify_ear_and_metadata(
                    Zeroizing::new(jwt.clone()),
                    &bad_meta,
                    ExpectedAttestationBinding {
                        environment_id: ENV_ID,
                        manifest_sha256_fingerprint: MANIFEST_SHA,
                        init_data_sha256: INIT_DATA_SHA,
                    },
                    ConfidentialProvenanceSnapshot::default(),
                    now,
                )
                .is_err()
        );

        // Contraindicated status
        let mut bad_payload = sample_ear_payload(now);
        bad_payload["submods"]["cpu0"]["ear.status"] = serde_json::json!("contraindicated");
        let bad_jwt = sign_es256_jwt(&keypair, &serde_json::json!({"alg": "ES256"}), &bad_payload);
        assert!(
            verifier
                .verify_ear_and_metadata(
                    Zeroizing::new(bad_jwt),
                    &sample_metadata(),
                    ExpectedAttestationBinding {
                        environment_id: ENV_ID,
                        manifest_sha256_fingerprint: MANIFEST_SHA,
                        init_data_sha256: INIT_DATA_SHA,
                    },
                    ConfidentialProvenanceSnapshot::default(),
                    now,
                )
                .is_err()
        );
    }

    fn decode_pem_private_key_der(pem: &str) -> Vec<u8> {
        let mut b64 = String::new();
        for line in pem.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("-----") {
                b64.push_str(trimmed);
            }
        }
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("decode private key PEM")
    }

    #[test]
    fn from_pem_chain_accepts_both_leaf_first_and_root_first_ordering() {
        let now = OffsetDateTime::now_utc();
        let pki = codewire_tls::test_support::SyntheticPki::new("trustee-as.example.test");
        let root_pem = std::fs::read_to_string(&pki.roots).expect("read root CA PEM");
        let (leaf_cert_path, leaf_key_path) = pki.client_identity("coco-as.example.test");
        let leaf_pem = std::fs::read_to_string(&leaf_cert_path).expect("read leaf PEM");
        let leaf_key_pem = std::fs::read_to_string(&leaf_key_path).expect("read leaf key PEM");

        let leaf_first_chain = format!("{leaf_pem}\n{root_pem}");
        let root_first_chain = format!("{root_pem}\n{leaf_pem}");

        let verifier_leaf_first = TrusteeTokenVerifier::from_pem_chain(
            leaf_first_chain.as_bytes(),
            TrustRootTier::Dev,
            now,
        )
        .expect("leaf-first PEM chain should verify");
        let verifier_root_first = TrusteeTokenVerifier::from_pem_chain(
            root_first_chain.as_bytes(),
            TrustRootTier::Dev,
            now,
        )
        .expect("root-first PEM chain should verify");

        assert_eq!(
            verifier_leaf_first.leaf_pubkey,
            verifier_root_first.leaf_pubkey
        );

        let rng = SystemRandom::new();
        let key_der = decode_pem_private_key_der(&leaf_key_pem);
        let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key_der, &rng)
            .expect("load synthetic leaf ECDSA key");
        let jwt = sign_es256_jwt(
            &keypair,
            &serde_json::json!({"alg": "ES256"}),
            &sample_ear_payload(now),
        );

        let verified = verifier_root_first
            .verify_ear_and_metadata(
                Zeroizing::new(jwt),
                &sample_metadata(),
                ExpectedAttestationBinding {
                    environment_id: ENV_ID,
                    manifest_sha256_fingerprint: MANIFEST_SHA,
                    init_data_sha256: INIT_DATA_SHA,
                },
                ConfidentialProvenanceSnapshot::default(),
                now,
            )
            .expect("root-first verifier should verify JWT signed by leaf key");
        assert_eq!(verified.tee, "sev-snp");
        assert_eq!(verified.ear_status, "affirming");

        // Unrelated root and leaf must be rejected in either ordering.
        let other_pki = codewire_tls::test_support::SyntheticPki::new("other-as.example.test");
        let other_root_pem =
            std::fs::read_to_string(&other_pki.roots).expect("read other root PEM");
        assert!(
            TrusteeTokenVerifier::from_pem_chain(
                format!("{leaf_pem}\n{other_root_pem}").as_bytes(),
                TrustRootTier::Dev,
                now,
            )
            .is_err()
        );
        assert!(
            TrusteeTokenVerifier::from_pem_chain(
                format!("{other_root_pem}\n{leaf_pem}").as_bytes(),
                TrustRootTier::Dev,
                now,
            )
            .is_err()
        );
    }
}
