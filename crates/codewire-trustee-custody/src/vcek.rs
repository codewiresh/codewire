//! Offline AMD SEV-SNP VCEK certificate chain and attestation report signature
//! verifier (`ARK -> ASK -> VCEK -> SNP report ECDSA P-384 / SHA-384`).
//!
//! Loads `ark.pem`, `ask.pem`, and one or more `vcek*.pem` leaf certificates
//! from an offline KDS store directory (e.g., `/etc/trustee/kds-store` baked
//! into or mounted into the read-only SEV-SNP Trustee VM). Every certificate
//! signature, CA constraint, validity window, hardware `chip_id` (`hwID`)
//! binding, TCB SPL binding, and ECDSA P-384 report signature is verified
//! fail-closed before a joining peer can receive `TMWK`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use ring::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};
use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;
use x509_parser::oid_registry::Oid;
use x509_parser::pem::parse_x509_pem;

use crate::peer_sync::{PeerSyncError, SnpVcekVerifier};
use codewire_vmm_guest_probe::confidential::sev_guest::{SNP_REPORT_LEN, SnpAttestationReport};

/// Byte length of the signed body in an AMD SEV-SNP attestation report
/// (`0x000..0x2A0`).
pub const SNP_REPORT_SIGNED_LEN: usize = 0x2a0;
/// AMD SEV-SNP report `sig_algo` value for ECDSA P-384 with SHA-384.
pub const SNP_SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;
/// Scalar byte length for P-384 (`r` and `s` each occupy 48 bytes little-endian
/// inside the 72-byte firmware signature fields).
const P384_SCALAR_LEN: usize = 48;
/// Uncompressed SEC1 P-384 public key length (`0x04 || x(48) || y(48)`).
const P384_UNCOMPRESSED_PUBKEY_LEN: usize = 97;

/// AMD SEV-SNP VCEK X.509 extension OIDs (AMD SEV-SNP KDS Specification).
const OID_AMD_HW_ID: &str = "1.3.6.1.4.1.3704.1.4";
const OID_AMD_BL_SPL: &str = "1.3.6.1.4.1.3704.1.3.1";
const OID_AMD_TEE_SPL: &str = "1.3.6.1.4.1.3704.1.3.2";
const OID_AMD_SNP_SPL: &str = "1.3.6.1.4.1.3704.1.3.3";
const OID_AMD_UCODE_SPL: &str = "1.3.6.1.4.1.3704.1.3.8";
const OID_AMD_FMC_SPL: &str = "1.3.6.1.4.1.3704.1.3.9";

#[derive(Clone, Copy, Debug)]
struct ValidityWindow {
    not_before_unix: i64,
    not_after_unix: i64,
}

impl ValidityWindow {
    fn from_cert(cert: &X509Certificate<'_>) -> Self {
        Self {
            not_before_unix: cert.validity().not_before.timestamp(),
            not_after_unix: cert.validity().not_after.timestamp(),
        }
    }

    fn check(&self, now_unix: i64, label: &str) -> Result<(), PeerSyncError> {
        if now_unix < self.not_before_unix || now_unix > self.not_after_unix {
            return Err(PeerSyncError::VcekVerificationFailed(format!(
                "{label} certificate is outside its validity window"
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct VcekTcbExtensions {
    fmc_spl: Option<u8>,
    bl_spl: u8,
    tee_spl: u8,
    snp_spl: u8,
    ucode_spl: u8,
}

#[derive(Clone, Debug)]
struct VerifiedVcekEntry {
    p384_sec1_pubkey: Vec<u8>,
    validity: ValidityWindow,
    tcb: VcekTcbExtensions,
}

/// Offline AMD SEV-SNP VCEK verifier backed by a pre-verified `ARK -> ASK ->
/// VCEK` certificate store indexed by hardware `chip_id` (`hwID`).
#[derive(Clone, Debug)]
pub struct OfflineStoreVcekVerifier {
    ark_validity: ValidityWindow,
    ask_validity: ValidityWindow,
    vceks_by_chip_id: HashMap<[u8; 64], VerifiedVcekEntry>,
}

impl OfflineStoreVcekVerifier {
    /// Loads `ark.pem`, `ask.pem`, and every `vcek*.pem` leaf certificate from
    /// `store_dir`, cryptographically verifying the full `ARK -> ASK -> VCEK`
    /// chain at load time.
    pub fn from_dir(store_dir: &Path) -> Result<Self, PeerSyncError> {
        let ark_pem = fs::read(store_dir.join("ark.pem")).map_err(|err| {
            PeerSyncError::VcekVerificationFailed(format!("read ark.pem failed: {err}"))
        })?;
        let ask_pem = fs::read(store_dir.join("ask.pem")).map_err(|err| {
            PeerSyncError::VcekVerificationFailed(format!("read ask.pem failed: {err}"))
        })?;

        let mut vcek_paths = Vec::new();
        let entries = fs::read_dir(store_dir).map_err(|err| {
            PeerSyncError::VcekVerificationFailed(format!("read VCEK store dir failed: {err}"))
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                PeerSyncError::VcekVerificationFailed(format!("read VCEK dir entry failed: {err}"))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with("vcek") && name.ends_with(".pem") && path.is_file() {
                vcek_paths.push(path);
            }
        }
        vcek_paths.sort();
        if vcek_paths.is_empty() {
            return Err(PeerSyncError::VcekVerificationFailed(
                "no vcek*.pem certificates found in VCEK store".to_owned(),
            ));
        }

        let mut vcek_pems = Vec::with_capacity(vcek_paths.len());
        for path in vcek_paths {
            let bytes = fs::read(&path).map_err(|err| {
                PeerSyncError::VcekVerificationFailed(format!(
                    "read {} failed: {err}",
                    path.display()
                ))
            })?;
            vcek_pems.push(bytes);
        }

        Self::from_pems(&ark_pem, &ask_pem, &vcek_pems)
    }

    /// Parses and cryptographically verifies an `ARK -> ASK -> VCEK` trust
    /// chain from in-memory PEM bytes.
    pub fn from_pems(
        ark_pem: &[u8],
        ask_pem: &[u8],
        vcek_pems: &[Vec<u8>],
    ) -> Result<Self, PeerSyncError> {
        if vcek_pems.is_empty() {
            return Err(PeerSyncError::VcekVerificationFailed(
                "at least one VCEK certificate is required".to_owned(),
            ));
        }

        let ark_der = parse_single_pem_cert(ark_pem, "ARK")?;
        let ark = parse_x509_der(&ark_der, "ARK")?;
        if !ark.is_ca() {
            return Err(PeerSyncError::VcekVerificationFailed(
                "ARK certificate must have BasicConstraints CA=true".to_owned(),
            ));
        }
        if ark.issuer() != ark.subject() {
            return Err(PeerSyncError::VcekVerificationFailed(
                "ARK certificate must be self-issued".to_owned(),
            ));
        }
        ark.verify_signature(Some(ark.public_key()))
            .map_err(|err| {
                PeerSyncError::VcekVerificationFailed(format!("ARK self-signature invalid: {err}"))
            })?;

        let ask_der = parse_single_pem_cert(ask_pem, "ASK")?;
        let ask = parse_x509_der(&ask_der, "ASK")?;
        if !ask.is_ca() {
            return Err(PeerSyncError::VcekVerificationFailed(
                "ASK certificate must have BasicConstraints CA=true".to_owned(),
            ));
        }
        if ask.issuer() != ark.subject() {
            return Err(PeerSyncError::VcekVerificationFailed(
                "ASK issuer does not match ARK subject".to_owned(),
            ));
        }
        ask.verify_signature(Some(ark.public_key()))
            .map_err(|err| {
                PeerSyncError::VcekVerificationFailed(format!(
                    "ASK signature by ARK invalid: {err}"
                ))
            })?;

        let mut vceks_by_chip_id = HashMap::with_capacity(vcek_pems.len());
        for (idx, pem_bytes) in vcek_pems.iter().enumerate() {
            let label = format!("VCEK[{idx}]");
            let vcek_der = parse_single_pem_cert(pem_bytes, &label)?;
            let vcek = parse_x509_der(&vcek_der, &label)?;
            if vcek.is_ca() {
                return Err(PeerSyncError::VcekVerificationFailed(format!(
                    "{label} certificate must not be a CA"
                )));
            }
            if vcek.issuer() != ask.subject() {
                return Err(PeerSyncError::VcekVerificationFailed(format!(
                    "{label} issuer does not match ASK subject"
                )));
            }
            vcek.verify_signature(Some(ask.public_key()))
                .map_err(|err| {
                    PeerSyncError::VcekVerificationFailed(format!(
                        "{label} signature by ASK invalid: {err}"
                    ))
                })?;

            let pubkey = vcek.public_key().subject_public_key.data.as_ref();
            if pubkey.len() != P384_UNCOMPRESSED_PUBKEY_LEN || pubkey[0] != 0x04 {
                return Err(PeerSyncError::VcekVerificationFailed(format!(
                    "{label} public key is not an uncompressed P-384 SEC1 point"
                )));
            }

            let hw_id = extract_hw_id(&vcek, &label)?;
            let tcb = extract_tcb_extensions(&vcek, &label)?;
            vceks_by_chip_id.insert(
                hw_id,
                VerifiedVcekEntry {
                    p384_sec1_pubkey: pubkey.to_vec(),
                    validity: ValidityWindow::from_cert(&vcek),
                    tcb,
                },
            );
        }

        Ok(Self {
            ark_validity: ValidityWindow::from_cert(&ark),
            ask_validity: ValidityWindow::from_cert(&ask),
            vceks_by_chip_id,
        })
    }

    /// Number of verified VCEK leaf certificates loaded in this store.
    pub fn vcek_count(&self) -> usize {
        self.vceks_by_chip_id.len()
    }

    /// Verifies a raw 1184-byte SEV-SNP report at an explicit Unix timestamp
    /// (used directly by unit tests for deterministic expiry checks).
    pub fn verify_vcek_signature_at(
        &self,
        raw_report: &[u8; SNP_REPORT_LEN],
        parsed: &SnpAttestationReport,
        now_unix: i64,
    ) -> Result<(), PeerSyncError> {
        if parsed.sig_algo != SNP_SIG_ALGO_ECDSA_P384_SHA384 {
            return Err(PeerSyncError::VcekVerificationFailed(format!(
                "unsupported SNP report sig_algo {} (expected {SNP_SIG_ALGO_ECDSA_P384_SHA384})",
                parsed.sig_algo
            )));
        }

        self.ark_validity.check(now_unix, "ARK")?;
        self.ask_validity.check(now_unix, "ASK")?;

        let entry = self.vceks_by_chip_id.get(&parsed.chip_id).ok_or_else(|| {
            PeerSyncError::VcekVerificationFailed(
                "no verified VCEK certificate found for report chip_id".to_owned(),
            )
        })?;
        entry.validity.check(now_unix, "VCEK")?;

        verify_tcb_extensions(&entry.tcb, parsed)?;

        let sig_be = encode_p384_report_signature_be(&parsed.signature.r, &parsed.signature.s)?;
        let verifier = UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &entry.p384_sec1_pubkey);
        verifier
            .verify(&raw_report[..SNP_REPORT_SIGNED_LEN], &sig_be)
            .map_err(|_| {
                PeerSyncError::VcekVerificationFailed(
                    "ECDSA P-384 SHA-384 SNP report signature verification failed".to_owned(),
                )
            })
    }
}

impl SnpVcekVerifier for OfflineStoreVcekVerifier {
    fn verify_vcek_signature(
        &self,
        raw_report: &[u8; SNP_REPORT_LEN],
        parsed: &SnpAttestationReport,
    ) -> Result<(), PeerSyncError> {
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        self.verify_vcek_signature_at(raw_report, parsed, now_unix)
    }
}

fn parse_single_pem_cert(pem_bytes: &[u8], label: &str) -> Result<Vec<u8>, PeerSyncError> {
    let (_, pem) = parse_x509_pem(pem_bytes).map_err(|err| {
        PeerSyncError::VcekVerificationFailed(format!("{label} PEM parse failed: {err}"))
    })?;
    if pem.label != "CERTIFICATE" {
        return Err(PeerSyncError::VcekVerificationFailed(format!(
            "{label} PEM block must be CERTIFICATE (got {})",
            pem.label
        )));
    }
    Ok(pem.contents)
}

fn parse_x509_der<'a>(der: &'a [u8], label: &str) -> Result<X509Certificate<'a>, PeerSyncError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|err| {
        PeerSyncError::VcekVerificationFailed(format!("{label} X.509 DER parse failed: {err}"))
    })?;
    Ok(cert)
}

fn find_extension_bytes<'a>(cert: &'a X509Certificate<'_>, oid_str: &str) -> Option<&'a [u8]> {
    let target: Oid<'_> = oid_str.parse().ok()?;
    cert.extensions()
        .iter()
        .find(|ext| ext.oid == target)
        .map(|ext| ext.value)
}

fn extract_hw_id(cert: &X509Certificate<'_>, label: &str) -> Result<[u8; 64], PeerSyncError> {
    let raw = find_extension_bytes(cert, OID_AMD_HW_ID).ok_or_else(|| {
        PeerSyncError::VcekVerificationFailed(format!(
            "{label} missing required AMD hwID extension ({OID_AMD_HW_ID})"
        ))
    })?;
    // AMD KDS encodes hwID as either raw 64 bytes or a DER OCTET STRING
    // wrapping 64 bytes (`0x04 0x40 <64 bytes>`).
    let slice = if raw.len() == 66 && raw[0] == 0x04 && raw[1] == 64 {
        &raw[2..]
    } else {
        raw
    };
    slice.try_into().map_err(|_| {
        PeerSyncError::VcekVerificationFailed(format!(
            "{label} AMD hwID extension must be 64 bytes (got {})",
            raw.len()
        ))
    })
}

fn extract_tcb_extensions(
    cert: &X509Certificate<'_>,
    label: &str,
) -> Result<VcekTcbExtensions, PeerSyncError> {
    Ok(VcekTcbExtensions {
        fmc_spl: parse_optional_der_u8(cert, OID_AMD_FMC_SPL, label, "fmcSPL")?,
        bl_spl: parse_required_der_u8(cert, OID_AMD_BL_SPL, label, "blSPL")?,
        tee_spl: parse_required_der_u8(cert, OID_AMD_TEE_SPL, label, "teeSPL")?,
        snp_spl: parse_required_der_u8(cert, OID_AMD_SNP_SPL, label, "snpSPL")?,
        ucode_spl: parse_required_der_u8(cert, OID_AMD_UCODE_SPL, label, "ucodeSPL")?,
    })
}

fn parse_required_der_u8(
    cert: &X509Certificate<'_>,
    oid_str: &str,
    label: &str,
    field: &str,
) -> Result<u8, PeerSyncError> {
    parse_optional_der_u8(cert, oid_str, label, field)?.ok_or_else(|| {
        PeerSyncError::VcekVerificationFailed(format!(
            "{label} missing required AMD {field} extension ({oid_str})"
        ))
    })
}

fn parse_optional_der_u8(
    cert: &X509Certificate<'_>,
    oid_str: &str,
    label: &str,
    field: &str,
) -> Result<Option<u8>, PeerSyncError> {
    let Some(raw) = find_extension_bytes(cert, oid_str) else {
        return Ok(None);
    };
    // DER INTEGER: tag 0x02, length 1 (positive 0..=127) or length 2 with
    // leading 0x00 sign pad (128..=255).
    match raw {
        [0x02, 0x01, val] if *val < 0x80 => Ok(Some(*val)),
        [0x02, 0x02, 0x00, val] if *val >= 0x80 => Ok(Some(*val)),
        _ => Err(PeerSyncError::VcekVerificationFailed(format!(
            "{label} invalid DER u8 integer for {field}"
        ))),
    }
}

fn verify_tcb_extensions(
    tcb: &VcekTcbExtensions,
    parsed: &SnpAttestationReport,
) -> Result<(), PeerSyncError> {
    if tcb.fmc_spl != parsed.reported_tcb.fmc {
        return Err(PeerSyncError::VcekVerificationFailed(format!(
            "report FMC TCB {:?} does not match VCEK fmcSPL {:?}",
            parsed.reported_tcb.fmc, tcb.fmc_spl
        )));
    }
    if parsed.reported_tcb.bootloader != tcb.bl_spl {
        return Err(PeerSyncError::VcekVerificationFailed(format!(
            "report bootloader TCB {} does not match VCEK blSPL {}",
            parsed.reported_tcb.bootloader, tcb.bl_spl
        )));
    }
    if parsed.reported_tcb.tee != tcb.tee_spl {
        return Err(PeerSyncError::VcekVerificationFailed(format!(
            "report TEE TCB {} does not match VCEK teeSPL {}",
            parsed.reported_tcb.tee, tcb.tee_spl
        )));
    }
    if parsed.reported_tcb.snp != tcb.snp_spl {
        return Err(PeerSyncError::VcekVerificationFailed(format!(
            "report SNP TCB {} does not match VCEK snpSPL {}",
            parsed.reported_tcb.snp, tcb.snp_spl
        )));
    }
    if parsed.reported_tcb.microcode != tcb.ucode_spl {
        return Err(PeerSyncError::VcekVerificationFailed(format!(
            "report microcode TCB {} does not match VCEK ucodeSPL {}",
            parsed.reported_tcb.microcode, tcb.ucode_spl
        )));
    }
    Ok(())
}

/// Converts AMD SEV-SNP's little-endian 72-byte `(r, s)` firmware fields into
/// a fixed-width 96-byte big-endian `r || s` ECDSA P-384 signature, rejecting
/// any non-zero padding in bytes `48..72`.
fn encode_p384_report_signature_be(r: &[u8; 72], s: &[u8; 72]) -> Result<[u8; 96], PeerSyncError> {
    if r[P384_SCALAR_LEN..].iter().any(|&b| b != 0) || s[P384_SCALAR_LEN..].iter().any(|&b| b != 0)
    {
        return Err(PeerSyncError::VcekVerificationFailed(
            "SNP report ECDSA P-384 signature contains non-zero upper padding bytes".to_owned(),
        ));
    }
    let mut out = [0u8; P384_SCALAR_LEN * 2];
    for i in 0..P384_SCALAR_LEN {
        out[i] = r[P384_SCALAR_LEN - 1 - i];
        out[P384_SCALAR_LEN + i] = s[P384_SCALAR_LEN - 1 - i];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa,
        KeyPair, PKCS_ECDSA_P384_SHA384, date_time_ymd,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};

    fn der_u8_int(val: u8) -> Vec<u8> {
        if val < 0x80 {
            vec![0x02, 0x01, val]
        } else {
            vec![0x02, 0x02, 0x00, val]
        }
    }

    fn make_synthetic_chain(
        chip_id: [u8; 64],
        tcb: (u8, u8, u8, u8),
        vcek_not_after_year: i32,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, EcdsaKeyPair) {
        let mut ark_params = CertificateParams::default();
        ark_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ark_dn = DistinguishedName::new();
        ark_dn.push(DnType::CommonName, "ARK-Test");
        ark_params.distinguished_name = ark_dn;
        ark_params.not_before = date_time_ymd(2025, 1, 1);
        ark_params.not_after = date_time_ymd(2035, 1, 1);
        let ark_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let ark_cert = ark_params.self_signed(&ark_key).unwrap();

        let mut ask_params = CertificateParams::default();
        ask_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ask_dn = DistinguishedName::new();
        ask_dn.push(DnType::CommonName, "ASK-Test");
        ask_params.distinguished_name = ask_dn;
        ask_params.not_before = date_time_ymd(2025, 1, 1);
        ask_params.not_after = date_time_ymd(2035, 1, 1);
        let ask_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let ask_cert = ask_params.signed_by(&ask_key, &ark_cert, &ark_key).unwrap();

        let mut vcek_params = CertificateParams::default();
        vcek_params.is_ca = IsCa::NoCa;
        let mut vcek_dn = DistinguishedName::new();
        vcek_dn.push(DnType::CommonName, "SEV-VCEK-Test");
        vcek_params.distinguished_name = vcek_dn;
        vcek_params.not_before = date_time_ymd(2025, 1, 1);
        vcek_params.not_after = date_time_ymd(vcek_not_after_year, 1, 1);
        vcek_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 4],
                chip_id.to_vec(),
            ));
        vcek_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 1],
                der_u8_int(tcb.0),
            ));
        vcek_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 2],
                der_u8_int(tcb.1),
            ));
        vcek_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 3],
                der_u8_int(tcb.2),
            ));
        vcek_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 8],
                der_u8_int(tcb.3),
            ));

        let vcek_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let vcek_cert = vcek_params
            .signed_by(&vcek_key, &ask_cert, &ask_key)
            .unwrap();
        let ring_vcek_key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            vcek_key.serialize_der().as_slice(),
            &SystemRandom::new(),
        )
        .unwrap();

        (
            ark_cert.pem().into_bytes(),
            ask_cert.pem().into_bytes(),
            vcek_cert.pem().into_bytes(),
            ring_vcek_key,
        )
    }

    fn build_signed_snp_report(
        chip_id: [u8; 64],
        tcb: (u8, u8, u8, u8),
        vcek_key: &EcdsaKeyPair,
    ) -> ([u8; SNP_REPORT_LEN], SnpAttestationReport) {
        let mut raw = [0u8; SNP_REPORT_LEN];
        raw[0x000..0x004].copy_from_slice(&3u32.to_le_bytes()); // version 3
        raw[0x008..0x010].copy_from_slice(&0x30000u64.to_le_bytes()); // policy
        raw[0x030..0x034].copy_from_slice(&0u32.to_le_bytes()); // vmpl 0
        raw[0x034..0x038].copy_from_slice(&SNP_SIG_ALGO_ECDSA_P384_SHA384.to_le_bytes());
        raw[0x090..0x0c0].copy_from_slice(&[0xab; 48]); // measurement
        // reported_tcb (Genoa/Milan non-Turin layout: bl=0, tee=1, snp=6, ucode=7)
        raw[0x180] = tcb.0;
        raw[0x181] = tcb.1;
        raw[0x186] = tcb.2;
        raw[0x187] = tcb.3;
        raw[0x188] = 0x19; // EPYC 9004 Genoa family
        raw[0x1a0..0x1e0].copy_from_slice(&chip_id);

        let sig = vcek_key
            .sign(&SystemRandom::new(), &raw[..SNP_REPORT_SIGNED_LEN])
            .unwrap();
        let sig_bytes = sig.as_ref();
        assert_eq!(sig_bytes.len(), 96);
        // Write r and s in little-endian at 0x2A0 and 0x2E8.
        for i in 0..48 {
            raw[0x2a0 + i] = sig_bytes[47 - i];
            raw[0x2e8 + i] = sig_bytes[95 - i];
        }

        let parsed = SnpAttestationReport::from_raw_bytes(&raw).unwrap();
        (raw, parsed)
    }

    #[test]
    fn verifies_valid_ark_ask_vcek_chain_and_report_signature() {
        let chip_id = [0x42; 64];
        let tcb = (4, 0, 22, 219);
        let (ark, ask, vcek, key) = make_synthetic_chain(chip_id, tcb, 2030);
        let verifier = OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[vcek]).unwrap();
        assert_eq!(verifier.vcek_count(), 1);

        let (raw, parsed) = build_signed_snp_report(chip_id, tcb, &key);
        let now = date_time_ymd(2026, 12, 22).unix_timestamp();
        verifier
            .verify_vcek_signature_at(&raw, &parsed, now)
            .unwrap();
    }

    #[test]
    fn loads_store_from_directory() {
        let chip_id = [0x11; 64];
        let tcb = (3, 0, 14, 115);
        let (ark, ask, vcek, key) = make_synthetic_chain(chip_id, tcb, 2030);

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("ark.pem"), &ark).unwrap();
        fs::write(dir.path().join("ask.pem"), &ask).unwrap();
        fs::write(dir.path().join("vcek-node1.pem"), &vcek).unwrap();

        let verifier = OfflineStoreVcekVerifier::from_dir(dir.path()).unwrap();
        let (raw, parsed) = build_signed_snp_report(chip_id, tcb, &key);
        let now = date_time_ymd(2026, 12, 22).unix_timestamp();
        verifier
            .verify_vcek_signature_at(&raw, &parsed, now)
            .unwrap();
    }

    #[test]
    fn rejects_tampered_report_body() {
        let chip_id = [0x42; 64];
        let tcb = (4, 0, 22, 219);
        let (ark, ask, vcek, key) = make_synthetic_chain(chip_id, tcb, 2030);
        let verifier = OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[vcek]).unwrap();

        let (mut raw, _) = build_signed_snp_report(chip_id, tcb, &key);
        raw[0x090] ^= 0x01; // flip one bit in measurement
        let parsed = SnpAttestationReport::from_raw_bytes(&raw).unwrap();
        let now = date_time_ymd(2026, 12, 22).unix_timestamp();
        let err = verifier
            .verify_vcek_signature_at(&raw, &parsed, now)
            .unwrap_err();
        assert!(matches!(err, PeerSyncError::VcekVerificationFailed(_)));
    }

    #[test]
    fn rejects_unknown_chip_id_and_mismatched_tcb() {
        let chip_id = [0x42; 64];
        let tcb = (4, 0, 22, 219);
        let (ark, ask, vcek, key) = make_synthetic_chain(chip_id, tcb, 2030);
        let verifier = OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[vcek]).unwrap();
        let now = date_time_ymd(2026, 12, 22).unix_timestamp();

        let (raw_other_chip, parsed_other_chip) = build_signed_snp_report([0x99; 64], tcb, &key);
        assert!(
            verifier
                .verify_vcek_signature_at(&raw_other_chip, &parsed_other_chip, now)
                .is_err()
        );

        let (raw_bad_tcb, parsed_bad_tcb) = build_signed_snp_report(chip_id, (4, 0, 21, 219), &key);
        assert!(
            verifier
                .verify_vcek_signature_at(&raw_bad_tcb, &parsed_bad_tcb, now)
                .is_err()
        );
    }

    #[test]
    fn rejects_nonzero_signature_padding_and_expired_vcek() {
        let chip_id = [0x42; 64];
        let tcb = (4, 0, 22, 219);
        let (ark, ask, vcek, key) = make_synthetic_chain(chip_id, tcb, 2026);
        let verifier = OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[vcek]).unwrap();

        let (mut raw, _) = build_signed_snp_report(chip_id, tcb, &key);
        // Expired at 2026-12-22 (not_after is 2026-01-01).
        let parsed = SnpAttestationReport::from_raw_bytes(&raw).unwrap();
        assert!(
            verifier
                .verify_vcek_signature_at(
                    &raw,
                    &parsed,
                    date_time_ymd(2026, 12, 22).unix_timestamp()
                )
                .is_err()
        );

        // Non-zero upper padding in r[48..72] fails even inside validity window.
        raw[0x2a0 + 50] = 0x01;
        let parsed_padded = SnpAttestationReport::from_raw_bytes(&raw).unwrap();
        assert!(
            verifier
                .verify_vcek_signature_at(
                    &raw,
                    &parsed_padded,
                    date_time_ymd(2025, 6, 1).unix_timestamp()
                )
                .is_err()
        );
    }

    #[test]
    fn rejects_untrusted_vcek_signed_by_rogue_ask() {
        let chip_id = [0x42; 64];
        let tcb = (4, 0, 22, 219);
        let (ark, ask, _, _) = make_synthetic_chain(chip_id, tcb, 2030);
        let (_, _, rogue_vcek, _) = make_synthetic_chain(chip_id, tcb, 2030);
        assert!(OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[rogue_vcek]).is_err());
    }

    fn make_custom_tcb_chain(
        chip_id: [u8; 64],
        fmc: Option<u8>,
        bl: Option<u8>,
        tee: Option<u8>,
        snp: Option<u8>,
        ucode: Option<u8>,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, EcdsaKeyPair) {
        let mut ark_params = CertificateParams::default();
        ark_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ark_dn = DistinguishedName::new();
        ark_dn.push(DnType::CommonName, "ARK-Test");
        ark_params.distinguished_name = ark_dn;
        ark_params.not_before = date_time_ymd(2025, 1, 1);
        ark_params.not_after = date_time_ymd(2035, 1, 1);
        let ark_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let ark_cert = ark_params.self_signed(&ark_key).unwrap();

        let mut ask_params = CertificateParams::default();
        ask_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ask_dn = DistinguishedName::new();
        ask_dn.push(DnType::CommonName, "ASK-Test");
        ask_params.distinguished_name = ask_dn;
        ask_params.not_before = date_time_ymd(2025, 1, 1);
        ask_params.not_after = date_time_ymd(2035, 1, 1);
        let ask_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let ask_cert = ask_params.signed_by(&ask_key, &ark_cert, &ark_key).unwrap();

        let mut vcek_params = CertificateParams::default();
        vcek_params.is_ca = IsCa::NoCa;
        let mut vcek_dn = DistinguishedName::new();
        vcek_dn.push(DnType::CommonName, "SEV-VCEK-Test");
        vcek_params.distinguished_name = vcek_dn;
        vcek_params.not_before = date_time_ymd(2025, 1, 1);
        vcek_params.not_after = date_time_ymd(2030, 1, 1);
        vcek_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 4],
                chip_id.to_vec(),
            ));
        if let Some(v) = fmc {
            vcek_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 9],
                    der_u8_int(v),
                ));
        }
        if let Some(v) = bl {
            vcek_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 1],
                    der_u8_int(v),
                ));
        }
        if let Some(v) = tee {
            vcek_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 2],
                    der_u8_int(v),
                ));
        }
        if let Some(v) = snp {
            vcek_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 3],
                    der_u8_int(v),
                ));
        }
        if let Some(v) = ucode {
            vcek_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 3, 8],
                    der_u8_int(v),
                ));
        }

        let vcek_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let vcek_cert = vcek_params
            .signed_by(&vcek_key, &ask_cert, &ask_key)
            .unwrap();
        let ring_vcek_key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            vcek_key.serialize_der().as_slice(),
            &SystemRandom::new(),
        )
        .unwrap();

        (
            ark_cert.pem().into_bytes(),
            ask_cert.pem().into_bytes(),
            vcek_cert.pem().into_bytes(),
            ring_vcek_key,
        )
    }

    fn build_signed_turin_snp_report(
        chip_id: [u8; 64],
        fmc: u8,
        tcb: (u8, u8, u8, u8),
        vcek_key: &EcdsaKeyPair,
    ) -> ([u8; SNP_REPORT_LEN], SnpAttestationReport) {
        let mut raw = [0u8; SNP_REPORT_LEN];
        raw[0x000..0x004].copy_from_slice(&3u32.to_le_bytes()); // version 3
        raw[0x008..0x010].copy_from_slice(&0x30000u64.to_le_bytes()); // policy
        raw[0x030..0x034].copy_from_slice(&0u32.to_le_bytes()); // vmpl 0
        raw[0x034..0x038].copy_from_slice(&SNP_SIG_ALGO_ECDSA_P384_SHA384.to_le_bytes());
        raw[0x090..0x0c0].copy_from_slice(&[0xab; 48]); // measurement
        // reported_tcb (Turin layout: fmc=0, bl=1, tee=2, snp=3, ucode=7)
        raw[0x180] = fmc;
        raw[0x181] = tcb.0;
        raw[0x182] = tcb.1;
        raw[0x183] = tcb.2;
        raw[0x187] = tcb.3;
        raw[0x188] = 0x1a; // EPYC 9005 Turin family
        raw[0x1a0..0x1e0].copy_from_slice(&chip_id);

        let sig = vcek_key
            .sign(&SystemRandom::new(), &raw[..SNP_REPORT_SIGNED_LEN])
            .unwrap();
        let sig_bytes = sig.as_ref();
        for i in 0..48 {
            raw[0x2a0 + i] = sig_bytes[47 - i];
            raw[0x2e8 + i] = sig_bytes[95 - i];
        }

        let parsed = SnpAttestationReport::from_raw_bytes(&raw).unwrap();
        assert_eq!(parsed.reported_tcb.fmc, Some(fmc));
        (raw, parsed)
    }

    #[test]
    fn rejects_vcek_missing_required_tcb_spl_extensions() {
        let chip_id = [0x42; 64];
        for (bl, tee, snp, ucode, expected_field) in [
            (None, Some(0), Some(22), Some(219), "blSPL"),
            (Some(4), None, Some(22), Some(219), "teeSPL"),
            (Some(4), Some(0), None, Some(219), "snpSPL"),
            (Some(4), Some(0), Some(22), None, "ucodeSPL"),
        ] {
            let (ark, ask, vcek, _) = make_custom_tcb_chain(chip_id, None, bl, tee, snp, ucode);
            let err = OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[vcek]).unwrap_err();
            assert!(
                matches!(&err, PeerSyncError::VcekVerificationFailed(msg) if msg.contains(expected_field)),
                "missing {expected_field} must fail closed, got: {err:?}"
            );
        }
    }

    #[test]
    fn verifies_and_enforces_turin_fmc_spl() {
        let chip_id = [0x77; 64];
        let tcb = (4, 0, 22, 219);
        let now = date_time_ymd(2026, 12, 22).unix_timestamp();

        // 1. Turin report with matching VCEK fmcSPL=1 passes.
        let (ark, ask, vcek, key) = make_custom_tcb_chain(
            chip_id,
            Some(1),
            Some(tcb.0),
            Some(tcb.1),
            Some(tcb.2),
            Some(tcb.3),
        );
        let verifier = OfflineStoreVcekVerifier::from_pems(&ark, &ask, &[vcek]).unwrap();
        let (raw_ok, parsed_ok) = build_signed_turin_snp_report(chip_id, 1, tcb, &key);
        verifier
            .verify_vcek_signature_at(&raw_ok, &parsed_ok, now)
            .unwrap();

        // 2. Turin report with fmc=1 against VCEK fmcSPL=2 fails closed.
        let (ark2, ask2, vcek2, key2) = make_custom_tcb_chain(
            chip_id,
            Some(2),
            Some(tcb.0),
            Some(tcb.1),
            Some(tcb.2),
            Some(tcb.3),
        );
        let verifier2 = OfflineStoreVcekVerifier::from_pems(&ark2, &ask2, &[vcek2]).unwrap();
        let (raw_mismatch, parsed_mismatch) = build_signed_turin_snp_report(chip_id, 1, tcb, &key2);
        let err = verifier2
            .verify_vcek_signature_at(&raw_mismatch, &parsed_mismatch, now)
            .unwrap_err();
        assert!(matches!(err, PeerSyncError::VcekVerificationFailed(_)));

        // 3. Turin report with fmc=1 against VCEK missing fmcSPL fails closed.
        let (ark3, ask3, vcek3, key3) = make_custom_tcb_chain(
            chip_id,
            None,
            Some(tcb.0),
            Some(tcb.1),
            Some(tcb.2),
            Some(tcb.3),
        );
        let verifier3 = OfflineStoreVcekVerifier::from_pems(&ark3, &ask3, &[vcek3]).unwrap();
        let (raw_missing, parsed_missing) = build_signed_turin_snp_report(chip_id, 1, tcb, &key3);
        let err = verifier3
            .verify_vcek_signature_at(&raw_missing, &parsed_missing, now)
            .unwrap_err();
        assert!(matches!(err, PeerSyncError::VcekVerificationFailed(_)));

        // 4. Non-Turin report (fmc=None) against Turin VCEK carrying fmcSPL=1 fails closed.
        let (raw_genoa, parsed_genoa) = build_signed_snp_report(chip_id, tcb, &key);
        let err = verifier
            .verify_vcek_signature_at(&raw_genoa, &parsed_genoa, now)
            .unwrap_err();
        assert!(matches!(err, PeerSyncError::VcekVerificationFailed(_)));
    }
}
