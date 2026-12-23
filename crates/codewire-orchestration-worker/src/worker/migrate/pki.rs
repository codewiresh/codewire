//! Ephemeral per-operation ECDSA P-256 mTLS PKI for Phase 2 Cloud Hypervisor
//! live migration (#8023).
//!
//! Generates an in-memory CA and distinct `source` (ClientAuth) and `target`
//! (ServerAuth) leaf certificates whose DNS SANs match
//! `codewire_local_vmm::pod_runtime::live_migration::mtls::MigrationPeerRole`:
//! - `source.gen-<operation_generation>.migrate.codewire.internal`
//! - `target.gen-<operation_generation>.migrate.codewire.internal`
//!
//! Private keys are held in `Zeroizing<String>` and delivered only over
//! Kubernetes `pods/exec` stdin into memory-backed `/codewire/run`.

use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// PEM-encoded mTLS credentials for one peer of a live-migration session.
#[derive(Clone)]
pub(super) struct LiveMigrationPeerBundle {
    pub ca_cert_pem: String,
    pub leaf_cert_pem: String,
    pub leaf_key_pem: Zeroizing<String>,
}

/// Fresh per-operation mTLS PKI minted by orchestration for one live migration.
pub(super) struct EphemeralLiveMigrationPki {
    pub operation_generation: u64,
    pub source: LiveMigrationPeerBundle,
    pub target: LiveMigrationPeerBundle,
    pub source_cert_sha256: String,
    pub target_cert_sha256: String,
}

impl EphemeralLiveMigrationPki {
    pub fn generate(operation_generation: u64) -> Result<Self, String> {
        if operation_generation == 0 {
            return Err("live migration operation_generation must be >= 1".to_owned());
        }
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("generate migration CA key: {e}"))?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|e| format!("build migration CA params: {e}"))?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            format!("codewire-migration-ca-gen-{operation_generation}"),
        );
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| format!("self-sign migration CA cert: {e}"))?;
        let ca_pem = ca_cert.pem();

        let (source_cert_pem, source_key_pem, source_cert_sha256) = issue_leaf(
            &ca_cert,
            &ca_key,
            "source",
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            operation_generation,
        )?;
        let (target_cert_pem, target_key_pem, target_cert_sha256) = issue_leaf(
            &ca_cert,
            &ca_key,
            "target",
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            operation_generation,
        )?;

        Ok(Self {
            operation_generation,
            source: LiveMigrationPeerBundle {
                ca_cert_pem: ca_pem.clone(),
                leaf_cert_pem: source_cert_pem,
                leaf_key_pem: source_key_pem,
            },
            target: LiveMigrationPeerBundle {
                ca_cert_pem: ca_pem,
                leaf_cert_pem: target_cert_pem,
                leaf_key_pem: target_key_pem,
            },
            source_cert_sha256,
            target_cert_sha256,
        })
    }

    /// Serializes the JSON payload consumed by
    /// `cw __pod-runtime-stage-live-migration-receive`.
    pub fn target_receive_staging_json(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let value = serde_json::json!({
            "operation_generation": self.operation_generation,
            "ca_cert_pem": self.target.ca_cert_pem,
            "leaf_cert_pem": self.target.leaf_cert_pem,
            "leaf_key_pem": self.target.leaf_key_pem.as_str(),
        });
        serde_json::to_vec(&value)
            .map(Zeroizing::new)
            .map_err(|e| format!("serialize live-migration receive staging payload: {e}"))
    }

    /// Serializes the JSON payload consumed by
    /// `cw __pod-runtime-stage-live-migration-send`.
    pub fn source_send_staging_json(
        &self,
        target_pod_ip: &str,
        target_migration_port: u16,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let addr: std::net::SocketAddr = format!("{target_pod_ip}:{target_migration_port}")
            .parse()
            .map_err(|e| format!("invalid target migration address: {e}"))?;
        let value = serde_json::json!({
            "operation_generation": self.operation_generation,
            "target_addr": addr.to_string(),
            "ca_cert_pem": self.source.ca_cert_pem,
            "leaf_cert_pem": self.source.leaf_cert_pem,
            "leaf_key_pem": self.source.leaf_key_pem.as_str(),
            "expected_target_cert_sha256": self.target_cert_sha256,
        });
        serde_json::to_vec(&value)
            .map(Zeroizing::new)
            .map_err(|e| format!("serialize live-migration send staging payload: {e}"))
    }
}

fn issue_leaf(
    ca_cert: &rcgen::Certificate,
    ca_key: &rcgen::KeyPair,
    role_prefix: &str,
    eku: rcgen::ExtendedKeyUsagePurpose,
    operation_generation: u64,
) -> Result<(String, Zeroizing<String>, String), String> {
    let dns_name = format!("{role_prefix}.gen-{operation_generation}.migrate.codewire.internal");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("generate migration {role_prefix} leaf key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![dns_name.clone()])
        .map_err(|e| format!("build migration {role_prefix} leaf params: {e}"))?;
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![eku];
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, dns_name);
    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .map_err(|e| format!("sign migration {role_prefix} leaf cert: {e}"))?;
    let fingerprint = sha256_hex(cert.der().as_ref());
    Ok((cert.pem(), Zeroizing::new(key.serialize_pem()), fingerprint))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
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
    fn generates_distinct_pinned_source_and_target_bundles() {
        let pki = EphemeralLiveMigrationPki::generate(12).unwrap();
        assert_eq!(pki.source_cert_sha256.len(), 64);
        assert_eq!(pki.target_cert_sha256.len(), 64);
        assert_ne!(pki.source_cert_sha256, pki.target_cert_sha256);
        assert_eq!(pki.source.ca_cert_pem, pki.target.ca_cert_pem);

        let rx_json = pki.target_receive_staging_json().unwrap();
        let rx: serde_json::Value = serde_json::from_slice(&rx_json).unwrap();
        assert_eq!(rx["operation_generation"], 12);
        assert_eq!(rx["leaf_cert_pem"], pki.target.leaf_cert_pem);

        let tx_json = pki.source_send_staging_json("10.244.2.22", 7786).unwrap();
        let tx: serde_json::Value = serde_json::from_slice(&tx_json).unwrap();
        assert_eq!(tx["operation_generation"], 12);
        assert_eq!(tx["target_addr"], "10.244.2.22:7786");
        assert_eq!(tx["expected_target_cert_sha256"], pki.target_cert_sha256);
    }

    #[test]
    fn refuses_zero_operation_generation() {
        assert!(EphemeralLiveMigrationPki::generate(0).is_err());
    }
}
