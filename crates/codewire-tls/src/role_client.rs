//! Role-scoped mTLS client configuration for connecting to dynamically
//! discovered IP endpoints (such as Kubernetes `EndpointSlice` Pod IPs) that
//! present a shared, non-wildcard role DNS certificate issued by the cluster's
//! internal CA (#9048).

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};

use crate::TlsError;
use crate::files::{certificates, private_key, root_store};

#[derive(Debug)]
struct RoleScopedIpServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    ip_server_dns_name: ServerName<'static>,
}

impl ServerCertVerifier for RoleScopedIpServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let effective_name = match server_name {
            ServerName::IpAddress(_) => &self.ip_server_dns_name,
            ServerName::DnsName(_) => server_name,
            _ => return Err(RustlsError::UnsupportedNameType),
        };
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            effective_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Validate a non-wildcard DNS server name used to verify IP-literal TLS peers.
pub fn validate_role_server_dns_name(raw: &str) -> Result<ServerName<'static>, TlsError> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || trimmed.contains('*')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(TlsError::Configuration);
    }
    let normalized = trimmed.to_ascii_lowercase();
    let parsed = ServerName::try_from(normalized).map_err(|_| TlsError::Configuration)?;
    match parsed {
        ServerName::DnsName(_) => Ok(parsed),
        _ => Err(TlsError::Configuration),
    }
}

/// Build a `rustls::ClientConfig` trusting only `ca_pem` (no public WebPKI
/// roots), optionally presenting `client_identity` (`(cert_pem, key_pem)`) for
/// mTLS, and verifying IP-literal endpoints against the exact non-wildcard DNS
/// SAN `ip_server_dns_name`.
///
/// Connections addressed by DNS hostname continue to verify strictly against
/// their dialed DNS hostname.
pub fn role_scoped_mtls_client_config(
    ca_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
    ip_server_dns_name: &str,
    alpn_protocols: &[&[u8]],
) -> Result<rustls::ClientConfig, TlsError> {
    let expected_dns = validate_role_server_dns_name(ip_server_dns_name)?;
    let roots = root_store(ca_pem)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|_| TlsError::Configuration)?;
    let verifier = Arc::new(RoleScopedIpServerCertVerifier {
        inner,
        ip_server_dns_name: expected_dns,
    });

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TlsError::Configuration)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut config = match client_identity {
        Some((cert_pem, key_pem)) => {
            let chain = certificates(cert_pem)?;
            let key = private_key(key_pem)?;
            builder
                .with_client_auth_cert(chain, key.clone_key())
                .map_err(|_| TlsError::InvalidPem)?
        }
        None => builder.with_no_client_auth(),
    };
    if !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    }
    Ok(config)
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::test_support::SyntheticPki;

    #[test]
    fn validate_role_server_dns_name_rejects_wildcards_ips_and_blanks() {
        assert!(validate_role_server_dns_name("").is_err());
        assert!(validate_role_server_dns_name("   ").is_err());
        assert!(validate_role_server_dns_name("*.prod.svc.cluster.local").is_err());
        assert!(validate_role_server_dns_name("127.0.0.1").is_err());
        assert!(validate_role_server_dns_name("cw-metal-worker bad").is_err());
        assert!(validate_role_server_dns_name("cw-metal-worker.prod.svc.cluster.local.").is_ok());
    }

    #[test]
    fn verifier_accepts_matching_role_dns_san_for_ip_target_and_rejects_mismatch() {
        let pki = SyntheticPki::new("cw-metal-worker.prod.svc.cluster.local");
        let (wrong_cert, _) = pki.workload_identity_with_dns_and_uri_sans(
            "other",
            vec!["codewire-other.prod.svc.cluster.local".to_owned()],
            Vec::new(),
        );
        let ca_pem = std::fs::read(&pki.roots).expect("read ca");
        let worker_chain =
            certificates(&std::fs::read(pki.server_cert_path()).expect("read worker cert"))
                .expect("parse worker chain");
        let wrong_chain = certificates(&std::fs::read(&wrong_cert).expect("read wrong cert"))
            .expect("parse wrong chain");

        let roots = root_store(&ca_pem).expect("roots");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("inner verifier");
        let verifier = RoleScopedIpServerCertVerifier {
            inner,
            ip_server_dns_name: validate_role_server_dns_name(
                "cw-metal-worker.prod.svc.cluster.local",
            )
            .expect("valid dns"),
        };

        let ip_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::new(10, 92, 1, 45)).into());
        assert!(
            verifier
                .verify_server_cert(
                    &worker_chain[0],
                    &worker_chain[1..],
                    &ip_name,
                    &[],
                    UnixTime::now(),
                )
                .is_ok()
        );
        assert!(
            verifier
                .verify_server_cert(
                    &wrong_chain[0],
                    &wrong_chain[1..],
                    &ip_name,
                    &[],
                    UnixTime::now(),
                )
                .is_err()
        );

        // DNS targets still verify strictly against their dialed DNS name.
        let other_dns =
            ServerName::try_from("codewire-other.prod.svc.cluster.local".to_owned()).expect("dns");
        assert!(
            verifier
                .verify_server_cert(
                    &worker_chain[0],
                    &worker_chain[1..],
                    &other_dns,
                    &[],
                    UnixTime::now(),
                )
                .is_err()
        );
    }

    #[test]
    fn role_scoped_mtls_client_config_builds_with_client_identity_and_rejects_bad_pem() {
        let pki = SyntheticPki::new("cw-metal-worker.prod.svc.cluster.local");
        let (cert_path, key_path) =
            pki.client_identity("codewire-orchestration.prod.svc.cluster.local");
        let ca_pem = std::fs::read(&pki.roots).expect("read ca");
        let cert_pem = std::fs::read(&cert_path).expect("read cert");
        let key_pem = std::fs::read(&key_path).expect("read key");

        let cfg = role_scoped_mtls_client_config(
            &ca_pem,
            Some((&cert_pem, &key_pem)),
            "cw-metal-worker.prod.svc.cluster.local",
            &[b"h2", b"http/1.1"],
        )
        .expect("build role-scoped client config");
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        assert!(
            role_scoped_mtls_client_config(
                b"not a pem",
                None,
                "cw-metal-worker.prod.svc.cluster.local",
                &[],
            )
            .is_err()
        );
    }
}
