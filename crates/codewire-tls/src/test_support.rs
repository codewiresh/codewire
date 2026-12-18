//! Synthetic per-test PKI for crates that test against a TLS listener. No
//! checked-in key, ambient trust or credential input; everything lives in a
//! temporary directory dropped with the value.

use std::net::SocketAddr;
use std::path::PathBuf;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use tempfile::TempDir;

use crate::{ServerTlsFiles, TlsListener};

/// A synthetic CA and a server identity it issued for one DNS name.
pub struct SyntheticPki {
    directory: TempDir,
    ca: Certificate,
    ca_key: KeyPair,
    /// The CA's public certificate, as a mounted roots file.
    pub roots: PathBuf,
    /// The server identity for the name passed to [`SyntheticPki::new`].
    pub files: ServerTlsFiles,
}

impl SyntheticPki {
    pub fn new(dns_name: &str) -> Self {
        let directory = tempfile::tempdir().expect("synthetic PKI directory");
        let ca_key = KeyPair::generate().expect("synthetic CA key");
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("synthetic CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca.self_signed(&ca_key).expect("synthetic CA certificate");
        let leaf_key = KeyPair::generate().expect("synthetic leaf key");
        let mut leaf = CertificateParams::new(vec![dns_name.to_owned()]).expect("synthetic leaf");
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf = leaf
            .signed_by(&leaf_key, &ca, &ca_key)
            .expect("synthetic leaf certificate");
        let roots = directory.path().join("ca.crt");
        let certificate = directory.path().join("tls.crt");
        let key = directory.path().join("tls.key");
        std::fs::write(&roots, ca.pem()).expect("write synthetic roots");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(0o444))
                .expect("set synthetic roots mode");
        }
        std::fs::write(&certificate, leaf.pem()).expect("write synthetic leaf");
        std::fs::write(&key, leaf_key.serialize_pem()).expect("write synthetic key");
        Self {
            directory,
            ca,
            ca_key,
            roots,
            files: ServerTlsFiles::new(certificate, key).expect("synthetic identity paths"),
        }
    }

    /// A client certificate chain and key this CA issued for `dns_name`, as
    /// mounted files. A server that passes [`Self::roots`] to
    /// [`ServerTlsFiles::with_client_roots`] verifies it.
    pub fn client_identity(&self, dns_name: &str) -> (PathBuf, PathBuf) {
        self.client_identity_with_sans(dns_name, vec![dns_name.to_owned()])
    }

    /// A client certificate chain and key this CA issued carrying `dns_names`
    /// as Subject Alternative DNS Names, stored under `file_tag`.
    pub fn client_identity_with_sans(
        &self,
        file_tag: &str,
        dns_names: Vec<String>,
    ) -> (PathBuf, PathBuf) {
        let key = KeyPair::generate().expect("synthetic client key");
        let mut leaf = CertificateParams::new(dns_names).expect("synthetic client");
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf = leaf
            .signed_by(&key, &self.ca, &self.ca_key)
            .expect("synthetic client certificate");
        let certificate = self.directory.path().join(format!("{file_tag}.client.crt"));
        let key_path = self.directory.path().join(format!("{file_tag}.client.key"));
        std::fs::write(&certificate, leaf.pem()).expect("write synthetic client certificate");
        std::fs::write(&key_path, key.serialize_pem()).expect("write synthetic client key");
        (certificate, key_path)
    }

    /// Serve `app` over TLS with this identity on an ephemeral loopback port
    /// until the runtime ends.
    pub async fn serve(&self, app: axum::Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind synthetic TLS listener");
        let address = listener.local_addr().expect("synthetic TLS address");
        let listener =
            TlsListener::new(listener, self.files.clone()).expect("synthetic TLS listener");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        address
    }
}
