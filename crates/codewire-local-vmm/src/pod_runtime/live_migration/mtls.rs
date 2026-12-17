//! In-process one-shot mTLS tunnel pinned to `operation_generation` for Cloud
//! Hypervisor live migration (#8023, Guardrail #3).
//!
//! Cloud Hypervisor's `vm.send-migration` / `vm.receive-migration` protocol
//! speaks raw bytes without native TLS. `pod-runtime` therefore never exposes a
//! plaintext migration listener on the Pod IP:
//!
//! ```text
//! source CH <-> local Unix socket <-> source pod-runtime (mTLS)
//!     <===> target pod-runtime (mTLS) <-> local Unix socket <-> target CH
//! ```
//!
//! Both ends enforce TLS 1.3 only, mutual authentication against the ephemeral
//! per-operation CA, exact DNS SAN binding to `operation_generation`
//! (`source.gen-<N>.migrate.codewire.internal` /
//! `target.gen-<N>.migrate.codewire.internal`), and optional SHA-256 leaf
//! certificate pinning.

use std::fs::{self, OpenOptions};
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::{Digest as _, Sha256};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer as _, X509Certificate};
use zeroize::Zeroizing;

use super::LiveMigrationError;

/// Maximum PEM file size accepted from the migration TLS secret directory.
const MAX_PEM_BYTES: u64 = 64 * 1024;
/// Maximum number of rejected/unauthenticated TCP peers before the one-shot
/// listener fails closed instead of spinning forever.
const MAX_REJECTED_PEERS: usize = 8;
/// Retry interval while waiting for Cloud Hypervisor to bind its local Unix
/// migration socket.
const UNIX_CONNECT_RETRY: Duration = Duration::from_millis(20);
/// Maximum time to wait for Cloud Hypervisor to bind its local Unix socket
/// once the remote mTLS peer is authenticated.
const UNIX_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Role-specific DNS SAN binding an ephemeral migration certificate to an
/// exact `operation_generation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationPeerRole {
    Source,
    Target,
}

impl MigrationPeerRole {
    pub fn dns_name(self, operation_generation: u64) -> String {
        let prefix = match self {
            Self::Source => "source",
            Self::Target => "target",
        };
        format!("{prefix}.gen-{operation_generation}.migrate.codewire.internal")
    }
}

/// PEM-encoded mTLS credentials for one side of a live-migration operation.
#[derive(Clone)]
pub struct MigrationTlsBundle {
    pub ca_cert_pem: String,
    pub leaf_cert_pem: String,
    pub leaf_key_pem: Zeroizing<String>,
}

impl std::fmt::Debug for MigrationTlsBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrationTlsBundle")
            .field("ca_cert_bytes", &self.ca_cert_pem.len())
            .field("leaf_cert_bytes", &self.leaf_cert_pem.len())
            .field("leaf_key_redacted", &true)
            .finish()
    }
}

impl MigrationTlsBundle {
    /// Reads `ca.crt`, `tls.crt`, and `tls.key` from `dir` without following
    /// symlinks and with bounded reads.
    pub fn load_from_dir(dir: &Path) -> Result<Self, LiveMigrationError> {
        let ca_cert_pem = read_bounded_utf8(&dir.join("ca.crt"))?;
        let leaf_cert_pem = read_bounded_utf8(&dir.join("tls.crt"))?;
        let leaf_key_pem = Zeroizing::new(read_bounded_utf8(&dir.join("tls.key"))?);
        Ok(Self {
            ca_cert_pem,
            leaf_cert_pem,
            leaf_key_pem,
        })
    }

    /// Lowercase hex SHA-256 fingerprint of this bundle's leaf certificate DER.
    pub fn leaf_cert_sha256(&self) -> Result<String, LiveMigrationError> {
        let certs = parse_cert_chain(&self.leaf_cert_pem)?;
        let leaf = certs
            .first()
            .ok_or(LiveMigrationError::InvalidTlsMaterial("empty leaf cert"))?;
        Ok(sha256_hex(leaf.as_ref()))
    }
}

/// Fresh per-operation mTLS PKI minted for one `operation_generation`.
///
/// Orchestration (Slice 2C) and integration tests use this to issue matching
/// short-lived source and target bundles bound to the same ephemeral CA and
/// `operation_generation` SANs.
pub struct EphemeralMigrationPki {
    pub operation_generation: u64,
    pub source: MigrationTlsBundle,
    pub target: MigrationTlsBundle,
    pub source_cert_sha256: String,
    pub target_cert_sha256: String,
}

impl EphemeralMigrationPki {
    /// Generates an ephemeral ECDSA P-256 CA and distinct `source` (ClientAuth)
    /// and `target` (ServerAuth) leaf certificates pinned to
    /// `operation_generation`.
    pub fn generate(operation_generation: u64) -> Result<Self, LiveMigrationError> {
        if operation_generation == 0 {
            return Err(LiveMigrationError::InvalidGeneration);
        }
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("generate CA key"))?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("CA params"))?;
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
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("sign CA cert"))?;
        let ca_pem = ca_cert.pem();

        let (source_cert_pem, source_key_pem, source_cert_sha256) = issue_leaf(
            &ca_cert,
            &ca_key,
            MigrationPeerRole::Source,
            operation_generation,
        )?;
        let (target_cert_pem, target_key_pem, target_cert_sha256) = issue_leaf(
            &ca_cert,
            &ca_key,
            MigrationPeerRole::Target,
            operation_generation,
        )?;

        Ok(Self {
            operation_generation,
            source: MigrationTlsBundle {
                ca_cert_pem: ca_pem.clone(),
                leaf_cert_pem: source_cert_pem,
                leaf_key_pem: source_key_pem,
            },
            target: MigrationTlsBundle {
                ca_cert_pem: ca_pem,
                leaf_cert_pem: target_cert_pem,
                leaf_key_pem: target_key_pem,
            },
            source_cert_sha256,
            target_cert_sha256,
        })
    }
}

fn issue_leaf(
    ca_cert: &rcgen::Certificate,
    ca_key: &rcgen::KeyPair,
    role: MigrationPeerRole,
    operation_generation: u64,
) -> Result<(String, Zeroizing<String>, String), LiveMigrationError> {
    let name = role.dns_name(operation_generation);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("generate leaf key"))?;
    let mut params = rcgen::CertificateParams::new(vec![name.clone()])
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("leaf params"))?;
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![match role {
        MigrationPeerRole::Source => rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        MigrationPeerRole::Target => rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    }];
    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("sign leaf cert"))?;
    let sha256 = sha256_hex(cert.der().as_ref());
    Ok((cert.pem(), Zeroizing::new(key.serialize_pem()), sha256))
}

/// Byte counters reported when a migration tunnel completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationTunnelStats {
    pub bytes_to_ch: u64,
    pub bytes_from_ch: u64,
}

/// Ephemeral one-shot mTLS TCP listener on the target `pod-runtime` Pod.
///
/// Accepts at most one mutually-authenticated source peer matching
/// `operation_generation` (and optional leaf SHA-256 pin), drops the TCP
/// listener immediately after handshake, and splices the TLS stream to target
/// Cloud Hypervisor's local Unix migration socket.
pub struct MigrationTlsServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    operation_generation: u64,
    expected_peer_sha256: Option<String>,
}

impl MigrationTlsServer {
    pub async fn bind(
        bind_addr: SocketAddr,
        bundle: &MigrationTlsBundle,
        operation_generation: u64,
        expected_peer_sha256: Option<String>,
    ) -> Result<Self, LiveMigrationError> {
        if operation_generation == 0 {
            return Err(LiveMigrationError::InvalidGeneration);
        }
        let server_config = build_server_config(bundle)?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(LiveMigrationError::Io)?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            operation_generation,
            expected_peer_sha256,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts one authenticated source mTLS connection and bridges it to
    /// target Cloud Hypervisor's local Unix socket `ch_unix_socket`.
    ///
    /// Consumes `self`, guaranteeing the TCP listener is dropped as soon as
    /// one valid peer is authenticated (one-shot).
    pub async fn accept_and_bridge_to_unix(
        self,
        ch_unix_socket: &Path,
        timeout: Duration,
    ) -> Result<MigrationTunnelStats, LiveMigrationError> {
        let Self {
            listener,
            acceptor,
            operation_generation,
            expected_peer_sha256,
        } = self;
        let expected_san = MigrationPeerRole::Source.dns_name(operation_generation);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rejected = 0usize;

        let mut tls_stream = loop {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or(LiveMigrationError::Timeout)?;
            let (tcp_stream, _peer_addr) = tokio::time::timeout(remaining, listener.accept())
                .await
                .map_err(|_| LiveMigrationError::Timeout)?
                .map_err(LiveMigrationError::Io)?;
            // Best effort: disable Nagle for lower live-migration cutover latency.
            let _ = tcp_stream.set_nodelay(true);

            let handshake_remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or(LiveMigrationError::Timeout)?;
            let tls = match tokio::time::timeout(handshake_remaining, acceptor.accept(tcp_stream))
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => {
                    rejected += 1;
                    if rejected >= MAX_REJECTED_PEERS {
                        return Err(LiveMigrationError::PeerAuthentication(
                            "too many failed mTLS handshakes",
                        ));
                    }
                    continue;
                }
                Err(_) => return Err(LiveMigrationError::Timeout),
            };

            match verify_peer_leaf(
                tls.get_ref().1.peer_certificates(),
                &expected_san,
                expected_peer_sha256.as_deref(),
            ) {
                Ok(()) => break tls,
                Err(_) => {
                    drop(tls);
                    rejected += 1;
                    if rejected >= MAX_REJECTED_PEERS {
                        return Err(LiveMigrationError::PeerAuthentication(
                            "peer certificate did not match operation_generation pin",
                        ));
                    }
                }
            }
        };

        // One-shot: drop the TCP listener immediately after admitting the single
        // authenticated source peer so no second connection can ever be accepted.
        drop(listener);

        let mut unix_stream = connect_local_unix_with_retry(ch_unix_socket, deadline).await?;
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or(LiveMigrationError::Timeout)?;
        let (bytes_to_ch, bytes_from_ch) = tokio::time::timeout(
            remaining,
            tokio::io::copy_bidirectional(&mut tls_stream, &mut unix_stream),
        )
        .await
        .map_err(|_| LiveMigrationError::Timeout)?
        .map_err(LiveMigrationError::Io)?;

        Ok(MigrationTunnelStats {
            bytes_to_ch,
            bytes_from_ch,
        })
    }
}

/// Established mTLS client tunnel on the source `pod-runtime` Pod, bound to a
/// private `0600` local Unix socket for source Cloud Hypervisor.
///
/// The mTLS handshake to the target Pod completes in [`Self::connect`] *before*
/// source Cloud Hypervisor is asked to `vm.send-migration`, so an unreachable
/// target or mTLS pin mismatch fails cleanly in preflight without touching the
/// running VM.
pub struct MigrationTlsClient {
    unix_listener: UnixListener,
    unix_socket_path: PathBuf,
    tls_stream: tokio_rustls::client::TlsStream<TcpStream>,
}

impl MigrationTlsClient {
    /// Connects and authenticates to the target Pod's mTLS migration listener
    /// and binds a private `0600` local Unix socket at `local_unix_socket` for
    /// source Cloud Hypervisor.
    pub async fn connect(
        target_addr: SocketAddr,
        local_unix_socket: &Path,
        bundle: &MigrationTlsBundle,
        operation_generation: u64,
        expected_peer_sha256: Option<&str>,
        connect_timeout: Duration,
    ) -> Result<Self, LiveMigrationError> {
        if operation_generation == 0 {
            return Err(LiveMigrationError::InvalidGeneration);
        }
        let client_config = build_client_config(bundle)?;
        let connector = TlsConnector::from(Arc::new(client_config));
        let expected_san = MigrationPeerRole::Target.dns_name(operation_generation);
        let server_name = ServerName::try_from(expected_san.clone())
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("target server name"))?;

        let tcp_stream = tokio::time::timeout(connect_timeout, TcpStream::connect(target_addr))
            .await
            .map_err(|_| LiveMigrationError::Timeout)?
            .map_err(LiveMigrationError::Io)?;
        // Best effort: disable Nagle for lower live-migration cutover latency.
        let _ = tcp_stream.set_nodelay(true);

        let tls_stream =
            tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| LiveMigrationError::Timeout)?
                .map_err(|_| {
                    LiveMigrationError::PeerAuthentication("target mTLS handshake failed")
                })?;

        verify_peer_leaf(
            tls_stream.get_ref().1.peer_certificates(),
            &expected_san,
            expected_peer_sha256,
        )?;

        let _ = fs::remove_file(local_unix_socket);
        let unix_listener =
            UnixListener::bind(local_unix_socket).map_err(LiveMigrationError::Io)?;
        fs::set_permissions(local_unix_socket, fs::Permissions::from_mode(0o600))
            .map_err(LiveMigrationError::Io)?;

        Ok(Self {
            unix_listener,
            unix_socket_path: local_unix_socket.to_owned(),
            tls_stream,
        })
    }

    /// Waits for source Cloud Hypervisor to connect to the local Unix socket,
    /// marks `transfer_started` as soon as the stream is accepted, and splices
    /// bytes bidirectionally over the authenticated mTLS tunnel.
    pub async fn bridge_from_ch(
        mut self,
        transfer_started: Arc<AtomicBool>,
        timeout: Duration,
    ) -> Result<MigrationTunnelStats, LiveMigrationError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or(LiveMigrationError::Timeout)?;
        let accept_result = tokio::time::timeout(remaining, self.unix_listener.accept()).await;
        let _ = fs::remove_file(&self.unix_socket_path);
        let (mut unix_stream, _) = accept_result
            .map_err(|_| LiveMigrationError::Timeout)?
            .map_err(LiveMigrationError::Io)?;
        transfer_started.store(true, Ordering::Release);

        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or(LiveMigrationError::Timeout)?;
        let (bytes_from_ch, bytes_to_ch) = tokio::time::timeout(
            remaining,
            tokio::io::copy_bidirectional(&mut unix_stream, &mut self.tls_stream),
        )
        .await
        .map_err(|_| LiveMigrationError::Timeout)?
        .map_err(LiveMigrationError::Io)?;

        Ok(MigrationTunnelStats {
            bytes_to_ch,
            bytes_from_ch,
        })
    }
}

impl Drop for MigrationTlsClient {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.unix_socket_path);
    }
}

fn build_server_config(bundle: &MigrationTlsBundle) -> Result<ServerConfig, LiveMigrationError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = build_root_store(&bundle.ca_cert_pem)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("build client verifier"))?;
    let certs = parse_cert_chain(&bundle.leaf_cert_pem)?;
    let key = parse_private_key(&bundle.leaf_key_pem)?;
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("TLS 1.3 protocol version"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("server cert/key mismatch"))
}

fn build_client_config(bundle: &MigrationTlsBundle) -> Result<ClientConfig, LiveMigrationError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = build_root_store(&bundle.ca_cert_pem)?;
    let certs = parse_cert_chain(&bundle.leaf_cert_pem)?;
    let key = parse_private_key(&bundle.leaf_key_pem)?;
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("TLS 1.3 protocol version"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("client cert/key mismatch"))
}

fn build_root_store(ca_pem: &str) -> Result<RootCertStore, LiveMigrationError> {
    let certs = parse_cert_chain(ca_pem)?;
    if certs.is_empty() {
        return Err(LiveMigrationError::InvalidTlsMaterial("empty CA bundle"));
    }
    let mut store = RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("invalid CA certificate"))?;
    }
    Ok(store)
}

fn parse_cert_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>, LiveMigrationError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("parse PEM certificate"))?;
    if certs.is_empty() {
        return Err(LiveMigrationError::InvalidTlsMaterial("no certificates"));
    }
    Ok(certs)
}

fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, LiveMigrationError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("parse PEM private key"))
}

fn verify_peer_leaf(
    peer_certs: Option<&[CertificateDer<'_>]>,
    expected_dns_san: &str,
    expected_sha256: Option<&str>,
) -> Result<(), LiveMigrationError> {
    let leaf = peer_certs.and_then(|certs| certs.first()).ok_or(
        LiveMigrationError::PeerAuthentication("peer presented no certificate"),
    )?;
    if let Some(expected_hex) = expected_sha256 {
        let actual_hex = sha256_hex(leaf.as_ref());
        if !constant_time_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
            return Err(LiveMigrationError::PeerAuthentication(
                "peer certificate SHA-256 fingerprint mismatch",
            ));
        }
    }
    let (_, parsed) = X509Certificate::from_der(leaf.as_ref()).map_err(|_| {
        LiveMigrationError::PeerAuthentication("peer certificate DER could not be parsed")
    })?;
    let has_expected_san = parsed.extensions().iter().any(|ext| {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            san.general_names
                .iter()
                .any(|name| matches!(name, GeneralName::DNSName(dns) if *dns == expected_dns_san))
        } else {
            false
        }
    });
    if !has_expected_san {
        return Err(LiveMigrationError::PeerAuthentication(
            "peer certificate SAN does not match operation_generation",
        ));
    }
    Ok(())
}

async fn connect_local_unix_with_retry(
    socket: &Path,
    outer_deadline: tokio::time::Instant,
) -> Result<UnixStream, LiveMigrationError> {
    let connect_deadline = outer_deadline.min(tokio::time::Instant::now() + UNIX_CONNECT_TIMEOUT);
    loop {
        match UnixStream::connect(socket).await {
            Ok(stream) => return Ok(stream),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) && tokio::time::Instant::now() < connect_deadline =>
            {
                tokio::time::sleep(UNIX_CONNECT_RETRY).await;
            }
            Err(error) => return Err(LiveMigrationError::Io(error)),
        }
    }
}

fn read_bounded_utf8(path: &Path) -> Result<String, LiveMigrationError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(LiveMigrationError::Io)?;
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(LiveMigrationError::Io)?;
    if bytes.len() as u64 > MAX_PEM_BYTES {
        return Err(LiveMigrationError::InvalidTlsMaterial("PEM file too large"));
    }
    String::from_utf8(bytes)
        .map_err(|_| LiveMigrationError::InvalidTlsMaterial("PEM file is not valid UTF-8"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
