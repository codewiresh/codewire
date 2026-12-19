//! Mutual-TLS cross-region DERP mesh transport and multi-peer discovery.
//!
//! Cross-region DERP peers (for example EU <-> US) authenticate each other with
//! both a dedicated mTLS PKI (`DERP_MESH_TLS_*`) and `DERP_MESH_KEY`. Because
//! mesh peers skip client admission (#2844), the mTLS listener rejects any peer
//! without a valid client certificate before the DERP handshake begins, and
//! rejects any mTLS peer that does not also prove `DERP_MESH_KEY`.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::{
    Error, HANDSHAKE_TIMEOUT, Relay, Result, accept_mesh_http_io, log_connection_error,
    write_http_upgrade,
};

/// Default port for the dedicated mTLS DERP mesh listener and peer entries
/// that omit an explicit port.
pub const DEFAULT_MESH_TLS_PORT: u16 = 8444;

/// One peer discovery target for cross-region or multi-replica mTLS DERP mesh.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MeshPeer {
    pub host: String,
    pub port: u16,
}

/// PEM file paths for mutual-TLS DERP mesh peering (CA bundle, leaf certificate
/// chain, and private key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshTlsFiles {
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

impl MeshTlsFiles {
    /// Builds a `ServerConfig` that requires a valid client certificate signed
    /// by `ca_file`.
    pub fn server_config(&self) -> Result<ServerConfig> {
        let roots = load_root_store(&self.ca_file)?;
        let chain = load_cert_chain(&self.cert_file)?;
        let key = load_private_key(&self.key_file)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|err| Error::Tls(err.to_string()))?;
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| Error::Tls(err.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|err| Error::Tls(err.to_string()))
    }

    /// Builds a `ClientConfig` that verifies the peer server certificate
    /// against `ca_file` and presents `cert_file`/`key_file` as its client
    /// certificate.
    pub fn client_config(&self) -> Result<ClientConfig> {
        let roots = load_root_store(&self.ca_file)?;
        let chain = load_cert_chain(&self.cert_file)?;
        let key = load_private_key(&self.key_file)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| Error::Tls(err.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .map_err(|err| Error::Tls(err.to_string()))
    }
}

/// Parses a comma-separated list of `host[:port]` (or `[ipv6][:port]`) mesh
/// peer endpoints.
pub fn parse_mesh_peers(raw: &str, default_port: u16) -> Result<Vec<MeshPeer>> {
    if default_port == 0 {
        return Err(Error::Mesh("mesh default port must be non-zero"));
    }
    let mut peers: Vec<MeshPeer> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let peer = parse_mesh_peer_entry(entry, default_port)?;
        if !peers.contains(&peer) {
            peers.push(peer);
        }
    }
    if peers.is_empty() {
        return Err(Error::Mesh("no DERP mesh peers configured"));
    }
    Ok(peers)
}

fn parse_mesh_peer_entry(entry: &str, default_port: u16) -> Result<MeshPeer> {
    if entry.chars().any(char::is_whitespace) || entry.contains(['/', '?', '#', '@']) {
        return Err(Error::Mesh("invalid DERP mesh peer endpoint"));
    }
    let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or(Error::Mesh("invalid bracketed DERP mesh peer"))?;
        let port = match suffix.strip_prefix(':') {
            Some(raw_port) => parse_nonzero_port(raw_port)?,
            None if suffix.is_empty() => default_port,
            _ => return Err(Error::Mesh("invalid DERP mesh peer port")),
        };
        (host, port)
    } else if let Some((host, raw_port)) = entry.rsplit_once(':') {
        if host.contains(':') {
            return Err(Error::Mesh("bare IPv6 DERP mesh peer must use brackets"));
        }
        (host, parse_nonzero_port(raw_port)?)
    } else {
        (entry, default_port)
    };
    if host.is_empty() {
        return Err(Error::Mesh("DERP mesh peer host is empty"));
    }
    Ok(MeshPeer {
        host: host.to_owned(),
        port,
    })
}

fn parse_nonzero_port(raw: &str) -> Result<u16> {
    raw.parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(Error::Mesh("DERP mesh peer port must be 1..=65535"))
}

/// Reloadable mutual-TLS server acceptor backed by PEM files on disk.
///
/// Calling [`Self::reload`] rebuilds the [`ServerConfig`] from `DERP_MESH_TLS_*`
/// so certificate and CA rotations take effect for new inbound mesh connections
/// without restarting the relay. If a reload fails, the last-good acceptor
/// stays active.
pub struct MeshTlsServer {
    files: MeshTlsFiles,
    acceptor: RwLock<TlsAcceptor>,
}

impl MeshTlsServer {
    /// Loads the initial mutual-TLS server configuration from `files`.
    pub fn new(files: MeshTlsFiles) -> Result<Self> {
        let acceptor = TlsAcceptor::from(Arc::new(files.server_config()?));
        Ok(Self {
            files,
            acceptor: RwLock::new(acceptor),
        })
    }

    /// Re-reads the CA bundle, certificate chain, and private key from disk and
    /// swaps the active acceptor if all three parse and validate.
    pub fn reload(&self) -> Result<()> {
        let next = TlsAcceptor::from(Arc::new(self.files.server_config()?));
        *self
            .acceptor
            .write()
            .unwrap_or_else(PoisonError::into_inner) = next;
        Ok(())
    }

    fn acceptor(&self) -> TlsAcceptor {
        self.acceptor
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Serves inbound DERP mesh connections over mutual TLS with a static
/// [`ServerConfig`]. Every connection must pass client-certificate verification
/// and prove `DERP_MESH_KEY`.
pub async fn serve_mesh_tls(
    listener: TcpListener,
    relay: Relay,
    config: ServerConfig,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        spawn_mesh_tls_connection(&relay, acceptor.clone(), stream, peer_addr);
    }
}

/// Serves inbound DERP mesh connections over mutual TLS using a reloadable
/// [`MeshTlsServer`]. Each accepted connection snapshots the current acceptor so
/// rotated certificates and CA bundles apply without dropping active sessions.
pub async fn serve_mesh_tls_reloading(
    listener: TcpListener,
    relay: Relay,
    server: Arc<MeshTlsServer>,
) -> Result<()> {
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        spawn_mesh_tls_connection(&relay, server.acceptor(), stream, peer_addr);
    }
}

fn spawn_mesh_tls_connection(
    relay: &Relay,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
) {
    let Some(slot) = relay.admit_global_only(peer_addr) else {
        return;
    };
    // A socket reset before nodelay is set fails at its handshake instead
    // of ending the listener.
    let _ = stream.set_nodelay(true);
    let relay = relay.clone();
    tokio::spawn(async move {
        let _slot = slot;
        let result = async {
            let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                .await
                .map_err(|_| Error::Limit("mesh tls handshake timed out"))?
                .map_err(|err| Error::Tls(err.to_string()))?;
            accept_mesh_http_io(relay, stream, peer_addr).await
        }
        .await;
        if let Err(err) = result {
            log_connection_error(&err, peer_addr, "derp mesh tls connection failed");
        }
    });
}

struct ActiveMeshPeer {
    peer: MeshPeer,
    task: tokio::task::JoinHandle<()>,
}

/// Periodically resolves all configured mesh peer hostnames and maintains an
/// outbound mTLS mesh session to every resolved address other than `self_ip`.
pub async fn serve_mesh_discovery_tls(
    relay: Relay,
    peers: Vec<MeshPeer>,
    tls: MeshTlsFiles,
    self_ip: Option<IpAddr>,
) -> Result<()> {
    let mut active: HashMap<SocketAddr, ActiveMeshPeer> = HashMap::new();
    let mut interval = tokio::time::interval(Duration::from_secs(30));

    loop {
        interval.tick().await;
        reconcile_mesh_tls_peers(
            &mut active,
            &peers,
            self_ip,
            |peer| {
                let host = peer.host.clone();
                let port = peer.port;
                async move {
                    lookup_host((host.as_str(), port))
                        .await
                        .map(Iterator::collect)
                }
            },
            |addr, peer| {
                let relay = relay.clone();
                let host = peer.host.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    run_mesh_tls_peer_loop(relay, addr, host, tls).await;
                })
            },
        )
        .await;
    }
}

async fn reconcile_mesh_tls_peers<F, Fut, S>(
    active: &mut HashMap<SocketAddr, ActiveMeshPeer>,
    peers: &[MeshPeer],
    self_ip: Option<IpAddr>,
    mut resolve: F,
    mut spawn_peer: S,
) where
    F: FnMut(&MeshPeer) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    S: FnMut(SocketAddr, &MeshPeer) -> tokio::task::JoinHandle<()>,
{
    let mut seen: HashMap<SocketAddr, MeshPeer> = HashMap::new();
    let mut succeeded_peers: HashSet<MeshPeer> = HashSet::new();
    for peer in peers {
        match resolve(peer).await {
            Ok(addrs) => {
                succeeded_peers.insert(peer.clone());
                for addr in addrs {
                    if Some(addr.ip()) == self_ip {
                        continue;
                    }
                    seen.entry(addr).or_insert_with(|| peer.clone());
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = ?err,
                    host = %peer.host,
                    port = peer.port,
                    "derp mesh tls dns lookup failed"
                );
            }
        }
    }

    // Only prune active tunnels for peers whose lookup succeeded on this tick,
    // so a transient DNS failure retains existing live mesh tunnels.
    active.retain(|addr, entry| {
        if entry.task.is_finished() {
            return false;
        }
        if let Some(peer) = seen.get(addr) {
            entry.peer = peer.clone();
            return true;
        }
        if !succeeded_peers.contains(&entry.peer) {
            return true;
        }
        entry.task.abort();
        false
    });

    for (addr, peer) in seen {
        if active.contains_key(&addr) {
            continue;
        }
        tracing::info!(%addr, host = %peer.host, "derp mesh tls peer discovered");
        let task = spawn_peer(addr, &peer);
        active.insert(addr, ActiveMeshPeer { peer, task });
    }
}

async fn run_mesh_tls_peer_loop(relay: Relay, addr: SocketAddr, host: String, tls: MeshTlsFiles) {
    loop {
        match connect_mesh_tls(relay.clone(), addr, &host, &tls).await {
            Ok(()) => {
                tracing::info!(%addr, %host, "derp mesh tls peer disconnected");
            }
            Err(err) => {
                tracing::warn!(error = ?err, %addr, %host, "derp mesh tls peer connection failed");
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Connects to one remote DERP mesh peer over mTLS, upgrades to DERP, and runs
/// the mesh forwarding loop until the peer closes.
pub async fn connect_mesh_tls(
    relay: Relay,
    addr: SocketAddr,
    host: &str,
    tls: &MeshTlsFiles,
) -> Result<()> {
    let client_config = tls.client_config()?;
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|err| Error::Tls(err.to_string()))?;
    let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Limit("mesh tcp connect timed out"))??;
    tcp.set_nodelay(true)?;
    let connector = TlsConnector::from(Arc::new(client_config));
    let mut tls_stream =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| Error::Limit("mesh tls client handshake timed out"))?
            .map_err(|err| Error::Tls(err.to_string()))?;
    write_http_upgrade(&mut tls_stream, host).await?;
    relay.connect_mesh_io(tls_stream).await
}

fn load_root_store(ca_file: &Path) -> Result<RootCertStore> {
    let bytes = std::fs::read(ca_file).map_err(|err| Error::Tls(err.to_string()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| Error::Tls(err.to_string()))?;
    if certs.is_empty() {
        return Err(Error::Tls(
            "mesh CA PEM file contains no certificates".into(),
        ));
    }
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(Error::Tls(
            "mesh CA PEM file contains no valid CA certificates".into(),
        ));
    }
    Ok(roots)
}

fn load_cert_chain(cert_file: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = std::fs::read(cert_file).map_err(|err| Error::Tls(err.to_string()))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| Error::Tls(err.to_string()))?;
    if chain.is_empty() {
        return Err(Error::Tls(
            "mesh certificate PEM file contains no certificates".into(),
        ));
    }
    Ok(chain)
}

fn load_private_key(key_file: &Path) -> Result<PrivateKeyDer<'static>> {
    let bytes = Zeroizing::new(std::fs::read(key_file).map_err(|err| Error::Tls(err.to_string()))?);
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|err| Error::Tls(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn spawn_tracked() -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
        let aborted = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(aborted.clone());
        let handle = tokio::spawn(async move {
            let _flag = flag;
            std::future::pending::<()>().await;
        });
        (handle, aborted)
    }

    fn peer(host: &str) -> MeshPeer {
        MeshPeer {
            host: host.to_owned(),
            port: DEFAULT_MESH_TLS_PORT,
        }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(a, b, c, d),
            DEFAULT_MESH_TLS_PORT,
        ))
    }

    #[tokio::test]
    async fn transient_dns_failure_retains_live_tunnels_until_valid_update() {
        let peer_a = peer("region-a.mesh.internal");
        let peer_b = peer("region-b.mesh.internal");
        let peers = vec![peer_a.clone(), peer_b.clone()];
        let addr_a1 = v4(10, 0, 1, 1);
        let addr_b1 = v4(10, 0, 2, 1);
        let addr_b2 = v4(10, 0, 2, 2);

        let mut active: HashMap<SocketAddr, ActiveMeshPeer> = HashMap::new();
        let mut drop_flags: HashMap<SocketAddr, Arc<AtomicBool>> = HashMap::new();

        // Tick 1: both peers resolve cleanly.
        reconcile_mesh_tls_peers(
            &mut active,
            &peers,
            None,
            |p| {
                let res = if p == &peer_a {
                    Ok(vec![addr_a1])
                } else {
                    Ok(vec![addr_b1])
                };
                async move { res }
            },
            |addr, _| {
                let (handle, flag) = spawn_tracked();
                drop_flags.insert(addr, flag);
                handle
            },
        )
        .await;
        assert_eq!(active.len(), 2);
        assert!(active.contains_key(&addr_a1));
        assert!(active.contains_key(&addr_b1));

        // Tick 2: transient DNS failure for peer_a; peer_b updates from b1 -> b2.
        // peer_a's live tunnel must be preserved; peer_b's old tunnel must be pruned.
        reconcile_mesh_tls_peers(
            &mut active,
            &peers,
            None,
            |p| {
                let res = if p == &peer_a {
                    Err(io::Error::other("temporary dns failure"))
                } else {
                    Ok(vec![addr_b2])
                };
                async move { res }
            },
            |addr, _| {
                let (handle, flag) = spawn_tracked();
                drop_flags.insert(addr, flag);
                handle
            },
        )
        .await;
        tokio::task::yield_now().await;

        assert!(
            active.contains_key(&addr_a1),
            "peer_a tunnel should stay active across a transient DNS failure"
        );
        assert!(
            !drop_flags[&addr_a1].load(Ordering::SeqCst),
            "peer_a tunnel task must not be aborted on DNS failure"
        );
        assert!(
            !active.contains_key(&addr_b1),
            "removed peer_b address should be pruned after a successful lookup"
        );
        assert!(
            drop_flags[&addr_b1].load(Ordering::SeqCst),
            "removed peer_b tunnel task should be aborted"
        );
        assert!(
            active.contains_key(&addr_b2),
            "new peer_b address should be spawned"
        );

        // Tick 3: all peers fail DNS — every live tunnel must survive.
        reconcile_mesh_tls_peers(
            &mut active,
            &peers,
            None,
            |_| async { Err(io::Error::other("coredns hiccup")) },
            |addr, _| {
                let (handle, flag) = spawn_tracked();
                drop_flags.insert(addr, flag);
                handle
            },
        )
        .await;
        tokio::task::yield_now().await;

        assert!(active.contains_key(&addr_a1));
        assert!(active.contains_key(&addr_b2));
        assert!(!drop_flags[&addr_a1].load(Ordering::SeqCst));
        assert!(!drop_flags[&addr_b2].load(Ordering::SeqCst));

        // Tick 4: peer_a recovers with an empty address list -> old tunnel is pruned.
        reconcile_mesh_tls_peers(
            &mut active,
            &peers,
            None,
            |p| {
                let res = if p == &peer_a {
                    Ok(Vec::new())
                } else {
                    Ok(vec![addr_b2])
                };
                async move { res }
            },
            |addr, _| {
                let (handle, flag) = spawn_tracked();
                drop_flags.insert(addr, flag);
                handle
            },
        )
        .await;
        tokio::task::yield_now().await;

        assert!(
            !active.contains_key(&addr_a1),
            "peer_a tunnel should be pruned once a valid lookup omits it"
        );
        assert!(drop_flags[&addr_a1].load(Ordering::SeqCst));
        assert!(active.contains_key(&addr_b2));
        assert!(!drop_flags[&addr_b2].load(Ordering::SeqCst));

        for (_, entry) in active {
            entry.task.abort();
        }
    }
}
