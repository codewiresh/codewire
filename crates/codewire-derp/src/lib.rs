//! Rust DERP relay core.
//!
//! This is the first #22/#58 server-side slice: it accepts already-upgraded
//! DERP streams, performs the same key-authenticated handshake as the Go DERP
//! server, and relays packets between connected clients by DERP node key.
//! The HTTP upgrade listeners are included here so Rust clients and the
//! candidate binary can exercise the same `/derp` entrypoint as the Go server.
//! The STUN listener covers the STUN-only edge mode used by the current Go
//! binary. Mesh forwarding covers the multi-replica DERP deployment shape.
//!
//! CI proves the built binary twice beside its own tests: the Tailscale Go
//! clients' contract (tests/contract/derp), and the Rust tailnet client's
//! relay interop and two-Conn tunnel through it (run_tailnet_real_derp in
//! run-product-verification.sh).

mod admission;
mod certificates;
mod mesh_tls;
mod runner;
pub use admission::{
    CHECK_NODE_KEY_PATH, HttpKeyVerifier, KeyVerifier, Verdict, check_node_key_body,
};
pub use mesh_tls::{
    DEFAULT_MESH_TLS_PORT, MeshPeer, MeshTlsFiles, MeshTlsServer, connect_mesh_tls,
    parse_mesh_peers, serve_mesh_discovery_tls, serve_mesh_tls, serve_mesh_tls_reloading,
};
pub use runner::run_from_env;

use admission::ClientAdmission;
pub use certificates::{Certificates, PublicCertificate, RELOAD_INTERVAL, Reload};

use std::collections::{HashMap, VecDeque};
use std::io::{Error as IoError, ErrorKind};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use codewire_tailnet::derp::frame::{self, FRAME_HEADER_LEN, FrameType, MAGIC, MAX_PACKET_SIZE};
use codewire_tailnet::derp::key::KEY_LEN;
use codewire_tailnet::derp::{NodePrivate, NodePublic};
use futures_util::{Sink, Stream};
use rcgen::CertifiedKey;
use rustls::ServerConfig;
use rustls_pki_types::PrivateKeyDer;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, Role, WebSocketConfig};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Derp(#[from] codewire_tailnet::derp::Error),
    #[error("derp protocol: {0}")]
    Protocol(&'static str),
    #[error("http: {0}")]
    Http(&'static str),
    #[error("tls: {0}")]
    Tls(String),
    #[error("stun: {0}")]
    Stun(&'static str),
    #[error("mesh: {0}")]
    Mesh(&'static str),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("writer task: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("limit: {0}")]
    Limit(&'static str),
    /// No verifier knew the client's key before the handshake deadline.
    #[error("client refused: {}", match .0 {
        Verdict::Unavailable => "no client verifier answered",
        _ => "node key not registered",
    })]
    Refused(Verdict),
}

type Result<T> = std::result::Result<T, Error>;

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_FINGERPRINT: u16 = 0x8028;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_HEADER_LEN: usize = 20;
const STUN_TRANSACTION_ID_LEN: usize = 12;
const MAX_STUN_PACKET: usize = 1500;
const STUN_FINGERPRINT_XOR: u32 = 0x5354_554e;
const MESH_KEY_LEN: usize = 32;
const PEER_PRESENT_FRAME_LEN: usize = KEY_LEN + 16 + 2 + 1;
const PEER_GONE_REASON_DISCONNECTED: u8 = 0x00;
const PEER_PRESENT_IS_REGULAR: u8 = 1 << 0;

// The DERP handshake proves only that a client holds its node key. A relay
// with a client verifier also requires a coordinator to know that key
// (#2844, `admission`); either way the relay bounds what a client that has
// not finished its handshake can hold (#2505 M2).

/// Each step before relaying (TLS handshake, HTTP request head, DERP
/// handshake with its admission) must finish within this budget, so a client
/// that stalls or trickles bytes, or whose key no coordinator registers,
/// cannot keep its connection.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Tighter HTTP request-head deadline used when `DERP_TRUST_PROXY_HEADERS` is
/// enabled, because per-IP limits cannot be applied until the head is read.
const PROXY_HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum time a single outbound DERP frame write may stall before the
/// relay disconnects the slow peer and reclaims its slot.
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Outbound frame queue depth for regular DERP clients.
const PEER_SEND_QUEUE: usize = 64;
/// Outbound frame queue depth for mesh links carrying both forwarded packets
/// and `PeerPresent`/`PeerGone` control notifications.
const MESH_SEND_QUEUE: usize = 1024;
/// Connections one relay serves at once across its listeners. A connection
/// holds its slot from TCP accept until it closes, and one past the cap is
/// closed at once. Every registered peer belongs to a live connection, so
/// this also bounds the peer table.
const MAX_CONNECTIONS: usize = 10_000;
/// Default cap on concurrent pre-HTTP-head connections when
/// `DERP_TRUST_PROXY_HEADERS` is enabled so a pre-head slowloris flood cannot
/// exhaust `MAX_CONNECTIONS`.
pub const DEFAULT_MAX_PROXY_PRE_HEAD: usize = 256;
/// Default cap on concurrent connections held by a single client IP so one
/// host cannot exhaust the relay's global connection limit.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 64;
/// Default cap on concurrent unauthenticated pre-handshake connections from a
/// single client IP so slow/stalled handshakes cannot crowd out other clients.
pub const DEFAULT_MAX_PRE_AUTH_PER_IP: usize = 16;
/// Largest HTTP request head the relay reads before the upgrade.
const MAX_HTTP_HEAD_BYTES: usize = 8_192;
/// Maximum size of a single WebSocket frame/message and write buffer on `/derp`
/// so unauthenticated clients cannot trigger large allocations before
/// `ClientInfo` authentication.
const MAX_WS_MESSAGE_SIZE: usize = MAX_PACKET_SIZE + 1024;
/// Maximum size of an unauthenticated `ClientInfo` frame body.
const MAX_CLIENT_INFO_FRAME_LEN: usize = 8 * 1024;
/// Maximum post-auth DERP frame body size accepted by `read_frame`.
const MAX_FRAME_LEN: usize = (1 << 20) + 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshKey([u8; MESH_KEY_LEN]);

impl MeshKey {
    pub fn parse(raw: &str) -> std::result::Result<Self, Error> {
        let raw = raw.trim();
        if raw.len() != MESH_KEY_LEN * 2 {
            return Err(Error::Mesh("mesh key must be 64 hex characters"));
        }
        let mut out = [0u8; MESH_KEY_LEN];
        for (i, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            out[i] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
        }
        Ok(Self(out))
    }

    fn as_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(MESH_KEY_LEN * 2);
        for byte in self.0 {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn constant_time_eq(self, other: Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::Mesh("mesh key must be hex")),
    }
}

#[derive(Clone)]
pub struct Relay {
    private: NodePrivate,
    public: NodePublic,
    mesh_key: Option<MeshKey>,
    mesh_mtls_only: bool,
    trust_proxy_headers: bool,
    write_timeout: Duration,
    proxy_head_timeout: Duration,
    inner: Arc<RelayInner>,
    connections: Arc<Semaphore>,
    proxy_pre_head: Arc<Semaphore>,
    ip_limiter: Arc<IpLimiter>,
    admission: Option<Arc<ClientAdmission>>,
}

struct IpLimiter {
    active: std::sync::Mutex<HashMap<IpAddr, usize>>,
    pre_auth: std::sync::Mutex<HashMap<IpAddr, usize>>,
    max_connections_per_ip: usize,
    max_pre_auth_per_ip: usize,
}

impl IpLimiter {
    fn new(max_connections_per_ip: usize, max_pre_auth_per_ip: usize) -> Self {
        Self {
            active: std::sync::Mutex::new(HashMap::new()),
            pre_auth: std::sync::Mutex::new(HashMap::new()),
            max_connections_per_ip,
            max_pre_auth_per_ip,
        }
    }

    fn try_acquire_active(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlotGuard> {
        let mut counts = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max_connections_per_ip {
            if *count == 0 {
                counts.remove(&ip);
            }
            return None;
        }
        *count += 1;
        Some(IpSlotGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }

    fn try_acquire_pre_auth(self: &Arc<Self>, ip: IpAddr) -> Option<PreAuthGuard> {
        let mut counts = self.pre_auth.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max_pre_auth_per_ip {
            if *count == 0 {
                counts.remove(&ip);
            }
            return None;
        }
        *count += 1;
        Some(PreAuthGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

struct IpSlotGuard {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl Drop for IpSlotGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

struct PreAuthGuard {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl Drop for PreAuthGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .pre_auth
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

pub(crate) struct ConnectionSlot {
    _global: OwnedSemaphorePermit,
    _ip: Option<IpSlotGuard>,
    pre_auth: Option<PreAuthGuard>,
    proxy_pre_head: Option<OwnedSemaphorePermit>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MeshPolicy {
    /// Public/standard listener: honors `mesh_key` only when `mesh_mtls_only` is off.
    Default,
    /// Dedicated mTLS mesh listener: requires a valid `mesh_key`.
    RequireMesh,
}

#[derive(Default)]
struct RelayInner {
    peers: Mutex<HashMap<NodePublic, PeerConn>>,
    forwarders: Mutex<HashMap<NodePublic, MeshForwarder>>,
    watchers: Mutex<HashMap<usize, WatcherConn>>,
    next_id: AtomicUsize,
    dropped_packets: AtomicU64,
}

#[derive(Clone)]
struct PeerConn {
    id: usize,
    tx: mpsc::Sender<OutboundFrame>,
    cancel: watch::Sender<bool>,
}

#[derive(Clone)]
struct WatcherConn {
    tx: mpsc::Sender<OutboundFrame>,
    cancel: watch::Sender<bool>,
}

#[derive(Debug)]
struct OutboundFrame {
    typ: FrameType,
    payload: Vec<u8>,
}

#[derive(Clone)]
struct MeshForwarder {
    id: usize,
    tx: mpsc::Sender<OutboundFrame>,
}

#[derive(Deserialize, Serialize)]
struct ClientInfo {
    #[serde(rename = "version")]
    version: i32,
    #[serde(default, rename = "CanAckPings")]
    _can_ack_pings: bool,
    #[serde(default, rename = "meshKey", alias = "MeshKey")]
    mesh_key: Option<String>,
}

struct Handshake {
    peer: NodePublic,
    is_mesh: bool,
    server_info: Vec<u8>,
}

impl Relay {
    pub fn new(private: NodePrivate) -> Self {
        let public = private.public();
        Self {
            private,
            public,
            mesh_key: None,
            mesh_mtls_only: false,
            trust_proxy_headers: false,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            proxy_head_timeout: PROXY_HTTP_HEAD_TIMEOUT,
            inner: Arc::new(RelayInner::default()),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            proxy_pre_head: Arc::new(Semaphore::new(DEFAULT_MAX_PROXY_PRE_HEAD)),
            ip_limiter: Arc::new(IpLimiter::new(
                DEFAULT_MAX_CONNECTIONS_PER_IP,
                DEFAULT_MAX_PRE_AUTH_PER_IP,
            )),
            admission: None,
        }
    }

    pub fn new_with_mesh_key(private: NodePrivate, mesh_key: MeshKey) -> Self {
        let public = private.public();
        Self {
            private,
            public,
            mesh_key: Some(mesh_key),
            mesh_mtls_only: false,
            trust_proxy_headers: false,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            proxy_head_timeout: PROXY_HTTP_HEAD_TIMEOUT,
            inner: Arc::new(RelayInner::default()),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            proxy_pre_head: Arc::new(Semaphore::new(DEFAULT_MAX_PROXY_PRE_HEAD)),
            ip_limiter: Arc::new(IpLimiter::new(
                DEFAULT_MAX_CONNECTIONS_PER_IP,
                DEFAULT_MAX_PRE_AUTH_PER_IP,
            )),
            admission: None,
        }
    }

    /// Restricts mesh peering to the dedicated mTLS mesh listener so public
    /// listeners never accept `DERP_MESH_KEY` or bypass client admission.
    pub fn with_mesh_mtls_only(mut self) -> Self {
        self.mesh_mtls_only = true;
        self
    }

    /// Sets the per-IP concurrent connection cap (must be >= 1).
    pub fn with_max_connections_per_ip(mut self, max_connections_per_ip: usize) -> Self {
        self.ip_limiter = Arc::new(IpLimiter::new(
            max_connections_per_ip.max(1),
            self.ip_limiter.max_pre_auth_per_ip,
        ));
        self
    }

    /// Sets the per-IP concurrent pre-authentication handshake cap (must be >= 1).
    pub fn with_max_pre_auth_per_ip(mut self, max_pre_auth_per_ip: usize) -> Self {
        self.ip_limiter = Arc::new(IpLimiter::new(
            self.ip_limiter.max_connections_per_ip,
            max_pre_auth_per_ip.max(1),
        ));
        self
    }

    /// Trust `X-Envoy-External-Address` / `X-Forwarded-For` on the plain HTTP
    /// listener when running behind a reverse proxy so per-IP caps key on the
    /// external client IP instead of the proxy's pod IP.
    pub fn with_trust_proxy_headers(mut self, trust: bool) -> Self {
        self.trust_proxy_headers = trust;
        self
    }

    /// Sets the concurrent pre-HTTP-head cap when `trust_proxy_headers` is
    /// enabled (must be >= 1).
    pub fn with_max_proxy_pre_head(mut self, max_proxy_pre_head: usize) -> Self {
        self.proxy_pre_head = Arc::new(Semaphore::new(max_proxy_pre_head.max(1)));
        self
    }

    /// Sets the per-frame outbound write timeout for stalled peers.
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Returns the total number of best-effort packets dropped due to full peer
    /// or mesh outbound queues.
    pub fn dropped_packets(&self) -> u64 {
        self.inner.dropped_packets.load(Ordering::Relaxed)
    }

    /// Serve only clients whose node key `verifier` knows (#2844). Mesh
    /// peers, which prove the mesh key, are not checked.
    pub fn with_client_verifier(mut self, verifier: Arc<dyn KeyVerifier>) -> Self {
        self.admission = Some(Arc::new(ClientAdmission::new(verifier)));
        self
    }

    pub fn public_key(&self) -> &NodePublic {
        &self.public
    }

    /// A connection slot enforcing global, per-IP active, and per-IP pre-auth
    /// caps. The global and per-IP active slots stay held until the connection
    /// closes; the pre-auth slot is released once handshake + admission pass.
    fn admit(&self, peer_addr: SocketAddr) -> Option<ConnectionSlot> {
        let global = match self.connections.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                tracing::warn!(%peer_addr, "derp connection refused: relay at capacity");
                return None;
            }
        };
        let ip = peer_addr.ip();
        let Some(ip_slot) = self.ip_limiter.try_acquire_active(ip) else {
            tracing::warn!(%peer_addr, limit = self.ip_limiter.max_connections_per_ip, "derp connection refused: per-IP connection limit reached");
            return None;
        };
        let Some(pre_auth) = self.ip_limiter.try_acquire_pre_auth(ip) else {
            tracing::warn!(%peer_addr, limit = self.ip_limiter.max_pre_auth_per_ip, "derp connection refused: per-IP pre-auth handshake limit reached");
            return None;
        };
        Some(ConnectionSlot {
            _global: global,
            _ip: Some(ip_slot),
            pre_auth: Some(pre_auth),
            proxy_pre_head: None,
        })
    }

    /// A global-only connection slot for trusted mTLS mesh peers.
    pub(crate) fn admit_global_only(&self, peer_addr: SocketAddr) -> Option<ConnectionSlot> {
        let global = match self.connections.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                tracing::warn!(%peer_addr, "derp connection refused: relay at capacity");
                return None;
            }
        };
        Some(ConnectionSlot {
            _global: global,
            _ip: None,
            pre_auth: None,
            proxy_pre_head: None,
        })
    }

    /// A connection slot for proxied plain-HTTP connections that bounds
    /// pre-HTTP-head concurrency until the client IP header is read.
    fn admit_proxy_pre_head(&self, peer_addr: SocketAddr) -> Option<ConnectionSlot> {
        let global = match self.connections.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                tracing::warn!(%peer_addr, "derp connection refused: relay at capacity");
                return None;
            }
        };
        let proxy_pre_head = match self.proxy_pre_head.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                tracing::warn!(%peer_addr, "derp connection refused: proxy pre-head limit reached");
                return None;
            }
        };
        Some(ConnectionSlot {
            _global: global,
            _ip: None,
            pre_auth: None,
            proxy_pre_head: Some(proxy_pre_head),
        })
    }

    fn admit_ip(&self, client_ip: IpAddr) -> Option<(IpSlotGuard, PreAuthGuard)> {
        let Some(ip_slot) = self.ip_limiter.try_acquire_active(client_ip) else {
            tracing::warn!(%client_ip, limit = self.ip_limiter.max_connections_per_ip, "derp connection refused: per-IP connection limit reached");
            return None;
        };
        let Some(pre_auth) = self.ip_limiter.try_acquire_pre_auth(client_ip) else {
            tracing::warn!(%client_ip, limit = self.ip_limiter.max_pre_auth_per_ip, "derp connection refused: per-IP pre-auth handshake limit reached");
            return None;
        };
        Some((ip_slot, pre_auth))
    }

    pub async fn accept<S>(&self, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.accept_with_policy_and_pre_auth(stream, MeshPolicy::Default, None)
            .await
    }

    async fn accept_with_policy<S>(&self, stream: S, policy: MeshPolicy) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.accept_with_policy_and_pre_auth(stream, policy, None)
            .await
    }

    async fn accept_with_policy_and_pre_auth<S>(
        &self,
        mut stream: S,
        policy: MeshPolicy,
        pre_auth: Option<PreAuthGuard>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let allow_mesh = match policy {
            MeshPolicy::Default => !self.mesh_mtls_only,
            MeshPolicy::RequireMesh => true,
        };
        let handshake = tokio::time::timeout_at(deadline, self.handshake(&mut stream, allow_mesh))
            .await
            .map_err(|_| Error::Limit("derp handshake timed out"))??;
        if policy == MeshPolicy::RequireMesh && !handshake.is_mesh {
            return Err(Error::Mesh("mesh key required on mesh listener"));
        }
        // Hold an unverified client before it is routable or sees ServerInfo.
        if let (false, Some(admission)) = (handshake.is_mesh, self.admission.as_ref()) {
            admission
                .admit(&handshake.peer, deadline)
                .await
                .map_err(Error::Refused)?;
        }
        // Handshake and admission succeeded: release the pre-auth handshake
        // slot while keeping the global and per-IP active connection slots.
        drop(pre_auth);
        let peer = handshake.peer;
        let registered = !handshake.is_mesh;
        let queue_capacity = if handshake.is_mesh {
            MESH_SEND_QUEUE
        } else {
            PEER_SEND_QUEUE
        };
        let (tx, rx) = mpsc::channel(queue_capacity);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        // Clients may send as soon as they read ServerInfo, so regular peers
        // must be routable before that frame is visible on the wire.
        let conn_id = if registered {
            Some(
                self.inner
                    .register(peer.clone(), tx.clone(), cancel_tx.clone())
                    .await,
            )
        } else {
            None
        };
        let server_info_write = tokio::time::timeout(
            self.write_timeout,
            write_frame(&mut stream, FrameType::ServerInfo, &handshake.server_info),
        )
        .await;
        match server_info_write {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if let Some(conn_id) = conn_id {
                    self.inner.unregister_conn(&peer, conn_id).await;
                }
                return Err(err);
            }
            Err(_) => {
                if let Some(conn_id) = conn_id {
                    self.inner.unregister_conn(&peer, conn_id).await;
                }
                return Err(Error::Limit("derp write timed out"));
            }
        }

        let (reader, writer) = tokio::io::split(stream);
        let writer_task = tokio::spawn(write_loop(
            writer,
            rx,
            self.write_timeout,
            cancel_rx.clone(),
            cancel_tx.clone(),
        ));
        let read_result = self
            .read_loop(
                reader,
                peer.clone(),
                tx,
                handshake.is_mesh,
                cancel_tx.clone(),
                cancel_rx,
            )
            .await;

        let _ = cancel_tx.send(true);
        if let Some(conn_id) = conn_id {
            self.inner.unregister_conn(&peer, conn_id).await;
        }
        let write_result = writer_task.await?;
        read_result.and(write_result)
    }

    async fn handshake<S>(&self, stream: &mut S, allow_mesh: bool) -> Result<Handshake>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut server_key = Vec::with_capacity(MAGIC.len() + KEY_LEN);
        server_key.extend_from_slice(MAGIC);
        server_key.extend_from_slice(self.public.as_bytes());
        write_frame(stream, FrameType::ServerKey, &server_key).await?;

        let (typ, body) = read_frame_with_limit(stream, MAX_CLIENT_INFO_FRAME_LEN).await?;
        if typ != FrameType::ClientInfo {
            return Err(Error::Protocol("expected client info"));
        }
        if body.len() < KEY_LEN {
            return Err(Error::Protocol("short client info"));
        }

        let peer = NodePublic::from_slice(&body[..KEY_LEN])?;
        let clear = self.private.open_from(&peer, &body[KEY_LEN..])?;
        let info: ClientInfo = serde_json::from_slice(&clear)?;
        if info.version < frame::PROTOCOL_VERSION {
            return Err(Error::Protocol("unsupported protocol version"));
        }
        let is_mesh = if allow_mesh {
            match (info.mesh_key.as_deref(), self.mesh_key) {
                (Some(raw), Some(expected)) => MeshKey::parse(raw)?.constant_time_eq(expected),
                _ => false,
            }
        } else {
            false
        };

        let server_info = self.private.seal_to(
            &peer,
            br#"{"TokenBucketBytesPerSecond":0,"TokenBucketBytesBurst":0}"#,
            &mut rand::rngs::OsRng,
        )?;

        Ok(Handshake {
            peer,
            is_mesh,
            server_info,
        })
    }

    pub async fn connect_mesh_io<S>(&self, mut stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mesh_key = self
            .mesh_key
            .ok_or(Error::Mesh("mesh key not configured"))?;
        let server_key = read_server_key(&mut stream).await?;
        let info = ClientInfo {
            version: frame::PROTOCOL_VERSION,
            _can_ack_pings: true,
            mesh_key: Some(mesh_key.as_hex()),
        };
        let json = serde_json::to_vec(&info)?;
        let sealed = self
            .private
            .seal_to(&server_key, &json, &mut rand::rngs::OsRng)?;
        let mut payload = Vec::with_capacity(KEY_LEN + sealed.len());
        payload.extend_from_slice(self.public.as_bytes());
        payload.extend_from_slice(&sealed);
        write_frame(&mut stream, FrameType::ClientInfo, &payload).await?;

        let (tx, rx) = mpsc::channel(MESH_SEND_QUEUE);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        write_frame(&mut stream, FrameType::WatchConns, &[]).await?;

        let forwarder_id = self.inner.next_id();
        let (reader, writer) = tokio::io::split(stream);
        let writer_task = tokio::spawn(write_loop(
            writer,
            rx,
            self.write_timeout,
            cancel_rx.clone(),
            cancel_tx.clone(),
        ));
        let read_result = self
            .mesh_read_loop(reader, forwarder_id, tx.clone(), server_key, cancel_rx)
            .await;
        let _ = cancel_tx.send(true);
        self.inner.unregister_forwarder_id(forwarder_id).await;
        drop(tx);
        let write_result = writer_task.await?;
        read_result.and(write_result)
    }

    async fn mesh_read_loop<R>(
        &self,
        mut reader: R,
        forwarder_id: usize,
        tx: mpsc::Sender<OutboundFrame>,
        server_key: NodePublic,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            let frame = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx) => return Ok(()),
                res = read_frame(&mut reader) => match res {
                    Ok(frame) => frame,
                    Err(Error::Io(err)) if err.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                    Err(err) => return Err(err),
                },
            };

            match frame {
                (FrameType::ServerInfo, body) => {
                    let _clear = self.private.open_from(&server_key, &body)?;
                }
                (FrameType::PeerPresent, body) => {
                    let peer = parse_peer_present(&body)?;
                    if peer != self.public {
                        self.inner
                            .register_forwarder(
                                peer,
                                MeshForwarder {
                                    id: forwarder_id,
                                    tx: tx.clone(),
                                },
                            )
                            .await;
                    }
                }
                (FrameType::PeerGone, body) => {
                    let (peer, _) = parse_peer_gone(&body)?;
                    self.inner.unregister_forwarder(&peer, forwarder_id).await;
                }
                (FrameType::Ping, body) => {
                    if body.len() < 8 {
                        return Err(Error::Protocol("short ping"));
                    }
                    let mut pong = [0u8; 8];
                    pong.copy_from_slice(&body[..8]);
                    let _ = tx.try_send(OutboundFrame {
                        typ: FrameType::Pong,
                        payload: pong.to_vec(),
                    });
                }
                (FrameType::KeepAlive, _) | (FrameType::Pong, _) | (FrameType::Health, _) => {}
                _ => {}
            }
        }
    }

    async fn read_loop<R>(
        &self,
        mut reader: R,
        peer: NodePublic,
        own_tx: mpsc::Sender<OutboundFrame>,
        is_mesh: bool,
        cancel_tx: watch::Sender<bool>,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
    {
        let mut watcher_id = None;
        let result = loop {
            let frame = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx) => break Ok(()),
                res = read_frame(&mut reader) => match res {
                    Ok(frame) => frame,
                    Err(Error::Io(err)) if err.kind() == ErrorKind::UnexpectedEof => break Ok(()),
                    Err(err) => break Err(err),
                },
            };

            match frame {
                (FrameType::SendPacket, body) => {
                    let (dst, pkt) = parse_send_packet(&body)?;
                    self.inner.route_packet(&peer, dst, pkt).await?;
                }
                (FrameType::ForwardPacket, body) if is_mesh => {
                    let (src, dst, pkt) = parse_forward_packet(&body)?;
                    self.inner.route_forwarded_packet(&src, dst, pkt).await?;
                }
                (FrameType::ForwardPacket, _) => {
                    break Err(Error::Protocol("insufficient permissions"));
                }
                (FrameType::WatchConns, body) if is_mesh => {
                    if !body.is_empty() {
                        break Err(Error::Protocol("watch conns body must be empty"));
                    }
                    if peer != self.public && watcher_id.is_none() {
                        match self
                            .inner
                            .register_watcher(own_tx.clone(), cancel_tx.clone())
                            .await
                        {
                            Some(id) => watcher_id = Some(id),
                            None => break Ok(()),
                        }
                    }
                }
                (FrameType::WatchConns, _) => {
                    break Err(Error::Protocol("insufficient permissions"));
                }
                (FrameType::ClosePeer, body) if is_mesh => {
                    let target = parse_close_peer(&body)?;
                    self.inner.close_peer(&target).await;
                }
                (FrameType::ClosePeer, _) => {
                    break Err(Error::Protocol("insufficient permissions"));
                }
                (FrameType::Ping, body) => {
                    if body.len() < 8 {
                        break Err(Error::Protocol("short ping"));
                    }
                    let mut pong = [0u8; 8];
                    pong.copy_from_slice(&body[..8]);
                    let _ = own_tx.try_send(OutboundFrame {
                        typ: FrameType::Pong,
                        payload: pong.to_vec(),
                    });
                }
                (FrameType::NotePreferred, _)
                | (FrameType::KeepAlive, _)
                | (FrameType::Pong, _) => {}
                (FrameType::ClientInfo, _) => break Err(Error::Protocol("duplicate client info")),
                _ => {}
            }
        };
        if let Some(id) = watcher_id {
            self.inner.unregister_watcher(id).await;
        }
        result
    }
}

pub async fn serve_plain(listener: TcpListener, relay: Relay) -> Result<()> {
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let Some(mut slot) = (if relay.trust_proxy_headers {
            relay.admit_proxy_pre_head(peer_addr)
        } else {
            relay.admit(peer_addr)
        }) else {
            continue;
        };
        // A socket reset before nodelay is set fails at its handshake instead of
        // ending the listener.
        let _ = stream.set_nodelay(true);
        let relay = relay.clone();
        tokio::spawn(async move {
            let pre_auth = slot.pre_auth.take();
            let proxy_pre_head = slot.proxy_pre_head.take();
            let _slot = slot;
            if let Err(err) =
                accept_http_io(relay, stream, peer_addr, pre_auth, proxy_pre_head, true).await
            {
                log_connection_error(&err, peer_addr, "derp connection failed");
            }
        });
    }
}

pub async fn serve_tls(listener: TcpListener, relay: Relay, config: ServerConfig) -> Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let Some(mut slot) = relay.admit(peer_addr) else {
            continue;
        };
        // A socket reset before nodelay is set fails at its handshake instead of
        // ending the listener.
        let _ = stream.set_nodelay(true);
        let relay = relay.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let pre_auth = slot.pre_auth.take();
            let _slot = slot;
            let result = async {
                let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                    .await
                    .map_err(|_| Error::Limit("tls handshake timed out"))?
                    .map_err(|err| Error::Tls(err.to_string()))?;
                accept_http_io(relay, stream, peer_addr, pre_auth, None, false).await
            }
            .await;
            if let Err(err) = result {
                log_connection_error(&err, peer_addr, "derp tls connection failed");
            }
        });
    }
}

/// A client that runs out its handshake budget is routine under load or
/// attack, so it logs at debug; every other failure stays a warning.
fn log_connection_error(err: &Error, peer_addr: SocketAddr, message: &'static str) {
    match err {
        Error::Limit(reason) => tracing::debug!(%peer_addr, reason, "derp connection closed"),
        // Unknown keys are routine on a public relay; a verifier outage is not.
        Error::Refused(Verdict::Unavailable) => {
            tracing::warn!(%peer_addr, "derp client refused: no client verifier answered")
        }
        Error::Refused(_) => {
            tracing::debug!(%peer_addr, "derp client refused: node key not registered")
        }
        _ => tracing::warn!(error = ?err, %peer_addr, "{message}"),
    }
}

pub async fn serve_mesh_discovery(
    relay: Relay,
    hostname: String,
    port: u16,
    self_ip: Option<IpAddr>,
) -> Result<()> {
    let mut peers: HashMap<IpAddr, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut interval = tokio::time::interval(Duration::from_secs(30));

    loop {
        interval.tick().await;
        let addrs: Vec<SocketAddr> = match lookup_host((hostname.as_str(), port)).await {
            Ok(addrs) => addrs.collect(),
            Err(err) => {
                tracing::warn!(error = ?err, %hostname, "derp mesh dns lookup failed");
                continue;
            }
        };
        let mut seen = HashMap::new();
        for addr in addrs {
            if Some(addr.ip()) == self_ip {
                continue;
            }
            seen.insert(addr.ip(), addr);
        }

        peers.retain(|ip, task| {
            let keep = seen.contains_key(ip) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });

        for (ip, addr) in seen {
            if peers.contains_key(&ip) {
                continue;
            }
            tracing::info!(%addr, "derp mesh peer discovered");
            let relay = relay.clone();
            let host = hostname.clone();
            peers.insert(
                ip,
                tokio::spawn(async move {
                    run_mesh_peer_loop(relay, addr, host).await;
                }),
            );
        }
    }
}

async fn run_mesh_peer_loop(relay: Relay, addr: SocketAddr, host: String) {
    loop {
        match connect_mesh_plain(relay.clone(), addr, &host).await {
            Ok(()) => {
                tracing::info!(%addr, "derp mesh peer disconnected");
            }
            Err(err) => {
                tracing::warn!(error = ?err, %addr, "derp mesh peer connection failed");
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn connect_mesh_plain(relay: Relay, addr: SocketAddr, host: &str) -> Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    write_http_upgrade(&mut stream, host).await?;
    relay.connect_mesh_io(stream).await
}

pub fn self_signed_tls_config(hosts: &[String]) -> Result<ServerConfig> {
    tls_config(hosts, None).map(|(config, _)| config)
}

/// The TLS listener's configuration: a self-signed certificate for `hosts`,
/// made now, and when `public` is given, that certificate for a client asking
/// for its name (see [`Certificates`]). The returned resolver is the one to
/// [`Certificates::reload`]; nothing is read from the public files until then.
pub fn tls_config(
    hosts: &[String],
    public: Option<PublicCertificate>,
) -> Result<(ServerConfig, Arc<Certificates>)> {
    let subject_alt_names = normalized_tls_hosts(hosts);
    let CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|err| Error::Tls(err.to_string()))?;
    let key = PrivateKeyDer::try_from(key_pair.serialize_der())
        .map_err(|err| Error::Tls(err.to_string()))?;
    let fallback = rustls::sign::CertifiedKey::from_der(
        vec![cert.der().clone()],
        key,
        &rustls::crypto::ring::default_provider(),
    )
    .map_err(|err| Error::Tls(err.to_string()))?;
    let certificates = Arc::new(Certificates::new(Arc::new(fallback), public));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(certificates.clone());
    Ok((config, certificates))
}

fn normalized_tls_hosts(hosts: &[String]) -> Vec<String> {
    let hosts: Vec<_> = hosts
        .iter()
        .map(|host| host.trim())
        .filter(|host| !host.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if hosts.is_empty() {
        vec!["127.0.0.1".to_string(), "localhost".to_string()]
    } else {
        hosts
    }
}

pub async fn serve_stun(socket: UdpSocket) -> Result<()> {
    let mut buf = [0u8; MAX_STUN_PACKET];
    loop {
        let (n, peer_addr) = socket.recv_from(&mut buf).await?;
        match stun_binding_response(&buf[..n], peer_addr) {
            Ok(Some(response)) => {
                if let Err(err) = socket.send_to(&response, peer_addr).await {
                    tracing::warn!(error = ?err, %peer_addr, "stun response failed");
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(error = ?err, %peer_addr, "ignoring invalid stun packet");
            }
        }
    }
}

fn stun_binding_response(packet: &[u8], peer_addr: SocketAddr) -> Result<Option<Vec<u8>>> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(Error::Stun("packet too short"));
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != STUN_BINDING_REQUEST {
        return Ok(None);
    }
    let message_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if STUN_HEADER_LEN + message_len > packet.len() {
        return Err(Error::Stun("declared length exceeds packet"));
    }
    if u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) != STUN_MAGIC_COOKIE {
        return Err(Error::Stun("bad magic cookie"));
    }

    let mut tx_id = [0u8; STUN_TRANSACTION_ID_LEN];
    tx_id.copy_from_slice(&packet[8..STUN_HEADER_LEN]);
    Ok(Some(stun_binding_success_response(tx_id, peer_addr)))
}

fn stun_binding_success_response(
    tx_id: [u8; STUN_TRANSACTION_ID_LEN],
    peer_addr: SocketAddr,
) -> Vec<u8> {
    let mapped_attr = stun_xor_mapped_address_attr(tx_id, peer_addr);
    let message_len = mapped_attr.len() + 8;
    let mut out = Vec::with_capacity(STUN_HEADER_LEN + message_len);
    out.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(message_len as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&mapped_attr);

    let fingerprint = stun_fingerprint(&out);
    out.extend_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
    out.extend_from_slice(&(4u16).to_be_bytes());
    out.extend_from_slice(&fingerprint.to_be_bytes());
    out
}

fn stun_xor_mapped_address_attr(
    tx_id: [u8; STUN_TRANSACTION_ID_LEN],
    peer_addr: SocketAddr,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    match peer_addr {
        SocketAddr::V4(addr) => {
            out.extend_from_slice(&(8u16).to_be_bytes());
            out.push(0);
            out.push(0x01);
            out.extend_from_slice(
                &(addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)).to_be_bytes(),
            );
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let ip = addr.ip().octets();
            out.extend(ip.iter().zip(cookie).map(|(a, b)| a ^ b));
        }
        SocketAddr::V6(addr) => {
            out.extend_from_slice(&(20u16).to_be_bytes());
            out.push(0);
            out.push(0x02);
            out.extend_from_slice(
                &(addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)).to_be_bytes(),
            );
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(&tx_id);
            let ip = addr.ip().octets();
            out.extend(ip.iter().zip(mask).map(|(a, b)| a ^ b));
        }
    }
    out
}

fn stun_fingerprint(packet_without_fingerprint: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(packet_without_fingerprint);
    hasher.finalize() ^ STUN_FINGERPRINT_XOR
}

fn extract_proxy_client_ip(head: &HttpHead, fallback: IpAddr) -> IpAddr {
    for raw in head.headers("x-envoy-external-address").rev() {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            return ip;
        }
    }
    for raw in head.headers("x-forwarded-for").rev() {
        for part in raw.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    fallback
}

fn derp_websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_WS_MESSAGE_SIZE)
        .max_message_size(Some(MAX_WS_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_WS_MESSAGE_SIZE))
}

async fn accept_http_io<S>(
    relay: Relay,
    mut stream: S,
    peer_addr: SocketAddr,
    mut pre_auth: Option<PreAuthGuard>,
    proxy_pre_head: Option<OwnedSemaphorePermit>,
    allow_proxy_headers: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let head_timeout = if allow_proxy_headers && relay.trust_proxy_headers {
        relay.proxy_head_timeout
    } else {
        HANDSHAKE_TIMEOUT
    };
    let head = read_http_head_with_timeout(&mut stream, head_timeout).await?;
    drop(proxy_pre_head);
    if head.method != "GET" {
        write_http_response(&mut stream, 405, "Method Not Allowed").await?;
        return Ok(());
    }

    match head.path.as_str() {
        "/healthz" | "/derp/latency-check" => {
            write_http_response(&mut stream, 200, "OK").await?;
            Ok(())
        }
        "/derp" if head.is_websocket_derp() || head.is_derp_upgrade() => {
            let _proxy_ip_slot = if allow_proxy_headers && relay.trust_proxy_headers {
                let client_ip = extract_proxy_client_ip(&head, peer_addr.ip());
                let Some((ip_slot, ip_pre_auth)) = relay.admit_ip(client_ip) else {
                    write_http_response(&mut stream, 429, "Too Many Requests").await?;
                    return Ok(());
                };
                pre_auth = Some(ip_pre_auth);
                Some(ip_slot)
            } else {
                None
            };

            if head.is_websocket_derp() {
                let key = head
                    .header("sec-websocket-key")
                    .ok_or(Error::Http("missing websocket key"))?;
                let accept = derive_accept_key(key.as_bytes());
                let response = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     Sec-WebSocket-Protocol: derp\r\n\
                     \r\n"
                );
                stream.write_all(response.as_bytes()).await?;
                stream.flush().await?;
                tracing::debug!(%peer_addr, "accepted derp websocket upgrade");
                let ws = WebSocketStream::from_raw_socket(
                    stream,
                    Role::Server,
                    Some(derp_websocket_config()),
                )
                .await;
                relay
                    .accept_with_policy_and_pre_auth(
                        WebSocketIo::new(ws),
                        MeshPolicy::Default,
                        pre_auth,
                    )
                    .await
            } else {
                stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\n\
                          Connection: Upgrade\r\n\
                          Upgrade: DERP\r\n\
                          \r\n",
                    )
                    .await?;
                stream.flush().await?;
                tracing::debug!(%peer_addr, "accepted derp http upgrade");
                relay
                    .accept_with_policy_and_pre_auth(stream, MeshPolicy::Default, pre_auth)
                    .await
            }
        }
        "/derp" => {
            write_http_response(&mut stream, 426, "Upgrade Required").await?;
            Ok(())
        }
        _ => {
            write_http_response(&mut stream, 404, "Not Found").await?;
            Ok(())
        }
    }
}

async fn accept_mesh_http_io<S>(relay: Relay, mut stream: S, peer_addr: SocketAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let head = read_http_head(&mut stream).await?;
    if head.method != "GET" {
        write_http_response(&mut stream, 405, "Method Not Allowed").await?;
        return Ok(());
    }
    if head.path == "/derp" && head.is_derp_upgrade() {
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Connection: Upgrade\r\n\
                  Upgrade: DERP\r\n\
                  \r\n",
            )
            .await?;
        stream.flush().await?;
        tracing::debug!(%peer_addr, "accepted derp mesh tls upgrade");
        return relay
            .accept_with_policy(stream, MeshPolicy::RequireMesh)
            .await;
    }
    write_http_response(&mut stream, 426, "Upgrade Required").await?;
    Ok(())
}

async fn write_http_upgrade<S>(stream: &mut S, host: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "GET /derp HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: DERP\r\n\
         Connection: Upgrade\r\n\
         \r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 8192 {
            return Err(Error::Http("response header too large"));
        }
    }
    let head = std::str::from_utf8(&head).map_err(|_| Error::Http("invalid response head"))?;
    let status = head.lines().next().unwrap_or_default();
    if !status.contains(" 101 ") {
        return Err(Error::Http("unexpected mesh upgrade status"));
    }
    Ok(())
}

#[derive(Debug)]
struct HttpHead {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl HttpHead {
    fn is_derp_upgrade(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("derp"))
            && self.header("connection").is_some_and(header_has_upgrade)
    }

    fn is_websocket_derp(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
            && self.header("connection").is_some_and(header_has_upgrade)
            && self
                .header("sec-websocket-version")
                .is_none_or(|value| value == "13")
            && self
                .header("sec-websocket-protocol")
                .is_some_and(|value| header_has_token(value, "derp"))
            && self
                .header("sec-websocket-key")
                .is_some_and(|value| !value.trim().is_empty())
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers(name).next()
    }

    fn headers<'a, 'b>(
        &'a self,
        name: &'b str,
    ) -> impl DoubleEndedIterator<Item = &'a str> + use<'a, 'b> {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn read_http_head<S>(stream: &mut S) -> Result<HttpHead>
where
    S: AsyncRead + Unpin,
{
    read_http_head_with_timeout(stream, HANDSHAKE_TIMEOUT).await
}

async fn read_http_head_with_timeout<S>(stream: &mut S, timeout: Duration) -> Result<HttpHead>
where
    S: AsyncRead + Unpin,
{
    // Byte by byte, so nothing after the head is consumed before the
    // upgrade; the deadline stops a client that trickles it.
    let head = tokio::time::timeout(timeout, async {
        let mut head = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return Ok(head);
            }
            if head.len() > MAX_HTTP_HEAD_BYTES {
                return Err(Error::Http("request header too large"));
            }
        }
    })
    .await
    .map_err(|_| Error::Limit("request head timed out"))??;

    let head = std::str::from_utf8(&head).map_err(|_| Error::Http("invalid request head"))?;
    parse_http_head(head)
}

fn parse_http_head(head: &str) -> Result<HttpHead> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(Error::Http("missing request line"))?;
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts
        .next()
        .ok_or(Error::Http("missing request method"))?;
    let path = request_parts
        .next()
        .ok_or(Error::Http("missing request path"))?;
    let version = request_parts
        .next()
        .ok_or(Error::Http("missing request version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Http("unsupported http version"));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(Error::Http("malformed header"));
        };
        headers.push((key.trim().to_string(), value.trim().to_string()));
    }

    Ok(HttpHead {
        method: method.to_string(),
        path: path.to_string(),
        headers,
    })
}

fn header_has_upgrade(value: &str) -> bool {
    header_has_token(value, "upgrade")
}

fn header_has_token(value: &str, wanted: &str) -> bool {
    value
        .split(',')
        .map(str::trim)
        .any(|token| token.eq_ignore_ascii_case(wanted))
}

async fn write_http_response<S>(stream: &mut S, status: u16, reason: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = reason.as_bytes();
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

struct WebSocketIo<S> {
    ws: WebSocketStream<S>,
    read_buf: VecDeque<u8>,
}

impl<S> WebSocketIo<S> {
    fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: VecDeque::new(),
        }
    }
}

impl<S> AsyncRead for WebSocketIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            while buf.remaining() > 0 {
                let Some(byte) = self.read_buf.pop_front() else {
                    break;
                };
                buf.put_slice(&[byte]);
            }
            if self.read_buf.is_empty() && self.read_buf.capacity() > 16 * 1024 {
                self.read_buf.shrink_to_fit();
            }
            if !buf.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }

            match futures_util::ready!(Pin::new(&mut self.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => {
                    if data.len() > MAX_WS_MESSAGE_SIZE
                        || self.read_buf.len().saturating_add(data.len()) > MAX_WS_MESSAGE_SIZE
                    {
                        return Poll::Ready(Err(IoError::new(
                            ErrorKind::InvalidData,
                            "websocket message too large",
                        )));
                    }
                    self.read_buf.extend(data);
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(_)) => {
                    return Poll::Ready(Err(IoError::new(
                        ErrorKind::InvalidData,
                        "non-binary websocket message",
                    )));
                }
                Some(Err(err)) => {
                    return Poll::Ready(Err(IoError::other(format!("websocket: {err}"))));
                }
            }
        }
    }
}

impl<S> AsyncWrite for WebSocketIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        futures_util::ready!(Pin::new(&mut self.ws).poll_ready(cx))
            .map_err(|err| IoError::other(format!("websocket: {err}")))?;
        Pin::new(&mut self.ws)
            .start_send(Message::binary(buf.to_vec()))
            .map_err(|err| IoError::other(format!("websocket: {err}")))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        futures_util::ready!(Pin::new(&mut self.ws).poll_flush(cx))
            .map_err(|err| IoError::other(format!("websocket: {err}")))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        futures_util::ready!(Pin::new(&mut self.ws).poll_close(cx))
            .map_err(|err| IoError::other(format!("websocket: {err}")))?;
        Poll::Ready(Ok(()))
    }
}

impl RelayInner {
    fn next_id(&self) -> usize {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn record_dropped_packet(&self) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
    }

    async fn register(
        &self,
        peer: NodePublic,
        tx: mpsc::Sender<OutboundFrame>,
        cancel: watch::Sender<bool>,
    ) -> usize {
        let id = self.next_id();
        let replaced = self
            .peers
            .lock()
            .await
            .insert(peer.clone(), PeerConn { id, tx, cancel });
        if let Some(old) = replaced {
            let _ = old.cancel.send(true);
        }
        self.broadcast_peer_present(peer).await;
        id
    }

    async fn unregister_conn(&self, peer: &NodePublic, conn_id: usize) {
        let removed = {
            let mut peers = self.peers.lock().await;
            if peers.get(peer).is_some_and(|conn| conn.id == conn_id) {
                peers.remove(peer);
                true
            } else {
                false
            }
        };
        if removed {
            self.broadcast_peer_gone(peer.clone()).await;
        }
    }

    async fn close_peer(&self, peer: &NodePublic) {
        let removed = self.peers.lock().await.remove(peer);
        if let Some(conn) = removed {
            let _ = conn.cancel.send(true);
            self.broadcast_peer_gone(peer.clone()).await;
        }
    }

    async fn register_forwarder(&self, peer: NodePublic, forwarder: MeshForwarder) {
        self.forwarders.lock().await.insert(peer, forwarder);
    }

    async fn unregister_forwarder(&self, peer: &NodePublic, forwarder_id: usize) {
        let mut forwarders = self.forwarders.lock().await;
        if forwarders
            .get(peer)
            .is_some_and(|forwarder| forwarder.id == forwarder_id)
        {
            forwarders.remove(peer);
        }
    }

    async fn unregister_forwarder_id(&self, forwarder_id: usize) {
        self.forwarders
            .lock()
            .await
            .retain(|_, forwarder| forwarder.id != forwarder_id);
    }

    async fn register_watcher(
        &self,
        tx: mpsc::Sender<OutboundFrame>,
        cancel: watch::Sender<bool>,
    ) -> Option<usize> {
        let id = self.next_id();
        self.watchers.lock().await.insert(
            id,
            WatcherConn {
                tx: tx.clone(),
                cancel: cancel.clone(),
            },
        );
        let peers: Vec<_> = self.peers.lock().await.keys().cloned().collect();
        for peer in peers {
            if tx
                .try_send(OutboundFrame {
                    typ: FrameType::PeerPresent,
                    payload: peer_present_payload(&peer),
                })
                .is_err()
            {
                self.watchers.lock().await.remove(&id);
                let _ = cancel.send(true);
                tracing::warn!(
                    watcher_id = id,
                    "derp evicted slow mesh watcher during initial sync"
                );
                return None;
            }
        }
        Some(id)
    }

    async fn unregister_watcher(&self, id: usize) {
        self.watchers.lock().await.remove(&id);
    }

    async fn broadcast_peer_present(&self, peer: NodePublic) {
        self.broadcast_to_watchers(FrameType::PeerPresent, peer_present_payload(&peer))
            .await;
    }

    async fn broadcast_peer_gone(&self, peer: NodePublic) {
        self.broadcast_to_watchers(
            FrameType::PeerGone,
            peer_gone_payload(&peer, PEER_GONE_REASON_DISCONNECTED),
        )
        .await;
    }

    async fn broadcast_to_watchers(&self, typ: FrameType, payload: Vec<u8>) {
        let watchers: Vec<_> = self
            .watchers
            .lock()
            .await
            .iter()
            .map(|(id, conn)| (*id, conn.clone()))
            .collect();
        let mut stale = Vec::new();
        for (id, conn) in watchers {
            if conn
                .tx
                .try_send(OutboundFrame {
                    typ,
                    payload: payload.clone(),
                })
                .is_err()
            {
                let _ = conn.cancel.send(true);
                stale.push(id);
            }
        }
        if !stale.is_empty() {
            tracing::warn!(
                count = stale.len(),
                "derp evicted slow or closed mesh watchers"
            );
            self.watchers
                .lock()
                .await
                .retain(|id, _| !stale.contains(id));
        }
    }

    async fn route_packet(&self, src: &NodePublic, dst: NodePublic, pkt: &[u8]) -> Result<()> {
        if pkt.len() > MAX_PACKET_SIZE {
            return Err(Error::Protocol("packet too big"));
        }

        let tx = {
            self.peers
                .lock()
                .await
                .get(&dst)
                .map(|conn| conn.tx.clone())
        };
        if let Some(tx) = tx {
            let mut payload = Vec::with_capacity(KEY_LEN + pkt.len());
            payload.extend_from_slice(src.as_bytes());
            payload.extend_from_slice(pkt);
            match tx.try_send(OutboundFrame {
                typ: FrameType::RecvPacket,
                payload,
            }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.record_dropped_packet();
                    tracing::debug!("derp dropped packet for slow peer");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        } else {
            let forwarder = { self.forwarders.lock().await.get(&dst).cloned() };
            if let Some(forwarder) = forwarder {
                match forwarder.tx.try_send(OutboundFrame {
                    typ: FrameType::ForwardPacket,
                    payload: forward_packet_payload(src, &dst, pkt),
                }) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.record_dropped_packet();
                        tracing::debug!(
                            forwarder_id = forwarder.id,
                            "derp dropped forwarded packet for slow mesh link"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
        Ok(())
    }

    async fn route_forwarded_packet(
        &self,
        src: &NodePublic,
        dst: NodePublic,
        pkt: &[u8],
    ) -> Result<()> {
        if pkt.len() > MAX_PACKET_SIZE {
            return Err(Error::Protocol("packet too big"));
        }
        let tx = {
            self.peers
                .lock()
                .await
                .get(&dst)
                .map(|conn| conn.tx.clone())
        };
        if let Some(tx) = tx {
            let mut payload = Vec::with_capacity(KEY_LEN + pkt.len());
            payload.extend_from_slice(src.as_bytes());
            payload.extend_from_slice(pkt);
            match tx.try_send(OutboundFrame {
                typ: FrameType::RecvPacket,
                payload,
            }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.record_dropped_packet();
                    tracing::debug!("derp dropped forwarded packet for slow peer");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        Ok(())
    }
}

fn parse_send_packet(body: &[u8]) -> Result<(NodePublic, &[u8])> {
    if body.len() < KEY_LEN {
        return Err(Error::Protocol("short send packet"));
    }
    let dst = NodePublic::from_slice(&body[..KEY_LEN])?;
    let pkt = &body[KEY_LEN..];
    if pkt.len() > MAX_PACKET_SIZE {
        return Err(Error::Protocol("packet too big"));
    }
    Ok((dst, pkt))
}

fn parse_forward_packet(body: &[u8]) -> Result<(NodePublic, NodePublic, &[u8])> {
    if body.len() < KEY_LEN * 2 {
        return Err(Error::Protocol("short forward packet"));
    }
    let src = NodePublic::from_slice(&body[..KEY_LEN])?;
    let dst = NodePublic::from_slice(&body[KEY_LEN..KEY_LEN * 2])?;
    let pkt = &body[KEY_LEN * 2..];
    if pkt.len() > MAX_PACKET_SIZE {
        return Err(Error::Protocol("packet too big"));
    }
    Ok((src, dst, pkt))
}

fn forward_packet_payload(src: &NodePublic, dst: &NodePublic, pkt: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(KEY_LEN * 2 + pkt.len());
    payload.extend_from_slice(src.as_bytes());
    payload.extend_from_slice(dst.as_bytes());
    payload.extend_from_slice(pkt);
    payload
}

fn parse_close_peer(body: &[u8]) -> Result<NodePublic> {
    if body.len() != KEY_LEN {
        return Err(Error::Protocol("close peer wrong size"));
    }
    NodePublic::from_slice(body).map_err(Error::from)
}

fn parse_peer_present(body: &[u8]) -> Result<NodePublic> {
    if body.len() < KEY_LEN {
        return Err(Error::Protocol("short peer present"));
    }
    NodePublic::from_slice(&body[..KEY_LEN]).map_err(Error::from)
}

fn parse_peer_gone(body: &[u8]) -> Result<(NodePublic, u8)> {
    if body.len() < KEY_LEN {
        return Err(Error::Protocol("short peer gone"));
    }
    let peer = NodePublic::from_slice(&body[..KEY_LEN])?;
    let reason = body
        .get(KEY_LEN)
        .copied()
        .unwrap_or(PEER_GONE_REASON_DISCONNECTED);
    Ok((peer, reason))
}

fn peer_present_payload(peer: &NodePublic) -> Vec<u8> {
    let mut payload = Vec::with_capacity(PEER_PRESENT_FRAME_LEN);
    payload.extend_from_slice(peer.as_bytes());
    payload.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
    payload.extend_from_slice(&0u16.to_be_bytes());
    payload.push(PEER_PRESENT_IS_REGULAR);
    payload
}

fn peer_gone_payload(peer: &NodePublic, reason: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(KEY_LEN + 1);
    payload.extend_from_slice(peer.as_bytes());
    payload.push(reason);
    payload
}

async fn read_server_key<S>(stream: &mut S) -> Result<NodePublic>
where
    S: AsyncRead + Unpin,
{
    let (typ, payload) = read_frame(stream).await?;
    if typ != FrameType::ServerKey {
        return Err(Error::Protocol("expected server key"));
    }
    if payload.len() < MAGIC.len() + KEY_LEN {
        return Err(Error::Protocol("short server key"));
    }
    if &payload[..MAGIC.len()] != MAGIC {
        return Err(Error::Protocol("bad DERP magic"));
    }
    NodePublic::from_slice(&payload[MAGIC.len()..MAGIC.len() + KEY_LEN]).map_err(Error::from)
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    let _ = cancel_rx.wait_for(|cancelled| *cancelled).await;
}

async fn write_loop<W>(
    mut writer: tokio::io::WriteHalf<W>,
    mut rx: mpsc::Receiver<OutboundFrame>,
    write_timeout: Duration,
    mut cancel_rx: watch::Receiver<bool>,
    cancel_tx: watch::Sender<bool>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    loop {
        let frame = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return Ok(()),
            frame = rx.recv() => match frame {
                Some(frame) => frame,
                None => return Ok(()),
            },
        };
        let write_res = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return Ok(()),
            res = tokio::time::timeout(
                write_timeout,
                write_frame(&mut writer, frame.typ, &frame.payload),
            ) => res,
        };
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = cancel_tx.send(true);
                return Err(err);
            }
            Err(_) => {
                let _ = cancel_tx.send(true);
                return Err(Error::Limit("derp write timed out"));
            }
        }
    }
}

async fn write_frame<W>(writer: &mut W, typ: FrameType, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let buf = frame::encode_frame(typ, payload);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R>(reader: &mut R) -> Result<(FrameType, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    read_frame_with_limit(reader, MAX_FRAME_LEN).await
}

async fn read_frame_with_limit<R>(reader: &mut R, max_len: usize) -> Result<(FrameType, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let (typ, len) = frame::decode_header(&hdr)?;
    if len as usize > max_len {
        return Err(Error::Protocol("frame too large"));
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body).await?;
    Ok((typ, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_tailnet::derp::{Client, ReceivedMessage};
    use rand::rngs::OsRng;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    #[tokio::test]
    async fn plain_http_listener_relays_packet_between_two_clients() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let b_pub = b_priv.public();

        let mut a = codewire_tailnet::derp::connect_plain(
            &addr.to_string(),
            "127.0.0.1",
            a_priv,
            &mut OsRng,
        )
        .await
        .expect("A connect");
        let mut b = codewire_tailnet::derp::connect_plain(
            &addr.to_string(),
            "127.0.0.1",
            b_priv,
            &mut OsRng,
        )
        .await
        .expect("B connect");

        assert_eq!(
            a.server_public_key().as_bytes(),
            relay.public_key().as_bytes()
        );
        assert_eq!(
            b.server_public_key().as_bytes(),
            relay.public_key().as_bytes()
        );
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;

        a.send(&b_pub, b"over http upgrade").await.expect("send");
        let (source, data) = next_packet(&mut b).await;
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"over http upgrade");

        drop(a);
        drop(b);
        server_task.abort();
    }

    #[tokio::test]
    async fn websocket_listener_relays_packet_between_two_clients() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let b_pub = b_priv.public();

        let mut a = connect_websocket_derp(addr, a_priv).await;
        let mut b = connect_websocket_derp(addr, b_priv).await;

        assert_eq!(
            a.server_public_key().as_bytes(),
            relay.public_key().as_bytes()
        );
        assert_eq!(
            b.server_public_key().as_bytes(),
            relay.public_key().as_bytes()
        );
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;

        a.send(&b_pub, b"over websocket upgrade")
            .await
            .expect("send");
        let (source, data) = next_packet(&mut b).await;
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"over websocket upgrade");

        drop(a);
        drop(b);
        server_task.abort();
    }

    #[tokio::test]
    async fn tls_http_listener_relays_packet_between_two_clients() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let tls_config = self_signed_tls_config(&["localhost".to_string()]).expect("tls config");
        let (addr, server_task) = spawn_tls_relay(relay.clone(), tls_config).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let b_pub = b_priv.public();

        let mut a = codewire_tailnet::derp::connect_tls(
            &addr.to_string(),
            "localhost",
            codewire_tailnet::derp::insecure_tls_config_for_tests(),
            a_priv,
            &mut OsRng,
        )
        .await
        .expect("A connect");
        let mut b = codewire_tailnet::derp::connect_tls(
            &addr.to_string(),
            "localhost",
            codewire_tailnet::derp::insecure_tls_config_for_tests(),
            b_priv,
            &mut OsRng,
        )
        .await
        .expect("B connect");

        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;

        a.send(&b_pub, b"over tls upgrade").await.expect("send");
        let (source, data) = next_packet(&mut b).await;
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"over tls upgrade");

        drop(a);
        drop(b);
        server_task.abort();
    }

    #[tokio::test]
    async fn health_and_latency_endpoints_return_ok() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay).await;

        let health = http_get(addr, "/healthz").await;
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.ends_with("OK"));

        let latency = http_get(addr, "/derp/latency-check").await;
        assert!(latency.starts_with("HTTP/1.1 200 OK"));
        assert!(latency.ends_with("OK"));

        server_task.abort();
    }

    #[tokio::test]
    async fn derp_path_requires_upgrade_headers() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay).await;

        let response = http_get(addr, "/derp").await;
        assert!(response.starts_with("HTTP/1.1 426 Upgrade Required"));

        server_task.abort();
    }

    #[tokio::test]
    async fn stun_listener_returns_client_mapped_addr() {
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind stun");
        let server_addr = server.local_addr().expect("stun addr");
        let server_task = tokio::spawn(serve_stun(server));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let client_addr = client.local_addr().expect("client addr");
        let mapped = codewire_tailnet::stun::discover_mapped_addr(
            &client,
            server_addr,
            Duration::from_secs(1),
        )
        .await
        .expect("discover mapped addr");

        assert_eq!(mapped, client_addr);
        server_task.abort();
    }

    #[tokio::test]
    async fn relays_packet_between_two_clients() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (a_client_io, a_server_io) = tokio::io::duplex(64 * 1024);
        let (b_client_io, b_server_io) = tokio::io::duplex(64 * 1024);

        let a_relay = relay.clone();
        let b_relay = relay.clone();
        let a_task = tokio::spawn(async move { a_relay.accept(a_server_io).await });
        let b_task = tokio::spawn(async move { b_relay.accept(b_server_io).await });

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let b_pub = b_priv.public();

        let mut a = Client::handshake(a_client_io, a_priv, &mut OsRng)
            .await
            .expect("A handshake");
        let mut b = Client::handshake(b_client_io, b_priv, &mut OsRng)
            .await
            .expect("B handshake");

        assert_eq!(
            a.server_public_key().as_bytes(),
            relay.public_key().as_bytes()
        );
        assert_eq!(
            b.server_public_key().as_bytes(),
            relay.public_key().as_bytes()
        );

        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;

        let payload = b"hello through rust derp relay";
        a.send(&b_pub, payload).await.expect("send packet");

        let (source, data) = next_packet(&mut b).await;
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, payload);

        drop(a);
        drop(b);
        a_task.await.expect("A relay task").expect("A relay result");
        b_task.await.expect("B relay task").expect("B relay result");
    }

    #[tokio::test]
    async fn replies_to_client_ping_with_pong() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let relay_task = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.accept(server_io).await })
        };

        let mut client =
            Client::handshake(client_io, NodePrivate::generate(&mut OsRng), &mut OsRng)
                .await
                .expect("handshake");
        drain_server_info(&mut client).await;

        let ping = *b"12345678";
        client.send_ping(ping).await.expect("send ping");

        match client.recv().await.expect("recv pong") {
            ReceivedMessage::Pong(got) => assert_eq!(got, ping),
            other => panic!("expected pong, got {other:?}"),
        }

        drop(client);
        relay_task.await.expect("relay task").expect("relay result");
    }

    #[tokio::test]
    async fn mesh_forwards_packet_to_peer_on_remote_relay() {
        let mesh_key =
            MeshKey::parse("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
                .expect("mesh key");
        let relay_a = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
        let relay_b = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);

        let (a_client_io, a_server_io) = tokio::io::duplex(64 * 1024);
        let (b_client_io, b_server_io) = tokio::io::duplex(64 * 1024);
        let a_relay_task = {
            let relay = relay_a.clone();
            tokio::spawn(async move { relay.accept(a_server_io).await })
        };
        let b_relay_task = {
            let relay = relay_b.clone();
            tokio::spawn(async move { relay.accept(b_server_io).await })
        };

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let b_pub = b_priv.public();
        let mut a = Client::handshake(a_client_io, a_priv, &mut OsRng)
            .await
            .expect("A handshake");
        let mut b = Client::handshake(b_client_io, b_priv, &mut OsRng)
            .await
            .expect("B handshake");
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;

        let (mesh_client_io, mesh_server_io) = tokio::io::duplex(64 * 1024);
        let mesh_server_task = {
            let relay = relay_b.clone();
            tokio::spawn(async move { relay.accept(mesh_server_io).await })
        };
        let mesh_client_task = {
            let relay = relay_a.clone();
            tokio::spawn(async move { relay.connect_mesh_io(mesh_client_io).await })
        };
        wait_for_forwarder(&relay_a, &b_pub).await;

        a.send(&b_pub, b"over mesh").await.expect("send");
        let (source, data) = next_packet(&mut b).await;
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"over mesh");

        drop(a);
        drop(b);
        a_relay_task
            .await
            .expect("A relay task")
            .expect("A relay result");
        b_relay_task
            .await
            .expect("B relay task")
            .expect("B relay result");
        mesh_client_task.abort();
        mesh_server_task.abort();
    }

    async fn spawn_plain_relay(relay: Relay) -> (SocketAddr, tokio::task::JoinHandle<Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let task = tokio::spawn(serve_plain(listener, relay));
        (addr, task)
    }

    async fn spawn_tls_relay(
        relay: Relay,
        tls_config: ServerConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let task = tokio::spawn(serve_tls(listener, relay, tls_config));
        (addr, task)
    }

    async fn connect_websocket_derp(
        addr: SocketAddr,
        private: NodePrivate,
    ) -> Client<WebSocketIo<tokio_tungstenite::MaybeTlsStream<TcpStream>>> {
        let mut request = format!("ws://{addr}/derp")
            .into_client_request()
            .expect("websocket request");
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("derp"));
        let (ws, response) = connect_async(request).await.expect("websocket connect");
        assert_eq!(response.status().as_u16(), 101);
        assert_eq!(
            response
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok()),
            Some("derp")
        );
        Client::handshake(WebSocketIo::new(ws), private, &mut OsRng)
            .await
            .expect("derp websocket handshake")
    }

    async fn http_get(addr: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("read response");
        response
    }

    async fn drain_server_info<S>(client: &mut Client<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match client.recv().await.expect("recv server info") {
            ReceivedMessage::ServerInfo => {}
            other => panic!("expected server info, got {other:?}"),
        }
    }

    async fn next_packet<S>(client: &mut Client<S>) -> (NodePublic, Vec<u8>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            match client.recv().await.expect("recv packet") {
                ReceivedMessage::Packet { source, data } => return (source, data),
                ReceivedMessage::KeepAlive | ReceivedMessage::ServerInfo => continue,
                other => panic!("expected packet, got {other:?}"),
            }
        }
    }

    async fn wait_for_forwarder(relay: &Relay, peer: &NodePublic) {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if relay.inner.forwarders.lock().await.contains_key(peer) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("mesh forwarder registered");
    }

    /// Read everything the relay sends until it closes the connection. A
    /// reset counts as a close: the relay may drop a socket with unread
    /// input.
    async fn read_until_closed(sock: &mut TcpStream) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(5), async {
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await
        .expect("relay must close the connection");
        received
    }

    /// #2505 M2: a client that never finishes its request head loses the
    /// connection at the handshake deadline. Takes the deadline in real time.
    #[tokio::test]
    async fn stalled_request_head_is_closed_at_the_deadline() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        let mut sock = TcpStream::connect(addr).await.expect("connect");
        sock.write_all(b"GET /derp HTTP/1.1\r\nHost: x\r\n")
            .await
            .expect("partial head");
        let started = tokio::time::Instant::now();
        assert!(read_until_closed(&mut sock).await.is_empty());
        assert!(started.elapsed() >= HANDSHAKE_TIMEOUT - Duration::from_secs(1));
        wait_for_free_slots(&relay).await;
    }

    /// #2505 M2: a request head over the size bound is refused at once.
    #[tokio::test]
    async fn oversized_request_head_is_refused() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, _task) = spawn_plain_relay(relay).await;

        let mut sock = TcpStream::connect(addr).await.expect("connect");
        let filler = "X-Pad: aaaa\r\n".repeat(MAX_HTTP_HEAD_BYTES / 8);
        sock.write_all(format!("GET /derp HTTP/1.1\r\nHost: x\r\n{filler}").as_bytes())
            .await
            .expect("oversized head");
        let started = tokio::time::Instant::now();
        assert!(read_until_closed(&mut sock).await.is_empty());
        assert!(started.elapsed() < HANDSHAKE_TIMEOUT);
    }

    /// #2505 M2: past the connection cap the relay closes new connections
    /// without serving them, and serves again once a slot frees. A served
    /// connection returns its slot when it closes.
    #[tokio::test]
    async fn connections_past_the_cap_are_closed_until_a_slot_frees() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;
        let request = b"GET /derp HTTP/1.1\r\nHost: x\r\n\r\n";

        let every_slot = relay
            .connections
            .clone()
            .try_acquire_many_owned(MAX_CONNECTIONS as u32)
            .expect("take every slot");
        let mut refused = TcpStream::connect(addr).await.expect("connect");
        assert!(read_until_closed(&mut refused).await.is_empty());

        drop(every_slot);
        let mut served = TcpStream::connect(addr).await.expect("connect");
        served.write_all(request).await.expect("request");
        let response = read_until_closed(&mut served).await;
        assert!(
            response.starts_with(b"HTTP/1.1 426 "),
            "{}",
            String::from_utf8_lossy(&response)
        );
        wait_for_free_slots(&relay).await;
    }

    /// A verifier over an in-memory key set that can be taken down.
    #[derive(Default)]
    struct FakeVerifier {
        known: std::sync::Mutex<std::collections::HashSet<[u8; KEY_LEN]>>,
        down: std::sync::atomic::AtomicBool,
        lookups: AtomicUsize,
    }

    impl FakeVerifier {
        fn register(&self, key: &NodePublic) {
            self.known.lock().unwrap().insert(*key.as_bytes());
        }

        fn set_down(&self, down: bool) {
            self.down.store(down, Ordering::SeqCst);
        }
    }

    impl KeyVerifier for FakeVerifier {
        fn verify<'a>(&'a self, key: &'a NodePublic) -> admission::BoxFuture<'a, Verdict> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let verdict = if self.down.load(Ordering::SeqCst) {
                Verdict::Unavailable
            } else if self.known.lock().unwrap().contains(key.as_bytes()) {
                Verdict::Known
            } else {
                Verdict::Unknown
            };
            Box::pin(async move { verdict })
        }
    }

    fn verified_relay() -> (Relay, Arc<FakeVerifier>) {
        let verifier = Arc::new(FakeVerifier::default());
        let relay =
            Relay::new(NodePrivate::generate(&mut OsRng)).with_client_verifier(verifier.clone());
        (relay, verifier)
    }

    async fn connect_client(addr: SocketAddr, private: NodePrivate) -> Client<TcpStream> {
        codewire_tailnet::derp::connect_plain(&addr.to_string(), "127.0.0.1", private, &mut OsRng)
            .await
            .expect("client handshake")
    }

    /// The relay closes a refused client instead of sending ServerInfo.
    async fn expect_refused<S>(client: &mut Client<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let result =
            tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(5), client.recv())
                .await
                .expect("relay must close a refused client");
        assert!(result.is_err(), "refused client got {result:?}");
    }

    /// #2844: a registered key is served and relays; an unregistered key is
    /// closed at the handshake deadline without ever becoming routable.
    #[tokio::test]
    async fn verified_relay_serves_registered_keys_and_refuses_unknown_ones() {
        let (relay, verifier) = verified_relay();
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let (a_pub, b_pub) = (a_priv.public(), b_priv.public());
        verifier.register(&a_pub);
        verifier.register(&b_pub);
        let mut a = connect_client(addr, a_priv).await;
        let mut b = connect_client(addr, b_priv).await;
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;
        a.send(&b_pub, b"registered").await.expect("send");
        let (source, data) = next_packet(&mut b).await;
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"registered");

        let stranger_priv = NodePrivate::generate(&mut OsRng);
        let stranger_pub = stranger_priv.public();
        let started = tokio::time::Instant::now();
        let mut stranger = connect_client(addr, stranger_priv).await;
        // Unknown and unroutable while it waits.
        stranger
            .send(&b_pub, b"free relay")
            .await
            .expect("buffered send");
        expect_refused(&mut stranger).await;
        assert!(started.elapsed() >= HANDSHAKE_TIMEOUT - Duration::from_secs(1));
        assert!(!relay.inner.peers.lock().await.contains_key(&stranger_pub));
        a.send(&b_pub, b"still relaying").await.expect("send");
        let (_, data) = next_packet(&mut b).await;
        assert_eq!(
            data, b"still relaying",
            "the stranger's packet never arrives"
        );
        wait_for_slots(&relay, 2).await;
    }

    /// #2844: every client connects to DERP before it sends its node to a
    /// coordinator, so a key registered while the relay holds it is served.
    #[tokio::test]
    async fn verified_relay_admits_a_key_registered_during_the_handshake() {
        let (relay, verifier) = verified_relay();
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let mut a = connect_client(addr, a_priv).await;
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(!relay.inner.peers.lock().await.contains_key(&a_pub));
        verifier.register(&a_pub);
        drain_server_info(&mut a).await;
        assert!(relay.inner.peers.lock().await.contains_key(&a_pub));
        // Backoff, not a busy loop: a handful of lookups in 1.2 s.
        assert!(verifier.lookups.load(Ordering::SeqCst) <= 6);
    }

    /// #2844: with no verifier answering, a new key is refused and a live
    /// session keeps relaying; a key confirmed moments ago is still served.
    #[tokio::test]
    async fn verifier_outage_refuses_new_keys_and_keeps_live_sessions() {
        let (relay, verifier) = verified_relay();
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let (a_pub, b_pub) = (a_priv.public(), b_priv.public());
        verifier.register(&a_pub);
        verifier.register(&b_pub);
        let mut a = connect_client(addr, a_priv.clone()).await;
        let mut b = connect_client(addr, b_priv).await;
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;

        verifier.set_down(true);
        let newcomer_priv = NodePrivate::generate(&mut OsRng);
        verifier.register(&newcomer_priv.public());
        let mut newcomer = connect_client(addr, newcomer_priv).await;
        expect_refused(&mut newcomer).await;

        a.send(&b_pub, b"live session").await.expect("send");
        let (_, data) = next_packet(&mut b).await;
        assert_eq!(data, b"live session");

        // A reconnect of a key confirmed within the cache window.
        drop(a);
        let mut again = connect_client(addr, a_priv).await;
        drain_server_info(&mut again).await;
    }

    /// #2844: mesh peers prove the mesh key and are never looked up.
    #[tokio::test]
    async fn verified_relay_admits_mesh_peers_without_a_lookup() {
        let mesh_key = MeshKey::parse(&"ab".repeat(32)).unwrap();
        let verifier = Arc::new(FakeVerifier::default());
        verifier.set_down(true);
        let server = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key)
            .with_client_verifier(verifier.clone());
        let (addr, _task) = spawn_plain_relay(server.clone()).await;
        let client = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
        let client_pub = client.public_key().clone();
        let _mesh =
            tokio::spawn(async move { connect_mesh_plain(client, addr, "127.0.0.1").await });

        tokio::time::timeout(Duration::from_secs(2), async {
            while server.inner.watchers.lock().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("mesh peer watches connections");
        assert_eq!(verifier.lookups.load(Ordering::SeqCst), 0);
        assert!(!server.inner.peers.lock().await.contains_key(&client_pub));
    }

    /// The HTTP verifier makes a Connect unary JSON call and reads a 200
    /// with `registered: true` as known, any other 200 as unknown, and an
    /// error or no listener as no answer.
    #[tokio::test]
    async fn http_verifier_calls_check_node_key() {
        let known = NodePrivate::generate(&mut OsRng).public();
        let broken = NodePrivate::generate(&mut OsRng).public();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (known_body, broken_body) = (check_node_key_body(&known), check_node_key_body(&broken));
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (known_body, broken_body) = (known_body.clone(), broken_body.clone());
                tokio::spawn(async move {
                    let head = read_http_head(&mut sock).await.unwrap();
                    assert_eq!(head.method, "POST");
                    assert_eq!(head.path, CHECK_NODE_KEY_PATH);
                    assert_eq!(head.header("content-type"), Some("application/json"));
                    assert_eq!(head.header("connect-protocol-version"), Some("1"));
                    let length: usize = head.header("content-length").unwrap().parse().unwrap();
                    let mut body = vec![0u8; length];
                    sock.read_exact(&mut body).await.unwrap();
                    let body = String::from_utf8(body).unwrap();
                    let (status, reply) = if body == known_body {
                        ("200 OK", r#"{"registered":true}"#)
                    } else if body == broken_body {
                        ("503 Service Unavailable", r#"{"code":"unavailable"}"#)
                    } else {
                        ("200 OK", "{}")
                    };
                    let _ = sock
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                                reply.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        // A closed port next to a live one: the live answer wins.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let verifier = HttpKeyVerifier::parse(&format!("http://{closed},http://{addr}")).unwrap();
        let stranger = NodePrivate::generate(&mut OsRng).public();
        assert_eq!(verifier.verify(&known).await, Verdict::Known);
        assert_eq!(verifier.verify(&stranger).await, Verdict::Unknown);
        assert_eq!(verifier.verify(&broken).await, Verdict::Unavailable);
        let down = HttpKeyVerifier::parse(&format!("http://{closed}")).unwrap();
        assert_eq!(down.verify(&known).await, Verdict::Unavailable);
    }

    #[tokio::test]
    async fn per_ip_connection_cap_refuses_excess_and_recovers_on_close() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng))
            .with_max_connections_per_ip(2)
            .with_max_pre_auth_per_ip(2);
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        let hold1 = TcpStream::connect(addr).await.expect("connect 1");
        let hold2 = TcpStream::connect(addr).await.expect("connect 2");
        wait_for_slots(&relay, 2).await;

        let mut refused = TcpStream::connect(addr).await.expect("connect 3");
        assert!(
            read_until_closed(&mut refused).await.is_empty(),
            "connection past per-IP cap must be closed immediately"
        );

        drop(hold1);
        wait_for_slots(&relay, 1).await;

        let mut admitted = TcpStream::connect(addr).await.expect("connect 4");
        admitted
            .write_all(b"GET /derp HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("request");
        let response = read_until_closed(&mut admitted).await;
        assert!(
            response.starts_with(b"HTTP/1.1 426 "),
            "{}",
            String::from_utf8_lossy(&response)
        );
        drop(hold2);
        wait_for_free_slots(&relay).await;
    }

    #[tokio::test]
    async fn per_ip_pre_auth_cap_limits_stalled_handshakes_and_frees_after_auth() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng))
            .with_max_connections_per_ip(4)
            .with_max_pre_auth_per_ip(1);
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        // First client completes full HTTP upgrade + DERP handshake, releasing its pre-auth slot.
        let mut authed = TcpStream::connect(addr).await.expect("connect authed");
        authed
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .expect("upgrade request");
        let mut head_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !head_buf.ends_with(b"\r\n\r\n") {
            authed.read_exact(&mut byte).await.expect("upgrade header");
            head_buf.push(byte[0]);
        }
        assert!(head_buf.starts_with(b"HTTP/1.1 101 "));

        let (typ, body) = read_frame(&mut authed).await.expect("server key");
        assert_eq!(typ, FrameType::ServerKey);
        let server_pub = NodePublic::from_slice(&body[MAGIC.len()..]).expect("server pub");
        let client_priv = NodePrivate::generate(&mut OsRng);
        let info = serde_json::to_vec(&ClientInfo {
            version: 2,
            _can_ack_pings: false,
            mesh_key: None,
        })
        .unwrap();
        let sealed = client_priv
            .seal_to(&server_pub, &info, &mut OsRng)
            .expect("seal client info");
        let mut client_info = Vec::with_capacity(KEY_LEN + sealed.len());
        client_info.extend_from_slice(client_priv.public().as_bytes());
        client_info.extend_from_slice(&sealed);
        write_frame(&mut authed, FrameType::ClientInfo, &client_info)
            .await
            .expect("client info");
        let (typ, _) = read_frame(&mut authed).await.expect("server info");
        assert_eq!(typ, FrameType::ServerInfo);

        // Now one stalled pre-auth connection is admitted (using the 1 pre-auth slot),
        // while a second stalled pre-auth connection from the same IP is refused.
        let stalled = TcpStream::connect(addr).await.expect("connect stalled");
        wait_for_slots(&relay, 2).await;

        let mut refused = TcpStream::connect(addr).await.expect("connect excess");
        assert!(
            read_until_closed(&mut refused).await.is_empty(),
            "second concurrent pre-auth connection from same IP must be refused"
        );

        drop((stalled, authed));
        wait_for_free_slots(&relay).await;
    }

    #[tokio::test]
    async fn proxy_header_mode_caps_by_external_client_ip_without_throttling_other_ips() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng))
            .with_max_connections_per_ip(1)
            .with_max_pre_auth_per_ip(1)
            .with_trust_proxy_headers(true);
        let (addr, _task) = spawn_plain_relay(relay.clone()).await;

        // Client IP A opens an upgraded DERP connection through the proxy socket.
        let mut client_a1 = TcpStream::connect(addr).await.expect("connect a1");
        client_a1
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nX-Envoy-External-Address: 203.0.113.10\r\n\r\n",
            )
            .await
            .expect("a1 request");
        let mut head_a1 = Vec::new();
        let mut byte = [0u8; 1];
        while !head_a1.ends_with(b"\r\n\r\n") {
            client_a1.read_exact(&mut byte).await.expect("a1 head");
            head_a1.push(byte[0]);
        }
        assert!(head_a1.starts_with(b"HTTP/1.1 101 "));

        // Second connection from Client IP A is rejected with 429 Too Many Requests.
        let mut client_a2 = TcpStream::connect(addr).await.expect("connect a2");
        client_a2
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nX-Forwarded-For: 198.51.100.1, 203.0.113.10\r\n\r\n",
            )
            .await
            .expect("a2 request");
        let response_a2 = read_until_closed(&mut client_a2).await;
        assert!(
            response_a2.starts_with(b"HTTP/1.1 429 "),
            "expected 429 for second connection from same external IP, got: {}",
            String::from_utf8_lossy(&response_a2)
        );

        // Client IP B behind the same proxy socket is still admitted cleanly.
        let mut client_b = TcpStream::connect(addr).await.expect("connect b");
        client_b
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nX-Envoy-External-Address: 203.0.113.20\r\n\r\n",
            )
            .await
            .expect("b request");
        let mut head_b = Vec::new();
        while !head_b.ends_with(b"\r\n\r\n") {
            client_b.read_exact(&mut byte).await.expect("b head");
            head_b.push(byte[0]);
        }
        assert!(head_b.starts_with(b"HTTP/1.1 101 "));

        drop((client_a1, client_b));
        wait_for_free_slots(&relay).await;
    }

    async fn wait_for_slots(relay: &Relay, held: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while relay.connections.available_permits() != MAX_CONNECTIONS - held {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a refused connection returns its slot");
    }

    async fn wait_for_free_slots(relay: &Relay) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while relay.connections.available_permits() != MAX_CONNECTIONS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a closed connection returns its slot");
    }

    #[tokio::test]
    async fn stalled_peer_does_not_block_cross_region_mesh_or_other_peers() {
        let mesh_key =
            MeshKey::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .expect("mesh key");
        let relay_a = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
        let relay_b = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);

        let (a_client_io, a_server_io) = tokio::io::duplex(64 * 1024);
        // Tiny duplex buffer so stalled Peer B immediately exerts backpressure on write_loop.
        let (b_client_io, b_server_io) = tokio::io::duplex(256);
        let (c_client_io, c_server_io) = tokio::io::duplex(64 * 1024);

        let a_relay_task = {
            let relay = relay_a.clone();
            tokio::spawn(async move { relay.accept(a_server_io).await })
        };
        let b_relay_task = {
            let relay = relay_b.clone();
            tokio::spawn(async move { relay.accept(b_server_io).await })
        };
        let c_relay_task = {
            let relay = relay_b.clone();
            tokio::spawn(async move { relay.accept(c_server_io).await })
        };

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let c_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let b_pub = b_priv.public();
        let c_pub = c_priv.public();

        let mut a = Client::handshake(a_client_io, a_priv, &mut OsRng)
            .await
            .expect("A handshake");
        let mut b = Client::handshake(b_client_io, b_priv, &mut OsRng)
            .await
            .expect("B handshake");
        let mut c = Client::handshake(c_client_io, c_priv, &mut OsRng)
            .await
            .expect("C handshake");
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;
        drain_server_info(&mut c).await;

        let (mesh_client_io, mesh_server_io) = tokio::io::duplex(64 * 1024);
        let mesh_server_task = {
            let relay = relay_b.clone();
            tokio::spawn(async move { relay.accept(mesh_server_io).await })
        };
        let mesh_client_task = {
            let relay = relay_a.clone();
            tokio::spawn(async move { relay.connect_mesh_io(mesh_client_io).await })
        };
        wait_for_forwarder(&relay_a, &b_pub).await;
        wait_for_forwarder(&relay_a, &c_pub).await;

        // Flood stalled Peer B with >128 frames while B never reads.
        let payload = vec![0x42u8; 1024];
        for _ in 0..160 {
            a.send(&b_pub, &payload).await.expect("send to stalled B");
        }

        // Healthy cross-region traffic A -> C must not be blocked by stalled B.
        a.send(&c_pub, b"healthy-cross-region")
            .await
            .expect("send to healthy C");
        let (source, data) = tokio::time::timeout(Duration::from_millis(500), next_packet(&mut c))
            .await
            .expect("healthy peer C must receive packet without HOL blocking");
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"healthy-cross-region");
        assert!(
            relay_b.dropped_packets() > 0,
            "stalled peer queue overflow must drop best-effort frames instead of blocking"
        );

        // Disconnecting stalled Peer B must release its server task immediately without waiting on write_loop.
        drop(b);
        tokio::time::timeout(Duration::from_millis(500), b_relay_task)
            .await
            .expect("stalled peer task must exit immediately on disconnect")
            .expect("B task join")
            .expect("B task result");

        drop(a);
        drop(c);
        a_relay_task.await.expect("A join").expect("A result");
        c_relay_task.await.expect("C join").expect("C result");
        mesh_client_task.abort();
        mesh_server_task.abort();
    }

    #[tokio::test]
    async fn stalled_peer_write_timeout_disconnects_and_frees_slot() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng))
            .with_write_timeout(Duration::from_millis(200));
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let b_priv = NodePrivate::generate(&mut OsRng);
        let b_pub = b_priv.public();

        let mut a = connect_client(addr, a_priv).await;
        let mut b = connect_client(addr, b_priv).await;
        drain_server_info(&mut a).await;
        drain_server_info(&mut b).await;
        wait_for_slots(&relay, 2).await;

        // Keep B open without reading while A floods large frames to fill B's socket buffer.
        let chunk = vec![0xABu8; 32 * 1024];
        for _ in 0..256 {
            a.send(&b_pub, &chunk).await.expect("send chunk");
        }

        // Write timeout must evict stalled B and reclaim its connection slot while A stays healthy.
        wait_for_slots(&relay, 1).await;
        assert!(!relay.inner.peers.lock().await.contains_key(&b_pub));

        let ping = *b"keepaliv";
        a.send_ping(ping).await.expect("ping from healthy A");
        match tokio::time::timeout(Duration::from_secs(1), a.recv())
            .await
            .expect("pong timeout")
            .expect("pong recv")
        {
            ReceivedMessage::Pong(got) => assert_eq!(got, ping),
            other => panic!("expected pong, got {other:?}"),
        }

        drop(b);
        drop(a);
        wait_for_free_slots(&relay).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn stalled_mesh_watcher_is_evicted_without_blocking_peer_registration() {
        let mesh_key = MeshKey::parse(&"cd".repeat(32)).expect("mesh key");
        let relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);

        let (mesh_client_io, mesh_server_io) = tokio::io::duplex(128);
        let mesh_server_task = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.accept(mesh_server_io).await })
        };

        // Complete mesh handshake and send WatchConns, then stop reading completely.
        let mut mesh_stream = mesh_client_io;
        let server_key = read_server_key(&mut mesh_stream).await.expect("server key");
        let mesh_priv = NodePrivate::generate(&mut OsRng);
        let info = serde_json::to_vec(&ClientInfo {
            version: frame::PROTOCOL_VERSION,
            _can_ack_pings: true,
            mesh_key: Some(mesh_key.as_hex()),
        })
        .unwrap();
        let sealed = mesh_priv
            .seal_to(&server_key, &info, &mut OsRng)
            .expect("seal");
        let mut payload = Vec::with_capacity(KEY_LEN + sealed.len());
        payload.extend_from_slice(mesh_priv.public().as_bytes());
        payload.extend_from_slice(&sealed);
        write_frame(&mut mesh_stream, FrameType::ClientInfo, &payload)
            .await
            .expect("client info");
        write_frame(&mut mesh_stream, FrameType::WatchConns, &[])
            .await
            .expect("watch conns");

        tokio::time::timeout(Duration::from_secs(1), async {
            while relay.inner.watchers.lock().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("watcher registered");

        // Broadcast enough PeerPresent events to overflow the stalled watcher's queue.
        tokio::time::timeout(Duration::from_secs(1), async {
            for _ in 0..(MESH_SEND_QUEUE + 64) {
                let peer = NodePrivate::generate(&mut OsRng).public();
                relay.inner.broadcast_peer_present(peer).await;
            }
        })
        .await
        .expect("broadcasting to a stalled watcher must never block");

        assert!(
            relay.inner.watchers.lock().await.is_empty(),
            "overflowed mesh watcher must be evicted"
        );
        tokio::time::timeout(Duration::from_secs(1), mesh_server_task)
            .await
            .expect("evicted watcher task must exit")
            .expect("watcher join")
            .expect("watcher result");
        drop(mesh_stream);
    }

    #[tokio::test]
    async fn duplicate_node_key_evicts_old_connection_and_preserves_new_session() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let a_priv = NodePrivate::generate(&mut OsRng);
        let k_priv = NodePrivate::generate(&mut OsRng);
        let a_pub = a_priv.public();
        let k_pub = k_priv.public();

        let mut a = connect_client(addr, a_priv).await;
        let mut k1 = connect_client(addr, k_priv.clone()).await;
        drain_server_info(&mut a).await;
        drain_server_info(&mut k1).await;
        wait_for_slots(&relay, 2).await;

        // Reconnect with the same node key.
        let mut k2 = connect_client(addr, k_priv).await;
        drain_server_info(&mut k2).await;

        // Replaced K1 must be closed by the relay and release its connection slot.
        let k1_closed = tokio::time::timeout(Duration::from_secs(1), k1.recv())
            .await
            .expect("replaced connection K1 must close promptly");
        assert!(
            k1_closed.is_err(),
            "expected K1 to close, got {k1_closed:?}"
        );
        drop(k1);
        wait_for_slots(&relay, 2).await;

        // K2 must remain registered and continue receiving packets.
        a.send(&k_pub, b"still-live-on-k2").await.expect("send");
        let (source, data) = tokio::time::timeout(Duration::from_secs(1), next_packet(&mut k2))
            .await
            .expect("K2 must receive packet after K1 closes");
        assert_eq!(source.as_bytes(), a_pub.as_bytes());
        assert_eq!(data, b"still-live-on-k2");

        drop(a);
        drop(k2);
        wait_for_free_slots(&relay).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn mesh_close_peer_terminates_target_tcp_connection_and_frees_slot() {
        let mesh_key = MeshKey::parse(&"ef".repeat(32)).expect("mesh key");
        let relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let target_priv = NodePrivate::generate(&mut OsRng);
        let target_pub = target_priv.public();
        let mut target = connect_client(addr, target_priv).await;
        drain_server_info(&mut target).await;
        wait_for_slots(&relay, 1).await;

        // Open a mesh peer connection and send ClosePeer(target_pub).
        let mut mesh_sock = TcpStream::connect(addr).await.expect("mesh connect");
        write_http_upgrade(&mut mesh_sock, "127.0.0.1")
            .await
            .expect("mesh upgrade");
        let server_key = read_server_key(&mut mesh_sock).await.expect("server key");
        let mesh_priv = NodePrivate::generate(&mut OsRng);
        let info = serde_json::to_vec(&ClientInfo {
            version: frame::PROTOCOL_VERSION,
            _can_ack_pings: true,
            mesh_key: Some(mesh_key.as_hex()),
        })
        .unwrap();
        let sealed = mesh_priv
            .seal_to(&server_key, &info, &mut OsRng)
            .expect("seal");
        let mut payload = Vec::with_capacity(KEY_LEN + sealed.len());
        payload.extend_from_slice(mesh_priv.public().as_bytes());
        payload.extend_from_slice(&sealed);
        write_frame(&mut mesh_sock, FrameType::ClientInfo, &payload)
            .await
            .expect("client info");
        let (typ, _) = read_frame(&mut mesh_sock).await.expect("server info");
        assert_eq!(typ, FrameType::ServerInfo);

        write_frame(&mut mesh_sock, FrameType::ClosePeer, target_pub.as_bytes())
            .await
            .expect("close peer");

        let closed = tokio::time::timeout(Duration::from_secs(1), target.recv())
            .await
            .expect("target must be disconnected promptly by ClosePeer");
        assert!(closed.is_err(), "expected target close, got {closed:?}");
        assert!(!relay.inner.peers.lock().await.contains_key(&target_pub));
        drop(target);
        wait_for_slots(&relay, 1).await;

        drop(mesh_sock);
        wait_for_free_slots(&relay).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn unauthenticated_oversized_websocket_frame_is_rejected_and_disconnected() {
        use futures_util::{SinkExt, StreamExt};

        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let mut request = format!("ws://{addr}/derp")
            .into_client_request()
            .expect("ws request");
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("derp"));
        let (mut ws, response) = connect_async(request).await.expect("ws connect");
        assert_eq!(response.status().as_u16(), 101);

        // Read initial ServerKey message, then send an unauthenticated 2 MiB binary WS message.
        let _ = tokio::time::timeout(Duration::from_secs(1), ws.next())
            .await
            .expect("server key frame");
        let oversized = vec![0u8; 2 * 1024 * 1024];
        let _ = ws.send(Message::binary(oversized)).await;

        // Server must reject and close the connection promptly.
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        })
        .await
        .expect("oversized unauthenticated websocket frame must disconnect");

        drop(ws);
        wait_for_free_slots(&relay).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn unauthenticated_oversized_client_info_frame_is_rejected() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng));
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let mut sock = TcpStream::connect(addr).await.expect("connect");
        write_http_upgrade(&mut sock, "127.0.0.1")
            .await
            .expect("upgrade");
        let _ = read_server_key(&mut sock).await.expect("server key");

        // Send only a ClientInfo header declaring > MAX_CLIENT_INFO_FRAME_LEN bytes.
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[0] = frame::encode_frame(FrameType::ClientInfo, &[])[0];
        hdr[1..5].copy_from_slice(&((MAX_CLIENT_INFO_FRAME_LEN as u32) + 1).to_be_bytes());
        sock.write_all(&hdr).await.expect("write oversized header");
        sock.flush().await.expect("flush");

        let started = tokio::time::Instant::now();
        assert!(read_until_closed(&mut sock).await.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "oversized ClientInfo header must be rejected immediately before reading body"
        );

        drop(sock);
        wait_for_free_slots(&relay).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn proxy_header_multi_xff_uses_last_header_and_blocks_spoofed_first_header() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng))
            .with_max_connections_per_ip(1)
            .with_max_pre_auth_per_ip(1)
            .with_trust_proxy_headers(true);
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let mut client1 = TcpStream::connect(addr).await.expect("connect 1");
        client1
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nX-Forwarded-For: 198.51.100.1\r\nX-Forwarded-For: 203.0.113.55\r\n\r\n",
            )
            .await
            .expect("client1 req");
        let mut head1 = Vec::new();
        let mut byte = [0u8; 1];
        while !head1.ends_with(b"\r\n\r\n") {
            client1.read_exact(&mut byte).await.expect("client1 head");
            head1.push(byte[0]);
        }
        assert!(head1.starts_with(b"HTTP/1.1 101 "));

        // Different spoofed first X-Forwarded-For header, identical proxy-appended second header.
        let mut client2 = TcpStream::connect(addr).await.expect("connect 2");
        client2
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nX-Forwarded-For: 198.51.100.2\r\nX-Forwarded-For: 203.0.113.55\r\n\r\n",
            )
            .await
            .expect("client2 req");
        let response2 = read_until_closed(&mut client2).await;
        assert!(
            response2.starts_with(b"HTTP/1.1 429 "),
            "spoofed first X-Forwarded-For must not bypass per-IP cap, got: {}",
            String::from_utf8_lossy(&response2)
        );

        drop(client1);
        wait_for_free_slots(&relay).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn proxy_header_pre_head_slowloris_is_bounded_and_times_out_faster() {
        let relay = Relay::new(NodePrivate::generate(&mut OsRng))
            .with_trust_proxy_headers(true)
            .with_max_proxy_pre_head(2);
        let (addr, server_task) = spawn_plain_relay(relay.clone()).await;

        let mut hold1 = TcpStream::connect(addr).await.expect("hold1");
        let mut hold2 = TcpStream::connect(addr).await.expect("hold2");
        hold1
            .write_all(b"GET /derp HTTP/1.1\r\nHost: x\r\n")
            .await
            .expect("partial 1");
        hold2
            .write_all(b"GET /derp HTTP/1.1\r\nHost: x\r\n")
            .await
            .expect("partial 2");
        wait_for_slots(&relay, 2).await;

        // Third pre-head connection exceeds max_proxy_pre_head and must be refused immediately.
        let mut refused = TcpStream::connect(addr).await.expect("refused");
        let refused_start = tokio::time::Instant::now();
        assert!(read_until_closed(&mut refused).await.is_empty());
        assert!(
            refused_start.elapsed() < Duration::from_secs(1),
            "excess proxy pre-head connection must be refused immediately"
        );

        // The two stalled pre-head connections must time out at PROXY_HTTP_HEAD_TIMEOUT (< HANDSHAKE_TIMEOUT).
        let timeout_start = tokio::time::Instant::now();
        assert!(read_until_closed(&mut hold1).await.is_empty());
        assert!(read_until_closed(&mut hold2).await.is_empty());
        assert!(
            timeout_start.elapsed() < HANDSHAKE_TIMEOUT - Duration::from_secs(2),
            "proxy pre-head slowloris must expire at tighter proxy timeout"
        );

        wait_for_free_slots(&relay).await;
        server_task.abort();
    }
}
