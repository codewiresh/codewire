//! Authenticated AES-256-GCM cross-node migration stream tunnel (#8109 M2).
//!
//! Cloud Hypervisor `vm.send-migration` and `vm.receive-migration` speak raw
//! unencrypted Unix/TCP sockets. Rather than exposing a plaintext TCP listener
//! on a node IP, `cw-metal-worker` bridges each migration over a one-shot,
//! mutually authenticated AES-256-GCM TCP tunnel keyed by a fresh 256-bit
//! per-migration secret minted by `MetalDriver`:
//!
//! ```text
//! source CH <-> local migrate-tx.sock <-> source cw-metal-worker (AES-256-GCM)
//!     <===> target cw-metal-worker (AES-256-GCM) <-> local migrate-rx.sock <-> target CH
//! ```
//!
//! Security properties:
//! - Strict one-shot listener: closed immediately after accepting one peer.
//! - Mutual authenticated handshake completes BEFORE connecting to Cloud
//!   Hypervisor's local Unix socket; wrong keys or mismatched
//!   `(migration_id, vm_id, target_epoch)` are rejected fail-closed.
//! - Directional 256-bit AES-GCM keys derived from `(stream_key, client_nonce,
//!   server_nonce, migration_id, vm_id, target_epoch)`.
//! - Monotonic 64-bit per-direction frame counters + explicit authenticated EOF
//!   frame detect replay, reordering, tampering, and mid-stream truncation.

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::{RngCore as _, rngs::OsRng};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use crate::ch_api::{DEFAULT_CH_MIGRATION_TIMEOUT, MigrationMuxKind, MigrationTransportUrl};
use crate::credentials::chown_if_root;
use crate::error::WorkerError;
use crate::migration_mux::{
    H2DuplexStream, MigrationMuxClientPool, MigrationMuxRegistration, MigrationMuxServer,
};
use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle};

const PROTOCOL_MAGIC: &[u8; 8] = b"CWMIG01\0";
const NONCE_LEN: usize = 16;
const FRAME_HELLO: u8 = 0x01;
const FRAME_DATA: u8 = 0x02;
const FRAME_EOF: u8 = 0x03;
const DIR_SOURCE_TO_TARGET: u8 = 1;
const DIR_TARGET_TO_SOURCE: u8 = 2;
const CLIENT_HELLO_PAYLOAD: &[u8] = b"cw-mig-client-hello-v1";
const SERVER_HELLO_PAYLOAD: &[u8] = b"cw-mig-server-hello-v1";

/// Default start of the deterministic TCP port range for `cwmig://` cross-node
/// migration tunnels (matches `deployments/k8s/metal-worker/network-policy.yaml`).
pub const DEFAULT_MIGRATION_PORT_START: u16 = 9_444;
/// Default inclusive end of the deterministic TCP port range for `cwmig://`.
pub const DEFAULT_MIGRATION_PORT_END: u16 = 9_460;

/// Maximum plaintext payload per AES-256-GCM frame (64 KiB).
const MAX_FRAME_PLAINTEXT_BYTES: usize = 64 * 1024;
/// AES-256-GCM authentication tag size (16 bytes).
const GCM_TAG_BYTES: usize = 16;
/// Maximum ciphertext length accepted on the wire.
const MAX_FRAME_CIPHERTEXT_BYTES: usize = MAX_FRAME_PLAINTEXT_BYTES + GCM_TAG_BYTES;
/// Maximum time to wait for target Cloud Hypervisor to bind `migrate-rx.sock`.
const RX_SOCKET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshake deadline on the encrypted peer TCP stream.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub use codewire_metal_types::migration_tunnel::MigrationStreamKey;

/// Cryptographic binding context authenticated in both key derivation and every
/// AES-256-GCM frame's AAD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationStreamContext {
    pub migration_id: String,
    pub vm_id: String,
    pub target_epoch: u64,
}

/// Byte counters observed by the encrypted migration tunnel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationTunnelStats {
    /// Plaintext bytes forwarded from peer into the local Cloud Hypervisor socket.
    pub bytes_to_ch: u64,
    /// Plaintext bytes forwarded from the local Cloud Hypervisor socket to peer.
    pub bytes_from_ch: u64,
}

struct DerivedCiphers {
    s2t: Aes256Gcm,
    t2s: Aes256Gcm,
}

fn derive_ciphers(
    key: &MigrationStreamKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    ctx: &MigrationStreamContext,
) -> DerivedCiphers {
    let mut s2t_raw = derive_direction_key(
        b"codewire.metal.mig.s2t.v1\0",
        key,
        client_nonce,
        server_nonce,
        ctx,
    );
    let mut t2s_raw = derive_direction_key(
        b"codewire.metal.mig.t2s.v1\0",
        key,
        client_nonce,
        server_nonce,
        ctx,
    );
    let s2t = Aes256Gcm::new((&s2t_raw).into());
    let t2s = Aes256Gcm::new((&t2s_raw).into());
    s2t_raw.zeroize();
    t2s_raw.zeroize();
    DerivedCiphers { s2t, t2s }
}

fn derive_direction_key(
    label: &[u8],
    key: &MigrationStreamKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    ctx: &MigrationStreamContext,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(key.as_bytes());
    hasher.update(client_nonce);
    hasher.update(server_nonce);
    push_len_prefixed(&mut hasher, ctx.migration_id.as_bytes());
    push_len_prefixed(&mut hasher, ctx.vm_id.as_bytes());
    hasher.update(ctx.target_epoch.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn push_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn build_nonce(direction: u8, frame_type: u8, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[1] = frame_type;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn build_aad(direction: u8, frame_type: u8, seq: u64, ctx: &MigrationStreamContext) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + ctx.migration_id.len() + ctx.vm_id.len());
    aad.extend_from_slice(PROTOCOL_MAGIC);
    aad.push(direction);
    aad.push(frame_type);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(&ctx.target_epoch.to_be_bytes());
    let mig_len = u32::try_from(ctx.migration_id.len()).unwrap_or(u32::MAX);
    aad.extend_from_slice(&mig_len.to_be_bytes());
    aad.extend_from_slice(ctx.migration_id.as_bytes());
    let vm_len = u32::try_from(ctx.vm_id.len()).unwrap_or(u32::MAX);
    aad.extend_from_slice(&vm_len.to_be_bytes());
    aad.extend_from_slice(ctx.vm_id.as_bytes());
    aad
}

async fn write_encrypted_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &Aes256Gcm,
    direction: u8,
    frame_type: u8,
    seq: u64,
    ctx: &MigrationStreamContext,
    plaintext: &[u8],
) -> Result<(), WorkerError> {
    if plaintext.len() > MAX_FRAME_PLAINTEXT_BYTES {
        return Err(WorkerError::Migration(
            "migration frame exceeds maximum plaintext chunk size".into(),
        ));
    }
    let nonce_bytes = build_nonce(direction, frame_type, seq);
    let aad = build_aad(direction, frame_type, seq, ctx);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| WorkerError::Migration("encrypt migration stream frame failed".into()))?;
    let ct_len = u32::try_from(ciphertext.len())
        .map_err(|_| WorkerError::Migration("migration frame length overflow".into()))?;
    let mut header = [0u8; 5];
    header[0] = frame_type;
    header[1..5].copy_from_slice(&ct_len.to_be_bytes());
    writer
        .write_all(&header)
        .await
        .map_err(|err| WorkerError::Migration(format!("write migration frame header: {err}")))?;
    writer
        .write_all(&ciphertext)
        .await
        .map_err(|err| WorkerError::Migration(format!("write migration frame payload: {err}")))?;
    Ok(())
}

async fn read_encrypted_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &Aes256Gcm,
    direction: u8,
    expected_seq: u64,
    ctx: &MigrationStreamContext,
) -> Result<(u8, Vec<u8>), WorkerError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await.map_err(|err| {
        WorkerError::Migration(format!(
            "read migration frame header (possible stream truncation): {err}"
        ))
    })?;
    let frame_type = header[0];
    if !matches!(frame_type, FRAME_HELLO | FRAME_DATA | FRAME_EOF) {
        return Err(WorkerError::Migration(format!(
            "unknown migration frame type 0x{frame_type:02x}"
        )));
    }
    let ct_len = usize::try_from(u32::from_be_bytes([
        header[1], header[2], header[3], header[4],
    ]))
    .map_err(|_| WorkerError::Migration("migration frame length overflow".into()))?;
    if !(GCM_TAG_BYTES..=MAX_FRAME_CIPHERTEXT_BYTES).contains(&ct_len) {
        return Err(WorkerError::Migration(format!(
            "invalid migration ciphertext frame length {ct_len}"
        )));
    }
    let mut ciphertext = vec![0u8; ct_len];
    reader.read_exact(&mut ciphertext).await.map_err(|err| {
        WorkerError::Migration(format!(
            "read migration frame payload (possible stream truncation): {err}"
        ))
    })?;
    let nonce_bytes = build_nonce(direction, frame_type, expected_seq);
    let aad = build_aad(direction, frame_type, expected_seq, ctx);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            WorkerError::EpochFencingViolation(
                "migration stream authentication failed (wrong key, tampered frame, or context mismatch)"
                    .into(),
            )
        })?;
    Ok((frame_type, plaintext))
}

async fn pump_plaintext_to_encrypted<R, W>(
    mut local_reader: R,
    mut peer_writer: W,
    cipher: Aes256Gcm,
    direction: u8,
    ctx: MigrationStreamContext,
) -> Result<u64, WorkerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; MAX_FRAME_PLAINTEXT_BYTES];
    let mut seq: u64 = 1;
    let mut total: u64 = 0;
    loop {
        let n = local_reader.read(&mut buf).await.map_err(|err| {
            WorkerError::Migration(format!("read local CH migration socket: {err}"))
        })?;
        if n == 0 {
            write_encrypted_frame(
                &mut peer_writer,
                &cipher,
                direction,
                FRAME_EOF,
                seq,
                &ctx,
                &[],
            )
            .await?;
            peer_writer.flush().await.map_err(|err| {
                WorkerError::Migration(format!("flush encrypted migration EOF: {err}"))
            })?;
            // Signal write-half EOF so the peer finishes reading cleanly.
            let _ = peer_writer.shutdown().await;
            return Ok(total);
        }
        write_encrypted_frame(
            &mut peer_writer,
            &cipher,
            direction,
            FRAME_DATA,
            seq,
            &ctx,
            &buf[..n],
        )
        .await?;
        seq = seq
            .checked_add(1)
            .ok_or_else(|| WorkerError::Migration("migration frame sequence overflow".into()))?;
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

async fn pump_encrypted_to_plaintext<R, W>(
    mut peer_reader: R,
    mut local_writer: W,
    cipher: Aes256Gcm,
    direction: u8,
    ctx: MigrationStreamContext,
) -> Result<u64, WorkerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut seq: u64 = 1;
    let mut total: u64 = 0;
    loop {
        let (frame_type, plaintext) =
            read_encrypted_frame(&mut peer_reader, &cipher, direction, seq, &ctx).await?;
        match frame_type {
            FRAME_DATA => {
                if !plaintext.is_empty() {
                    local_writer.write_all(&plaintext).await.map_err(|err| {
                        WorkerError::Migration(format!("write local CH migration socket: {err}"))
                    })?;
                    total =
                        total.saturating_add(u64::try_from(plaintext.len()).unwrap_or(u64::MAX));
                }
                seq = seq.checked_add(1).ok_or_else(|| {
                    WorkerError::Migration("migration frame sequence overflow".into())
                })?;
            }
            FRAME_EOF => {
                if !plaintext.is_empty() {
                    return Err(WorkerError::Migration(
                        "migration EOF frame carried unexpected payload".into(),
                    ));
                }
                local_writer.flush().await.map_err(|err| {
                    WorkerError::Migration(format!("flush local CH migration socket: {err}"))
                })?;
                // Half-close local UDS write side so Cloud Hypervisor sees EOF.
                let _ = local_writer.shutdown().await;
                // Drain peer transport EOF so HTTP/2 peers observe clean END_STREAM
                // instead of RST_STREAM(CANCEL) when this stream handle drops.
                let mut drain = [0u8; 1];
                let _ = tokio::time::timeout(Duration::from_secs(5), peer_reader.read(&mut drain))
                    .await;
                return Ok(total);
            }
            _ => {
                return Err(WorkerError::Migration(
                    "unexpected HELLO frame after migration handshake".into(),
                ));
            }
        }
    }
}

struct BridgeCiphers {
    tx: Aes256Gcm,
    rx: Aes256Gcm,
    tx_dir: u8,
    rx_dir: u8,
}

async fn bridge_streams<S>(
    peer_stream: S,
    uds: UnixStream,
    ciphers: BridgeCiphers,
    ctx: MigrationStreamContext,
    timeout: Duration,
) -> Result<MigrationTunnelStats, WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (peer_read, peer_write) = tokio::io::split(peer_stream);
    let (uds_read, uds_write) = uds.into_split();

    let send_fut = pump_plaintext_to_encrypted(
        uds_read,
        peer_write,
        ciphers.tx,
        ciphers.tx_dir,
        ctx.clone(),
    );
    let recv_fut =
        pump_encrypted_to_plaintext(peer_read, uds_write, ciphers.rx, ciphers.rx_dir, ctx);

    let (bytes_from_ch, bytes_to_ch) =
        tokio::time::timeout(timeout, async { tokio::try_join!(send_fut, recv_fut) })
            .await
            .map_err(|_| WorkerError::Migration("encrypted migration stream timed out".into()))??;

    Ok(MigrationTunnelStats {
        bytes_to_ch,
        bytes_from_ch,
    })
}

/// Target-side one-shot encrypted migration tunnel listener.
pub struct MigrationTunnelServer {
    listener: TcpListener,
    advertise_addr: SocketAddr,
}

impl MigrationTunnelServer {
    /// Bind a one-shot TCP listener on `bind_ip:0` (ephemeral OS port) and
    /// advertise `cwmig://<advertise_ip>:<port>` to `MetalDriver`.
    pub async fn bind(bind_ip: IpAddr, advertise_ip: IpAddr) -> Result<Self, WorkerError> {
        Self::bind_in_port_range(bind_ip, advertise_ip, 0, 0).await
    }

    /// Bind a one-shot TCP listener within `[port_start..=port_end]` (or an
    /// OS ephemeral port when `port_start == 0`) so cross-node `cwmig://`
    /// traffic stays strictly inside the NetworkPolicy-allowed port range.
    pub async fn bind_in_port_range(
        bind_ip: IpAddr,
        advertise_ip: IpAddr,
        port_start: u16,
        port_end: u16,
    ) -> Result<Self, WorkerError> {
        if port_start == 0 {
            let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
                .await
                .map_err(|err| {
                    WorkerError::Migration(format!("bind migration tunnel on {bind_ip}:0: {err}"))
                })?;
            let local_port = listener
                .local_addr()
                .map_err(|err| {
                    WorkerError::Migration(format!("read migration tunnel addr: {err}"))
                })?
                .port();
            return Ok(Self {
                listener,
                advertise_addr: SocketAddr::new(advertise_ip, local_port),
            });
        }
        if port_end < port_start {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid migration tunnel port range {port_start}..={port_end}"
            )));
        }
        let mut last_err = None;
        for port in port_start..=port_end {
            match TcpListener::bind(SocketAddr::new(bind_ip, port)).await {
                Ok(listener) => {
                    return Ok(Self {
                        listener,
                        advertise_addr: SocketAddr::new(advertise_ip, port),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                    last_err = Some(err);
                    continue;
                }
                Err(err) => {
                    return Err(WorkerError::Migration(format!(
                        "bind migration tunnel on {bind_ip}:{port}: {err}"
                    )));
                }
            }
        }
        Err(WorkerError::Migration(format!(
            "all migration tunnel ports in {bind_ip}:{port_start}..={port_end} are in use ({last_err:?})"
        )))
    }

    pub fn advertise_addr(&self) -> SocketAddr {
        self.advertise_addr
    }

    pub fn advertise_url(&self) -> MigrationTransportUrl {
        MigrationTransportUrl::EncryptedTunnel(self.advertise_addr)
    }

    /// Accept a single source worker peer, complete the mutual authenticated
    /// AES-256-GCM handshake, connect to target Cloud Hypervisor's local
    /// `local_rx_socket`, and bridge traffic until authenticated EOF.
    pub async fn accept_and_bridge(
        self,
        local_rx_socket: PathBuf,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
        timeout: Duration,
    ) -> Result<MigrationTunnelStats, WorkerError> {
        let (mut tcp, _peer_addr) = tokio::time::timeout(timeout, self.listener.accept())
            .await
            .map_err(|_| {
                WorkerError::Migration("timed out waiting for source migration peer".into())
            })?
            .map_err(|err| {
                WorkerError::Migration(format!("accept migration peer connection: {err}"))
            })?;
        // Drop the listener immediately so no second peer can ever connect.
        drop(self.listener);
        // TCP_NODELAY is a latency optimization; failure is non-fatal.
        let _ = tcp.set_nodelay(true);

        let ciphers =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, server_handshake(&mut tcp, &key, &ctx))
                .await
                .map_err(|_| {
                    WorkerError::Migration("migration tunnel server handshake timed out".into())
                })??;

        let uds = connect_local_rx_socket(&local_rx_socket, RX_SOCKET_CONNECT_TIMEOUT).await?;
        bridge_streams(
            tcp,
            uds,
            BridgeCiphers {
                tx: ciphers.t2s,
                rx: ciphers.s2t,
                tx_dir: DIR_TARGET_TO_SOURCE,
                rx_dir: DIR_SOURCE_TO_TARGET,
            },
            ctx,
            timeout,
        )
        .await
    }
}

async fn server_handshake<S>(
    stream: &mut S,
    key: &MigrationStreamKey,
    ctx: &MigrationStreamContext,
) -> Result<DerivedCiphers, WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_banner = [0u8; 8 + NONCE_LEN];
    stream.read_exact(&mut client_banner).await.map_err(|err| {
        WorkerError::Migration(format!("read client migration handshake banner: {err}"))
    })?;
    if &client_banner[..8] != PROTOCOL_MAGIC {
        return Err(WorkerError::EpochFencingViolation(
            "invalid migration tunnel protocol magic from peer".into(),
        ));
    }
    let mut client_nonce = [0u8; NONCE_LEN];
    client_nonce.copy_from_slice(&client_banner[8..]);

    let mut server_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut server_nonce);
    let mut server_banner = [0u8; 8 + NONCE_LEN];
    server_banner[..8].copy_from_slice(PROTOCOL_MAGIC);
    server_banner[8..].copy_from_slice(&server_nonce);
    stream.write_all(&server_banner).await.map_err(|err| {
        WorkerError::Migration(format!("write server migration handshake banner: {err}"))
    })?;
    stream.flush().await.map_err(|err| {
        WorkerError::Migration(format!("flush server migration handshake banner: {err}"))
    })?;

    let ciphers = derive_ciphers(key, &client_nonce, &server_nonce, ctx);
    let (frame_type, payload) =
        read_encrypted_frame(stream, &ciphers.s2t, DIR_SOURCE_TO_TARGET, 0, ctx).await?;
    if frame_type != FRAME_HELLO || payload.as_slice() != CLIENT_HELLO_PAYLOAD {
        return Err(WorkerError::EpochFencingViolation(
            "invalid authenticated client HELLO on migration tunnel".into(),
        ));
    }
    write_encrypted_frame(
        stream,
        &ciphers.t2s,
        DIR_TARGET_TO_SOURCE,
        FRAME_HELLO,
        0,
        ctx,
        SERVER_HELLO_PAYLOAD,
    )
    .await?;
    stream.flush().await.map_err(|err| {
        WorkerError::Migration(format!("flush server migration handshake: {err}"))
    })?;
    Ok(ciphers)
}

async fn connect_local_rx_socket(
    socket_path: &Path,
    timeout: Duration,
) -> Result<UnixStream, WorkerError> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(socket_path).await {
            Ok(stream) => return Ok(stream),
            Err(err) if Instant::now() < deadline => {
                // Cloud Hypervisor creates `migrate-rx.sock` asynchronously
                // when `vm.receive-migration` begins; retry briefly.
                let _ = err;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => {
                return Err(WorkerError::Migration(format!(
                    "connect local CH receiver socket {}: {err}",
                    socket_path.display()
                )));
            }
        }
    }
}

/// Underlying peer byte stream carrying `CWMIG01` AES-256-GCM frames.
enum MigrationPeerStream {
    Tcp(TcpStream),
    H2(H2DuplexStream),
}

impl AsyncRead for MigrationPeerStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::H2(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MigrationPeerStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::H2(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::H2(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::H2(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn accept_h2_and_bridge(
    registration: MigrationMuxRegistration,
    stream_rx: tokio::sync::oneshot::Receiver<H2DuplexStream>,
    local_rx_socket: PathBuf,
    key: MigrationStreamKey,
    ctx: MigrationStreamContext,
    timeout: Duration,
) -> Result<MigrationTunnelStats, WorkerError> {
    let mut h2_stream = tokio::time::timeout(timeout, stream_rx)
        .await
        .map_err(|_| {
            WorkerError::Migration("timed out waiting for source migration H2 mux peer".into())
        })?
        .map_err(|_| {
            WorkerError::Migration(
                "migration H2 mux target slot closed before peer connected".into(),
            )
        })?;
    drop(registration);

    let ciphers = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        server_handshake(&mut h2_stream, &key, &ctx),
    )
    .await
    .map_err(|_| WorkerError::Migration("migration H2 mux server handshake timed out".into()))??;

    let uds = connect_local_rx_socket(&local_rx_socket, RX_SOCKET_CONNECT_TIMEOUT).await?;
    bridge_streams(
        h2_stream,
        uds,
        BridgeCiphers {
            tx: ciphers.t2s,
            rx: ciphers.s2t,
            tx_dir: DIR_TARGET_TO_SOURCE,
            rx_dir: DIR_SOURCE_TO_TARGET,
        },
        ctx,
        timeout,
    )
    .await
}

/// Source-side encrypted migration tunnel client wrapping a local Unix listener
/// (`migrate-tx.sock`) that source Cloud Hypervisor connects to.
pub struct SourceMigrationTunnel {
    local_listener: UnixListener,
    local_socket_path: PathBuf,
    peer_stream: MigrationPeerStream,
    ciphers: DerivedCiphers,
    ctx: MigrationStreamContext,
}

impl SourceMigrationTunnel {
    /// Prepare the local `migrate-tx.sock` (owned by `(owner_uid, owner_gid)`,
    /// mode `0600`), connect to the target worker's `cwmig://` listener, and
    /// complete the mutual authenticated AES-256-GCM handshake.
    pub async fn connect(
        target_addr: SocketAddr,
        local_socket_path: PathBuf,
        owner_uid: u32,
        owner_gid: u32,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
    ) -> Result<Self, WorkerError> {
        let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| {
                WorkerError::Migration(format!(
                    "timed out connecting to target migration tunnel {target_addr}"
                ))
            })?
            .map_err(|err| {
                WorkerError::Migration(format!(
                    "connect target migration tunnel {target_addr}: {err}"
                ))
            })?;
        // TCP_NODELAY is a latency optimization; failure is non-fatal.
        let _ = tcp.set_nodelay(true);
        Self::connect_with_stream(
            MigrationPeerStream::Tcp(tcp),
            local_socket_path,
            owner_uid,
            owner_gid,
            key,
            ctx,
        )
        .await
    }

    /// Open a multiplexed mTLS HTTP/2 RAM migration stream (`cwmig-h2://`) via
    /// `pool` and complete the per-migration AES-256-GCM handshake inside it.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_h2(
        pool: &MigrationMuxClientPool,
        target_addr: SocketAddr,
        migration_id: &str,
        local_socket_path: PathBuf,
        owner_uid: u32,
        owner_gid: u32,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
    ) -> Result<Self, WorkerError> {
        let h2_stream = pool
            .open_stream(target_addr, MigrationMuxKind::Ram, migration_id)
            .await?;
        Self::connect_with_stream(
            MigrationPeerStream::H2(h2_stream),
            local_socket_path,
            owner_uid,
            owner_gid,
            key,
            ctx,
        )
        .await
    }

    async fn connect_with_stream(
        mut peer_stream: MigrationPeerStream,
        local_socket_path: PathBuf,
        owner_uid: u32,
        owner_gid: u32,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
    ) -> Result<Self, WorkerError> {
        if local_socket_path.exists() {
            // Remove any stale socket left by an earlier failed migration.
            let _ = std::fs::remove_file(&local_socket_path);
        }
        let local_listener = UnixListener::bind(&local_socket_path).map_err(|err| {
            WorkerError::Migration(format!(
                "bind local CH sender socket {}: {err}",
                local_socket_path.display()
            ))
        })?;
        std::fs::set_permissions(&local_socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
        chown_if_root(&local_socket_path, owner_uid, owner_gid)?;

        let ciphers = match tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            client_handshake(&mut peer_stream, &key, &ctx),
        )
        .await
        {
            Ok(Ok(ciphers)) => ciphers,
            Ok(Err(err)) => {
                // Clean up local socket before propagating handshake failure.
                let _ = std::fs::remove_file(&local_socket_path);
                return Err(err);
            }
            Err(_) => {
                // Best-effort cleanup of ephemeral local Unix socket on timeout.
                let _ = std::fs::remove_file(&local_socket_path);
                return Err(WorkerError::Migration(
                    "migration tunnel client handshake timed out".into(),
                ));
            }
        };

        Ok(Self {
            local_listener,
            local_socket_path,
            peer_stream,
            ciphers,
            ctx,
        })
    }

    pub fn local_socket_path(&self) -> &Path {
        &self.local_socket_path
    }

    /// Accept the single local connection from source Cloud Hypervisor and
    /// bridge it over the authenticated AES-256-GCM stream until EOF.
    pub async fn accept_local_and_bridge(
        self,
        timeout: Duration,
    ) -> Result<MigrationTunnelStats, WorkerError> {
        let socket_path = self.local_socket_path.clone();
        let (uds, _) = tokio::time::timeout(timeout, self.local_listener.accept())
            .await
            .map_err(|_| {
                // Best-effort cleanup of ephemeral local Unix socket on timeout.
                let _ = std::fs::remove_file(&socket_path);
                WorkerError::Migration(
                    "timed out waiting for source Cloud Hypervisor to connect migrate-tx.sock"
                        .into(),
                )
            })?
            .map_err(|err| {
                // Best-effort cleanup of ephemeral local Unix socket on accept error.
                let _ = std::fs::remove_file(&socket_path);
                WorkerError::Migration(format!("accept local CH migration stream: {err}"))
            })?;
        drop(self.local_listener);
        let result = bridge_streams(
            self.peer_stream,
            uds,
            BridgeCiphers {
                tx: self.ciphers.s2t,
                rx: self.ciphers.t2s,
                tx_dir: DIR_SOURCE_TO_TARGET,
                rx_dir: DIR_TARGET_TO_SOURCE,
            },
            self.ctx,
            timeout,
        )
        .await;
        // Best-effort cleanup of ephemeral local Unix socket after stream ends.
        let _ = std::fs::remove_file(&socket_path);
        result
    }
}

async fn client_handshake<S>(
    stream: &mut S,
    key: &MigrationStreamKey,
    ctx: &MigrationStreamContext,
) -> Result<DerivedCiphers, WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut client_nonce);
    let mut client_banner = [0u8; 8 + NONCE_LEN];
    client_banner[..8].copy_from_slice(PROTOCOL_MAGIC);
    client_banner[8..].copy_from_slice(&client_nonce);
    stream.write_all(&client_banner).await.map_err(|err| {
        WorkerError::Migration(format!("write client migration handshake banner: {err}"))
    })?;
    stream.flush().await.map_err(|err| {
        WorkerError::Migration(format!("flush client migration handshake banner: {err}"))
    })?;

    let mut server_banner = [0u8; 8 + NONCE_LEN];
    stream.read_exact(&mut server_banner).await.map_err(|err| {
        WorkerError::Migration(format!("read server migration handshake banner: {err}"))
    })?;
    if &server_banner[..8] != PROTOCOL_MAGIC {
        return Err(WorkerError::EpochFencingViolation(
            "invalid migration tunnel protocol magic from server".into(),
        ));
    }
    let mut server_nonce = [0u8; NONCE_LEN];
    server_nonce.copy_from_slice(&server_banner[8..]);

    let ciphers = derive_ciphers(key, &client_nonce, &server_nonce, ctx);
    write_encrypted_frame(
        stream,
        &ciphers.s2t,
        DIR_SOURCE_TO_TARGET,
        FRAME_HELLO,
        0,
        ctx,
        CLIENT_HELLO_PAYLOAD,
    )
    .await?;
    stream
        .flush()
        .await
        .map_err(|err| WorkerError::Migration(format!("flush client migration HELLO: {err}")))?;

    let (frame_type, payload) =
        read_encrypted_frame(stream, &ciphers.t2s, DIR_TARGET_TO_SOURCE, 0, ctx).await?;
    if frame_type != FRAME_HELLO || payload.as_slice() != SERVER_HELLO_PAYLOAD {
        return Err(WorkerError::EpochFencingViolation(
            "invalid authenticated server HELLO on migration tunnel".into(),
        ));
    }
    Ok(ciphers)
}

/// Background target-side `vm.receive-migration` + encrypted tunnel task.
///
/// Real Cloud Hypervisor `PUT /api/v1/vm.receive-migration` blocks until the
/// incoming state stream finishes, so `prepare_migration_target` spawns it in
/// the background and `commit_migration_target` awaits completion before
/// unpausing the target VMM.
pub struct TargetReceiveTask {
    handle: JoinHandle<Result<MigrationTunnelStats, WorkerError>>,
}

impl TargetReceiveTask {
    pub fn abort(&self) {
        self.handle.abort();
    }

    pub async fn wait_ready(self, timeout: Duration) -> Result<MigrationTunnelStats, WorkerError> {
        tokio::time::timeout(timeout, self.handle)
            .await
            .map_err(|_| {
                WorkerError::Migration(
                    "timed out waiting for target vm.receive-migration stream to finish".into(),
                )
            })?
            .map_err(|err| {
                WorkerError::Migration(format!("target vm.receive-migration task aborted: {err}"))
            })?
    }
}

/// Start target-side migration reception.
///
/// For real stream-speaking VMMs (`uses_stream_transport() == true`):
/// - When `mux_server` is configured (`CW_METAL_MIGRATION_MUX=true`), registers
///   a one-shot stream slot on the persistent mTLS HTTP/2 mux listener and
///   returns `cwmig-h2://<advertise_ip>:<mux_port>/ram/<migration_id>`.
/// - Otherwise binds a one-shot `cwmig://` AES-256-GCM TCP listener in
///   `port_range`.
#[allow(clippy::too_many_arguments)]
pub async fn start_target_receive(
    vmm: Arc<dyn VmmBackend>,
    vm_id: String,
    handle: Option<VmmHandle>,
    vm_state_dir: PathBuf,
    bind_ip: IpAddr,
    advertise_ip: IpAddr,
    port_range: (u16, u16),
    mux_server: Option<&Arc<MigrationMuxServer>>,
    stream_key_hex: Option<&str>,
    ctx: MigrationStreamContext,
) -> Result<(MigrationTransportUrl, Option<TargetReceiveTask>), WorkerError> {
    let local_rx_sock = vm_state_dir.join("migrate-rx.sock");
    let local_rx_url = MigrationTransportUrl::UnixSocket(local_rx_sock.clone());

    if !vmm.uses_stream_transport() {
        if let Some(handle) = handle {
            vmm.receive_migration(&vm_id, &handle, &local_rx_url)
                .await?;
        }
        return Ok((local_rx_url, None));
    }

    let key_hex = stream_key_hex.ok_or_else(|| {
        WorkerError::EpochFencingViolation(
            "stream_key_hex is required for cross-node encrypted migration transport".into(),
        )
    })?;
    let key = MigrationStreamKey::from_hex(key_hex)?;
    let Some(handle) = handle else {
        return Err(WorkerError::Migration(format!(
            "staged target VM {vm_id} has no VMM handle for receive-migration"
        )));
    };

    if let Some(mux) = mux_server {
        let (advertise_url, reg, stream_rx) =
            mux.register_stream(MigrationMuxKind::Ram, &ctx.migration_id)?;
        let join_handle = tokio::spawn(async move {
            let vmm_fut = vmm.receive_migration(&vm_id, &handle, &local_rx_url);
            let tunnel_fut = accept_h2_and_bridge(
                reg,
                stream_rx,
                local_rx_sock,
                key,
                ctx,
                DEFAULT_CH_MIGRATION_TIMEOUT,
            );
            let ((), stats) = tokio::try_join!(vmm_fut, tunnel_fut)?;
            Ok(stats)
        });
        return Ok((
            advertise_url,
            Some(TargetReceiveTask {
                handle: join_handle,
            }),
        ));
    }

    let server = MigrationTunnelServer::bind_in_port_range(
        bind_ip,
        advertise_ip,
        port_range.0,
        port_range.1,
    )
    .await?;
    let advertise_url = server.advertise_url();

    let join_handle = tokio::spawn(async move {
        let vmm_fut = vmm.receive_migration(&vm_id, &handle, &local_rx_url);
        let tunnel_fut =
            server.accept_and_bridge(local_rx_sock, key, ctx, DEFAULT_CH_MIGRATION_TIMEOUT);
        let ((), stats) = tokio::try_join!(vmm_fut, tunnel_fut)?;
        Ok(stats)
    });

    Ok((
        advertise_url,
        Some(TargetReceiveTask {
            handle: join_handle,
        }),
    ))
}

/// Execute source-side migration transfer, bridging through the authenticated
/// AES-256-GCM tunnel (`cwmig://`) or multiplexed mTLS HTTP/2 stream
/// (`cwmig-h2://`).
#[allow(clippy::too_many_arguments)]
pub async fn run_source_transfer(
    vmm: &dyn VmmBackend,
    vm_id: &str,
    handle: &VmmHandle,
    vm_state_dir: &Path,
    owner_uid: u32,
    owner_gid: u32,
    destination_url: &MigrationTransportUrl,
    mux_client: Option<&Arc<MigrationMuxClientPool>>,
    stream_key_hex: Option<&str>,
    ctx: MigrationStreamContext,
) -> Result<MigrationTransferStats, WorkerError> {
    let local_tx_sock = vm_state_dir.join("migrate-tx.sock");
    let started = Instant::now();
    let tunnel = match destination_url {
        MigrationTransportUrl::EncryptedTunnel(target_addr) => {
            let key_hex = stream_key_hex.ok_or_else(|| {
                WorkerError::EpochFencingViolation(
                    "stream_key_hex is required when sending to a cwmig:// migration tunnel".into(),
                )
            })?;
            let key = MigrationStreamKey::from_hex(key_hex)?;
            SourceMigrationTunnel::connect(
                *target_addr,
                local_tx_sock.clone(),
                owner_uid,
                owner_gid,
                key,
                ctx,
            )
            .await?
        }
        MigrationTransportUrl::MuxedH2 {
            addr,
            kind: MigrationMuxKind::Ram,
            migration_id,
        } => {
            let key_hex = stream_key_hex.ok_or_else(|| {
                WorkerError::EpochFencingViolation(
                    "stream_key_hex is required when sending to a cwmig-h2:// migration stream"
                        .into(),
                )
            })?;
            let key = MigrationStreamKey::from_hex(key_hex)?;
            let pool = mux_client.ok_or_else(|| {
                WorkerError::Migration(
                    "cwmig-h2:// migration destination requires peer mTLS client configuration"
                        .into(),
                )
            })?;
            SourceMigrationTunnel::connect_h2(
                pool,
                *addr,
                migration_id,
                local_tx_sock.clone(),
                owner_uid,
                owner_gid,
                key,
                ctx,
            )
            .await?
        }
        MigrationTransportUrl::MuxedH2 {
            kind: MigrationMuxKind::Disk,
            ..
        } => {
            return Err(WorkerError::InvalidRequest(
                "RAM migration destination_url cannot target a cwmig-h2://.../disk/... endpoint"
                    .into(),
            ));
        }
        MigrationTransportUrl::UnixSocket(_) | MigrationTransportUrl::Tcp(_) => {
            return vmm.send_migration(vm_id, handle, destination_url).await;
        }
    };

    let local_tx_url = MigrationTransportUrl::UnixSocket(local_tx_sock);
    let bridge_fut = tunnel.accept_local_and_bridge(DEFAULT_CH_MIGRATION_TIMEOUT);
    let send_fut = vmm.send_migration(vm_id, handle, &local_tx_url);
    let (tunnel_stats, vmm_stats) = tokio::try_join!(bridge_fut, send_fut)?;
    let transfer_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(MigrationTransferStats {
        bytes_transferred: tunnel_stats.bytes_from_ch.max(vmm_stats.bytes_transferred),
        transfer_duration_ms: transfer_duration_ms.max(vmm_stats.transfer_duration_ms),
        sparse_pagemap_enabled: vmm_stats.sparse_pagemap_enabled,
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn test_ctx() -> MigrationStreamContext {
        MigrationStreamContext {
            migration_id: "mig-tunnel-1".into(),
            vm_id: "sandbox-tunnel-1".into(),
            target_epoch: 2,
        }
    }

    #[tokio::test]
    async fn encrypted_tunnel_bridges_bidirectional_stream_bit_for_bit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rx_sock = dir.path().join("migrate-rx.sock");
        let tx_sock = dir.path().join("migrate-tx.sock");
        let key = MigrationStreamKey::generate();
        let ctx = test_ctx();

        let server = MigrationTunnelServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await
        .expect("bind server");
        let target_addr = server.advertise_addr();

        // Simulate target Cloud Hypervisor listening on migrate-rx.sock.
        let rx_listener = UnixListener::bind(&rx_sock).expect("bind rx sock");
        let target_ch_task = tokio::spawn(async move {
            let (mut stream, _) = rx_listener.accept().await.expect("accept rx");
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.expect("read rx");
            stream.write_all(b"ch-rx-ack-ok").await.expect("write ack");
            stream.shutdown().await.expect("shutdown rx");
            received
        });

        let server_task = tokio::spawn(server.accept_and_bridge(
            rx_sock.clone(),
            key.clone(),
            ctx.clone(),
            Duration::from_secs(10),
        ));

        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(dir.path()).expect("stat tempdir");
        let client = SourceMigrationTunnel::connect(
            target_addr,
            tx_sock.clone(),
            meta.uid(),
            meta.gid(),
            key,
            ctx,
        )
        .await
        .expect("connect client");

        let client_task = tokio::spawn(client.accept_local_and_bridge(Duration::from_secs(10)));

        // Simulate source Cloud Hypervisor streaming 256 KiB + reading ack.
        let payload: Vec<u8> = (0..(256 * 1024 + 137))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let mut src_ch = UnixStream::connect(&tx_sock)
            .await
            .expect("connect tx sock");
        src_ch.write_all(&payload).await.expect("write payload");
        src_ch.shutdown().await.expect("shutdown tx");
        let mut ack = Vec::new();
        src_ch.read_to_end(&mut ack).await.expect("read ack");

        let received = target_ch_task.await.expect("join target ch");
        let server_stats = server_task.await.expect("join server").expect("server ok");
        let client_stats = client_task.await.expect("join client").expect("client ok");

        assert_eq!(received, payload);
        assert_eq!(ack, b"ch-rx-ack-ok");
        assert_eq!(
            client_stats.bytes_from_ch,
            u64::try_from(payload.len()).unwrap()
        );
        assert_eq!(
            server_stats.bytes_to_ch,
            u64::try_from(payload.len()).unwrap()
        );
        assert_eq!(client_stats.bytes_to_ch, 12);
        assert_eq!(server_stats.bytes_from_ch, 12);
        assert!(
            !tx_sock.exists(),
            "ephemeral migrate-tx.sock must be cleaned up"
        );
    }

    #[tokio::test]
    async fn encrypted_tunnel_rejects_wrong_key_and_mismatched_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rx_sock = dir.path().join("migrate-rx.sock");
        let tx_sock = dir.path().join("migrate-tx.sock");
        let server_key = MigrationStreamKey::generate();
        let wrong_key = MigrationStreamKey::generate();
        let ctx = test_ctx();

        let server = MigrationTunnelServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await
        .expect("bind server");
        let target_addr = server.advertise_addr();
        let server_task = tokio::spawn(server.accept_and_bridge(
            rx_sock.clone(),
            server_key,
            ctx.clone(),
            Duration::from_secs(5),
        ));

        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(dir.path()).expect("stat tempdir");
        let client_err = SourceMigrationTunnel::connect(
            target_addr,
            tx_sock.clone(),
            meta.uid(),
            meta.gid(),
            wrong_key,
            ctx,
        )
        .await
        .err()
        .expect("wrong key must fail handshake");
        assert!(
            matches!(
                client_err,
                WorkerError::EpochFencingViolation(_) | WorkerError::Migration(_)
            ),
            "unexpected error: {client_err:?}"
        );

        let server_err = server_task
            .await
            .expect("join server")
            .expect_err("server must reject wrong key");
        assert!(matches!(server_err, WorkerError::EpochFencingViolation(_)));
        assert!(!tx_sock.exists(), "tx socket cleaned up on handshake error");
    }

    #[tokio::test]
    async fn encrypted_tunnel_rejects_mid_stream_truncation() {
        let ctx = test_ctx();
        let key = MigrationStreamKey::generate();
        let ciphers = derive_ciphers(&key, &[1u8; NONCE_LEN], &[2u8; NONCE_LEN], &ctx);

        let (mut writer_end, reader_end) = tokio::io::duplex(4096);
        let (local_write, _local_read) = tokio::io::duplex(4096);

        // Send one valid encrypted DATA frame and close without FRAME_EOF.
        write_encrypted_frame(
            &mut writer_end,
            &ciphers.s2t,
            DIR_SOURCE_TO_TARGET,
            FRAME_DATA,
            1,
            &ctx,
            b"partial-vm-ram",
        )
        .await
        .expect("write data frame");
        drop(writer_end);

        let err = pump_encrypted_to_plaintext(
            reader_end,
            local_write,
            ciphers.s2t,
            DIR_SOURCE_TO_TARGET,
            ctx,
        )
        .await
        .expect_err("truncated stream without FRAME_EOF must fail");
        assert!(matches!(err, WorkerError::Migration(_)));
    }
}
