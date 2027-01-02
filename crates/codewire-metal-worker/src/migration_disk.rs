//! Authenticated two-pass local-NVMe writable disk delta sync over `cwmig://`
//! (#8109 Milestone 2, zero Linstor/DRBD dependency).
//!
//! Cloud Hypervisor `vm.send-migration` / `vm.receive-migration` streams guest
//! RAM and device state, but requires the VM's local writable disk (`state.raw`
//! / `disk.raw` on XFS or a local `dm-thin` LV) to be byte-identical on the
//! target node before target unpauses.
//!
//! Protocol overview (reusing the `cwmig://` port range `9444..=9460` and the
//! per-migration 256-bit [`MigrationStreamKey`]):
//! - **Pass 1 (live pre-copy, VM running):** Snapshot the source writable disk
//!   via O(1) XFS `FICLONE` (sparse-copy fallback) or LVM `dm-thin` read-only
//!   snapshot, stream only non-zero allocated 64 KiB blocks over AES-256-GCM
//!   to the target, record per-block SHA-256 digests in a manifest, and retain
//!   the Pass-1 snapshot (reflink file or thin LV) until Pass 2 finishes.
//! - **Pass 2 (pause-time dirty flush, source vCPUs paused):** Diff the retained
//!   Pass-1 snapshot against the paused live disk via `ioctl(FS_IOC_FIEMAP)`
//!   (XFS/btrfs reflink) or `thin_delta` (`dm-thin`), falling back to a full
//!   allocated-range SHA-256 scan only when metadata diffing is unavailable.
//!   Stream only dirty blocks (`BLOCK_WRITE`) and newly zeroed/punched blocks
//!   (`BLOCK_ZERO`), `fdatasync` on target, remove the temporary snapshot(s),
//!   and wait for authenticated EOF.

use std::fs::{self, File, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::{RngCore as _, rngs::OsRng};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use zeroize::Zeroize as _;

use crate::ch_api::{DEFAULT_CH_MIGRATION_TIMEOUT, MigrationMuxKind, MigrationTransportUrl};
use crate::credentials::chown_if_root;
use crate::disk_io::{HolePunchCoalescer, punch_hole_or_zero};
use crate::dm_thin::DmThinPool;
use crate::error::WorkerError;
use crate::migration_disk_diff::{
    CreatedPass1SnapshotKind, DiskDiffKind, Pass2DiffStrategy, RetainedPass1Snapshot,
    create_pass1_snapshot,
};
use crate::migration_disk_manifest::{Pass1BlockState, Pass1Manifest, Pass1ManifestReader};
use crate::migration_mux::{
    H2DuplexStream, MigrationMuxClientPool, MigrationMuxRegistration, MigrationMuxServer,
};
use crate::migration_tunnel::{MigrationStreamContext, MigrationStreamKey};

const DISK_PROTOCOL_MAGIC: &[u8; 8] = b"CWDSK01\0";
const NONCE_LEN: usize = 16;
const DIR_SOURCE_TO_TARGET: u8 = 1;
const DIR_TARGET_TO_SOURCE: u8 = 2;

const FRAME_HELLO: u8 = 0x01;
const FRAME_EOF: u8 = 0x03;
const FRAME_PASS_START: u8 = 0x10;
const FRAME_BLOCK_WRITE: u8 = 0x11;
const FRAME_BLOCK_ZERO: u8 = 0x12;
const FRAME_PASS_END: u8 = 0x13;
const FRAME_PASS_ACK: u8 = 0x14;

const CLIENT_HELLO_PAYLOAD: &[u8] = b"cw-disk-client-hello-v1";
const SERVER_HELLO_PAYLOAD: &[u8] = b"cw-disk-server-hello-v1";

/// Fixed 64 KiB delta-sync block size.
pub const DISK_SYNC_BLOCK_BYTES: usize = 64 * 1024;
/// Maximum plaintext payload per AES-256-GCM disk frame (12-byte block header + 64 KiB block).
const MAX_DISK_FRAME_PLAINTEXT_BYTES: usize = 12 + DISK_SYNC_BLOCK_BYTES;
/// AES-256-GCM authentication tag size (16 bytes).
const GCM_TAG_BYTES: usize = 16;
/// Maximum ciphertext length accepted on the wire.
const MAX_DISK_FRAME_CIPHERTEXT_BYTES: usize = MAX_DISK_FRAME_PLAINTEXT_BYTES + GCM_TAG_BYTES;
/// Hard ceiling on migrated logical disk size (16 TiB, matching `VmResources`).
const MAX_MIGRATION_DISK_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
/// Handshake deadline on the encrypted peer TCP stream.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Telemetry returned once two-pass local-NVMe disk delta sync completes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskSyncStats {
    pub logical_bytes: u64,
    pub pass1_blocks_sent: u64,
    pub pass1_bytes_sent: u64,
    pub pass2_dirty_blocks_sent: u64,
    pub pass2_dirty_bytes_sent: u64,
    pub pass2_zeroed_blocks: u64,
    pub pass2_blocks_scanned: u64,
    pub pass2_diff_strategy: Option<Pass2DiffStrategy>,
    pub duration_ms: u64,
}

impl DiskSyncStats {
    pub const fn total_bytes_sent(&self) -> u64 {
        self.pass1_bytes_sent
            .saturating_add(self.pass2_dirty_bytes_sent)
    }
}

struct DerivedDiskCiphers {
    s2t: Aes256Gcm,
    t2s: Aes256Gcm,
}

fn derive_disk_ciphers(
    key: &MigrationStreamKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    ctx: &MigrationStreamContext,
) -> DerivedDiskCiphers {
    let mut s2t_raw = derive_direction_key(
        b"codewire.metal.disk.s2t.v1\0",
        key,
        client_nonce,
        server_nonce,
        ctx,
    );
    let mut t2s_raw = derive_direction_key(
        b"codewire.metal.disk.t2s.v1\0",
        key,
        client_nonce,
        server_nonce,
        ctx,
    );
    let s2t = Aes256Gcm::new((&s2t_raw).into());
    let t2s = Aes256Gcm::new((&t2s_raw).into());
    s2t_raw.zeroize();
    t2s_raw.zeroize();
    DerivedDiskCiphers { s2t, t2s }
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
    let mut key_hex = key.to_hex();
    hasher.update(key_hex.as_bytes());
    key_hex.zeroize();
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
    aad.extend_from_slice(DISK_PROTOCOL_MAGIC);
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

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &Aes256Gcm,
    direction: u8,
    frame_type: u8,
    seq: &mut u64,
    ctx: &MigrationStreamContext,
    plaintext: &[u8],
) -> Result<(), WorkerError> {
    if plaintext.len() > MAX_DISK_FRAME_PLAINTEXT_BYTES {
        return Err(WorkerError::Migration(
            "disk migration frame exceeds maximum plaintext chunk size".into(),
        ));
    }
    let current_seq = *seq;
    let nonce_bytes = build_nonce(direction, frame_type, current_seq);
    let aad = build_aad(direction, frame_type, current_seq, ctx);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| WorkerError::Migration("encrypt disk migration frame failed".into()))?;
    let ct_len = u32::try_from(ciphertext.len())
        .map_err(|_| WorkerError::Migration("disk migration frame length overflow".into()))?;
    let mut header = [0u8; 5];
    header[0] = frame_type;
    header[1..5].copy_from_slice(&ct_len.to_be_bytes());
    writer
        .write_all(&header)
        .await
        .map_err(|err| WorkerError::Migration(format!("write disk frame header: {err}")))?;
    writer
        .write_all(&ciphertext)
        .await
        .map_err(|err| WorkerError::Migration(format!("write disk frame payload: {err}")))?;
    *seq = current_seq
        .checked_add(1)
        .ok_or_else(|| WorkerError::Migration("disk migration frame sequence overflow".into()))?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &Aes256Gcm,
    direction: u8,
    expected_seq: &mut u64,
    ctx: &MigrationStreamContext,
) -> Result<(u8, Vec<u8>), WorkerError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await.map_err(|err| {
        WorkerError::Migration(format!(
            "read disk frame header (possible stream truncation): {err}"
        ))
    })?;
    let frame_type = header[0];
    if !matches!(
        frame_type,
        FRAME_HELLO
            | FRAME_EOF
            | FRAME_PASS_START
            | FRAME_BLOCK_WRITE
            | FRAME_BLOCK_ZERO
            | FRAME_PASS_END
            | FRAME_PASS_ACK
    ) {
        return Err(WorkerError::Migration(format!(
            "unknown disk migration frame type 0x{frame_type:02x}"
        )));
    }
    let ct_len = usize::try_from(u32::from_be_bytes([
        header[1], header[2], header[3], header[4],
    ]))
    .map_err(|_| WorkerError::Migration("disk frame length overflow".into()))?;
    if !(GCM_TAG_BYTES..=MAX_DISK_FRAME_CIPHERTEXT_BYTES).contains(&ct_len) {
        return Err(WorkerError::Migration(format!(
            "invalid disk ciphertext frame length {ct_len}"
        )));
    }
    let mut ciphertext = vec![0u8; ct_len];
    reader.read_exact(&mut ciphertext).await.map_err(|err| {
        WorkerError::Migration(format!(
            "read disk frame payload (possible stream truncation): {err}"
        ))
    })?;
    let current_seq = *expected_seq;
    let nonce_bytes = build_nonce(direction, frame_type, current_seq);
    let aad = build_aad(direction, frame_type, current_seq, ctx);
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
                "disk migration stream authentication failed (wrong key, tampered frame, or context mismatch)"
                    .into(),
            )
        })?;
    *expected_seq = current_seq
        .checked_add(1)
        .ok_or_else(|| WorkerError::Migration("disk migration frame sequence overflow".into()))?;
    Ok((frame_type, plaintext))
}

enum DiskPeerStream {
    Tcp(TcpStream),
    H2(H2DuplexStream),
}

impl AsyncRead for DiskPeerStream {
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

impl AsyncWrite for DiskPeerStream {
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

async fn server_handshake<S>(
    stream: &mut S,
    key: &MigrationStreamKey,
    ctx: &MigrationStreamContext,
) -> Result<DerivedDiskCiphers, WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_banner = [0u8; 8 + NONCE_LEN];
    stream.read_exact(&mut client_banner).await.map_err(|err| {
        WorkerError::Migration(format!("read client disk migration banner: {err}"))
    })?;
    if &client_banner[..8] != DISK_PROTOCOL_MAGIC {
        return Err(WorkerError::EpochFencingViolation(
            "invalid disk migration protocol magic from peer".into(),
        ));
    }
    let mut client_nonce = [0u8; NONCE_LEN];
    client_nonce.copy_from_slice(&client_banner[8..]);

    let mut server_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut server_nonce);
    let mut server_banner = [0u8; 8 + NONCE_LEN];
    server_banner[..8].copy_from_slice(DISK_PROTOCOL_MAGIC);
    server_banner[8..].copy_from_slice(&server_nonce);
    stream.write_all(&server_banner).await.map_err(|err| {
        WorkerError::Migration(format!("write server disk migration banner: {err}"))
    })?;
    stream.flush().await.map_err(|err| {
        WorkerError::Migration(format!("flush server disk migration banner: {err}"))
    })?;

    let ciphers = derive_disk_ciphers(key, &client_nonce, &server_nonce, ctx);
    let mut rx_seq = 0u64;
    let mut tx_seq = 0u64;
    let (frame_type, payload) =
        read_frame(stream, &ciphers.s2t, DIR_SOURCE_TO_TARGET, &mut rx_seq, ctx).await?;
    if frame_type != FRAME_HELLO || payload.as_slice() != CLIENT_HELLO_PAYLOAD {
        return Err(WorkerError::EpochFencingViolation(
            "invalid authenticated client HELLO on disk migration tunnel".into(),
        ));
    }
    write_frame(
        stream,
        &ciphers.t2s,
        DIR_TARGET_TO_SOURCE,
        FRAME_HELLO,
        &mut tx_seq,
        ctx,
        SERVER_HELLO_PAYLOAD,
    )
    .await?;
    stream
        .flush()
        .await
        .map_err(|err| WorkerError::Migration(format!("flush server disk handshake: {err}")))?;
    Ok(ciphers)
}

async fn client_handshake<S>(
    stream: &mut S,
    key: &MigrationStreamKey,
    ctx: &MigrationStreamContext,
) -> Result<DerivedDiskCiphers, WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut client_nonce);
    let mut client_banner = [0u8; 8 + NONCE_LEN];
    client_banner[..8].copy_from_slice(DISK_PROTOCOL_MAGIC);
    client_banner[8..].copy_from_slice(&client_nonce);
    stream.write_all(&client_banner).await.map_err(|err| {
        WorkerError::Migration(format!("write client disk migration banner: {err}"))
    })?;
    stream
        .flush()
        .await
        .map_err(|err| WorkerError::Migration(format!("flush client disk banner: {err}")))?;

    let mut server_banner = [0u8; 8 + NONCE_LEN];
    stream.read_exact(&mut server_banner).await.map_err(|err| {
        WorkerError::Migration(format!("read server disk migration banner: {err}"))
    })?;
    if &server_banner[..8] != DISK_PROTOCOL_MAGIC {
        return Err(WorkerError::EpochFencingViolation(
            "invalid disk migration protocol magic from server".into(),
        ));
    }
    let mut server_nonce = [0u8; NONCE_LEN];
    server_nonce.copy_from_slice(&server_banner[8..]);

    let ciphers = derive_disk_ciphers(key, &client_nonce, &server_nonce, ctx);
    let mut tx_seq = 0u64;
    let mut rx_seq = 0u64;
    write_frame(
        stream,
        &ciphers.s2t,
        DIR_SOURCE_TO_TARGET,
        FRAME_HELLO,
        &mut tx_seq,
        ctx,
        CLIENT_HELLO_PAYLOAD,
    )
    .await?;
    stream
        .flush()
        .await
        .map_err(|err| WorkerError::Migration(format!("flush client disk HELLO: {err}")))?;
    let (frame_type, payload) =
        read_frame(stream, &ciphers.t2s, DIR_TARGET_TO_SOURCE, &mut rx_seq, ctx).await?;
    if frame_type != FRAME_HELLO || payload.as_slice() != SERVER_HELLO_PAYLOAD {
        return Err(WorkerError::EpochFencingViolation(
            "invalid authenticated server HELLO on disk migration tunnel".into(),
        ));
    }
    Ok(ciphers)
}

/// Target-side one-shot encrypted disk delta-sync listener.
pub struct DiskMigrationServer {
    listener: TcpListener,
    advertise_addr: SocketAddr,
}

impl DiskMigrationServer {
    /// Bind a one-shot TCP listener within `[port_start..=port_end]` (or OS
    /// ephemeral port when `port_start == 0`).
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
                    WorkerError::Migration(format!(
                        "bind disk migration tunnel on {bind_ip}:0: {err}"
                    ))
                })?;
            let local_port = listener
                .local_addr()
                .map_err(|err| WorkerError::Migration(format!("read disk tunnel addr: {err}")))?
                .port();
            return Ok(Self {
                listener,
                advertise_addr: SocketAddr::new(advertise_ip, local_port),
            });
        }
        if port_end < port_start {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid disk migration port range {port_start}..={port_end}"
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
                        "bind disk migration tunnel on {bind_ip}:{port}: {err}"
                    )));
                }
            }
        }
        Err(WorkerError::Migration(format!(
            "all disk migration ports in {bind_ip}:{port_start}..={port_end} are in use ({last_err:?})"
        )))
    }

    pub fn advertise_addr(&self) -> SocketAddr {
        self.advertise_addr
    }

    pub fn advertise_url(&self) -> MigrationTransportUrl {
        MigrationTransportUrl::EncryptedTunnel(self.advertise_addr)
    }

    /// Accept a single authenticated source peer, receive Pass 1 (pre-copy) and
    /// Pass 2 (pause-time dirty flush) into `target_disk_path`, call
    /// `fdatasync()`, and verify authenticated EOF.
    pub async fn accept_and_receive(
        self,
        target_disk_path: PathBuf,
        owner_uid: u32,
        owner_gid: u32,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
        timeout: Duration,
    ) -> Result<DiskSyncStats, WorkerError> {
        let (tcp, _peer_addr) = tokio::time::timeout(timeout, self.listener.accept())
            .await
            .map_err(|_| {
                WorkerError::Migration("timed out waiting for source disk migration peer".into())
            })?
            .map_err(|err| WorkerError::Migration(format!("accept disk migration peer: {err}")))?;
        drop(self.listener);
        // TCP_NODELAY is a latency optimization; failure is non-fatal.
        let _ = tcp.set_nodelay(true);
        receive_disk_over_stream(
            tcp,
            target_disk_path,
            owner_uid,
            owner_gid,
            key,
            ctx,
            timeout,
        )
        .await
    }
}

async fn receive_disk_over_h2(
    mux_slot: (
        MigrationMuxRegistration,
        tokio::sync::oneshot::Receiver<H2DuplexStream>,
    ),
    target_disk_path: PathBuf,
    owner_uid: u32,
    owner_gid: u32,
    key: MigrationStreamKey,
    ctx: MigrationStreamContext,
    timeout: Duration,
) -> Result<DiskSyncStats, WorkerError> {
    let (registration, stream_rx) = mux_slot;
    let h2_stream = tokio::time::timeout(timeout, stream_rx)
        .await
        .map_err(|_| {
            WorkerError::Migration("timed out waiting for source disk migration H2 mux peer".into())
        })?
        .map_err(|_| {
            WorkerError::Migration(
                "disk migration H2 mux target slot closed before peer connected".into(),
            )
        })?;
    drop(registration);
    receive_disk_over_stream(
        h2_stream,
        target_disk_path,
        owner_uid,
        owner_gid,
        key,
        ctx,
        timeout,
    )
    .await
}

async fn receive_disk_over_stream<S>(
    mut stream: S,
    target_disk_path: PathBuf,
    owner_uid: u32,
    owner_gid: u32,
    key: MigrationStreamKey,
    ctx: MigrationStreamContext,
    timeout: Duration,
) -> Result<DiskSyncStats, WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let ciphers =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, server_handshake(&mut stream, &key, &ctx))
            .await
            .map_err(|_| {
                WorkerError::Migration("disk migration server handshake timed out".into())
            })??;

    let (target_file, is_block) = {
        let path = target_disk_path.clone();
        tokio::task::spawn_blocking(move || -> Result<(Arc<File>, bool), WorkerError> {
            let file = open_target_disk(&path, owner_uid, owner_gid)?;
            let is_block = is_block_device_path(&path);
            Ok((Arc::new(file), is_block))
        })
        .await
        .map_err(|err| WorkerError::Migration(format!("open target disk task failed: {err}")))??
    };

    let mut rx_seq = 1u64;
    let mut tx_seq = 1u64;
    let mut stats = DiskSyncStats::default();

    tokio::time::timeout(timeout, async {
        for expected_pass in [1u8, 2u8] {
            let mut pending_holes = HolePunchCoalescer::default();
            let (frame_type, payload) = read_frame(
                &mut stream,
                &ciphers.s2t,
                DIR_SOURCE_TO_TARGET,
                &mut rx_seq,
                &ctx,
            )
            .await?;
            if frame_type != FRAME_PASS_START || payload.len() != 13 {
                return Err(WorkerError::Migration(format!(
                    "expected PASS_START({expected_pass}), got frame 0x{frame_type:02x} len {}",
                    payload.len()
                )));
            }
            let pass = payload[0];
            let logical_size = u64::from_be_bytes(
                payload[1..9]
                    .try_into()
                    .map_err(|_| WorkerError::Migration("malformed logical_size".into()))?,
            );
            let block_size = usize::try_from(u32::from_be_bytes(
                payload[9..13]
                    .try_into()
                    .map_err(|_| WorkerError::Migration("malformed block_size".into()))?,
            ))
            .map_err(|_| WorkerError::Migration("block_size overflow".into()))?;
            if pass != expected_pass {
                return Err(WorkerError::Migration(format!(
                    "out-of-order disk migration pass {pass}, expected {expected_pass}"
                )));
            }
            if block_size == 0 || block_size > DISK_SYNC_BLOCK_BYTES {
                return Err(WorkerError::Migration(format!(
                    "invalid disk migration block_size {block_size}"
                )));
            }
            if logical_size > MAX_MIGRATION_DISK_BYTES {
                return Err(WorkerError::Migration(format!(
                    "disk logical_size {logical_size} exceeds maximum {MAX_MIGRATION_DISK_BYTES}"
                )));
            }

            if expected_pass == 1 {
                stats.logical_bytes = logical_size;
                let file = Arc::clone(&target_file);
                let display_path = target_disk_path.clone();
                tokio::task::spawn_blocking(move || -> Result<(), WorkerError> {
                    if is_block {
                        let dev_size = file_or_block_size(&file)?;
                        if dev_size < logical_size {
                            return Err(WorkerError::Migration(format!(
                                "target block device {} ({dev_size} B) is smaller than source disk ({logical_size} B)",
                                display_path.display()
                            )));
                        }
                    } else {
                        file.set_len(logical_size).map_err(WorkerError::Io)?;
                    }
                    Ok(())
                })
                .await
                .map_err(|err| {
                    WorkerError::Migration(format!("size target disk task failed: {err}"))
                })??;
            } else if logical_size != stats.logical_bytes {
                return Err(WorkerError::Migration(format!(
                    "disk logical_size changed between pass 1 ({}) and pass 2 ({logical_size})",
                    stats.logical_bytes
                )));
            }

            loop {
                let (ft, body) = read_frame(
                    &mut stream,
                    &ciphers.s2t,
                    DIR_SOURCE_TO_TARGET,
                    &mut rx_seq,
                    &ctx,
                )
                .await?;
                match ft {
                    FRAME_BLOCK_WRITE => {
                        if body.len() < 12 {
                            return Err(WorkerError::Migration(
                                "malformed BLOCK_WRITE header".into(),
                            ));
                        }
                        let offset = u64::from_be_bytes(
                            body[0..8]
                                .try_into()
                                .map_err(|_| WorkerError::Migration("malformed offset".into()))?,
                        );
                        let raw_len = usize::try_from(u32::from_be_bytes(
                            body[8..12]
                                .try_into()
                                .map_err(|_| WorkerError::Migration("malformed raw_len".into()))?,
                        ))
                        .unwrap_or(usize::MAX);
                        if body.len().saturating_sub(12) != raw_len || raw_len > block_size {
                            return Err(WorkerError::Migration(
                                "BLOCK_WRITE length mismatch".into(),
                            ));
                        }
                        let end = offset
                            .checked_add(u64::try_from(raw_len).unwrap_or(u64::MAX))
                            .ok_or_else(|| {
                                WorkerError::Migration("BLOCK_WRITE offset overflow".into())
                            })?;
                        if end > logical_size {
                            return Err(WorkerError::Migration(
                                "BLOCK_WRITE exceeds logical_size".into(),
                            ));
                        }
                        if let Some((hole_off, hole_len)) = pending_holes.take() {
                            flush_hole_punch(&target_file, hole_off, hole_len).await?;
                        }
                        let file = Arc::clone(&target_file);
                        tokio::task::spawn_blocking(move || {
                            file.write_all_at(&body[12..], offset)
                                .map_err(WorkerError::Io)
                        })
                        .await
                        .map_err(|err| {
                            WorkerError::Migration(format!("disk write task failed: {err}"))
                        })??;
                        if expected_pass == 1 {
                            stats.pass1_blocks_sent = stats.pass1_blocks_sent.saturating_add(1);
                            stats.pass1_bytes_sent = stats
                                .pass1_bytes_sent
                                .saturating_add(u64::try_from(raw_len).unwrap_or(0));
                        } else {
                            stats.pass2_dirty_blocks_sent =
                                stats.pass2_dirty_blocks_sent.saturating_add(1);
                            stats.pass2_dirty_bytes_sent = stats
                                .pass2_dirty_bytes_sent
                                .saturating_add(u64::try_from(raw_len).unwrap_or(0));
                        }
                    }
                    FRAME_BLOCK_ZERO => {
                        if body.len() != 12 {
                            return Err(WorkerError::Migration(
                                "malformed BLOCK_ZERO frame".into(),
                            ));
                        }
                        let offset = u64::from_be_bytes(
                            body[0..8]
                                .try_into()
                                .map_err(|_| WorkerError::Migration("malformed offset".into()))?,
                        );
                        let len = usize::try_from(u32::from_be_bytes(
                            body[8..12]
                                .try_into()
                                .map_err(|_| WorkerError::Migration("malformed len".into()))?,
                        ))
                        .unwrap_or(usize::MAX);
                        if len > block_size {
                            return Err(WorkerError::Migration(
                                "BLOCK_ZERO length exceeds block_size".into(),
                            ));
                        }
                        let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
                        let end = offset
                            .checked_add(len_u64)
                            .ok_or_else(|| {
                                WorkerError::Migration("BLOCK_ZERO offset overflow".into())
                            })?;
                        if end > logical_size {
                            return Err(WorkerError::Migration(
                                "BLOCK_ZERO exceeds logical_size".into(),
                            ));
                        }
                        if let Some((hole_off, hole_len)) = pending_holes.push(offset, len_u64) {
                            flush_hole_punch(&target_file, hole_off, hole_len).await?;
                        }
                        if expected_pass == 2 {
                            stats.pass2_zeroed_blocks =
                                stats.pass2_zeroed_blocks.saturating_add(1);
                        }
                    }
                    FRAME_PASS_END => {
                        if body.len() != 17 || body[0] != expected_pass {
                            return Err(WorkerError::Migration(format!(
                                "malformed PASS_END for pass {expected_pass}"
                            )));
                        }
                        if let Some((hole_off, hole_len)) = pending_holes.take() {
                            flush_hole_punch(&target_file, hole_off, hole_len).await?;
                        }
                        if expected_pass == 2 {
                            // Flush all Pass 1 + Pass 2 writes to NVMe before acknowledging
                            // so target Cloud Hypervisor sees consistent storage on resume.
                            let file = Arc::clone(&target_file);
                            tokio::task::spawn_blocking(move || {
                                file.sync_data().map_err(WorkerError::Io)
                            })
                            .await
                            .map_err(|err| {
                                WorkerError::Migration(format!(
                                    "disk fdatasync task failed: {err}"
                                ))
                            })??;
                        }
                        write_frame(
                            &mut stream,
                            &ciphers.t2s,
                            DIR_TARGET_TO_SOURCE,
                            FRAME_PASS_ACK,
                            &mut tx_seq,
                            &ctx,
                            &[expected_pass, 1],
                        )
                        .await?;
                        stream.flush().await.map_err(|err| {
                            WorkerError::Migration(format!("flush disk PASS_ACK: {err}"))
                        })?;
                        break;
                    }
                    other => {
                        return Err(WorkerError::Migration(format!(
                            "unexpected disk migration frame 0x{other:02x} in pass {expected_pass}"
                        )));
                    }
                }
            }
        }

        // Require explicit authenticated EOF to detect mid-stream truncation.
        let (eof_type, eof_payload) = read_frame(
            &mut stream,
            &ciphers.s2t,
            DIR_SOURCE_TO_TARGET,
            &mut rx_seq,
            &ctx,
        )
        .await?;
        if eof_type != FRAME_EOF || !eof_payload.is_empty() {
            return Err(WorkerError::Migration(
                "expected empty authenticated EOF after disk pass 2".into(),
            ));
        }
        // Close our write half cleanly so H2 peers observe END_STREAM instead of RST_STREAM.
        let _ = stream.shutdown().await;
        Ok::<(), WorkerError>(())
    })
    .await
    .map_err(|_| WorkerError::Migration("target disk migration receive timed out".into()))??;

    stats.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(stats)
}

/// Background target-side two-pass disk receiver task.
pub struct TargetDiskReceiveTask {
    handle: JoinHandle<Result<DiskSyncStats, WorkerError>>,
}

impl TargetDiskReceiveTask {
    pub fn abort(&self) {
        self.handle.abort();
    }

    pub async fn wait_ready(self, timeout: Duration) -> Result<DiskSyncStats, WorkerError> {
        tokio::time::timeout(timeout, self.handle)
            .await
            .map_err(|_| {
                WorkerError::Migration(
                    "timed out waiting for target two-pass disk migration to finish".into(),
                )
            })?
            .map_err(|err| {
                WorkerError::Migration(format!("target disk migration task aborted: {err}"))
            })?
    }
}

/// Bind a target disk receiver (`cwmig-h2://` when `mux_server` is configured,
/// otherwise a one-shot `cwmig://` TCP listener) and spawn the background
/// two-pass receive task into `target_disk_path`.
#[allow(clippy::too_many_arguments)]
pub async fn start_target_disk_receive(
    target_disk_path: PathBuf,
    owner_uid: u32,
    owner_gid: u32,
    bind_ip: IpAddr,
    advertise_ip: IpAddr,
    port_range: (u16, u16),
    mux_server: Option<&Arc<MigrationMuxServer>>,
    stream_key_hex: &str,
    ctx: MigrationStreamContext,
) -> Result<(MigrationTransportUrl, TargetDiskReceiveTask), WorkerError> {
    let key = MigrationStreamKey::from_hex(stream_key_hex)?;
    if let Some(mux) = mux_server {
        let (advertise_url, reg, stream_rx) =
            mux.register_stream(MigrationMuxKind::Disk, &ctx.migration_id)?;
        let join_handle = tokio::spawn(async move {
            receive_disk_over_h2(
                (reg, stream_rx),
                target_disk_path,
                owner_uid,
                owner_gid,
                key,
                ctx,
                DEFAULT_CH_MIGRATION_TIMEOUT,
            )
            .await
        });
        return Ok((
            advertise_url,
            TargetDiskReceiveTask {
                handle: join_handle,
            },
        ));
    }

    let server =
        DiskMigrationServer::bind_in_port_range(bind_ip, advertise_ip, port_range.0, port_range.1)
            .await?;
    let advertise_url = server.advertise_url();
    let join_handle = tokio::spawn(async move {
        server
            .accept_and_receive(
                target_disk_path,
                owner_uid,
                owner_gid,
                key,
                ctx,
                DEFAULT_CH_MIGRATION_TIMEOUT,
            )
            .await
    });
    Ok((
        advertise_url,
        TargetDiskReceiveTask {
            handle: join_handle,
        },
    ))
}

/// Active source-side disk sync session after Pass 1 (live pre-copy) succeeded,
/// ready for Pass 2 (pause-time dirty flush) once the source VM is paused.
pub struct SourceDiskPass1Session {
    stream: DiskPeerStream,
    ciphers: DerivedDiskCiphers,
    ctx: MigrationStreamContext,
    tx_seq: u64,
    rx_seq: u64,
    logical_bytes: u64,
    /// Bounded Pass-1 manifest: 1-bit presence bitmap (`2 MiB/TiB`) for
    /// `Fiemap`/`DmThin`, or unlinked temp-file streaming digests (`<= 4 MiB`
    /// RAM) for `FullScan`.
    manifest: Pass1Manifest,
    pass1_snapshot: RetainedPass1Snapshot,
    stats: DiskSyncStats,
    started: Instant,
}

impl SourceDiskPass1Session {
    /// Approximate heap bytes reserved by this session's Pass-1 manifest.
    pub fn manifest_ram_bytes(&self) -> usize {
        self.manifest.ram_bytes()
    }

    /// Connect to target's `cwmig://` disk listener, snapshot `source_disk_path`
    /// while the VM is still running, stream Pass 1 allocated extents, and
    /// return an open session ready for pause-time Pass 2 dirty flush.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_pass1(
        target_addr: SocketAddr,
        source_disk_path: &Path,
        dm_thin: Option<(&Arc<DmThinPool>, &str)>,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
    ) -> Result<Self, WorkerError> {
        let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| {
                WorkerError::Migration(format!(
                    "timed out connecting to target disk migration tunnel {target_addr}"
                ))
            })?
            .map_err(|err| {
                WorkerError::Migration(format!(
                    "connect target disk migration tunnel {target_addr}: {err}"
                ))
            })?;
        // TCP_NODELAY is a latency optimization; failure is non-fatal.
        let _ = tcp.set_nodelay(true);
        Self::run_pass1_on_stream(
            DiskPeerStream::Tcp(tcp),
            source_disk_path,
            dm_thin,
            key,
            ctx,
        )
        .await
    }

    /// Open a multiplexed mTLS HTTP/2 disk stream (`cwmig-h2://`) via `pool`,
    /// snapshot `source_disk_path` while the VM is still running, and stream
    /// Pass 1 allocated extents.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_pass1_h2(
        pool: &MigrationMuxClientPool,
        target_addr: SocketAddr,
        migration_id: &str,
        source_disk_path: &Path,
        dm_thin: Option<(&Arc<DmThinPool>, &str)>,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
    ) -> Result<Self, WorkerError> {
        let h2_stream = pool
            .open_stream(target_addr, MigrationMuxKind::Disk, migration_id)
            .await?;
        Self::run_pass1_on_stream(
            DiskPeerStream::H2(h2_stream),
            source_disk_path,
            dm_thin,
            key,
            ctx,
        )
        .await
    }

    async fn run_pass1_on_stream(
        mut stream: DiskPeerStream,
        source_disk_path: &Path,
        dm_thin: Option<(&Arc<DmThinPool>, &str)>,
        key: MigrationStreamKey,
        ctx: MigrationStreamContext,
    ) -> Result<Self, WorkerError> {
        let started = Instant::now();
        let ciphers =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client_handshake(&mut stream, &key, &ctx))
                .await
                .map_err(|_| {
                    WorkerError::Migration("disk migration client handshake timed out".into())
                })??;

        let (created, snap_file, logical_bytes, data_ranges) = {
            let source_path = source_disk_path.to_path_buf();
            let dm_thin_owned = dm_thin.map(|(pool, vm_id)| (Arc::clone(pool), vm_id.to_owned()));
            let migration_id = ctx.migration_id.clone();
            tokio::task::spawn_blocking(move || -> Result<_, WorkerError> {
                let dm_thin_ref = dm_thin_owned
                    .as_ref()
                    .map(|(pool, vm_id)| (pool, vm_id.as_str()));
                let created = create_pass1_snapshot(
                    &source_path,
                    is_block_device_path(&source_path),
                    dm_thin_ref,
                    &migration_id,
                )?;
                let snap_file = open_readonly_disk(&created.path)?;
                let logical_bytes = file_or_block_size(&snap_file)?;
                if logical_bytes > MAX_MIGRATION_DISK_BYTES {
                    return Err(WorkerError::Migration(format!(
                        "source disk {} ({logical_bytes} B) exceeds maximum {MAX_MIGRATION_DISK_BYTES} B",
                        source_path.display()
                    )));
                }
                let is_regular = !is_block_device_path(&created.path);
                let data_ranges = allocated_ranges(&snap_file, logical_bytes, is_regular)?;
                Ok((created, Arc::new(snap_file), logical_bytes, data_ranges))
            })
            .await
            .map_err(|err| WorkerError::Migration(format!("pass 1 snapshot task failed: {err}")))??
        };

        let block_count = logical_bytes.div_ceil(DISK_SYNC_BLOCK_BYTES as u64);
        let mut manifest = match &created.kind {
            CreatedPass1SnapshotKind::ReflinkFile | CreatedPass1SnapshotKind::DmThin { .. } => {
                Pass1Manifest::new_bitmap(block_count)?
            }
            CreatedPass1SnapshotKind::SparseCopy => {
                Pass1Manifest::new_temp_file(block_count, source_disk_path.parent())?
            }
        };
        let needs_digest = manifest.needs_digest();

        let mut tx_seq = 1u64;
        let mut rx_seq = 1u64;
        send_pass_start(
            &mut stream,
            &ciphers.s2t,
            &mut tx_seq,
            &ctx,
            1,
            logical_bytes,
            DISK_SYNC_BLOCK_BYTES,
        )
        .await?;

        let mut stats = DiskSyncStats {
            logical_bytes,
            ..DiskSyncStats::default()
        };
        let mut buf = vec![0u8; DISK_SYNC_BLOCK_BYTES];
        let mut frame_buf = Vec::with_capacity(12 + DISK_SYNC_BLOCK_BYTES);
        let mut last_seen_block: Option<u64> = None;

        for (range_start, range_end) in data_ranges {
            let first_block = range_start / (DISK_SYNC_BLOCK_BYTES as u64);
            let last_block = range_end.saturating_sub(1) / (DISK_SYNC_BLOCK_BYTES as u64);
            for block_idx in first_block..=last_block {
                if last_seen_block.is_some_and(|prev| block_idx <= prev) {
                    continue;
                }
                last_seen_block = Some(block_idx);
                let offset = block_idx * (DISK_SYNC_BLOCK_BYTES as u64);
                let len = usize::try_from(
                    (logical_bytes.saturating_sub(offset)).min(DISK_SYNC_BLOCK_BYTES as u64),
                )
                .unwrap_or(0);
                if len == 0 {
                    continue;
                }
                let file = Arc::clone(&snap_file);
                let (returned_buf, non_zero, digest_opt) = tokio::task::spawn_blocking(move || {
                    let slice = &mut buf[..len];
                    file.read_exact_at(slice, offset).map_err(WorkerError::Io)?;
                    if is_all_zero(slice) {
                        Ok::<_, WorkerError>((buf, false, None))
                    } else {
                        let digest = needs_digest.then(|| sha256_bytes(slice));
                        Ok((buf, true, digest))
                    }
                })
                .await
                .map_err(|err| {
                    WorkerError::Migration(format!("pass 1 read task failed: {err}"))
                })??;
                buf = returned_buf;
                if !non_zero {
                    continue;
                }
                manifest.record_present(block_idx, digest_opt)?;

                frame_buf.clear();
                frame_buf.extend_from_slice(&offset.to_be_bytes());
                frame_buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_be_bytes());
                frame_buf.extend_from_slice(&buf[..len]);
                write_frame(
                    &mut stream,
                    &ciphers.s2t,
                    DIR_SOURCE_TO_TARGET,
                    FRAME_BLOCK_WRITE,
                    &mut tx_seq,
                    &ctx,
                    &frame_buf,
                )
                .await?;
                stats.pass1_blocks_sent = stats.pass1_blocks_sent.saturating_add(1);
                stats.pass1_bytes_sent = stats
                    .pass1_bytes_sent
                    .saturating_add(u64::try_from(len).unwrap_or(0));
            }
        }

        send_pass_end(
            &mut stream,
            &ciphers.s2t,
            &mut tx_seq,
            &ctx,
            1,
            stats.pass1_blocks_sent,
            stats.pass1_bytes_sent,
        )
        .await?;
        stream
            .flush()
            .await
            .map_err(|err| WorkerError::Migration(format!("flush disk pass 1: {err}")))?;
        expect_pass_ack(&mut stream, &ciphers.t2s, &mut rx_seq, &ctx, 1).await?;

        let snap_file = Arc::try_unwrap(snap_file).map_err(|_| {
            WorkerError::Migration("pass 1 snapshot file handle still shared".into())
        })?;
        let pass1_snapshot = RetainedPass1Snapshot::from_created(created, snap_file);

        Ok(Self {
            stream,
            ciphers,
            ctx,
            tx_seq,
            rx_seq,
            logical_bytes,
            manifest,
            pass1_snapshot,
            stats,
            started,
        })
    }

    /// Execute Pass 2 (pause-time dirty flush) on the paused live
    /// `source_disk_path`, streaming only dirty or newly-zeroed 64 KiB blocks
    /// and awaiting target `fdatasync` acknowledgment + authenticated EOF.
    pub async fn finish_pass2(
        mut self,
        source_disk_path: &Path,
    ) -> Result<DiskSyncStats, WorkerError> {
        let pass2_started = Instant::now();
        let (live_file, logical_bytes) = {
            let path = source_disk_path.to_path_buf();
            tokio::task::spawn_blocking(move || -> Result<(Arc<File>, u64), WorkerError> {
                let file = open_readonly_disk(&path)?;
                let logical_bytes = file_or_block_size(&file)?;
                Ok((Arc::new(file), logical_bytes))
            })
            .await
            .map_err(|err| WorkerError::Migration(format!("open live disk task failed: {err}")))??
        };
        if logical_bytes != self.logical_bytes {
            return Err(WorkerError::Migration(format!(
                "source disk logical size changed during migration ({} -> {logical_bytes})",
                self.logical_bytes
            )));
        }

        send_pass_start(
            &mut self.stream,
            &self.ciphers.s2t,
            &mut self.tx_seq,
            &self.ctx,
            2,
            logical_bytes,
            DISK_SYNC_BLOCK_BYTES,
        )
        .await?;

        let (strategy, block_actions) = {
            let pass1_snapshot = self.pass1_snapshot;
            let live_for_diff = Arc::clone(&live_file);
            let migration_id = self.ctx.migration_id.clone();
            let vm_id = self.ctx.vm_id.clone();
            tokio::task::spawn_blocking(move || {
                let result = pass1_snapshot.resolve_pass2_block_actions(
                    &live_for_diff,
                    logical_bytes,
                    DISK_SYNC_BLOCK_BYTES,
                    &migration_id,
                    &vm_id,
                );
                // Drop `pass1_snapshot` on the blocking pool so temporary
                // reflink file / LVM thin LV removal never blocks async workers.
                drop(pass1_snapshot);
                result
            })
            .await
            .map_err(|err| WorkerError::Migration(format!("pass 2 diff task failed: {err}")))?
        };
        self.stats.pass2_diff_strategy = Some(strategy);
        let block_count = self.manifest.block_count();
        let mut manifest_reader = self.manifest.into_reader()?;
        match block_actions {
            Some(actions) => {
                Self::send_pass2_from_block_actions(
                    &mut self.stream,
                    &self.ciphers.s2t,
                    &mut self.tx_seq,
                    &self.ctx,
                    &mut manifest_reader,
                    block_count,
                    &mut self.stats,
                    &live_file,
                    logical_bytes,
                    &actions,
                )
                .await?;
            }
            None => {
                Self::send_pass2_full_scan(
                    &mut self.stream,
                    &self.ciphers.s2t,
                    &mut self.tx_seq,
                    &self.ctx,
                    &mut manifest_reader,
                    block_count,
                    &mut self.stats,
                    &live_file,
                    source_disk_path,
                    logical_bytes,
                )
                .await?;
            }
        }

        send_pass_end(
            &mut self.stream,
            &self.ciphers.s2t,
            &mut self.tx_seq,
            &self.ctx,
            2,
            self.stats.pass2_dirty_blocks_sent,
            self.stats.pass2_dirty_bytes_sent,
        )
        .await?;
        self.stream
            .flush()
            .await
            .map_err(|err| WorkerError::Migration(format!("flush disk pass 2: {err}")))?;
        expect_pass_ack(
            &mut self.stream,
            &self.ciphers.t2s,
            &mut self.rx_seq,
            &self.ctx,
            2,
        )
        .await?;

        write_frame(
            &mut self.stream,
            &self.ciphers.s2t,
            DIR_SOURCE_TO_TARGET,
            FRAME_EOF,
            &mut self.tx_seq,
            &self.ctx,
            &[],
        )
        .await?;
        self.stream
            .flush()
            .await
            .map_err(|err| WorkerError::Migration(format!("flush disk EOF: {err}")))?;
        // Signal write-half EOF and wait for peer stream close so dropping the
        // HTTP/2 response body never emits RST_STREAM(CANCEL) while FRAME_EOF is in flight.
        let _ = self.stream.shutdown().await;
        let mut drain = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut drain)).await;

        self.stats.duration_ms =
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            migration_id = %self.ctx.migration_id,
            vm_id = %self.ctx.vm_id,
            strategy = strategy.as_str(),
            pass2_duration_ms = pass2_started.elapsed().as_millis(),
            pass2_blocks_scanned = self.stats.pass2_blocks_scanned,
            pass2_dirty_blocks_sent = self.stats.pass2_dirty_blocks_sent,
            pass2_zeroed_blocks = self.stats.pass2_zeroed_blocks,
            "completed live migration disk pass 2"
        );
        Ok(self.stats)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_pass2_from_block_actions(
        stream: &mut DiskPeerStream,
        cipher: &Aes256Gcm,
        tx_seq: &mut u64,
        ctx: &MigrationStreamContext,
        manifest: &mut Pass1ManifestReader,
        block_count: u64,
        stats: &mut DiskSyncStats,
        live_file: &Arc<File>,
        logical_bytes: u64,
        actions: &[(u64, DiskDiffKind)],
    ) -> Result<(), WorkerError> {
        let mut buf = vec![0u8; DISK_SYNC_BLOCK_BYTES];
        let mut frame_buf = Vec::with_capacity(12 + DISK_SYNC_BLOCK_BYTES);

        for &(block_idx, kind) in actions {
            if block_idx >= block_count {
                continue;
            }
            let offset = block_idx * (DISK_SYNC_BLOCK_BYTES as u64);
            let len = usize::try_from(
                (logical_bytes.saturating_sub(offset)).min(DISK_SYNC_BLOCK_BYTES as u64),
            )
            .unwrap_or(0);
            if len == 0 {
                continue;
            }
            let prev_state = manifest.take_state_at(block_idx)?;

            if kind == DiskDiffKind::Zeroed {
                if prev_state.was_present() {
                    send_block_zero(stream, cipher, tx_seq, ctx, offset, len).await?;
                    stats.pass2_zeroed_blocks = stats.pass2_zeroed_blocks.saturating_add(1);
                }
                continue;
            }

            buf = Self::send_pass2_live_block(
                stream,
                cipher,
                tx_seq,
                ctx,
                prev_state,
                stats,
                live_file,
                offset,
                len,
                buf,
                &mut frame_buf,
            )
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_pass2_full_scan(
        stream: &mut DiskPeerStream,
        cipher: &Aes256Gcm,
        tx_seq: &mut u64,
        ctx: &MigrationStreamContext,
        manifest: &mut Pass1ManifestReader,
        block_count: u64,
        stats: &mut DiskSyncStats,
        live_file: &Arc<File>,
        source_disk_path: &Path,
        logical_bytes: u64,
    ) -> Result<(), WorkerError> {
        let data_ranges = {
            let file = Arc::clone(live_file);
            let path = source_disk_path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                let is_regular = !is_block_device_path(&path);
                allocated_ranges(&file, logical_bytes, is_regular)
            })
            .await
            .map_err(|err| WorkerError::Migration(format!("pass 2 range scan failed: {err}")))??
        };
        let mut buf = vec![0u8; DISK_SYNC_BLOCK_BYTES];
        let mut frame_buf = Vec::with_capacity(12 + DISK_SYNC_BLOCK_BYTES);
        let mut last_seen_block: Option<u64> = None;

        for (range_start, range_end) in data_ranges {
            let first_block = range_start / (DISK_SYNC_BLOCK_BYTES as u64);
            let last_block = range_end.saturating_sub(1) / (DISK_SYNC_BLOCK_BYTES as u64);
            for block_idx in first_block..=last_block {
                if block_idx >= block_count || last_seen_block.is_some_and(|prev| block_idx <= prev)
                {
                    continue;
                }
                last_seen_block = Some(block_idx);

                // Any block present in Pass 1 that is absent from Pass 2's
                // allocated ranges became a sparse hole and must be punched.
                while let Some(zeroed_idx) = manifest.next_present_before(block_idx)? {
                    let zero_off = zeroed_idx * (DISK_SYNC_BLOCK_BYTES as u64);
                    let zero_len = usize::try_from(
                        (logical_bytes.saturating_sub(zero_off)).min(DISK_SYNC_BLOCK_BYTES as u64),
                    )
                    .unwrap_or(0);
                    if zero_len > 0 {
                        send_block_zero(stream, cipher, tx_seq, ctx, zero_off, zero_len).await?;
                        stats.pass2_zeroed_blocks = stats.pass2_zeroed_blocks.saturating_add(1);
                    }
                }

                let prev_state = manifest.take_state_at(block_idx)?;
                let offset = block_idx * (DISK_SYNC_BLOCK_BYTES as u64);
                let len = usize::try_from(
                    (logical_bytes.saturating_sub(offset)).min(DISK_SYNC_BLOCK_BYTES as u64),
                )
                .unwrap_or(0);
                if len == 0 {
                    continue;
                }
                buf = Self::send_pass2_live_block(
                    stream,
                    cipher,
                    tx_seq,
                    ctx,
                    prev_state,
                    stats,
                    live_file,
                    offset,
                    len,
                    buf,
                    &mut frame_buf,
                )
                .await?;
            }
        }

        while let Some(zeroed_idx) = manifest.next_remaining_present()? {
            let offset = zeroed_idx * (DISK_SYNC_BLOCK_BYTES as u64);
            let len = usize::try_from(
                (logical_bytes.saturating_sub(offset)).min(DISK_SYNC_BLOCK_BYTES as u64),
            )
            .unwrap_or(0);
            if len > 0 {
                send_block_zero(stream, cipher, tx_seq, ctx, offset, len).await?;
                stats.pass2_zeroed_blocks = stats.pass2_zeroed_blocks.saturating_add(1);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_pass2_live_block(
        stream: &mut DiskPeerStream,
        cipher: &Aes256Gcm,
        tx_seq: &mut u64,
        ctx: &MigrationStreamContext,
        prev_state: Pass1BlockState,
        stats: &mut DiskSyncStats,
        live_file: &Arc<File>,
        offset: u64,
        len: usize,
        mut buf: Vec<u8>,
        frame_buf: &mut Vec<u8>,
    ) -> Result<Vec<u8>, WorkerError> {
        stats.pass2_blocks_scanned = stats.pass2_blocks_scanned.saturating_add(1);
        let compare_digest = match prev_state {
            Pass1BlockState::PresentDigest(digest) => Some(digest),
            Pass1BlockState::Absent | Pass1BlockState::PresentNoDigest => None,
        };
        let file = Arc::clone(live_file);
        let (returned_buf, is_zero, unchanged) = tokio::task::spawn_blocking(move || {
            let slice = &mut buf[..len];
            file.read_exact_at(slice, offset).map_err(WorkerError::Io)?;
            if is_all_zero(slice) {
                return Ok::<_, WorkerError>((buf, true, false));
            }
            let unchanged = compare_digest.is_some_and(|prev| sha256_bytes(slice) == prev);
            Ok((buf, false, unchanged))
        })
        .await
        .map_err(|err| WorkerError::Migration(format!("pass 2 read task failed: {err}")))??;
        buf = returned_buf;
        if is_zero {
            if prev_state.was_present() {
                send_block_zero(stream, cipher, tx_seq, ctx, offset, len).await?;
                stats.pass2_zeroed_blocks = stats.pass2_zeroed_blocks.saturating_add(1);
            }
            return Ok(buf);
        }
        if unchanged {
            return Ok(buf);
        }
        frame_buf.clear();
        frame_buf.extend_from_slice(&offset.to_be_bytes());
        frame_buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_be_bytes());
        frame_buf.extend_from_slice(&buf[..len]);
        write_frame(
            stream,
            cipher,
            DIR_SOURCE_TO_TARGET,
            FRAME_BLOCK_WRITE,
            tx_seq,
            ctx,
            frame_buf,
        )
        .await?;
        stats.pass2_dirty_blocks_sent = stats.pass2_dirty_blocks_sent.saturating_add(1);
        stats.pass2_dirty_bytes_sent = stats
            .pass2_dirty_bytes_sent
            .saturating_add(u64::try_from(len).unwrap_or(0));
        Ok(buf)
    }
}

async fn flush_hole_punch(
    target_file: &Arc<File>,
    offset: u64,
    len: u64,
) -> Result<(), WorkerError> {
    let file = Arc::clone(target_file);
    tokio::task::spawn_blocking(move || {
        punch_hole_or_zero(&file, offset, len)
            .map(|_| ())
            .map_err(WorkerError::Io)
    })
    .await
    .map_err(|err| WorkerError::Migration(format!("disk hole-punch task failed: {err}")))?
}

async fn send_pass_start<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &Aes256Gcm,
    tx_seq: &mut u64,
    ctx: &MigrationStreamContext,
    pass: u8,
    logical_size: u64,
    block_size: usize,
) -> Result<(), WorkerError> {
    let mut payload = [0u8; 13];
    payload[0] = pass;
    payload[1..9].copy_from_slice(&logical_size.to_be_bytes());
    payload[9..13].copy_from_slice(&u32::try_from(block_size).unwrap_or(0).to_be_bytes());
    write_frame(
        writer,
        cipher,
        DIR_SOURCE_TO_TARGET,
        FRAME_PASS_START,
        tx_seq,
        ctx,
        &payload,
    )
    .await
}

async fn send_block_zero<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &Aes256Gcm,
    tx_seq: &mut u64,
    ctx: &MigrationStreamContext,
    offset: u64,
    len: usize,
) -> Result<(), WorkerError> {
    let mut payload = [0u8; 12];
    payload[0..8].copy_from_slice(&offset.to_be_bytes());
    payload[8..12].copy_from_slice(&u32::try_from(len).unwrap_or(0).to_be_bytes());
    write_frame(
        writer,
        cipher,
        DIR_SOURCE_TO_TARGET,
        FRAME_BLOCK_ZERO,
        tx_seq,
        ctx,
        &payload,
    )
    .await
}

async fn send_pass_end<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &Aes256Gcm,
    tx_seq: &mut u64,
    ctx: &MigrationStreamContext,
    pass: u8,
    blocks_sent: u64,
    bytes_sent: u64,
) -> Result<(), WorkerError> {
    let mut payload = [0u8; 17];
    payload[0] = pass;
    payload[1..9].copy_from_slice(&blocks_sent.to_be_bytes());
    payload[9..17].copy_from_slice(&bytes_sent.to_be_bytes());
    write_frame(
        writer,
        cipher,
        DIR_SOURCE_TO_TARGET,
        FRAME_PASS_END,
        tx_seq,
        ctx,
        &payload,
    )
    .await
}

async fn expect_pass_ack<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &Aes256Gcm,
    rx_seq: &mut u64,
    ctx: &MigrationStreamContext,
    expected_pass: u8,
) -> Result<(), WorkerError> {
    let (ft, payload) = read_frame(reader, cipher, DIR_TARGET_TO_SOURCE, rx_seq, ctx).await?;
    if ft != FRAME_PASS_ACK || payload.as_slice() != [expected_pass, 1] {
        return Err(WorkerError::Migration(format!(
            "unexpected disk PASS_ACK for pass {expected_pass} (frame 0x{ft:02x})"
        )));
    }
    Ok(())
}

fn open_readonly_disk(path: &Path) -> Result<File, WorkerError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(libc::O_CLOEXEC);
        if !is_block_device_path(path) {
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        opts.open(path).map_err(WorkerError::Io)
    }
    #[cfg(not(target_os = "linux"))]
    {
        File::open(path).map_err(WorkerError::Io)
    }
}

fn open_target_disk(path: &Path, owner_uid: u32, owner_gid: u32) -> Result<File, WorkerError> {
    if is_block_device_path(path) {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            return OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(path)
                .map_err(WorkerError::Io);
        }
        #[cfg(not(target_os = "linux"))]
        {
            return OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(WorkerError::Io);
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(WorkerError::Io)?;
    }
    let file = {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(WorkerError::Io)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .map_err(WorkerError::Io)?
        }
    };
    let meta = file.metadata().map_err(WorkerError::Io)?;
    if (meta.permissions().mode() & 0o777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.uid() != owner_uid || meta.gid() != owner_gid {
            chown_if_root(path, owner_uid, owner_gid)?;
        }
    }
    #[cfg(not(unix))]
    {
        chown_if_root(path, owner_uid, owner_gid)?;
    }
    Ok(file)
}

fn is_block_device_path(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt as _;
        fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

fn file_or_block_size(file: &File) -> Result<u64, WorkerError> {
    let len = file.metadata().map_err(WorkerError::Io)?.len();
    if len > 0 {
        return Ok(len);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: `file` is a live open file descriptor; `lseek` does not
        // dereference any pointers.
        let end = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_END) };
        if end >= 0 {
            return Ok(u64::try_from(end).unwrap_or(0));
        }
    }
    Ok(0)
}

/// Enumerate allocated data extents using `SEEK_DATA`/`SEEK_HOLE` on regular
/// files, falling back to `[(0, logical_bytes)]` on block devices.
fn allocated_ranges(
    file: &File,
    logical_bytes: u64,
    is_regular: bool,
) -> Result<Vec<(u64, u64)>, WorkerError> {
    if logical_bytes == 0 {
        return Ok(Vec::new());
    }
    #[cfg(target_os = "linux")]
    if is_regular {
        use std::os::unix::io::AsRawFd as _;
        let mut ranges = Vec::new();
        let mut offset = 0u64;
        while offset < logical_bytes {
            let off = libc::off_t::try_from(offset)
                .map_err(|_| WorkerError::Migration("SEEK_DATA offset overflow".into()))?;
            // SAFETY: `file` is a live open file descriptor; `lseek` does not
            // dereference any pointers.
            let data_rc = unsafe { libc::lseek(file.as_raw_fd(), off, libc::SEEK_DATA) };
            if data_rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENXIO) {
                    break;
                }
                return Ok(vec![(0, logical_bytes)]);
            }
            let start = u64::try_from(data_rc).unwrap_or(logical_bytes);
            if start >= logical_bytes {
                break;
            }
            // SAFETY: `file` is a live open file descriptor; `lseek` does not
            // dereference any pointers.
            let hole_rc = unsafe { libc::lseek(file.as_raw_fd(), data_rc, libc::SEEK_HOLE) };
            let end = if hole_rc < 0 {
                logical_bytes
            } else {
                u64::try_from(hole_rc)
                    .unwrap_or(logical_bytes)
                    .min(logical_bytes)
            };
            if end > start {
                ranges.push((start, end));
            }
            offset = end;
        }
        return Ok(ranges);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, is_regular);
    Ok(vec![(0, logical_bytes)])
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    chunks.iter().all(|c| *c == [0u8; 8]) && rem.iter().all(|&b| b == 0)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn test_ctx() -> MigrationStreamContext {
        MigrationStreamContext {
            migration_id: "mig-disk-1".into(),
            vm_id: "sandbox-disk-1".into(),
            target_epoch: 2,
        }
    }

    #[tokio::test]
    async fn two_pass_sparse_disk_sync_transfers_only_allocated_and_dirty_blocks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("src-state.raw");
        let dst_path = dir.path().join("dst-state.raw");

        // Create a 4 MiB sparse disk with only 2 allocated 64 KiB blocks (128 KiB total).
        let logical_size: u64 = 4 * 1024 * 1024;
        {
            let f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&src_path)
                .expect("create src");
            f.set_len(logical_size).expect("set_len");
            f.write_all_at(&[0xAA; DISK_SYNC_BLOCK_BYTES], 0)
                .expect("write block 0");
            f.write_all_at(&[0xBB; DISK_SYNC_BLOCK_BYTES], 2 * 1024 * 1024)
                .expect("write block 32");
        }

        let key = MigrationStreamKey::generate();
        let ctx = test_ctx();
        let meta = fs::metadata(dir.path()).expect("stat dir");
        use std::os::unix::fs::MetadataExt as _;

        let (url, rx_task) = start_target_disk_receive(
            dst_path.clone(),
            meta.uid(),
            meta.gid(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            (0, 0),
            None,
            &key.to_hex(),
            ctx.clone(),
        )
        .await
        .expect("start target disk receive");

        let MigrationTransportUrl::EncryptedTunnel(addr) = url else {
            panic!("expected cwmig:// URL");
        };

        // Pass 1: live pre-copy while VM is running.
        let session = SourceDiskPass1Session::run_pass1(addr, &src_path, None, key, ctx)
            .await
            .expect("pass 1");

        // Simulate guest writes between Pass 1 and pause:
        // - dirty block 0 (modify first 4 KiB)
        // - allocate brand-new block at 3 MiB
        // - zero out block at 2 MiB
        {
            let f = OpenOptions::new()
                .write(true)
                .open(&src_path)
                .expect("open src");
            f.write_all_at(&[0xCC; 4096], 0).expect("dirty block 0");
            f.write_all_at(&[0xDD; DISK_SYNC_BLOCK_BYTES], 3 * 1024 * 1024)
                .expect("new block 48");
            f.write_all_at(&[0x00; DISK_SYNC_BLOCK_BYTES], 2 * 1024 * 1024)
                .expect("zero block 32");
        }

        // Pass 2: pause-time dirty flush.
        let tx_stats = session.finish_pass2(&src_path).await.expect("pass 2");
        let rx_stats = rx_task
            .wait_ready(Duration::from_secs(10))
            .await
            .expect("rx ready");

        assert_eq!(tx_stats.logical_bytes, logical_size);
        assert_eq!(tx_stats.pass1_blocks_sent, 2);
        assert_eq!(tx_stats.pass1_bytes_sent, 2 * DISK_SYNC_BLOCK_BYTES as u64);
        assert_eq!(tx_stats.pass2_dirty_blocks_sent, 2);
        assert_eq!(
            tx_stats.pass2_dirty_bytes_sent,
            2 * DISK_SYNC_BLOCK_BYTES as u64
        );
        assert_eq!(tx_stats.pass2_zeroed_blocks, 1);
        assert_eq!(rx_stats.pass1_blocks_sent, tx_stats.pass1_blocks_sent);
        assert_eq!(
            rx_stats.pass2_dirty_blocks_sent,
            tx_stats.pass2_dirty_blocks_sent
        );
        assert_eq!(rx_stats.pass2_zeroed_blocks, 1);

        // Verify bit-for-bit equality of the entire 4 MiB image.
        let src_bytes = fs::read(&src_path).expect("read src");
        let dst_bytes = fs::read(&dst_path).expect("read dst");
        assert_eq!(src_bytes, dst_bytes);
    }

    #[tokio::test]
    async fn disk_sync_rejects_wrong_key_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("src.raw");
        let dst_path = dir.path().join("dst.raw");
        fs::write(&src_path, vec![0x42; DISK_SYNC_BLOCK_BYTES]).expect("write src");

        let server_key = MigrationStreamKey::generate();
        let wrong_key = MigrationStreamKey::generate();
        let ctx = test_ctx();
        let meta = fs::metadata(dir.path()).expect("stat dir");
        use std::os::unix::fs::MetadataExt as _;

        let (url, rx_task) = start_target_disk_receive(
            dst_path,
            meta.uid(),
            meta.gid(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            (0, 0),
            None,
            &server_key.to_hex(),
            ctx.clone(),
        )
        .await
        .expect("start receive");
        let MigrationTransportUrl::EncryptedTunnel(addr) = url else {
            panic!("expected cwmig://");
        };

        let err = SourceDiskPass1Session::run_pass1(addr, &src_path, None, wrong_key, ctx)
            .await
            .err()
            .expect("wrong key must fail");
        assert!(matches!(
            err,
            WorkerError::EpochFencingViolation(_) | WorkerError::Migration(_)
        ));
        let rx_err = rx_task
            .wait_ready(Duration::from_secs(5))
            .await
            .expect_err("server must reject wrong key");
        assert!(matches!(rx_err, WorkerError::EpochFencingViolation(_)));
    }

    #[tokio::test]
    async fn disk_sync_rejects_mid_stream_truncation_without_eof() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dst_path = dir.path().join("dst-trunc.raw");
        let key = MigrationStreamKey::generate();
        let ctx = test_ctx();
        let meta = fs::metadata(dir.path()).expect("stat dir");
        use std::os::unix::fs::MetadataExt as _;

        let (url, rx_task) = start_target_disk_receive(
            dst_path,
            meta.uid(),
            meta.gid(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            (0, 0),
            None,
            &key.to_hex(),
            ctx.clone(),
        )
        .await
        .expect("start receive");
        let MigrationTransportUrl::EncryptedTunnel(addr) = url else {
            panic!("expected cwmig://");
        };

        let mut tcp = TcpStream::connect(addr).await.expect("connect");
        let ciphers = client_handshake(&mut tcp, &key, &ctx)
            .await
            .expect("handshake");
        let mut tx_seq = 1u64;
        send_pass_start(
            &mut tcp,
            &ciphers.s2t,
            &mut tx_seq,
            &ctx,
            1,
            DISK_SYNC_BLOCK_BYTES as u64,
            DISK_SYNC_BLOCK_BYTES,
        )
        .await
        .expect("send pass 1 start");
        // Drop TCP connection mid-stream without PASS_END or EOF.
        drop(tcp);

        let rx_err = rx_task
            .wait_ready(Duration::from_secs(5))
            .await
            .expect_err("truncated disk stream must fail closed");
        assert!(matches!(rx_err, WorkerError::Migration(_)));
    }

    #[tokio::test]
    async fn pass2_diff_actions_scan_only_dirty_blocks_and_zero_holes_without_reading() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("src-diff.raw");
        let dst_path = dir.path().join("dst-diff.raw");

        // 2 MiB disk with 8 allocated 64 KiB blocks (blocks 0..8).
        let logical_size: u64 = 2 * 1024 * 1024;
        {
            let f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&src_path)
                .expect("create src");
            f.set_len(logical_size).expect("set_len");
            for blk in 0..8u64 {
                let byte = u8::try_from(blk + 1).unwrap();
                f.write_all_at(
                    &vec![byte; DISK_SYNC_BLOCK_BYTES],
                    blk * DISK_SYNC_BLOCK_BYTES as u64,
                )
                .expect("write initial block");
            }
        }

        let key = MigrationStreamKey::generate();
        let ctx = test_ctx();
        let meta = fs::metadata(dir.path()).expect("stat dir");
        use std::os::unix::fs::MetadataExt as _;

        let (url, rx_task) = start_target_disk_receive(
            dst_path.clone(),
            meta.uid(),
            meta.gid(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            (0, 0),
            None,
            &key.to_hex(),
            ctx.clone(),
        )
        .await
        .expect("start receive");
        let MigrationTransportUrl::EncryptedTunnel(addr) = url else {
            panic!("expected cwmig://");
        };

        let mut session = SourceDiskPass1Session::run_pass1(addr, &src_path, None, key, ctx)
            .await
            .expect("pass 1");

        // Mutate only block 2 (dirty) and block 5 (zeroed), leaving 6 other allocated blocks untouched.
        {
            let f = OpenOptions::new()
                .write(true)
                .open(&src_path)
                .expect("open src");
            f.write_all_at(&[0xEE; 4096], 2 * DISK_SYNC_BLOCK_BYTES as u64)
                .expect("dirty block 2");
            f.write_all_at(
                &[0x00; DISK_SYNC_BLOCK_BYTES],
                5 * DISK_SYNC_BLOCK_BYTES as u64,
            )
            .expect("zero block 5");
        }

        // Exercise send_pass2_from_block_actions directly so the test proves
        // O(dirty) scanning regardless of whether /tmp supports FICLONE.
        let live_file = Arc::new(open_readonly_disk(&src_path).expect("open live"));
        send_pass_start(
            &mut session.stream,
            &session.ciphers.s2t,
            &mut session.tx_seq,
            &session.ctx,
            2,
            logical_size,
            DISK_SYNC_BLOCK_BYTES,
        )
        .await
        .expect("pass 2 start");
        let block_count = session.manifest.block_count();
        let mut manifest_reader = session.manifest.into_reader().expect("manifest reader");
        SourceDiskPass1Session::send_pass2_from_block_actions(
            &mut session.stream,
            &session.ciphers.s2t,
            &mut session.tx_seq,
            &session.ctx,
            &mut manifest_reader,
            block_count,
            &mut session.stats,
            &live_file,
            logical_size,
            &[(2, DiskDiffKind::Dirty), (5, DiskDiffKind::Zeroed)],
        )
        .await
        .expect("send actions");
        send_pass_end(
            &mut session.stream,
            &session.ciphers.s2t,
            &mut session.tx_seq,
            &session.ctx,
            2,
            session.stats.pass2_dirty_blocks_sent,
            session.stats.pass2_dirty_bytes_sent,
        )
        .await
        .expect("pass 2 end");
        session.stream.flush().await.expect("flush");
        expect_pass_ack(
            &mut session.stream,
            &session.ciphers.t2s,
            &mut session.rx_seq,
            &session.ctx,
            2,
        )
        .await
        .expect("pass 2 ack");
        write_frame(
            &mut session.stream,
            &session.ciphers.s2t,
            DIR_SOURCE_TO_TARGET,
            FRAME_EOF,
            &mut session.tx_seq,
            &session.ctx,
            &[],
        )
        .await
        .expect("eof");
        session.stream.flush().await.expect("flush eof");

        let rx_stats = rx_task
            .wait_ready(Duration::from_secs(10))
            .await
            .expect("rx ready");

        // Only 1 block was read/hashed in Pass 2 (block 2); block 5 was zeroed
        // without reading, and the 6 unchanged blocks were never touched.
        assert_eq!(session.stats.pass2_blocks_scanned, 1);
        assert_eq!(session.stats.pass2_dirty_blocks_sent, 1);
        assert_eq!(session.stats.pass2_zeroed_blocks, 1);
        assert_eq!(rx_stats.pass2_dirty_blocks_sent, 1);
        assert_eq!(rx_stats.pass2_zeroed_blocks, 1);

        let src_bytes = fs::read(&src_path).expect("read src");
        let dst_bytes = fs::read(&dst_path).expect("read dst");
        assert_eq!(src_bytes, dst_bytes);
    }
}
