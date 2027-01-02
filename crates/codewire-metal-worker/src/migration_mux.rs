//! Multiplexed mTLS HTTP/2 cross-node migration transport (`cwmig-h2://`).
//!
//! Replaces one-shot per-VM TCP listeners (`9444..=9460`, capped at 8 concurrent
//! RAM+disk migrations) with a single persistent mTLS HTTP/2 listener on `:9444`
//! (`POST /v1/migration-mux/ram/{migration_id}` and `/disk/{migration_id}`) and a
//! configurable per-peer pool of persistent H2 connections (default 4, allowing
//! Linux WireGuard TX/RX to scale across CPU cores).
//!
//! Defense in depth:
//! - Transport layer: mandatory mTLS (`ALPN: h2` only) verified against the
//!   worker CA and authorized strictly as `MtlsCallerRole::PeerWorker`.
//! - Stream layer: each HTTP/2 stream carries a full-duplex [`H2DuplexStream`]
//!   over which the existing per-migration `CWMIG01` (RAM) or `CWDSK01` (disk)
//!   AES-256-GCM handshake and `(migration_id, vm_id, target_epoch)` AAD
//!   authentication run unchanged. A peer certificate alone can never inject or
//!   cross-wire streams across VMs or epochs.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use codewire_tls::{PeerTlsListener, ServerTlsFiles, connect_peer_mtls_h2};
use futures::channel::mpsc;
use futures::{Sink as _, Stream as _};
use http::{Method, Request, Response, StatusCode};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::ch_api::{MigrationMuxKind, MigrationTransportUrl};
use crate::error::WorkerError;
use crate::mtls::{MtlsAuthorizer, MtlsCallerRole};
use crate::uffd_peer::PeerTlsConfig;

/// Default TCP port for the multiplexed mTLS HTTP/2 migration listener.
pub const DEFAULT_MIGRATION_MUX_PORT: u16 = 9_444;

/// `SETTINGS_MAX_CONCURRENT_STREAMS` advertised on each migration mux H2 connection.
pub const MIGRATION_MUX_MAX_CONCURRENT_STREAMS: u32 = 512;

/// Initial per-stream HTTP/2 flow-control window (4 MiB).
pub const MIGRATION_MUX_INITIAL_STREAM_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

/// Initial connection-level HTTP/2 flow-control window (64 MiB).
pub const MIGRATION_MUX_INITIAL_CONN_WINDOW_BYTES: u32 = 64 * 1024 * 1024;

/// Default number of persistent H2 connections maintained per target peer so
/// Linux WireGuard and NIC RSS scale across CPU cores.
pub const DEFAULT_MIGRATION_MUX_POOL_SIZE: usize = 4;

/// Maximum configurable per-peer H2 connection pool size.
pub const MAX_MIGRATION_MUX_POOL_SIZE: usize = 16;

/// Environment variable enabling `cwmig-h2://` mux mode (keeping `cwmig://`
/// dual-accept for rolling upgrades).
pub const CW_METAL_MIGRATION_MUX_ENV: &str = "CW_METAL_MIGRATION_MUX";

/// Environment variable configuring the per-peer H2 connection pool size.
pub const CW_METAL_MIGRATION_MUX_POOL_SIZE_ENV: &str = "CW_METAL_MIGRATION_MUX_POOL_SIZE";

/// Environment variable overriding the migration mux TCP listen port (default 9444).
pub const CW_METAL_MIGRATION_MUX_PORT_ENV: &str = "CW_METAL_MIGRATION_MUX_PORT";

/// Bounded channel depth (64 × 64 KiB = 4 MiB) matching the per-stream H2 window.
const STREAM_CHANNEL_CAPACITY: usize = 64;

/// Maximum bytes emitted per HTTP/2 DATA frame from [`H2DuplexStream`].
const MAX_H2_WRITE_CHUNK_BYTES: usize = 64 * 1024;

/// Timeout for opening an HTTP/2 migration stream and receiving response headers.
const MUX_OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP/2 PING keepalive interval and timeout on persistent peer mux connections.
const H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of target peer pools cached in [`MigrationMuxClientPool`].
const MAX_CACHED_PEERS: usize = 64;

/// Idle duration after which an unused peer entry is eligible for eviction.
const PEER_IDLE_EVICT_TTL: Duration = Duration::from_secs(300);

/// Streaming HTTP/2 body backed by a bounded `futures::channel::mpsc::Receiver`.
pub(crate) enum MuxBody {
    Empty,
    Stream(mpsc::Receiver<Result<Frame<Bytes>, io::Error>>),
}

impl Body for MuxBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Stream(rx) => Pin::new(rx).poll_next(cx),
        }
    }
}

/// Full-duplex `AsyncRead + AsyncWrite` byte stream over a single HTTP/2 stream.
pub struct H2DuplexStream {
    read_body: Incoming,
    read_buf: Bytes,
    write_tx: mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
}

impl H2DuplexStream {
    fn new(read_body: Incoming, write_tx: mpsc::Sender<Result<Frame<Bytes>, io::Error>>) -> Self {
        Self {
            read_body,
            read_buf: Bytes::new(),
            write_tx,
        }
    }
}

impl AsyncRead for H2DuplexStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        while this.read_buf.is_empty() {
            match Pin::new(&mut this.read_body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "migration h2 stream read: {err}"
                    ))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        this.read_buf = data;
                        break;
                    }
                }
            }
        }

        let to_copy = buf.remaining().min(this.read_buf.len());
        let chunk = this.read_buf.split_to(to_copy);
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2DuplexStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        match Pin::new(&mut this.write_tx).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "migration h2 write channel closed",
            ))),
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(MAX_H2_WRITE_CHUNK_BYTES);
                let chunk = Bytes::copy_from_slice(&buf[..n]);
                if Pin::new(&mut this.write_tx)
                    .start_send(Ok(Frame::data(chunk)))
                    .is_err()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "migration h2 write channel closed",
                    )));
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write_tx)
            .poll_flush(cx)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "migration h2 write channel closed",
                )
            })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write_tx)
            .poll_close(cx)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "migration h2 write channel closed",
                )
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MuxRouteKey {
    kind: MigrationMuxKind,
    migration_id: String,
}

struct MigrationMuxRegistry {
    pending: Mutex<HashMap<MuxRouteKey, oneshot::Sender<H2DuplexStream>>>,
}

impl MigrationMuxRegistry {
    fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn register(
        self: &Arc<Self>,
        kind: MigrationMuxKind,
        migration_id: String,
    ) -> Result<(MigrationMuxRegistration, oneshot::Receiver<H2DuplexStream>), WorkerError> {
        let key = MuxRouteKey { kind, migration_id };
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(&key) {
                return Err(WorkerError::Migration(format!(
                    "duplicate migration mux registration for {}/{}",
                    key.kind.as_path_segment(),
                    key.migration_id
                )));
            }
            guard.insert(key.clone(), tx);
        }
        Ok((
            MigrationMuxRegistration {
                registry: Arc::clone(self),
                key: Some(key),
            },
            rx,
        ))
    }

    fn take(
        &self,
        kind: MigrationMuxKind,
        migration_id: &str,
    ) -> Option<oneshot::Sender<H2DuplexStream>> {
        let key = MuxRouteKey {
            kind,
            migration_id: migration_id.to_owned(),
        };
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)
    }

    fn unregister(&self, key: &MuxRouteKey) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }
}

/// RAII guard removing an unclaimed migration stream slot if the target task is
/// aborted or times out before a source peer connects.
pub struct MigrationMuxRegistration {
    registry: Arc<MigrationMuxRegistry>,
    key: Option<MuxRouteKey>,
}

impl Drop for MigrationMuxRegistration {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.registry.unregister(&key);
        }
    }
}

/// Target-side persistent mTLS HTTP/2 migration mux listener (default `:9444`).
pub struct MigrationMuxServer {
    advertise_addr: SocketAddr,
    local_addr: SocketAddr,
    registry: Arc<MigrationMuxRegistry>,
    accepted_connections: Arc<AtomicU64>,
    rejected_connections: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl Drop for MigrationMuxServer {
    fn drop(&mut self) {
        // Best-effort shutdown signal when the server owner drops.
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
    }
}

impl MigrationMuxServer {
    /// Bind a persistent mTLS HTTP/2 listener on `(bind_ip, port)` and accept
    /// multiplexed `/v1/migration-mux/{ram|disk}/{migration_id}` streams from
    /// authorized `MtlsCallerRole::PeerWorker` peers.
    pub async fn bind(
        bind_ip: IpAddr,
        advertise_ip: IpAddr,
        port: u16,
        tls_files: ServerTlsFiles,
        authorizer: MtlsAuthorizer,
    ) -> Result<Self, WorkerError> {
        let tcp_listener = TcpListener::bind(SocketAddr::new(bind_ip, port))
            .await
            .map_err(|err| {
                WorkerError::Migration(format!(
                    "bind migration H2 mux listener on {bind_ip}:{port}: {err}"
                ))
            })?;
        let local_addr = tcp_listener.local_addr().map_err(|err| {
            WorkerError::Migration(format!("read migration H2 mux local_addr: {err}"))
        })?;
        let advertise_addr = SocketAddr::new(advertise_ip, local_addr.port());
        let mut tls_listener =
            PeerTlsListener::new_h2_only(tcp_listener, tls_files).map_err(|err| {
                WorkerError::Migration(format!("initialize mTLS H2 migration mux listener: {err}"))
            })?;

        let registry = Arc::new(MigrationMuxRegistry::new());
        let accepted_connections = Arc::new(AtomicU64::new(0));
        let rejected_connections = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let loop_registry = Arc::clone(&registry);
        let loop_accepted = Arc::clone(&accepted_connections);
        let loop_rejected = Arc::clone(&rejected_connections);
        let loop_authorizer = Arc::new(authorizer);

        let accept_task = tokio::spawn(async move {
            loop {
                let (tls_stream, peer) = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = tls_listener.accept_peer() => accepted,
                };

                // Best-effort latency optimization on the accepted peer socket.
                let _ = tls_stream.get_ref().0.set_nodelay(true);

                match loop_authorizer.authorize_peer(&peer) {
                    Ok(MtlsCallerRole::PeerWorker) => {
                        loop_accepted.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(MtlsCallerRole::ControlPlane | MtlsCallerRole::EdgeGateway) => {
                        loop_rejected.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            peer_addr = %peer.address,
                            "rejected non-peer mTLS cert on peer-only migration H2 mux listener"
                        );
                        continue;
                    }
                    Err(err) => {
                        loop_rejected.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            peer_addr = %peer.address,
                            error = %err,
                            "rejected unauthorized mTLS peer on migration H2 mux listener"
                        );
                        continue;
                    }
                }

                let conn_registry = Arc::clone(&loop_registry);
                tokio::spawn(async move {
                    let mut builder =
                        hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    builder
                        .timer(TokioTimer::new())
                        .max_concurrent_streams(MIGRATION_MUX_MAX_CONCURRENT_STREAMS)
                        .initial_stream_window_size(MIGRATION_MUX_INITIAL_STREAM_WINDOW_BYTES)
                        .initial_connection_window_size(MIGRATION_MUX_INITIAL_CONN_WINDOW_BYTES)
                        .keep_alive_interval(H2_KEEP_ALIVE_INTERVAL)
                        .keep_alive_timeout(H2_KEEP_ALIVE_TIMEOUT)
                        .adaptive_window(false);

                    let service = service_fn(move |req: Request<Incoming>| {
                        let registry = Arc::clone(&conn_registry);
                        async move { Ok::<_, io::Error>(handle_mux_request(req, &registry)) }
                    });

                    if let Err(err) = builder
                        .serve_connection(TokioIo::new(tls_stream), service)
                        .await
                    {
                        tracing::debug!(
                            peer_addr = %peer.address,
                            error = %err,
                            "migration H2 mux peer connection ended"
                        );
                    }
                });
            }
        });

        Ok(Self {
            advertise_addr,
            local_addr,
            registry,
            accepted_connections,
            rejected_connections,
            shutdown_tx,
            accept_task,
        })
    }

    pub fn advertise_addr(&self) -> SocketAddr {
        self.advertise_addr
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn accepted_connections(&self) -> u64 {
        self.accepted_connections.load(Ordering::Relaxed)
    }

    pub fn rejected_connections(&self) -> u64 {
        self.rejected_connections.load(Ordering::Relaxed)
    }

    /// Build the advertised `cwmig-h2://` transport URL for a staged stream.
    pub fn advertise_url(
        &self,
        kind: MigrationMuxKind,
        migration_id: &str,
    ) -> MigrationTransportUrl {
        MigrationTransportUrl::MuxedH2 {
            addr: self.advertise_addr,
            kind,
            migration_id: migration_id.to_owned(),
        }
    }

    /// Register a one-shot target slot for `(kind, migration_id)` and return the
    /// advertised `cwmig-h2://` URL, RAII registration guard, and stream receiver.
    pub fn register_stream(
        &self,
        kind: MigrationMuxKind,
        migration_id: &str,
    ) -> Result<
        (
            MigrationTransportUrl,
            MigrationMuxRegistration,
            oneshot::Receiver<H2DuplexStream>,
        ),
        WorkerError,
    > {
        let (reg, rx) = self.registry.register(kind, migration_id.to_owned())?;
        let url = self.advertise_url(kind, migration_id);
        Ok((url, reg, rx))
    }

    /// Signal graceful shutdown of the accept loop.
    pub fn shutdown(&self) {
        // Best-effort notification; receiver may already be dropped.
        let _ = self.shutdown_tx.send(true);
    }
}

fn parse_mux_request_path(path: &str) -> Option<(MigrationMuxKind, &str)> {
    let rest = path.strip_prefix("/v1/migration-mux/")?;
    let (kind_str, mig_id) = rest.split_once('/')?;
    if mig_id.is_empty() || mig_id.contains('/') {
        return None;
    }
    let kind = MigrationMuxKind::parse_segment(kind_str)?;
    Some((kind, mig_id))
}

fn empty_response(status: StatusCode) -> Response<MuxBody> {
    let mut resp = Response::new(MuxBody::Empty);
    *resp.status_mut() = status;
    resp
}

fn handle_mux_request(
    req: Request<Incoming>,
    registry: &MigrationMuxRegistry,
) -> Response<MuxBody> {
    if req.method() != Method::POST {
        return empty_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some((kind, migration_id)) = parse_mux_request_path(req.uri().path()) else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    let Some(tx) = registry.take(kind, migration_id) else {
        return empty_response(StatusCode::NOT_FOUND);
    };

    let (resp_tx, resp_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let stream = H2DuplexStream::new(req.into_body(), resp_tx);
    if tx.send(stream).is_err() {
        return empty_response(StatusCode::GONE);
    }
    let mut resp = Response::new(MuxBody::Stream(resp_rx));
    *resp.status_mut() = StatusCode::OK;
    resp
}

struct PeerH2Pool {
    next_slot: AtomicUsize,
    last_used_ms: AtomicU64,
    slots: Vec<tokio::sync::Mutex<Option<hyper::client::conn::http2::SendRequest<MuxBody>>>>,
}

impl PeerH2Pool {
    fn new(pool_size: usize, now_ms: u64) -> Self {
        let mut slots = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            slots.push(tokio::sync::Mutex::new(None));
        }
        Self {
            next_slot: AtomicUsize::new(0),
            last_used_ms: AtomicU64::new(now_ms),
            slots,
        }
    }

    fn touch(&self, now_ms: u64) {
        self.last_used_ms.store(now_ms, Ordering::Relaxed);
    }
}

/// Source-side per-peer persistent mTLS HTTP/2 connection pool for `cwmig-h2://`.
///
/// Maintains up to `pool_size` (default 4) persistent H2 connections per target
/// peer address and spreads streams round-robin across them so Linux WireGuard
/// and NIC RSS scale across CPU cores.
pub struct MigrationMuxClientPool {
    tls: PeerTlsConfig,
    server_name: Option<String>,
    pool_size: usize,
    created_at: Instant,
    peers: Mutex<HashMap<SocketAddr, Arc<PeerH2Pool>>>,
    connections_opened: Arc<AtomicU64>,
}

impl MigrationMuxClientPool {
    pub fn new(tls: PeerTlsConfig, pool_size: usize) -> Self {
        let clamped = pool_size.clamp(1, MAX_MIGRATION_MUX_POOL_SIZE);
        let server_name = tls.server_dns_name.clone().filter(|s| !s.trim().is_empty());
        Self {
            tls,
            server_name,
            pool_size: clamped,
            created_at: Instant::now(),
            peers: Mutex::new(HashMap::new()),
            connections_opened: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Override the TLS `ServerName` verified against the target peer's
    /// certificate (e.g. a DNS SAN when connecting to an IP address).
    /// Passing `None` or a blank string preserves any `server_dns_name`
    /// already configured on [`PeerTlsConfig`].
    pub fn with_server_name(mut self, server_name: Option<String>) -> Self {
        if let Some(override_name) = server_name.filter(|s| !s.trim().is_empty()) {
            self.server_name = Some(override_name);
        }
        self
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn pool_size(&self) -> usize {
        self.pool_size
    }

    pub fn connections_opened(&self) -> u64 {
        self.connections_opened.load(Ordering::Relaxed)
    }

    pub fn cached_peer_count(&self) -> usize {
        self.peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Evict all cached H2 connections for `addr` (e.g. after peer restart or
    /// repeated transport failures).
    pub fn evict_peer(&self, addr: SocketAddr) {
        self.peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&addr);
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn peer_pool(&self, addr: SocketAddr) -> Arc<PeerH2Pool> {
        let now_ms = self.elapsed_ms();
        let mut guard = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.get(&addr) {
            existing.touch(now_ms);
            return Arc::clone(existing);
        }

        // Bound the cached peer map so pod IP churn never leaks memory.
        if guard.len() >= MAX_CACHED_PEERS {
            let ttl_ms = u64::try_from(PEER_IDLE_EVICT_TTL.as_millis()).unwrap_or(u64::MAX);
            guard.retain(|_, pool| {
                now_ms.saturating_sub(pool.last_used_ms.load(Ordering::Relaxed)) < ttl_ms
            });
            if guard.len() >= MAX_CACHED_PEERS
                && let Some(lru_addr) = guard
                    .iter()
                    .min_by_key(|(_, pool)| pool.last_used_ms.load(Ordering::Relaxed))
                    .map(|(k, _)| *k)
            {
                guard.remove(&lru_addr);
            }
        }

        let pool = Arc::new(PeerH2Pool::new(self.pool_size, now_ms));
        guard.insert(addr, Arc::clone(&pool));
        pool
    }

    async fn connect_h2(
        &self,
        addr: SocketAddr,
    ) -> Result<hyper::client::conn::http2::SendRequest<MuxBody>, WorkerError> {
        let tls_stream = connect_peer_mtls_h2(
            addr,
            self.server_name.as_deref(),
            &self.tls.ca_cert_path,
            &self.tls.client_cert_path,
            &self.tls.client_key_path,
        )
        .await
        .map_err(|err| {
            WorkerError::Migration(format!("connect mTLS H2 migration mux peer {addr}: {err}"))
        })?;

        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .initial_stream_window_size(MIGRATION_MUX_INITIAL_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(MIGRATION_MUX_INITIAL_CONN_WINDOW_BYTES)
            .keep_alive_interval(H2_KEEP_ALIVE_INTERVAL)
            .keep_alive_timeout(H2_KEEP_ALIVE_TIMEOUT)
            .keep_alive_while_idle(true)
            .adaptive_window(false);

        let (sender, conn) = builder
            .handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|err| {
                WorkerError::Migration(format!(
                    "HTTP/2 handshake with migration mux peer {addr}: {err}"
                ))
            })?;

        self.connections_opened.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(peer_addr = %addr, error = %err, "migration H2 mux client connection closed");
            }
        });
        Ok(sender)
    }

    async fn acquire_sender(
        &self,
        addr: SocketAddr,
    ) -> Result<
        (
            Arc<PeerH2Pool>,
            usize,
            hyper::client::conn::http2::SendRequest<MuxBody>,
        ),
        WorkerError,
    > {
        let pool = self.peer_pool(addr);
        let slot_idx = pool.next_slot.fetch_add(1, Ordering::Relaxed) % pool.slots.len();
        let mut slot = pool.slots[slot_idx].lock().await;
        if let Some(existing) = slot.as_ref()
            && !existing.is_closed()
        {
            return Ok((Arc::clone(&pool), slot_idx, existing.clone()));
        }
        let fresh = self.connect_h2(addr).await?;
        *slot = Some(fresh.clone());
        drop(slot);
        Ok((pool, slot_idx, fresh))
    }

    async fn reconnect_slot(
        &self,
        pool: &PeerH2Pool,
        slot_idx: usize,
        addr: SocketAddr,
    ) -> Result<hyper::client::conn::http2::SendRequest<MuxBody>, WorkerError> {
        let mut slot = pool.slots[slot_idx].lock().await;
        let fresh = self.connect_h2(addr).await?;
        *slot = Some(fresh.clone());
        Ok(fresh)
    }

    /// Open a full-duplex HTTP/2 stream for `(kind, migration_id)` to `addr`
    /// over a pooled mTLS H2 connection.
    pub async fn open_stream(
        &self,
        addr: SocketAddr,
        kind: MigrationMuxKind,
        migration_id: &str,
    ) -> Result<H2DuplexStream, WorkerError> {
        let path = format!(
            "/v1/migration-mux/{}/{migration_id}",
            kind.as_path_segment()
        );
        let (pool, slot_idx, mut sender) = self.acquire_sender(addr).await?;
        if sender.ready().await.is_err() {
            // Connection closed between check and ready; dial a fresh one and
            // store it back in the pool slot so subsequent streams reuse it.
            sender = self.reconnect_slot(&pool, slot_idx, addr).await?;
            sender.ready().await.map_err(|err| {
                WorkerError::Migration(format!(
                    "migration H2 mux sender not ready for {addr}: {err}"
                ))
            })?;
        }

        let (req_tx, req_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{addr}{path}"))
            .body(MuxBody::Stream(req_rx))
            .map_err(|err| {
                WorkerError::Migration(format!("build migration H2 mux request {path}: {err}"))
            })?;

        let resp = tokio::time::timeout(MUX_OPEN_STREAM_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| {
                WorkerError::Migration(format!(
                    "timed out opening migration H2 mux stream {path} on {addr}"
                ))
            })?
            .map_err(|err| {
                WorkerError::Migration(format!(
                    "send migration H2 mux request {path} to {addr}: {err}"
                ))
            })?;

        match resp.status() {
            StatusCode::OK => Ok(H2DuplexStream::new(resp.into_body(), req_tx)),
            StatusCode::NOT_FOUND => Err(WorkerError::NotFound(format!(
                "migration mux target slot {path} not found on {addr}"
            ))),
            StatusCode::FORBIDDEN => Err(WorkerError::Forbidden(format!(
                "migration mux peer {addr} rejected mTLS identity"
            ))),
            other => Err(WorkerError::Migration(format!(
                "migration mux peer {addr} returned HTTP {other} for {path}"
            ))),
        }
    }
}
