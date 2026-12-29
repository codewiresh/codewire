//! O(1) fleet overlay route distribution over Valkey RESP2 pub/sub (#9048).
//!
//! Control-plane replicas publish Ed25519-signed [`OverlayRouteBroadcast`]
//! messages (`PUBLISH cw:metal:overlay:routes:v1 <json>`) instead of fanning
//! out `O(N)` HTTP `POST /v1/overlay/routes` requests to every worker on VM
//! create, destroy, and non-endpoint live-migration peers. Each worker runs a
//! background subscriber that verifies the signed [`EpochCertificate`] through
//! [`MetalVmManager::sync_overlay_route`] / [`MetalVmManager::remove_overlay_route`]
//! before touching its local overlay dataplane, so Valkey is an untrusted
//! transport and monotonic epoch fencing remains cryptographically enforced.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::manager::MetalVmManager;
use crate::migration::{RemoveOverlayRouteRequest, SyncOverlayRouteRequest};

/// Valkey pub/sub channel carrying signed metal-v2 overlay route updates.
pub const OVERLAY_PUBSUB_CHANNEL: &str = "cw:metal:overlay:routes:v1";

/// Optional dedicated Valkey URL override for metal-v2 overlay pub/sub.
/// When unset, reuses `CODEWIRE_RATE_LIMIT_VALKEY_URL` / `VALKEY_RATE_LIMIT_URL`.
pub const CW_METAL_OVERLAY_VALKEY_URL_ENV: &str = "CW_METAL_OVERLAY_VALKEY_URL";
/// Optional dedicated Valkey password override for metal-v2 overlay pub/sub.
pub const CW_METAL_OVERLAY_VALKEY_PASSWORD_ENV: &str = "CW_METAL_OVERLAY_VALKEY_PASSWORD";

const FALLBACK_VALKEY_URL_ENV: &str = "CODEWIRE_RATE_LIMIT_VALKEY_URL";
const FALLBACK_VALKEY_URL_ALIAS_ENV: &str = "VALKEY_RATE_LIMIT_URL";
const FALLBACK_VALKEY_PASSWORD_ENV: &str = "VALKEY_RATE_LIMIT_PASSWORD";

const DEFAULT_VALKEY_PORT: u16 = 6_379;
const PUBSUB_IO_TIMEOUT: Duration = Duration::from_millis(250);
const PUBSUB_POOL_SIZE: usize = 4;
const SUBSCRIBER_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const SUBSCRIBER_MAX_BACKOFF: Duration = Duration::from_secs(2);
/// Idle interval before sending a RESP2 `PING` probe on the `SUBSCRIBE` socket
/// so half-open / silent TCP drops are detected quickly instead of waiting for
/// the OS TCP keepalive timer.
const SUBSCRIBER_PING_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum wait for a `PONG` (or any valid RESP frame) after sending `PING`
/// before treating the `SUBSCRIBE` socket as dead and reconnecting.
const SUBSCRIBER_PONG_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESP_BULK_BYTES: usize = 256 * 1024;
const MAX_RESP_ARRAY_LEN: usize = 16;

/// Parsed Valkey TCP endpoint for overlay pub/sub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayPubSubEndpoint {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: Option<u32>,
}

impl OverlayPubSubEndpoint {
    /// Parse a `valkey://` or `redis://` URL with an optional password override.
    pub fn parse(raw_url: &str, password_override: Option<&str>) -> Result<Self, String> {
        let trimmed = raw_url.trim();
        let rest = trimmed
            .strip_prefix("valkey://")
            .or_else(|| trimmed.strip_prefix("redis://"))
            .ok_or_else(|| "overlay Valkey URL must use valkey:// or redis:// scheme".to_owned())?;
        let (authority, path) = match rest.split_once('/') {
            Some((auth, p)) => (auth, Some(p)),
            None => (rest, None),
        };
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };
        let (username, url_password) = match userinfo {
            Some(info) => match info.split_once(':') {
                Some((u, p)) => (
                    (!u.is_empty()).then(|| u.to_owned()),
                    (!p.is_empty()).then(|| p.to_owned()),
                ),
                None => (None, (!info.is_empty()).then(|| info.to_owned())),
            },
            None => (None, None),
        };
        let (host, port) = parse_host_port(hostport)?;
        let db = match path.map(str::trim).filter(|p| !p.is_empty()) {
            Some(raw_db) => Some(
                raw_db
                    .parse::<u32>()
                    .map_err(|_| format!("invalid Valkey db index {raw_db:?}"))?,
            ),
            None => None,
        };
        let password = password_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(url_password);
        Ok(Self {
            host,
            port,
            username,
            password,
            db,
        })
    }

    /// Resolve an overlay pub/sub Valkey endpoint from process environment variables.
    pub fn from_env() -> Option<Self> {
        Self::parse_from_env(|k| std::env::var(k).ok())
    }

    pub fn parse_from_env<F>(get: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_url = get(CW_METAL_OVERLAY_VALKEY_URL_ENV)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get(FALLBACK_VALKEY_URL_ENV).filter(|s| !s.trim().is_empty()))
            .or_else(|| get(FALLBACK_VALKEY_URL_ALIAS_ENV).filter(|s| !s.trim().is_empty()))?;
        let password = get(CW_METAL_OVERLAY_VALKEY_PASSWORD_ENV)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get(FALLBACK_VALKEY_PASSWORD_ENV).filter(|s| !s.trim().is_empty()));
        match Self::parse(&raw_url, password.as_deref()) {
            Ok(ep) => Some(ep),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "invalid Valkey URL for metal-v2 overlay pub/sub; falling back to HTTP sync"
                );
                None
            }
        }
    }
}

fn parse_host_port(hostport: &str) -> Result<(String, u16), String> {
    if hostport.is_empty() {
        return Err("missing Valkey host".to_owned());
    }
    if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (host, rest) = after_bracket
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 host in Valkey URL".to_owned())?;
        if host.is_empty() {
            return Err("empty IPv6 host in Valkey URL".to_owned());
        }
        let port = match rest.strip_prefix(':') {
            Some(raw_port) => raw_port
                .parse::<u16>()
                .map_err(|_| format!("invalid Valkey port {raw_port:?}"))?,
            None if rest.is_empty() => DEFAULT_VALKEY_PORT,
            None => return Err(format!("unexpected trailing characters {rest:?} in host")),
        };
        return Ok((format!("[{host}]"), port));
    }
    match hostport.rsplit_once(':') {
        Some((host, raw_port)) if !host.is_empty() => {
            let port = raw_port
                .parse::<u16>()
                .map_err(|_| format!("invalid Valkey port {raw_port:?}"))?;
            Ok((host.to_owned(), port))
        }
        _ => Ok((hostport.to_owned(), DEFAULT_VALKEY_PORT)),
    }
}

/// Signed overlay route broadcast envelope delivered over Valkey pub/sub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OverlayRouteBroadcast {
    Upsert(SyncOverlayRouteRequest),
    Remove(RemoveOverlayRouteRequest),
}

struct PooledConn {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

/// Pooled RESP2 publisher for `PUBLISH cw:metal:overlay:routes:v1 <json>`.
pub struct OverlayPubSubPublisher {
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    slots: Vec<tokio::sync::Mutex<Option<PooledConn>>>,
    next_slot: AtomicUsize,
}

impl OverlayPubSubPublisher {
    pub fn new(endpoint: OverlayPubSubEndpoint) -> Self {
        Self::with_channel(endpoint, OVERLAY_PUBSUB_CHANNEL.to_owned())
    }

    pub fn from_env() -> Option<Self> {
        OverlayPubSubEndpoint::from_env().map(Self::new)
    }

    pub fn with_channel(endpoint: OverlayPubSubEndpoint, channel: String) -> Self {
        let slots = (0..PUBSUB_POOL_SIZE)
            .map(|_| tokio::sync::Mutex::new(None))
            .collect();
        Self {
            endpoint,
            channel,
            slots,
            next_slot: AtomicUsize::new(0),
        }
    }

    pub async fn publish_upsert(&self, req: &SyncOverlayRouteRequest) -> Result<i64, String> {
        self.publish(&OverlayRouteBroadcast::Upsert(req.clone()))
            .await
    }

    pub async fn publish_remove(&self, req: &RemoveOverlayRouteRequest) -> Result<i64, String> {
        self.publish(&OverlayRouteBroadcast::Remove(req.clone()))
            .await
    }

    pub async fn publish(&self, msg: &OverlayRouteBroadcast) -> Result<i64, String> {
        let payload = serde_json::to_string(msg)
            .map_err(|err| format!("serialize overlay pub/sub message: {err}"))?;
        let cmd = encode_resp_array(&["PUBLISH", &self.channel, &payload]);
        match self.round_trip(&cmd).await? {
            RespValue::Integer(receivers) => Ok(receivers),
            RespValue::Simple => Ok(0),
            other => Err(format!("unexpected PUBLISH reply: {other:?}")),
        }
    }

    async fn round_trip(&self, cmd: &[u8]) -> Result<RespValue, String> {
        let slot_idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let mut guard = self.slots[slot_idx].lock().await;
        for attempt in 0..2 {
            let (mut conn, reused) = match guard.take() {
                Some(conn) => (conn, true),
                None => (connect_valkey(&self.endpoint).await?, false),
            };
            match tokio::time::timeout(PUBSUB_IO_TIMEOUT, send_and_read(&mut conn, cmd)).await {
                Ok(Ok(reply)) => {
                    *guard = Some(conn);
                    return Ok(reply);
                }
                Ok(Err(err)) => {
                    drop(conn);
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(err);
                }
                Err(_) => {
                    drop(conn);
                    return Err("valkey overlay publish timeout".to_owned());
                }
            }
        }
        Err("valkey overlay publish retry exhausted".to_owned())
    }
}

/// Spawn a background Valkey pub/sub subscriber that applies signed
/// [`OverlayRouteBroadcast`] messages to `manager`'s local overlay dataplane.
pub fn spawn_overlay_pubsub_subscriber(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_on_channel(
        endpoint,
        OVERLAY_PUBSUB_CHANNEL.to_owned(),
        manager,
        shutdown,
    )
}

pub fn spawn_overlay_pubsub_subscriber_on_channel(
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_keepalive(
        endpoint,
        channel,
        manager,
        shutdown,
        SUBSCRIBER_PING_INTERVAL,
        SUBSCRIBER_PONG_TIMEOUT,
    )
}

pub(crate) fn spawn_overlay_pubsub_subscriber_with_keepalive(
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    manager: Arc<MetalVmManager>,
    mut shutdown: watch::Receiver<bool>,
    ping_interval: Duration,
    pong_timeout: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = SUBSCRIBER_INITIAL_BACKOFF;
        while !*shutdown.borrow() {
            let mut subscribed = false;
            match run_subscriber_session(
                &endpoint,
                &channel,
                &manager,
                &mut shutdown,
                ping_interval,
                pong_timeout,
                &mut subscribed,
            )
            .await
            {
                Ok(()) => break,
                Err(err) => {
                    if *shutdown.borrow() {
                        break;
                    }
                    if subscribed {
                        backoff = SUBSCRIBER_INITIAL_BACKOFF;
                    }
                    tracing::debug!(
                        channel = %channel,
                        error = %err,
                        "metal worker overlay Valkey pub/sub disconnected; reconnecting"
                    );
                }
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(SUBSCRIBER_MAX_BACKOFF);
        }
    })
}

async fn run_subscriber_session(
    endpoint: &OverlayPubSubEndpoint,
    channel: &str,
    manager: &MetalVmManager,
    shutdown: &mut watch::Receiver<bool>,
    ping_interval: Duration,
    pong_timeout: Duration,
    subscribed: &mut bool,
) -> Result<(), String> {
    let mut conn = connect_valkey(endpoint).await?;
    let sub_cmd = encode_resp_array(&["SUBSCRIBE", channel]);
    tokio::time::timeout(PUBSUB_IO_TIMEOUT, conn.writer.write_all(&sub_cmd))
        .await
        .map_err(|_| "valkey SUBSCRIBE write timeout".to_owned())?
        .map_err(|e| format!("valkey SUBSCRIBE write: {e}"))?;

    // Wait for the initial SUBSCRIBE acknowledgement with a bounded timeout so
    // a blackholed socket fails promptly and reconnect backoff resets only
    // after subscription actually succeeds.
    let ack = tokio::select! {
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                return Ok(());
            }
            return Err("valkey SUBSCRIBE interrupted".to_owned());
        }
        res = tokio::time::timeout(PUBSUB_IO_TIMEOUT, read_resp_value(&mut conn.reader)) => {
            res.map_err(|_| "valkey SUBSCRIBE ack timeout".to_owned())??
        }
    };
    *subscribed = true;
    handle_subscriber_frame(channel, manager, ack);

    let ping_cmd = encode_resp_array(&["PING"]);
    let mut awaiting_pong = false;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let wait_timeout = if awaiting_pong {
            pong_timeout
        } else {
            ping_interval
        };
        let read_outcome = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = tokio::time::timeout(wait_timeout, read_resp_value(&mut conn.reader)) => res,
        };
        match read_outcome {
            Ok(Ok(frame)) => {
                awaiting_pong = false;
                handle_subscriber_frame(channel, manager, frame);
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                if awaiting_pong {
                    return Err("valkey SUBSCRIBE keepalive PONG timeout".to_owned());
                }
                tokio::time::timeout(PUBSUB_IO_TIMEOUT, conn.writer.write_all(&ping_cmd))
                    .await
                    .map_err(|_| "valkey SUBSCRIBE PING write timeout".to_owned())?
                    .map_err(|e| format!("valkey SUBSCRIBE PING write: {e}"))?;
                awaiting_pong = true;
            }
        }
    }
}

fn handle_subscriber_frame(channel: &str, manager: &MetalVmManager, frame: RespValue) {
    if let RespValue::Array(items) = frame
        && items.len() == 3
        && let (
            RespValue::Bulk(Some(kind)),
            RespValue::Bulk(Some(msg_channel)),
            RespValue::Bulk(Some(payload)),
        ) = (&items[0], &items[1], &items[2])
        && kind == "message"
        && msg_channel == channel
    {
        apply_overlay_broadcast(manager, payload);
    }
}

fn apply_overlay_broadcast(manager: &MetalVmManager, payload: &str) {
    let msg: OverlayRouteBroadcast = match serde_json::from_str(payload) {
        Ok(msg) => msg,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "ignoring malformed overlay pub/sub broadcast payload"
            );
            return;
        }
    };
    match msg {
        OverlayRouteBroadcast::Upsert(req) => {
            let vm_id = req.certificate.vm_id.clone();
            let epoch = req.certificate.epoch;
            if let Err(err) = manager.sync_overlay_route(req) {
                tracing::debug!(
                    vm_id = %vm_id,
                    epoch,
                    error = %err,
                    "overlay pub/sub route upsert rejected or superseded"
                );
            }
        }
        OverlayRouteBroadcast::Remove(req) => {
            let vm_id = req.certificate.vm_id.clone();
            let epoch = req.certificate.epoch;
            if let Err(err) = manager.remove_overlay_route(req) {
                tracing::debug!(
                    vm_id = %vm_id,
                    epoch,
                    error = %err,
                    "overlay pub/sub route removal rejected or superseded"
                );
            }
        }
    }
}

async fn connect_valkey(endpoint: &OverlayPubSubEndpoint) -> Result<PooledConn, String> {
    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let stream = tokio::time::timeout(PUBSUB_IO_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| "valkey connect timeout".to_owned())?
        .map_err(|e| format!("valkey connect: {e}"))?;
    // Best-effort TCP_NODELAY; latency hint only.
    let _ = stream.set_nodelay(true);
    let (read_half, write_half) = stream.into_split();
    let mut conn = PooledConn {
        reader: BufReader::new(read_half),
        writer: write_half,
    };
    if let Some(password) = endpoint.password.as_deref() {
        let auth_cmd = match endpoint.username.as_deref() {
            Some(user) => encode_resp_array(&["AUTH", user, password]),
            None => encode_resp_array(&["AUTH", password]),
        };
        tokio::time::timeout(PUBSUB_IO_TIMEOUT, send_and_read(&mut conn, &auth_cmd))
            .await
            .map_err(|_| "valkey AUTH timeout".to_owned())??;
    }
    if let Some(db) = endpoint.db {
        let db_str = db.to_string();
        let select_cmd = encode_resp_array(&["SELECT", &db_str]);
        tokio::time::timeout(PUBSUB_IO_TIMEOUT, send_and_read(&mut conn, &select_cmd))
            .await
            .map_err(|_| "valkey SELECT timeout".to_owned())??;
    }
    Ok(conn)
}

#[derive(Debug)]
enum RespValue {
    Simple,
    Integer(i64),
    Bulk(Option<String>),
    Array(Vec<RespValue>),
}

fn encode_resp_array(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn send_and_read(conn: &mut PooledConn, cmd: &[u8]) -> Result<RespValue, String> {
    conn.writer
        .write_all(cmd)
        .await
        .map_err(|e| format!("valkey write: {e}"))?;
    read_resp_value(&mut conn.reader).await
}

fn read_resp_value(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<RespValue, String>> + Send + '_>> {
    Box::pin(async move {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("valkey read: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF".to_owned());
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let Some(first) = trimmed.as_bytes().first().copied() else {
            return Err("empty RESP line".to_owned());
        };
        let rest = &trimmed[1..];
        match first {
            b'+' => Ok(RespValue::Simple),
            b':' => rest
                .parse::<i64>()
                .map(RespValue::Integer)
                .map_err(|e| format!("invalid RESP integer: {e}")),
            b'-' => Err(format!("valkey server error: {rest}")),
            b'$' => {
                let len: isize = rest
                    .parse()
                    .map_err(|e| format!("invalid RESP bulk len: {e}"))?;
                if len < 0 {
                    return Ok(RespValue::Bulk(None));
                }
                let len = usize::try_from(len).map_err(|_| "negative RESP len".to_owned())?;
                if len > MAX_RESP_BULK_BYTES {
                    return Err(format!("RESP bulk payload exceeds limit ({len} bytes)"));
                }
                let mut buf = vec![0_u8; len + 2];
                reader
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| format!("valkey read bulk: {e}"))?;
                buf.truncate(len);
                let value =
                    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 bulk: {e}"))?;
                Ok(RespValue::Bulk(Some(value)))
            }
            b'*' => {
                let count: isize = rest
                    .parse()
                    .map_err(|e| format!("invalid RESP array len: {e}"))?;
                if count <= 0 {
                    return Ok(RespValue::Array(Vec::new()));
                }
                let count =
                    usize::try_from(count).map_err(|_| "negative RESP array len".to_owned())?;
                if count > MAX_RESP_ARRAY_LEN {
                    return Err(format!("RESP array exceeds limit ({count} items)"));
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(read_resp_value(reader).await?);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(format!("unsupported RESP prefix {other}")),
        }
    })
}

#[cfg(test)]
#[path = "overlay_pubsub_tests.rs"]
mod tests;
