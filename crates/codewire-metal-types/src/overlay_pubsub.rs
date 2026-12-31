//! O(1) fleet overlay route publisher and Valkey RESP2 wire helpers (#9048).

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;

use crate::migration::{RemoveOverlayRouteRequest, SyncOverlayRouteRequest};

/// Valkey pub/sub channel carrying signed metal-v2 overlay route updates.
pub const OVERLAY_PUBSUB_CHANNEL: &str = "cw:metal:overlay:routes:v1";

/// Valkey hash storing the latest signed [`SyncOverlayRouteRequest`] per
/// `"{tenant_vni}:{virtual_ip}"` for full-state resync on worker connect or
/// reconnect.
pub const OVERLAY_STATE_HASH_KEY: &str = "cw:metal:overlay:state";

/// Optional dedicated Valkey URL override for metal-v2 overlay pub/sub.
/// When unset, reuses `CODEWIRE_RATE_LIMIT_VALKEY_URL` / `VALKEY_RATE_LIMIT_URL`.
pub const CW_METAL_OVERLAY_VALKEY_URL_ENV: &str = "CW_METAL_OVERLAY_VALKEY_URL";
/// Optional dedicated Valkey password override for metal-v2 overlay pub/sub.
pub const CW_METAL_OVERLAY_VALKEY_PASSWORD_ENV: &str = "CW_METAL_OVERLAY_VALKEY_PASSWORD";
/// Optional orchestration base URL for `GET /v1/overlay/routes` pull fallback
/// when Valkey is unreachable.
pub const CW_METAL_OVERLAY_FALLBACK_URL_ENV: &str = "CW_METAL_OVERLAY_FALLBACK_URL";
/// Optional bearer token for the orchestration overlay pull fallback endpoint.
pub const CW_METAL_OVERLAY_FALLBACK_TOKEN_ENV: &str = "CW_METAL_OVERLAY_FALLBACK_TOKEN";

pub const FALLBACK_VALKEY_URL_ENV: &str = "CODEWIRE_RATE_LIMIT_VALKEY_URL";
const FALLBACK_VALKEY_URL_ALIAS_ENV: &str = "VALKEY_RATE_LIMIT_URL";
pub const FALLBACK_VALKEY_PASSWORD_ENV: &str = "VALKEY_RATE_LIMIT_PASSWORD";

const DEFAULT_VALKEY_PORT: u16 = 6_379;
pub const PUBSUB_IO_TIMEOUT: Duration = Duration::from_millis(250);
const PUBSUB_POOL_SIZE: usize = 4;
const MAX_RESP_BULK_BYTES: usize = 256 * 1024;
pub const MAX_RESP_ARRAY_LEN: usize = 16;
/// TTL (seconds) for per-VM removal tombstones in Valkey so delayed upserts
/// cannot resurrect an `HDEL`ed VM while memory remains bounded. Exceeds
/// `DEFAULT_EPOCH_CERT_TTL_SECS` (300s).
pub const OVERLAY_REMOVE_TOMBSTONE_TTL_SECS: u64 = 600;

/// Atomic Lua script: `HSET cw:metal:overlay:state <field> <json>` only when
/// `vm_id` has no removal tombstone `>= epoch` and (when `<field>` currently
/// holds the same `vm_id`) `epoch >= stored_epoch`, then `PUBLISH`.
///
/// When `<field>` holds a different `vm_id` (VIP reuse after teardown), the
/// new `vm_id` cleanly replaces the dead VM's entry.
pub const UPSERT_STATE_AND_PUBLISH_LUA: &str = "\
local rm = tonumber(redis.call('GET', KEYS[2]))
if rm and tonumber(ARGV[3]) <= rm then return 0 end
local cur = redis.call('HGET', KEYS[1], ARGV[1])
if cur then local ok, p = pcall(cjson.decode, cur); if ok and p and p.certificate and p.certificate.vm_id == ARGV[6] then local se = tonumber(p.certificate.epoch); if se and tonumber(ARGV[3]) < se then return 0 end end end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
return redis.call('PUBLISH', ARGV[4], ARGV[5])";

/// Atomic Lua script: `HDEL cw:metal:overlay:state <field>` only when the
/// stored entry belongs to `vm_id` and `epoch >= stored_epoch`, record a
/// bounded-TTL monotonic removal tombstone for `vm_id` to prevent delayed
/// upsert resurrection, then `PUBLISH`.
pub const REMOVE_STATE_AND_PUBLISH_LUA: &str = "\
local cur = redis.call('HGET', KEYS[1], ARGV[1])
if cur then local ok, p = pcall(cjson.decode, cur); if ok and p and p.certificate and p.certificate.vm_id == ARGV[5] then local se = tonumber(p.certificate.epoch); if se and tonumber(ARGV[2]) < se then return 0 end; redis.call('HDEL', KEYS[1], ARGV[1]) end end
local rm = tonumber(redis.call('GET', KEYS[2]))
if not rm or tonumber(ARGV[2]) > rm then redis.call('SET', KEYS[2], ARGV[2], 'EX', tonumber(ARGV[6])) end
return redis.call('PUBLISH', ARGV[3], ARGV[4])";

/// Deterministic Valkey hash field for an overlay route in
/// `cw:metal:overlay:state`.
pub fn overlay_state_field(tenant_vni: u32, virtual_ip: Ipv4Addr) -> String {
    format!("{tenant_vni}:{virtual_ip}")
}

/// Deterministic Valkey tombstone key for an explicitly removed VM.
pub fn overlay_remove_tombstone_key(state_key: &str, vm_id: &str) -> String {
    format!("{state_key}:removed:{vm_id}")
}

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

/// Signed overlay route snapshot returned by orchestration
/// `GET /v1/overlay/routes` during Valkey outage fallback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRoutesSnapshotResponse {
    pub routes: Vec<SyncOverlayRouteRequest>,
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

pub struct PooledConn {
    pub reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    pub writer: tokio::net::tcp::OwnedWriteHalf,
}

pub struct ValkeyConnPool {
    endpoint: OverlayPubSubEndpoint,
    slots: Vec<tokio::sync::Mutex<Option<PooledConn>>>,
    next_slot: AtomicUsize,
}

impl ValkeyConnPool {
    pub fn new(endpoint: OverlayPubSubEndpoint, size: usize) -> Self {
        let slots = (0..size.max(1))
            .map(|_| tokio::sync::Mutex::new(None))
            .collect();
        Self {
            endpoint,
            slots,
            next_slot: AtomicUsize::new(0),
        }
    }

    pub async fn round_trip(
        &self,
        cmd: &[u8],
        io_timeout: Duration,
        max_array_len: usize,
    ) -> Result<RespValue, String> {
        let slot_idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let mut guard = self.slots[slot_idx].lock().await;
        for attempt in 0..2 {
            let (mut conn, reused) = match guard.take() {
                Some(conn) => (conn, true),
                None => (connect_valkey(&self.endpoint).await?, false),
            };
            match tokio::time::timeout(
                io_timeout,
                send_and_read_with_limit(&mut conn, cmd, max_array_len),
            )
            .await
            {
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
                    return Err("valkey overlay command timeout".to_owned());
                }
            }
        }
        Err("valkey overlay command retry exhausted".to_owned())
    }
}

/// Pooled RESP2 publisher that atomically updates `cw:metal:overlay:state`
/// (epoch-guarded via Lua `EVAL`) and broadcasts on `cw:metal:overlay:routes:v1`.
pub struct OverlayPubSubPublisher {
    pool: ValkeyConnPool,
    channel: String,
    state_key: String,
}

impl OverlayPubSubPublisher {
    pub fn new(endpoint: OverlayPubSubEndpoint) -> Self {
        Self::with_channel(endpoint, OVERLAY_PUBSUB_CHANNEL.to_owned())
    }

    pub fn from_env() -> Option<Self> {
        OverlayPubSubEndpoint::from_env().map(Self::new)
    }

    pub fn with_channel(endpoint: OverlayPubSubEndpoint, channel: String) -> Self {
        Self::with_channel_and_state_key(endpoint, channel, OVERLAY_STATE_HASH_KEY.to_owned())
    }

    pub fn with_channel_and_state_key(
        endpoint: OverlayPubSubEndpoint,
        channel: String,
        state_key: String,
    ) -> Self {
        Self {
            pool: ValkeyConnPool::new(endpoint, PUBSUB_POOL_SIZE),
            channel,
            state_key,
        }
    }

    pub async fn publish_upsert(&self, req: &SyncOverlayRouteRequest) -> Result<i64, String> {
        let field = overlay_state_field(req.certificate.tenant_vni, req.certificate.virtual_ip);
        let tombstone_key = overlay_remove_tombstone_key(&self.state_key, &req.certificate.vm_id);
        let state_payload = serde_json::to_string(req)
            .map_err(|err| format!("serialize overlay state upsert: {err}"))?;
        let epoch_str = req.certificate.epoch.to_string();
        let broadcast_payload = serde_json::to_string(&OverlayRouteBroadcast::Upsert(req.clone()))
            .map_err(|err| format!("serialize overlay pub/sub upsert: {err}"))?;
        let cmd = encode_resp_array(&[
            "EVAL",
            UPSERT_STATE_AND_PUBLISH_LUA,
            "2",
            &self.state_key,
            &tombstone_key,
            &field,
            &state_payload,
            &epoch_str,
            &self.channel,
            &broadcast_payload,
            &req.certificate.vm_id,
        ]);
        match self
            .pool
            .round_trip(&cmd, PUBSUB_IO_TIMEOUT, MAX_RESP_ARRAY_LEN)
            .await?
        {
            RespValue::Integer(receivers) => Ok(receivers),
            RespValue::Simple => Ok(0),
            other => Err(format!("unexpected EVAL upsert reply: {other:?}")),
        }
    }

    pub async fn publish_remove(&self, req: &RemoveOverlayRouteRequest) -> Result<i64, String> {
        let field = overlay_state_field(req.certificate.tenant_vni, req.certificate.virtual_ip);
        let tombstone_key = overlay_remove_tombstone_key(&self.state_key, &req.certificate.vm_id);
        let epoch_str = req.certificate.epoch.to_string();
        let ttl_str = OVERLAY_REMOVE_TOMBSTONE_TTL_SECS.to_string();
        let broadcast_payload = serde_json::to_string(&OverlayRouteBroadcast::Remove(req.clone()))
            .map_err(|err| format!("serialize overlay pub/sub remove: {err}"))?;
        let cmd = encode_resp_array(&[
            "EVAL",
            REMOVE_STATE_AND_PUBLISH_LUA,
            "2",
            &self.state_key,
            &tombstone_key,
            &field,
            &epoch_str,
            &self.channel,
            &broadcast_payload,
            &req.certificate.vm_id,
            &ttl_str,
        ]);
        match self
            .pool
            .round_trip(&cmd, PUBSUB_IO_TIMEOUT, MAX_RESP_ARRAY_LEN)
            .await?
        {
            RespValue::Integer(receivers) => Ok(receivers),
            RespValue::Simple => Ok(0),
            other => Err(format!("unexpected EVAL remove reply: {other:?}")),
        }
    }

    pub async fn publish(&self, msg: &OverlayRouteBroadcast) -> Result<i64, String> {
        match msg {
            OverlayRouteBroadcast::Upsert(req) => self.publish_upsert(req).await,
            OverlayRouteBroadcast::Remove(req) => self.publish_remove(req).await,
        }
    }
}

pub async fn connect_valkey(endpoint: &OverlayPubSubEndpoint) -> Result<PooledConn, String> {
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
pub enum RespValue {
    Simple,
    Integer(i64),
    Bulk(Option<String>),
    Array(Vec<RespValue>),
}

pub fn encode_resp_array(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub async fn send_and_read(conn: &mut PooledConn, cmd: &[u8]) -> Result<RespValue, String> {
    send_and_read_with_limit(conn, cmd, MAX_RESP_ARRAY_LEN).await
}

pub async fn send_and_read_with_limit(
    conn: &mut PooledConn,
    cmd: &[u8],
    max_array_len: usize,
) -> Result<RespValue, String> {
    conn.writer
        .write_all(cmd)
        .await
        .map_err(|e| format!("valkey write: {e}"))?;
    read_resp_value_with_limit(&mut conn.reader, max_array_len).await
}

pub async fn read_resp_value(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<RespValue, String> {
    read_resp_value_with_limit(reader, MAX_RESP_ARRAY_LEN).await
}

pub fn read_resp_value_with_limit(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    max_array_len: usize,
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
                if count > max_array_len {
                    return Err(format!("RESP array exceeds limit ({count} items)"));
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(read_resp_value_with_limit(reader, max_array_len).await?);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(format!("unsupported RESP prefix {other}")),
        }
    })
}
