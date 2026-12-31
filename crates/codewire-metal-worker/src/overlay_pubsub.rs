//! O(1) fleet overlay route distribution over Valkey RESP2 pub/sub with
//! authoritative hash state and full-state resync on reconnect (#9048).
//!
//! Control-plane replicas atomically persist the latest signed
//! [`SyncOverlayRouteRequest`] in the Valkey hash `cw:metal:overlay:state`
//! (guarded per `vm_id` against epoch regression and delayed `HDEL`
//! resurrection via Lua `EVAL`) and publish an Ed25519-signed
//! [`OverlayRouteBroadcast`] message on `cw:metal:overlay:routes:v1`. Each
//! worker runs a background subscriber that, immediately after every
//! `SUBSCRIBE` ack, runs `HGETALL cw:metal:overlay:state` on a pooled control
//! connection and reconciles local routes in a single blocking pass without
//! rejecting live VMs whose initial certificate TTL has elapsed or poisoning
//! epoch watermarks. If Valkey is unreachable, the subscriber falls back to
//! pulling signed routes from the orchestration `GET /v1/overlay/routes`
//! endpoint when configured.

use std::net::Ipv4Addr;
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
use crate::uffd_peer::PeerTlsConfig;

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

const FALLBACK_VALKEY_URL_ENV: &str = "CODEWIRE_RATE_LIMIT_VALKEY_URL";
const FALLBACK_VALKEY_URL_ALIAS_ENV: &str = "VALKEY_RATE_LIMIT_URL";
const FALLBACK_VALKEY_PASSWORD_ENV: &str = "VALKEY_RATE_LIMIT_PASSWORD";

const DEFAULT_VALKEY_PORT: u16 = 6_379;
const PUBSUB_IO_TIMEOUT: Duration = Duration::from_millis(250);
const RESYNC_IO_TIMEOUT: Duration = Duration::from_secs(2);
const PUBSUB_POOL_SIZE: usize = 4;
const SUBSCRIBER_RESYNC_POOL_SIZE: usize = 2;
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
/// Maximum elements accepted from `HGETALL cw:metal:overlay:state` (32,768 routes).
const MAX_HGETALL_ARRAY_LEN: usize = 65_536;
/// TTL (seconds) for per-VM removal tombstones in Valkey so delayed upserts
/// cannot resurrect an `HDEL`ed VM while memory remains bounded. Exceeds
/// [`crate::migration::DEFAULT_EPOCH_CERT_TTL_SECS`] (300s).
const OVERLAY_REMOVE_TOMBSTONE_TTL_SECS: u64 = 600;

/// Atomic Lua script: `HSET cw:metal:overlay:state <field> <json>` only when
/// `vm_id` has no removal tombstone `>= epoch` and (when `<field>` currently
/// holds the same `vm_id`) `epoch >= stored_epoch`, then `PUBLISH`.
///
/// When `<field>` holds a different `vm_id` (VIP reuse after teardown), the
/// new `vm_id` cleanly replaces the dead VM's entry.
///
/// - `KEYS[1]`: state hash key (`cw:metal:overlay:state`)
/// - `KEYS[2]`: per-VM removal tombstone key (`<state_key>:removed:<vm_id>`)
/// - `ARGV[1]`: hash field (`"{tenant_vni}:{virtual_ip}"`)
/// - `ARGV[2]`: JSON-encoded [`SyncOverlayRouteRequest`]
/// - `ARGV[3]`: candidate epoch (decimal u64)
/// - `ARGV[4]`: pub/sub channel
/// - `ARGV[5]`: JSON-encoded [`OverlayRouteBroadcast::Upsert`]
/// - `ARGV[6]`: candidate `vm_id`
pub(crate) const UPSERT_STATE_AND_PUBLISH_LUA: &str = "\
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
///
/// If `<field>` already belongs to a different `vm_id` (VIP reuse), the live
/// entry is left untouched while the old `vm_id`'s tombstone is still recorded.
///
/// - `KEYS[1]`: state hash key (`cw:metal:overlay:state`)
/// - `KEYS[2]`: per-VM removal tombstone key (`<state_key>:removed:<vm_id>`)
/// - `ARGV[1]`: hash field (`"{tenant_vni}:{virtual_ip}"`)
/// - `ARGV[2]`: removal epoch (decimal u64)
/// - `ARGV[3]`: pub/sub channel
/// - `ARGV[4]`: JSON-encoded [`OverlayRouteBroadcast::Remove`]
/// - `ARGV[5]`: removal `vm_id`
/// - `ARGV[6]`: tombstone TTL in seconds
pub(crate) const REMOVE_STATE_AND_PUBLISH_LUA: &str = "\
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

/// Orchestration HTTP `GET /v1/overlay/routes` pull fallback used when Valkey
/// is unreachable during startup or reconnect resync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayPullFallback {
    pub base_url: String,
    pub bearer_token: Option<String>,
    pub tls: Option<PeerTlsConfig>,
}

impl OverlayPullFallback {
    /// Parse an HTTP/HTTPS orchestration base URL and optional bearer token.
    pub fn parse(raw_url: &str, bearer_token: Option<&str>) -> Result<Self, String> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let after_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .ok_or_else(|| {
                "overlay pull fallback URL must use http:// or https:// scheme".to_owned()
            })?;
        let authority = after_scheme.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.starts_with(':') {
            return Err("overlay pull fallback URL must include a non-empty host".to_owned());
        }
        let token = bearer_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Ok(Self {
            base_url: trimmed.to_owned(),
            bearer_token: token,
            tls: None,
        })
    }

    /// Attach optional mTLS client/CA configuration for `https://` fallback pulls.
    pub fn with_tls(mut self, tls: Option<PeerTlsConfig>) -> Self {
        self.tls = tls;
        self
    }

    /// Resolve the optional orchestration pull fallback from process env vars.
    pub fn from_env() -> Option<Self> {
        Self::parse_from_env(|k| std::env::var(k).ok())
    }

    pub fn parse_from_env<F>(get: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_url = get(CW_METAL_OVERLAY_FALLBACK_URL_ENV).filter(|s| !s.trim().is_empty())?;
        let token = get(CW_METAL_OVERLAY_FALLBACK_TOKEN_ENV).filter(|s| !s.trim().is_empty());
        match Self::parse(&raw_url, token.as_deref()) {
            Ok(cfg) => Some(cfg),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "invalid orchestration overlay pull fallback URL; ignoring"
                );
                None
            }
        }
    }

    fn routes_url(&self) -> String {
        if self.base_url.ends_with("/v1/overlay/routes") {
            self.base_url.clone()
        } else {
            format!("{}/v1/overlay/routes", self.base_url)
        }
    }

    /// Build a `reqwest::Client` configured with mTLS CA + client identity when
    /// pulling over `https://` with [`PeerTlsConfig`], or a standard timeout-bounded
    /// client otherwise.
    pub fn build_http_client(&self) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(RESYNC_IO_TIMEOUT)
            .timeout(RESYNC_IO_TIMEOUT);
        if self.base_url.starts_with("https://")
            && let Some(tls) = self.tls.as_ref()
        {
            let ca_pem = std::fs::read(&tls.ca_cert_path)
                .map_err(|err| format!("read fallback TLS CA {:?}: {err}", tls.ca_cert_path))?;
            let ca_certs = reqwest::Certificate::from_pem_bundle(&ca_pem)
                .map_err(|err| format!("parse fallback TLS CA {:?}: {err}", tls.ca_cert_path))?;
            if ca_certs.is_empty() {
                return Err(format!(
                    "fallback TLS CA bundle {:?} contains no certificates",
                    tls.ca_cert_path
                ));
            }
            let mut combined = std::fs::read(&tls.client_cert_path).map_err(|err| {
                format!(
                    "read fallback TLS client cert {:?}: {err}",
                    tls.client_cert_path
                )
            })?;
            if !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            let key_pem = std::fs::read(&tls.client_key_path).map_err(|err| {
                format!(
                    "read fallback TLS client key {:?}: {err}",
                    tls.client_key_path
                )
            })?;
            combined.extend_from_slice(&key_pem);
            let identity = reqwest::Identity::from_pem(&combined).map_err(|err| {
                format!(
                    "parse fallback TLS identity {:?}: {err}",
                    tls.client_cert_path
                )
            })?;
            builder = builder.tls_built_in_root_certs(false).identity(identity);
            for cert in ca_certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        builder
            .build()
            .map_err(|err| format!("build overlay pull fallback HTTP client: {err}"))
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

struct PooledConn {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

struct ValkeyConnPool {
    endpoint: OverlayPubSubEndpoint,
    slots: Vec<tokio::sync::Mutex<Option<PooledConn>>>,
    next_slot: AtomicUsize,
}

impl ValkeyConnPool {
    fn new(endpoint: OverlayPubSubEndpoint, size: usize) -> Self {
        let slots = (0..size.max(1))
            .map(|_| tokio::sync::Mutex::new(None))
            .collect();
        Self {
            endpoint,
            slots,
            next_slot: AtomicUsize::new(0),
        }
    }

    async fn round_trip(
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

pub(crate) struct SubscriberOptions {
    pub channel: String,
    pub state_key: String,
    pub fallback: Option<OverlayPullFallback>,
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
}

impl Default for SubscriberOptions {
    fn default() -> Self {
        Self {
            channel: OVERLAY_PUBSUB_CHANNEL.to_owned(),
            state_key: OVERLAY_STATE_HASH_KEY.to_owned(),
            fallback: None,
            ping_interval: SUBSCRIBER_PING_INTERVAL,
            pong_timeout: SUBSCRIBER_PONG_TIMEOUT,
        }
    }
}

/// Spawn a background Valkey pub/sub subscriber that applies signed
/// [`OverlayRouteBroadcast`] messages and performs full-state resync on every
/// connect/reconnect.
pub fn spawn_overlay_pubsub_subscriber(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_fallback(endpoint, manager, None, shutdown)
}

/// Spawn a background Valkey pub/sub subscriber with an optional orchestration
/// `GET /v1/overlay/routes` pull fallback when Valkey is unreachable.
pub fn spawn_overlay_pubsub_subscriber_with_fallback(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    fallback: Option<OverlayPullFallback>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_options(
        endpoint,
        manager,
        shutdown,
        SubscriberOptions {
            fallback,
            ..SubscriberOptions::default()
        },
    )
}

pub fn spawn_overlay_pubsub_subscriber_on_channel(
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_options(
        endpoint,
        manager,
        shutdown,
        SubscriberOptions {
            channel,
            ..SubscriberOptions::default()
        },
    )
}

#[cfg(test)]
pub(crate) fn spawn_overlay_pubsub_subscriber_with_keepalive(
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
    ping_interval: Duration,
    pong_timeout: Duration,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_options(
        endpoint,
        manager,
        shutdown,
        SubscriberOptions {
            channel,
            ping_interval,
            pong_timeout,
            ..SubscriberOptions::default()
        },
    )
}

pub(crate) fn spawn_overlay_pubsub_subscriber_with_options(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    mut shutdown: watch::Receiver<bool>,
    opts: SubscriberOptions,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let control_pool = ValkeyConnPool::new(endpoint.clone(), SUBSCRIBER_RESYNC_POOL_SIZE);
        let http_client = opts
            .fallback
            .as_ref()
            .and_then(|fb| match fb.build_http_client() {
                Ok(client) => Some(client),
                Err(err) => {
                    tracing::warn!(
                        fallback_url = %fb.base_url,
                        error = %err,
                        "failed to configure orchestration overlay pull fallback HTTP/TLS client"
                    );
                    None
                }
            });
        let mut backoff = SUBSCRIBER_INITIAL_BACKOFF;
        while !*shutdown.borrow() {
            let mut subscribed = false;
            match run_subscriber_session(
                &endpoint,
                &control_pool,
                &opts,
                http_client.as_ref(),
                &manager,
                &mut shutdown,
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
                        channel = %opts.channel,
                        error = %err,
                        "metal worker overlay Valkey pub/sub disconnected; reconnecting"
                    );
                    if let (Some(fallback), Some(client)) =
                        (opts.fallback.as_ref(), http_client.as_ref())
                        && let Err(pull_err) = pull_overlay_routes_from_orchestration(
                            fallback,
                            client,
                            Arc::clone(&manager),
                        )
                        .await
                    {
                        tracing::debug!(
                            error = %pull_err,
                            "orchestration overlay pull fallback failed while Valkey unreachable"
                        );
                    }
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
    control_pool: &ValkeyConnPool,
    opts: &SubscriberOptions,
    http_client: Option<&reqwest::Client>,
    manager: &Arc<MetalVmManager>,
    shutdown: &mut watch::Receiver<bool>,
    subscribed: &mut bool,
) -> Result<(), String> {
    let mut conn = connect_valkey(endpoint).await?;
    let sub_cmd = encode_resp_array(&["SUBSCRIBE", &opts.channel]);
    tokio::time::timeout(PUBSUB_IO_TIMEOUT, conn.writer.write_all(&sub_cmd))
        .await
        .map_err(|_| "valkey SUBSCRIBE write timeout".to_owned())?
        .map_err(|e| format!("valkey SUBSCRIBE write: {e}"))?;

    // Wait for the initial SUBSCRIBE acknowledgement with a bounded timeout so
    // a blackholed socket fails promptly.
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
    handle_subscriber_frame(&opts.channel, manager, ack);

    // Immediately after SUBSCRIBE ack (so any subsequent PUBLISH is buffered on
    // the SUBSCRIBE socket), run HGETALL on a pooled control connection to
    // converge local overlay state. Reset reconnect backoff (`*subscribed = true`)
    // only after resync succeeds so persistent HGETALL failures still back off.
    if let Err(err) = resync_from_valkey(control_pool, &opts.state_key, manager).await {
        tracing::warn!(
            state_key = %opts.state_key,
            error = %err,
            "Valkey overlay HGETALL resync failed after SUBSCRIBE ack"
        );
        if let (Some(fallback), Some(client)) = (opts.fallback.as_ref(), http_client) {
            pull_overlay_routes_from_orchestration(fallback, client, Arc::clone(manager)).await?;
        } else {
            return Err(err);
        }
    }
    *subscribed = true;

    let ping_cmd = encode_resp_array(&["PING"]);
    let mut awaiting_pong = false;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let wait_timeout = if awaiting_pong {
            opts.pong_timeout
        } else {
            opts.ping_interval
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
                handle_subscriber_frame(&opts.channel, manager, frame);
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

async fn resync_from_valkey(
    control_pool: &ValkeyConnPool,
    state_key: &str,
    manager: &Arc<MetalVmManager>,
) -> Result<(), String> {
    let cmd = encode_resp_array(&["HGETALL", state_key]);
    let reply = control_pool
        .round_trip(&cmd, RESYNC_IO_TIMEOUT, MAX_HGETALL_ARRAY_LEN)
        .await?;
    let RespValue::Array(items) = reply else {
        return Err(format!("unexpected HGETALL reply: {reply:?}"));
    };
    let (pairs, remainder) = items.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!(
            "malformed HGETALL reply with odd length {}",
            items.len()
        ));
    }

    let mut routes = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let (RespValue::Bulk(Some(field)), RespValue::Bulk(Some(raw_json))) = (&pair[0], &pair[1])
        else {
            tracing::warn!("ignoring non-bulk entry in Valkey overlay state hash");
            continue;
        };
        let req: SyncOverlayRouteRequest = match serde_json::from_str(raw_json) {
            Ok(req) => req,
            Err(err) => {
                tracing::warn!(
                    field = %field,
                    error = %err,
                    "ignoring malformed overlay route entry in Valkey state hash"
                );
                continue;
            }
        };
        let expected_field =
            overlay_state_field(req.certificate.tenant_vni, req.certificate.virtual_ip);
        if *field != expected_field {
            tracing::warn!(
                field = %field,
                expected_field = %expected_field,
                vm_id = %req.certificate.vm_id,
                "ignoring Valkey overlay state hash entry with mismatched key"
            );
            continue;
        }
        routes.push(req);
    }

    apply_full_state_snapshot(Arc::clone(manager), routes).await;
    Ok(())
}

/// Pull the authoritative signed overlay route snapshot from orchestration
/// `GET /v1/overlay/routes` and converge local overlay state.
pub async fn pull_overlay_routes_from_orchestration(
    fallback: &OverlayPullFallback,
    client: &reqwest::Client,
    manager: Arc<MetalVmManager>,
) -> Result<(), String> {
    let url = fallback.routes_url();
    let mut req = client.get(&url);
    if let Some(token) = fallback.bearer_token.as_deref() {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|err| format!("GET {url} failed: {err}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url} returned HTTP {}", resp.status()));
    }
    let snapshot: OverlayRoutesSnapshotResponse = resp
        .json()
        .await
        .map_err(|err| format!("decode GET {url} overlay snapshot: {err}"))?;
    apply_full_state_snapshot(manager, snapshot.routes).await;
    Ok(())
}

async fn apply_full_state_snapshot(
    manager: Arc<MetalVmManager>,
    routes: Vec<SyncOverlayRouteRequest>,
) {
    // Offload single-pass Ed25519 verification + route reconciliation off
    // Tokio async worker threads so large fleet resyncs never starve I/O.
    match tokio::task::spawn_blocking(move || manager.reconcile_overlay_snapshot(routes)).await {
        Ok(report) => {
            if report.pruned > 0 || report.invalid > 0 {
                tracing::debug!(
                    authoritative = report.authoritative,
                    upserted = report.upserted,
                    pruned = report.pruned,
                    invalid = report.invalid,
                    "reconciled local overlay routes after full-state resync"
                );
            }
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "overlay full-state resync blocking task failed"
            );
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
    send_and_read_with_limit(conn, cmd, MAX_RESP_ARRAY_LEN).await
}

async fn send_and_read_with_limit(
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

async fn read_resp_value(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<RespValue, String> {
    read_resp_value_with_limit(reader, MAX_RESP_ARRAY_LEN).await
}

fn read_resp_value_with_limit(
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

#[cfg(test)]
#[path = "overlay_pubsub_tests.rs"]
mod tests;
