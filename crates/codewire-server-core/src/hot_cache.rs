//! Bounded, TTL-scoped, fail-open Valkey read-through cache for hot-path
//! control-plane metadata (API-key auth, org membership, org entitlements &
//! quotas, rate-limit overrides, and Metal V2 worker capacity snapshots).
//!
//! Postgres remains the single source of truth. Every lookup degrades cleanly
//! to Postgres (or direct worker probe) on Valkey miss, unconfigured endpoint,
//! decode error, timeout, or transport failure, with a short open-circuit
//! cooldown so a Valkey outage never adds per-request latency.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};

use crate::metrics;
use crate::rate_limit::{
    VALKEY_RATE_LIMIT_PASSWORD_ENV, VALKEY_RATE_LIMIT_URL_ALIAS_ENV, VALKEY_RATE_LIMIT_URL_ENV,
    ValkeyEndpoint,
};

/// Dedicated Valkey URL override for the hot-path read-through cache.
/// When unset, reuses `CODEWIRE_RATE_LIMIT_VALKEY_URL` / `VALKEY_RATE_LIMIT_URL`.
pub const HOT_CACHE_VALKEY_URL_ENV: &str = "CODEWIRE_HOT_CACHE_VALKEY_URL";
/// Dedicated Valkey password override for the hot-path read-through cache.
/// When unset, reuses `CODEWIRE_RATE_LIMIT_VALKEY_PASSWORD`.
pub const HOT_CACHE_VALKEY_PASSWORD_ENV: &str = "CODEWIRE_HOT_CACHE_VALKEY_PASSWORD";

/// Bounded TTL for cached API-key authentication metadata (seconds).
/// Revoked/deleted keys are also invalidated explicitly on mutation.
pub const AUTH_API_KEY_TTL_SECS: u64 = 10;
/// Bounded TTL for cached organization membership role rows (seconds).
pub const ORG_MEMBER_TTL_SECS: u64 = 15;
/// Bounded TTL for cached organization entitlements, quotas, and feature flags (seconds).
pub const ORG_ENTITLEMENTS_TTL_SECS: u64 = 15;
/// Bounded TTL for cached organization active/stream-admission status (seconds).
pub const ORG_ACTIVE_TTL_SECS: u64 = 10;
/// Bounded TTL for cached rate-limit override rows (seconds).
pub const RATE_LIMIT_OVERRIDES_TTL_SECS: u64 = 15;
/// Bounded TTL for cached Metal V2 worker capacity snapshots (seconds).
pub const METAL_CAPACITY_TTL_SECS: u64 = 3;

const DEFAULT_POOL_SIZE: usize = 8;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_millis(100);
const DEFAULT_CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(5);
const CIRCUIT_BREAKER_FAILURE_THRESHOLD: u32 = 3;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const BG_WRITE_CONCURRENCY: usize = 128;

/// Finite Prometheus namespace labels for `codewire_hot_cache_valkey_total`.
pub const NS_AUTH_API_KEY: &str = "auth_api_key";
pub const NS_ORG_MEMBER: &str = "org_member";
pub const NS_ORG_ENTITLEMENTS: &str = "org_entitlements";
pub const NS_ORG_ACTIVE: &str = "org_active";
pub const NS_RATE_LIMIT_OVERRIDES: &str = "rate_limit_overrides";
pub const NS_METAL_CAPACITY: &str = "metal_capacity";

const OUTCOME_HIT: &str = "hit";
const OUTCOME_MISS: &str = "miss";
const OUTCOME_ERROR: &str = "error";
const OUTCOME_BYPASS: &str = "bypass";

/// Build the Valkey key for an API key's SHA-256 hex digest.
/// Never pass a raw bearer token; only the SHA-256 hex digest belongs here.
pub fn auth_api_key_key(sha256_hex: &str) -> String {
    format!("cw:hot:auth:apikey:v2:{sha256_hex}")
}

/// Build the Valkey key for a user's role in an organization.
pub fn org_member_key(org_id: &str, user_id: &str) -> String {
    format!("cw:hot:org:member:v2:{org_id}:{user_id}")
}

/// Build the Valkey key for an organization's entitlements, plan limits,
/// quotas, and feature flags.
pub fn org_entitlements_key(org_id: &str) -> String {
    format!("cw:hot:org:entitlements:v2:{org_id}")
}

/// Build the Valkey key for an organization's active/stream-admission flag.
pub fn org_active_key(org_id: &str) -> String {
    format!("cw:hot:org:active:v2:{org_id}")
}

/// Build the Valkey key for a user's `rate_limit_overrides` tuple.
pub fn user_rate_limit_overrides_key(user_id: &str) -> String {
    format!("cw:hot:rl:user:v2:{user_id}")
}

/// Build the Valkey key for global `rate_limit_settings`.
pub fn global_rate_limit_overrides_key() -> &'static str {
    "cw:hot:rl:global:v2"
}

/// Cached organization membership role bound to its lookup key so a stale or
/// mismatched cache reply cannot cross tenant or user boundaries.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedOrgMember {
    pub org_id: String,
    pub user_id: String,
    pub role: String,
}

impl CachedOrgMember {
    /// Returns true only when this entry belongs to `(org_id, user_id)` and
    /// carries a non-empty role.
    pub fn matches(&self, org_id: &str, user_id: &str) -> bool {
        self.org_id == org_id && self.user_id == user_id && !self.role.is_empty()
    }
}

/// Cached organization active/stream-admission state bound to its `org_id`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedOrgActive {
    pub org_id: String,
    pub active: bool,
}

impl CachedOrgActive {
    /// Returns true only when this entry belongs to `org_id` and is active.
    pub fn admits(&self, org_id: &str) -> bool {
        self.org_id == org_id && self.active
    }
}

/// Build the Valkey key for a Metal V2 worker node's capacity snapshot.
pub fn metal_capacity_key(node_name: &str) -> String {
    format!("cw:hot:metal:cap:v1:{node_name}")
}

#[derive(Debug, thiserror::Error)]
pub enum HotCacheError {
    #[error("valkey operation timed out")]
    Timeout,
    #[error("valkey io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("valkey protocol error: {0}")]
    Protocol(String),
    #[error("valkey server error: {0}")]
    Server(String),
    #[error("valkey value exceeds maximum size")]
    ValueTooLarge,
}

impl HotCacheError {
    fn is_retryable_on_reused_conn(&self) -> bool {
        match self {
            Self::Io(_) => true,
            Self::Protocol(msg) => msg == "unexpected EOF",
            Self::Server(msg) => msg.starts_with("READONLY"),
            Self::Timeout | Self::ValueTooLarge => false,
        }
    }
}

struct PooledConn {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

enum RespReply {
    Simple,
    Integer,
    Bulk(Option<String>),
    Array(Vec<Option<String>>),
}

/// Process-shared pooled RESP2 Valkey client for fail-open hot-path metadata
/// caching.
pub struct ValkeyHotCache {
    endpoint: ValkeyEndpoint,
    slots: Vec<Mutex<Option<PooledConn>>>,
    next_slot: AtomicUsize,
    io_timeout: Duration,
    circuit_open_duration: Duration,
    consecutive_failures: AtomicU32,
    circuit_open_until: StdMutex<Option<Instant>>,
    bg_writes: Arc<Semaphore>,
}

impl ValkeyHotCache {
    /// Construct a client from process environment variables. Returns `None`
    /// when no Valkey URL is configured or when the URL is invalid.
    pub fn from_env() -> Option<Self> {
        let endpoint = parse_endpoint_from_env(|k| std::env::var(k).ok())?;
        Some(Self::new(endpoint))
    }

    /// Construct a client with default pool size (8) and bounded IO timeout (100 ms).
    pub fn new(endpoint: ValkeyEndpoint) -> Self {
        Self::with_options(
            endpoint,
            DEFAULT_POOL_SIZE,
            DEFAULT_IO_TIMEOUT,
            DEFAULT_CIRCUIT_OPEN_DURATION,
        )
    }

    /// Construct a client with explicit pool size, IO timeout, and circuit-breaker
    /// open duration (primarily for tests).
    pub fn with_options(
        endpoint: ValkeyEndpoint,
        pool_size: usize,
        io_timeout: Duration,
        circuit_open_duration: Duration,
    ) -> Self {
        let count = pool_size.max(1);
        let slots = (0..count).map(|_| Mutex::new(None)).collect();
        Self {
            endpoint,
            slots,
            next_slot: AtomicUsize::new(0),
            io_timeout,
            circuit_open_duration,
            consecutive_failures: AtomicU32::new(0),
            circuit_open_until: StdMutex::new(None),
            bg_writes: Arc::new(Semaphore::new(BG_WRITE_CONCURRENCY)),
        }
    }

    /// Returns true if the circuit breaker is currently open after repeated
    /// transport/timeout failures.
    pub fn is_circuit_open(&self) -> bool {
        let now = Instant::now();
        let mut guard = self
            .circuit_open_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match *guard {
            Some(until) if now < until => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    fn record_success(&self) {
        if self.consecutive_failures.swap(0, Ordering::Relaxed) > 0 {
            let mut guard = self
                .circuit_open_until
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = None;
        }
    }

    fn record_failure(&self) {
        if self.circuit_open_duration.is_zero() {
            return;
        }
        let failures = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures >= CIRCUIT_BREAKER_FAILURE_THRESHOLD {
            let mut guard = self
                .circuit_open_until
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(Instant::now() + self.circuit_open_duration);
        }
    }

    /// Read and JSON-deserialize a cached value. Returns `None` on miss,
    /// decode failure, open circuit, or any Valkey error (fail-open).
    pub async fn get_json<T: DeserializeOwned>(&self, namespace: &str, key: &str) -> Option<T> {
        let raw = self.get_raw(namespace, key).await?;
        match serde_json::from_str::<T>(&raw) {
            Ok(value) => Some(value),
            Err(error) => {
                tracing::debug!(namespace, %error, "valkey hot cache JSON decode failed; falling back");
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_ERROR])
                    .inc();
                None
            }
        }
    }

    /// Read a raw UTF-8 string value. Returns `None` on miss, open circuit, or
    /// any Valkey error (fail-open).
    pub async fn get_raw(&self, namespace: &str, key: &str) -> Option<String> {
        if self.is_circuit_open() {
            metrics::hot_cache_valkey_total()
                .with_label_values(&[namespace, OUTCOME_BYPASS])
                .inc();
            return None;
        }
        let cmd = encode_resp_array(&["GET", key]);
        match self.round_trip(&cmd).await {
            Ok(RespReply::Bulk(Some(val))) => {
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_HIT])
                    .inc();
                Some(val)
            }
            Ok(RespReply::Bulk(None)) => {
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_MISS])
                    .inc();
                None
            }
            Ok(_) => {
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_ERROR])
                    .inc();
                None
            }
            Err(error) => {
                tracing::debug!(namespace, %error, "valkey hot cache GET failed; falling back");
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_ERROR])
                    .inc();
                None
            }
        }
    }

    /// Fetch multiple keys in a single Valkey `MGET` round-trip. Returns `None`
    /// when the circuit is open or the transport fails (fail-open); otherwise
    /// returns a `Vec<Option<String>>` aligned with `keys`.
    pub async fn mget_raw(&self, namespace: &str, keys: &[&str]) -> Option<Vec<Option<String>>> {
        if keys.is_empty() {
            return Some(Vec::new());
        }
        if self.is_circuit_open() {
            metrics::hot_cache_valkey_total()
                .with_label_values(&[namespace, OUTCOME_BYPASS])
                .inc();
            return None;
        }
        let mut parts = Vec::with_capacity(keys.len() + 1);
        parts.push("MGET");
        parts.extend_from_slice(keys);
        let cmd = encode_resp_array(&parts);
        match self.round_trip(&cmd).await {
            Ok(RespReply::Array(values)) if values.len() == keys.len() => {
                let outcome = if values.iter().all(Option::is_some) {
                    OUTCOME_HIT
                } else {
                    OUTCOME_MISS
                };
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, outcome])
                    .inc();
                Some(values)
            }
            Ok(_) => {
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_ERROR])
                    .inc();
                None
            }
            Err(error) => {
                tracing::debug!(namespace, %error, "valkey hot cache MGET failed; falling back");
                metrics::hot_cache_valkey_total()
                    .with_label_values(&[namespace, OUTCOME_ERROR])
                    .inc();
                None
            }
        }
    }

    /// Serialize `value` as JSON and write it with a bounded positive TTL.
    /// Fails open (logs at debug and returns) on any error.
    pub async fn set_json<T: Serialize>(&self, key: &str, value: &T, ttl_secs: u64) {
        if ttl_secs == 0 || self.is_circuit_open() {
            return;
        }
        let Ok(raw) = serde_json::to_string(value) else {
            return;
        };
        self.set_raw(key, &raw, ttl_secs).await;
    }

    /// Write a raw UTF-8 value with a bounded positive TTL. Fails open on error.
    pub async fn set_raw(&self, key: &str, value: &str, ttl_secs: u64) {
        if ttl_secs == 0 || value.len() > MAX_VALUE_BYTES || self.is_circuit_open() {
            return;
        }
        let ttl = ttl_secs.to_string();
        let cmd = encode_resp_array(&["SET", key, value, "EX", &ttl]);
        if let Err(error) = self.round_trip(&cmd).await {
            tracing::debug!(%error, "valkey hot cache SET failed");
        }
    }

    /// Delete one or more keys immediately. Best-effort; never returns an error
    /// to callers.
    pub async fn del_many(&self, namespace: &str, keys: &[&str]) {
        if keys.is_empty() {
            return;
        }
        metrics::hot_cache_valkey_invalidations()
            .with_label_values(&[namespace])
            .inc();
        if self.is_circuit_open() {
            return;
        }
        let mut parts = Vec::with_capacity(keys.len() + 1);
        parts.push("DEL");
        parts.extend_from_slice(keys);
        let cmd = encode_resp_array(&parts);
        if let Err(error) = self.round_trip(&cmd).await {
            tracing::debug!(namespace, %error, "valkey hot cache DEL failed");
        }
    }

    /// Delete a single key immediately.
    pub async fn del(&self, namespace: &str, key: &str) {
        self.del_many(namespace, &[key]).await;
    }

    /// Spawn a bounded background write on the current Tokio runtime.
    pub fn spawn_set_raw(self: &Arc<Self>, key: String, value: String, ttl_secs: u64) {
        if ttl_secs == 0 || value.len() > MAX_VALUE_BYTES || self.is_circuit_open() {
            return;
        }
        let Ok(permit) = self.bg_writes.clone().try_acquire_owned() else {
            return;
        };
        let cache = Arc::clone(self);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _permit = permit;
                cache.set_raw(&key, &value, ttl_secs).await;
            });
        }
    }

    /// Spawn a bounded background JSON write on the current Tokio runtime.
    pub fn spawn_set_json<T: Serialize>(self: &Arc<Self>, key: String, value: &T, ttl_secs: u64) {
        if ttl_secs == 0 || self.is_circuit_open() {
            return;
        }
        let Ok(raw) = serde_json::to_string(value) else {
            return;
        };
        self.spawn_set_raw(key, raw, ttl_secs);
    }

    /// Spawn a bounded background delete on the current Tokio runtime.
    pub fn spawn_del(self: &Arc<Self>, namespace: &'static str, key: String) {
        let Ok(permit) = self.bg_writes.clone().try_acquire_owned() else {
            return;
        };
        let cache = Arc::clone(self);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _permit = permit;
                cache.del(namespace, &key).await;
            });
        }
    }

    async fn round_trip(&self, cmd: &[u8]) -> Result<RespReply, HotCacheError> {
        let slot_idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let mut guard = self.slots[slot_idx].lock().await;
        for attempt in 0..2 {
            // Take ownership before any I/O await so dropping/cancelling this
            // future closes the socket instead of returning a half-read
            // connection to the pool.
            let (mut conn, reused) = match guard.take() {
                Some(conn) => (conn, true),
                None => match self.connect().await {
                    Ok(conn) => (conn, false),
                    Err(err) => {
                        self.record_failure();
                        return Err(err);
                    }
                },
            };
            match tokio::time::timeout(self.io_timeout, send_and_read(&mut conn, cmd)).await {
                Ok(Ok(reply)) => {
                    *guard = Some(conn);
                    self.record_success();
                    return Ok(reply);
                }
                Ok(Err(err)) => {
                    drop(conn);
                    if reused && attempt == 0 && err.is_retryable_on_reused_conn() {
                        continue;
                    }
                    self.record_failure();
                    return Err(err);
                }
                Err(_) => {
                    drop(conn);
                    self.record_failure();
                    return Err(HotCacheError::Timeout);
                }
            }
        }
        self.record_failure();
        Err(HotCacheError::Protocol("retry exhausted".to_owned()))
    }

    async fn connect(&self) -> Result<PooledConn, HotCacheError> {
        let addr = if self.endpoint.host.contains(':') {
            format!("[{}]:{}", self.endpoint.host, self.endpoint.port)
        } else {
            format!("{}:{}", self.endpoint.host, self.endpoint.port)
        };
        let stream = tokio::time::timeout(self.io_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| HotCacheError::Timeout)?
            .map_err(HotCacheError::Io)?;
        // Best-effort TCP_NODELAY; latency hint only.
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let mut conn = PooledConn {
            reader: BufReader::new(read_half),
            writer: write_half,
        };
        if let Some(password) = self.endpoint.password.as_deref() {
            let auth_cmd = match self.endpoint.username.as_deref() {
                Some(user) => encode_resp_array(&["AUTH", user, password]),
                None => encode_resp_array(&["AUTH", password]),
            };
            tokio::time::timeout(self.io_timeout, send_and_read(&mut conn, &auth_cmd))
                .await
                .map_err(|_| HotCacheError::Timeout)??;
        }
        if let Some(db) = self.endpoint.db {
            let db_str = db.to_string();
            let select_cmd = encode_resp_array(&["SELECT", &db_str]);
            tokio::time::timeout(self.io_timeout, send_and_read(&mut conn, &select_cmd))
                .await
                .map_err(|_| HotCacheError::Timeout)??;
        }
        Ok(conn)
    }
}

/// Process-global Valkey hot-path cache, initialized once from environment
/// variables (`CODEWIRE_HOT_CACHE_VALKEY_URL`, falling back to
/// `CODEWIRE_RATE_LIMIT_VALKEY_URL` / `VALKEY_RATE_LIMIT_URL`).
pub fn global_hot_cache() -> Option<&'static Arc<ValkeyHotCache>> {
    static CACHE: OnceLock<Option<Arc<ValkeyHotCache>>> = OnceLock::new();
    CACHE
        .get_or_init(|| ValkeyHotCache::from_env().map(Arc::new))
        .as_ref()
}

/// Parse the hot-cache Valkey endpoint from an arbitrary env-lookup closure.
pub fn parse_endpoint_from_env<F>(get: F) -> Option<ValkeyEndpoint>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_url = get(HOT_CACHE_VALKEY_URL_ENV)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get(VALKEY_RATE_LIMIT_URL_ENV).filter(|s| !s.trim().is_empty()))
        .or_else(|| get(VALKEY_RATE_LIMIT_URL_ALIAS_ENV).filter(|s| !s.trim().is_empty()))?;
    let password = get(HOT_CACHE_VALKEY_PASSWORD_ENV)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get(VALKEY_RATE_LIMIT_PASSWORD_ENV).filter(|s| !s.trim().is_empty()));
    match ValkeyEndpoint::parse(&raw_url, password.as_deref()) {
        Ok(ep) => Some(ep),
        Err(error) => {
            tracing::warn!(
                %error,
                "invalid Valkey URL for hot-path cache; falling back to Postgres"
            );
            None
        }
    }
}

/// Immediately invalidate a single API key hash from the global hot cache.
pub async fn invalidate_api_key_hash(key_hash: &str) {
    if let Some(cache) = global_hot_cache() {
        cache
            .del(NS_AUTH_API_KEY, &auth_api_key_key(key_hash))
            .await;
    }
}

/// Immediately invalidate multiple API key hashes from the global hot cache.
pub async fn invalidate_api_key_hashes(key_hashes: &[String]) {
    if key_hashes.is_empty() {
        return;
    }
    if let Some(cache) = global_hot_cache() {
        let keys: Vec<String> = key_hashes.iter().map(|h| auth_api_key_key(h)).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        cache.del_many(NS_AUTH_API_KEY, &refs).await;
    }
}

/// Immediately invalidate a user's org-membership entry from the global hot cache.
pub async fn invalidate_org_member(org_id: &str, user_id: &str) {
    if let Some(cache) = global_hot_cache() {
        cache
            .del(NS_ORG_MEMBER, &org_member_key(org_id, user_id))
            .await;
    }
}

/// Immediately invalidate an organization's entitlements, quotas, feature flags,
/// and active-status entries from the global hot cache.
pub async fn invalidate_org_entitlements(org_id: &str) {
    if let Some(cache) = global_hot_cache() {
        let k1 = org_entitlements_key(org_id);
        let k2 = org_active_key(org_id);
        cache.del_many(NS_ORG_ENTITLEMENTS, &[&k1, &k2]).await;
    }
}

/// Immediately invalidate a user's rate-limit override cache entry.
pub async fn invalidate_user_rate_limit_overrides(user_id: &str) {
    if let Some(cache) = global_hot_cache() {
        cache
            .del(
                NS_RATE_LIMIT_OVERRIDES,
                &user_rate_limit_overrides_key(user_id),
            )
            .await;
    }
}

/// Immediately invalidate the global rate-limit settings cache entry.
pub async fn invalidate_global_rate_limit_overrides() {
    if let Some(cache) = global_hot_cache() {
        cache
            .del(NS_RATE_LIMIT_OVERRIDES, global_rate_limit_overrides_key())
            .await;
    }
}

fn encode_resp_array(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn send_and_read(conn: &mut PooledConn, cmd: &[u8]) -> Result<RespReply, HotCacheError> {
    conn.writer.write_all(cmd).await?;
    read_resp_value(&mut conn.reader).await
}

async fn read_resp_value(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<RespReply, HotCacheError> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(HotCacheError::Protocol("unexpected EOF".to_owned()));
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return Err(HotCacheError::Protocol("empty RESP line".to_owned()));
    };
    let rest = &trimmed[1..];
    match first {
        b'+' => Ok(RespReply::Simple),
        b':' => rest
            .parse::<i64>()
            .map(|_| RespReply::Integer)
            .map_err(|e| HotCacheError::Protocol(format!("invalid RESP integer: {e}"))),
        b'-' => Err(HotCacheError::Server(rest.to_owned())),
        b'$' => read_bulk_string(reader, rest).await.map(RespReply::Bulk),
        b'*' => {
            let count: isize = rest
                .parse()
                .map_err(|e| HotCacheError::Protocol(format!("invalid RESP array len: {e}")))?;
            if count < 0 {
                return Ok(RespReply::Array(Vec::new()));
            }
            let count = usize::try_from(count)
                .map_err(|_| HotCacheError::Protocol("negative RESP array len".to_owned()))?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                match Box::pin(read_resp_value(reader)).await? {
                    RespReply::Bulk(val) => items.push(val),
                    _ => {
                        return Err(HotCacheError::Protocol(
                            "unexpected non-bulk item in MGET reply".to_owned(),
                        ));
                    }
                }
            }
            Ok(RespReply::Array(items))
        }
        other => Err(HotCacheError::Protocol(format!(
            "unsupported RESP prefix {other}"
        ))),
    }
}

async fn read_bulk_string(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    len_str: &str,
) -> Result<Option<String>, HotCacheError> {
    let len: isize = len_str
        .parse()
        .map_err(|e| HotCacheError::Protocol(format!("invalid RESP bulk len: {e}")))?;
    if len < 0 {
        return Ok(None);
    }
    let len = usize::try_from(len)
        .map_err(|_| HotCacheError::Protocol("negative RESP bulk len".to_owned()))?;
    if len > MAX_VALUE_BYTES {
        return Err(HotCacheError::ValueTooLarge);
    }
    let mut buf = vec![0_u8; len + 2];
    reader.read_exact(&mut buf).await?;
    buf.truncate(len);
    let value = String::from_utf8(buf)
        .map_err(|e| HotCacheError::Protocol(format!("invalid UTF-8 bulk: {e}")))?;
    Ok(Some(value))
}

#[cfg(test)]
#[path = "hot_cache/tests.rs"]
mod tests;
