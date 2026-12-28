//! O(1) multi-replica `(environment_id, vm_id) -> worker_node_name` route cache
//! backed by bounded in-process memory plus optional shared Valkey (#8837).
//!
//! Eliminates `O(N)` `find_vm()` worker scans on `exec`, `pause`, `resume`,
//! `snapshot`, `fork`, `stop`, and `destroy` across multi-replica orchestration
//! deployments. Valkey operations are strictly best-effort and bounded to a
//! short IO timeout so a Valkey outage degrades seamlessly to local memory +
//! persisted Postgres `sandbox_environment_backend.node_name` + deterministic
//! scan fallback.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use codewire_server_core::rate_limit::{
    VALKEY_RATE_LIMIT_PASSWORD_ENV, VALKEY_RATE_LIMIT_URL_ALIAS_ENV, VALKEY_RATE_LIMIT_URL_ENV,
    ValkeyEndpoint,
};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use super::config::MetalWorkerEndpoint;

/// Optional dedicated Valkey URL override for the metal-v2 route cache.
/// When unset, reuses `CODEWIRE_RATE_LIMIT_VALKEY_URL` / `VALKEY_RATE_LIMIT_URL`.
pub const CW_METAL_ROUTE_CACHE_VALKEY_URL_ENV: &str = "CW_METAL_ROUTE_CACHE_VALKEY_URL";

const ROUTE_CACHE_MAX_ENTRIES: usize = 16_384;
const ROUTE_CACHE_LOCAL_TTL: Duration = Duration::from_secs(600);
const ROUTE_CACHE_VALKEY_TTL_SECS: u64 = 3_600;
const ROUTE_CACHE_VALKEY_IO_TIMEOUT: Duration = Duration::from_millis(150);
const ROUTE_CACHE_VALKEY_POOL_SIZE: usize = 4;
const ROUTE_CACHE_BG_WRITE_CONCURRENCY: usize = 64;
const KEY_PREFIX_VM: &str = "cw:metal:route:vm:v2:";
const KEY_PREFIX_ENV: &str = "cw:metal:route:env:v2:";

#[derive(Clone, Debug)]
struct LocalVmEntry {
    node_name: String,
    recorded_at: Instant,
}

#[derive(Clone, Debug)]
struct LocalEnvEntry {
    vm_id: String,
    node_name: String,
    recorded_at: Instant,
}

#[derive(Default)]
struct LocalRouteMaps {
    vm_to_node: HashMap<String, LocalVmEntry>,
    env_to_route: HashMap<String, LocalEnvEntry>,
}

impl LocalRouteMaps {
    fn trim_if_needed(&mut self, now: Instant) {
        if self.vm_to_node.len() >= ROUTE_CACHE_MAX_ENTRIES {
            self.vm_to_node
                .retain(|_, entry| now.duration_since(entry.recorded_at) < ROUTE_CACHE_LOCAL_TTL);
            if self.vm_to_node.len() >= ROUTE_CACHE_MAX_ENTRIES {
                self.vm_to_node.clear();
            }
        }
        if self.env_to_route.len() >= ROUTE_CACHE_MAX_ENTRIES {
            self.env_to_route
                .retain(|_, entry| now.duration_since(entry.recorded_at) < ROUTE_CACHE_LOCAL_TTL);
            if self.env_to_route.len() >= ROUTE_CACHE_MAX_ENTRIES {
                self.env_to_route.clear();
            }
        }
    }
}

/// Shared O(1) worker route cache owned by [`super::MetalDriver`].
#[derive(Clone)]
pub(super) struct MetalRouteCache {
    local: Arc<Mutex<LocalRouteMaps>>,
    valkey: Option<Arc<ValkeyRouteClient>>,
    bg_writes: Arc<Semaphore>,
}

impl MetalRouteCache {
    /// Construct a route cache with optional Valkey backing resolved from
    /// process environment variables.
    pub(super) fn from_env() -> Self {
        let endpoint = parse_valkey_endpoint_from_env(|k| std::env::var(k).ok());
        Self::new(endpoint)
    }

    pub(super) fn new(valkey_endpoint: Option<ValkeyEndpoint>) -> Self {
        Self {
            local: Arc::new(Mutex::new(LocalRouteMaps::default())),
            valkey: valkey_endpoint.map(|ep| Arc::new(ValkeyRouteClient::new(ep))),
            bg_writes: Arc::new(Semaphore::new(ROUTE_CACHE_BG_WRITE_CONCURRENCY)),
        }
    }

    /// Record `vm_id -> node_name` in memory immediately and propagate to
    /// Valkey asynchronously on a bounded background task.
    pub(super) fn record_vm(&self, vm_id: &str, node_name: &str) {
        if vm_id.is_empty() || node_name.is_empty() {
            return;
        }
        let now = Instant::now();
        {
            let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            maps.trim_if_needed(now);
            maps.vm_to_node.insert(
                vm_id.to_owned(),
                LocalVmEntry {
                    node_name: node_name.to_owned(),
                    recorded_at: now,
                },
            );
        }
        self.spawn_valkey_set(
            format!("{KEY_PREFIX_VM}{vm_id}"),
            encode_vm_route(vm_id, node_name),
        );
    }

    /// Record `env_id -> (vm_id, node_name)` and `vm_id -> node_name` in memory
    /// immediately and propagate both to Valkey asynchronously.
    pub(super) fn record_env(&self, env_id: &str, vm_id: &str, node_name: &str) {
        if env_id.is_empty() || vm_id.is_empty() || node_name.is_empty() {
            return;
        }
        let now = Instant::now();
        {
            let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            maps.trim_if_needed(now);
            maps.env_to_route.insert(
                env_id.to_owned(),
                LocalEnvEntry {
                    vm_id: vm_id.to_owned(),
                    node_name: node_name.to_owned(),
                    recorded_at: now,
                },
            );
            maps.vm_to_node.insert(
                vm_id.to_owned(),
                LocalVmEntry {
                    node_name: node_name.to_owned(),
                    recorded_at: now,
                },
            );
        }
        self.spawn_valkey_set(
            format!("{KEY_PREFIX_ENV}{env_id}"),
            encode_env_route(env_id, vm_id, node_name),
        );
        self.spawn_valkey_set(
            format!("{KEY_PREFIX_VM}{vm_id}"),
            encode_vm_route(vm_id, node_name),
        );
    }

    /// Synchronous in-memory lookup for `vm_id -> node_name`.
    pub(super) fn get_vm_local(&self, vm_id: &str) -> Option<String> {
        let now = Instant::now();
        let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = maps.vm_to_node.get(vm_id)?;
        if now.duration_since(entry.recorded_at) >= ROUTE_CACHE_LOCAL_TTL {
            maps.vm_to_node.remove(vm_id);
            return None;
        }
        Some(entry.node_name.clone())
    }

    /// Synchronous in-memory lookup for `env_id -> (vm_id, node_name)`.
    pub(super) fn get_env_local(&self, env_id: &str) -> Option<(String, String)> {
        let now = Instant::now();
        let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = maps.env_to_route.get(env_id)?;
        if now.duration_since(entry.recorded_at) >= ROUTE_CACHE_LOCAL_TTL {
            maps.env_to_route.remove(env_id);
            return None;
        }
        Some((entry.vm_id.clone(), entry.node_name.clone()))
    }

    /// Lookup `vm_id -> node_name`, checking local memory first then Valkey on
    /// miss (populating local memory on Valkey hit).
    pub(super) async fn lookup_vm(&self, vm_id: &str) -> Option<String> {
        if let Some(node) = self.get_vm_local(vm_id) {
            return Some(node);
        }
        let valkey = self.valkey.as_ref()?;
        let raw = valkey.get(&format!("{KEY_PREFIX_VM}{vm_id}")).await?;
        let Some(node) = decode_vm_route(&raw, vm_id) else {
            tracing::warn!(
                vm_id,
                "metal-v2 route cache vm entry key mismatch or malformed; ignoring"
            );
            return None;
        };
        let now = Instant::now();
        let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        maps.trim_if_needed(now);
        maps.vm_to_node.insert(
            vm_id.to_owned(),
            LocalVmEntry {
                node_name: node.clone(),
                recorded_at: now,
            },
        );
        Some(node)
    }

    /// Lookup `env_id -> (vm_id, node_name)`, checking local memory first then
    /// Valkey on miss (populating both local maps on Valkey hit).
    pub(super) async fn lookup_env(&self, env_id: &str) -> Option<(String, String)> {
        if let Some(route) = self.get_env_local(env_id) {
            return Some(route);
        }
        let valkey = self.valkey.as_ref()?;
        let raw = valkey.get(&format!("{KEY_PREFIX_ENV}{env_id}")).await?;
        let Some((vm_id, node_name)) = decode_env_route(&raw, env_id) else {
            tracing::warn!(
                env_id,
                "metal-v2 route cache env entry key mismatch or malformed; ignoring"
            );
            return None;
        };
        let now = Instant::now();
        {
            let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            maps.trim_if_needed(now);
            maps.env_to_route.insert(
                env_id.to_owned(),
                LocalEnvEntry {
                    vm_id: vm_id.clone(),
                    node_name: node_name.clone(),
                    recorded_at: now,
                },
            );
            maps.vm_to_node.insert(
                vm_id.clone(),
                LocalVmEntry {
                    node_name: node_name.clone(),
                    recorded_at: now,
                },
            );
        }
        Some((vm_id, node_name))
    }

    /// Evict `vm_id` from local memory and Valkey (and any env pointing to it).
    pub(super) fn invalidate_vm(&self, vm_id: &str) {
        if vm_id.is_empty() {
            return;
        }
        let mut evicted_envs = Vec::new();
        {
            let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            maps.vm_to_node.remove(vm_id);
            maps.env_to_route.retain(|env_id, entry| {
                if entry.vm_id == vm_id {
                    evicted_envs.push(env_id.clone());
                    false
                } else {
                    true
                }
            });
        }
        self.spawn_valkey_del(format!("{KEY_PREFIX_VM}{vm_id}"));
        for env_id in evicted_envs {
            self.spawn_valkey_del(format!("{KEY_PREFIX_ENV}{env_id}"));
        }
    }

    /// Evict `env_id` from local memory and Valkey.
    pub(super) fn invalidate_env(&self, env_id: &str) {
        if env_id.is_empty() {
            return;
        }
        {
            let mut maps = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            maps.env_to_route.remove(env_id);
        }
        self.spawn_valkey_del(format!("{KEY_PREFIX_ENV}{env_id}"));
    }

    fn spawn_valkey_set(&self, key: String, value: String) {
        let Some(valkey) = self.valkey.clone() else {
            return;
        };
        let Ok(permit) = self.bg_writes.clone().try_acquire_owned() else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _permit = permit;
                valkey
                    .set_ex(&key, &value, ROUTE_CACHE_VALKEY_TTL_SECS)
                    .await;
            });
        }
    }

    fn spawn_valkey_del(&self, key: String) {
        let Some(valkey) = self.valkey.clone() else {
            return;
        };
        let Ok(permit) = self.bg_writes.clone().try_acquire_owned() else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _permit = permit;
                valkey.del(&key).await;
            });
        }
    }
}

/// Resolve a `node_name` to its configured endpoint index in `endpoints`.
pub(super) fn endpoint_index_by_node_name(
    endpoints: &[MetalWorkerEndpoint],
    node_name: &str,
) -> Option<usize> {
    let trimmed = node_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    endpoints.iter().position(|ep| ep.node_name == trimmed)
}

fn encode_vm_route(vm_id: &str, node_name: &str) -> String {
    format!("{vm_id}\t{node_name}")
}

fn decode_vm_route(raw: &str, expected_vm_id: &str) -> Option<String> {
    let (stored_vm_id, node_name) = raw.split_once('\t')?;
    if stored_vm_id != expected_vm_id || node_name.is_empty() || node_name.contains('\t') {
        return None;
    }
    Some(node_name.to_owned())
}

fn encode_env_route(env_id: &str, vm_id: &str, node_name: &str) -> String {
    format!("{env_id}\t{vm_id}\t{node_name}")
}

fn decode_env_route(raw: &str, expected_env_id: &str) -> Option<(String, String)> {
    let mut parts = raw.split('\t');
    let stored_env_id = parts.next()?;
    let vm_id = parts.next()?;
    let node_name = parts.next()?;
    if parts.next().is_some()
        || stored_env_id != expected_env_id
        || vm_id.is_empty()
        || node_name.is_empty()
    {
        return None;
    }
    Some((vm_id.to_owned(), node_name.to_owned()))
}

pub(super) fn parse_valkey_endpoint_from_env<F>(get: F) -> Option<ValkeyEndpoint>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_url = get(CW_METAL_ROUTE_CACHE_VALKEY_URL_ENV)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get(VALKEY_RATE_LIMIT_URL_ENV).filter(|s| !s.trim().is_empty()))
        .or_else(|| get(VALKEY_RATE_LIMIT_URL_ALIAS_ENV).filter(|s| !s.trim().is_empty()))?;
    let password = get(VALKEY_RATE_LIMIT_PASSWORD_ENV).filter(|s| !s.trim().is_empty());
    match ValkeyEndpoint::parse(&raw_url, password.as_deref()) {
        Ok(ep) => Some(ep),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "invalid Valkey URL for metal-v2 route cache; running with in-memory route cache only"
            );
            None
        }
    }
}

struct PooledConn {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

/// Minimal pooled RESP2 client for best-effort `GET`/`SETEX`/`DEL` route cache
/// operations with bounded 150 ms IO timeout and automatic reconnect on drop.
struct ValkeyRouteClient {
    endpoint: ValkeyEndpoint,
    slots: Vec<tokio::sync::Mutex<Option<PooledConn>>>,
    next_slot: std::sync::atomic::AtomicUsize,
}

impl ValkeyRouteClient {
    fn new(endpoint: ValkeyEndpoint) -> Self {
        Self::with_pool_size(endpoint, ROUTE_CACHE_VALKEY_POOL_SIZE)
    }

    fn with_pool_size(endpoint: ValkeyEndpoint, pool_size: usize) -> Self {
        let count = pool_size.max(1);
        let slots = (0..count).map(|_| tokio::sync::Mutex::new(None)).collect();
        Self {
            endpoint,
            slots,
            next_slot: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    async fn get(&self, key: &str) -> Option<String> {
        let cmd = encode_resp_array(&["GET", key]);
        match self.round_trip(&cmd).await {
            Ok(RespReply::Bulk(Some(val))) => Some(val),
            Ok(_) => None,
            Err(err) => {
                tracing::debug!(error = %err, "metal-v2 route cache Valkey GET missed");
                None
            }
        }
    }

    async fn set_ex(&self, key: &str, value: &str, ttl_secs: u64) {
        let ttl = ttl_secs.to_string();
        let cmd = encode_resp_array(&["SET", key, value, "EX", &ttl]);
        if let Err(err) = self.round_trip(&cmd).await {
            tracing::debug!(error = %err, "metal-v2 route cache Valkey SET failed");
        }
    }

    async fn del(&self, key: &str) {
        let cmd = encode_resp_array(&["DEL", key]);
        if let Err(err) = self.round_trip(&cmd).await {
            tracing::debug!(error = %err, "metal-v2 route cache Valkey DEL failed");
        }
    }

    async fn round_trip(&self, cmd: &[u8]) -> Result<RespReply, String> {
        let slot_idx = self
            .next_slot
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % self.slots.len();
        let mut guard = self.slots[slot_idx].lock().await;
        for attempt in 0..2 {
            // Take ownership before any I/O await so dropping/cancelling this
            // future closes the socket instead of returning a half-read
            // connection to the pool.
            let (mut conn, reused) = match guard.take() {
                Some(conn) => (conn, true),
                None => (self.connect().await?, false),
            };
            match tokio::time::timeout(ROUTE_CACHE_VALKEY_IO_TIMEOUT, send_and_read(&mut conn, cmd))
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
                    return Err("valkey route cache timeout".to_owned());
                }
            }
        }
        Err("valkey route cache retry exhausted".to_owned())
    }

    async fn connect(&self) -> Result<PooledConn, String> {
        let addr = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let stream = tokio::time::timeout(ROUTE_CACHE_VALKEY_IO_TIMEOUT, TcpStream::connect(&addr))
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
        if let Some(password) = self.endpoint.password.as_deref() {
            let auth_cmd = match self.endpoint.username.as_deref() {
                Some(user) => encode_resp_array(&["AUTH", user, password]),
                None => encode_resp_array(&["AUTH", password]),
            };
            tokio::time::timeout(
                ROUTE_CACHE_VALKEY_IO_TIMEOUT,
                send_and_read(&mut conn, &auth_cmd),
            )
            .await
            .map_err(|_| "valkey AUTH timeout".to_owned())??;
        }
        if let Some(db) = self.endpoint.db {
            let db_str = db.to_string();
            let select_cmd = encode_resp_array(&["SELECT", &db_str]);
            tokio::time::timeout(
                ROUTE_CACHE_VALKEY_IO_TIMEOUT,
                send_and_read(&mut conn, &select_cmd),
            )
            .await
            .map_err(|_| "valkey SELECT timeout".to_owned())??;
        }
        Ok(conn)
    }
}

enum RespReply {
    Simple,
    Integer,
    Bulk(Option<String>),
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

async fn send_and_read(conn: &mut PooledConn, cmd: &[u8]) -> Result<RespReply, String> {
    conn.writer
        .write_all(cmd)
        .await
        .map_err(|e| format!("valkey write: {e}"))?;
    let mut line = String::new();
    let n = conn
        .reader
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
        b'+' => Ok(RespReply::Simple),
        b':' => rest
            .parse::<i64>()
            .map(|_| RespReply::Integer)
            .map_err(|e| format!("invalid RESP integer: {e}")),
        b'-' => Err(format!("valkey server error: {rest}")),
        b'$' => {
            let len: isize = rest
                .parse()
                .map_err(|e| format!("invalid RESP bulk len: {e}"))?;
            if len < 0 {
                return Ok(RespReply::Bulk(None));
            }
            let len = usize::try_from(len).map_err(|_| "negative RESP len".to_owned())?;
            let mut buf = vec![0_u8; len + 2];
            conn.reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("valkey read bulk: {e}"))?;
            buf.truncate(len);
            let value = String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 bulk: {e}"))?;
            Ok(RespReply::Bulk(Some(value)))
        }
        other => Err(format!("unsupported RESP prefix {other}")),
    }
}

#[cfg(test)]
#[path = "route_cache_tests.rs"]
mod tests;
