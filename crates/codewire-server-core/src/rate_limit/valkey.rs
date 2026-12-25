//! Valkey (Redis-protocol) fixed-window rate limiter with fail-closed Postgres
//! fallback (#8613).
//!
//! Uses a lightweight, zero-dependency RESP2 client over `tokio::net::TcpStream`
//! with atomic `EVAL` Lua scripts so hot-path sandbox create/start rate limits
//! run without synchronous Postgres writes. When Valkey is unconfigured or
//! unreachable, callers fall back cleanly to the Postgres batched counter
//! (which itself fails closed on database errors).

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use super::batch::{
    take_for_org_batched_with_default, take_for_user_batched_with_default,
    take_for_user_in_org_batched_with_default,
};
use super::{Decision, Limit, counted};

/// Primary environment variable configuring the Valkey rate-limit endpoint.
pub const VALKEY_RATE_LIMIT_URL_ENV: &str = "CODEWIRE_RATE_LIMIT_VALKEY_URL";
/// Alternate environment variable alias for the Valkey rate-limit endpoint.
pub const VALKEY_RATE_LIMIT_URL_ALIAS_ENV: &str = "VALKEY_RATE_LIMIT_URL";
/// Optional password override when mounted from a separate Kubernetes Secret.
pub const VALKEY_RATE_LIMIT_PASSWORD_ENV: &str = "CODEWIRE_RATE_LIMIT_VALKEY_PASSWORD";

const DEFAULT_VALKEY_PORT: u16 = 6379;
const DEFAULT_POOL_SIZE: usize = 8;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_millis(200);
const KEY_NAMESPACE_PREFIX: &str = "cw:rl:";

const OUTCOME_HIT: &str = "hit";
const OUTCOME_FALLBACK: &str = "fallback";

/// Atomic fixed-window counter script for a single key.
///
/// Increments `KEYS[1]`, sets `PEXPIRE` on first arrival (and heals any key
/// missing a TTL after a crash between `INCR` and `PEXPIRE`), and returns
/// `{count, pttl_ms}`.
const FIXED_WINDOW_LUA: &str = r#"local c = redis.call('INCR', KEYS[1])
if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local t = redis.call('PTTL', KEYS[1])
if t < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) t = tonumber(ARGV[1]) end
return {c, t}"#;

/// Atomic fixed-window counter script for two keys (for example, per-minute
/// burst and per-hour quota on sandbox create) in a single Valkey round-trip.
///
/// Both keys always increment, matching the Postgres fixed-window semantics
/// where refused requests still count without extending the window TTL.
const FIXED_WINDOW_PAIR_LUA: &str = r#"local c1 = redis.call('INCR', KEYS[1])
if c1 == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local t1 = redis.call('PTTL', KEYS[1])
if t1 < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) t1 = tonumber(ARGV[1]) end
local c2 = redis.call('INCR', KEYS[2])
if c2 == 1 then redis.call('PEXPIRE', KEYS[2], ARGV[2]) end
local t2 = redis.call('PTTL', KEYS[2])
if t2 < 0 then redis.call('PEXPIRE', KEYS[2], ARGV[2]) t2 = tonumber(ARGV[2]) end
return {c1, t1, c2, t2}"#;

/// Atomic fixed-window counter script for N keys (for example, per-user and
/// per-org burst + hourly buckets) in a single Valkey round-trip.
const FIXED_WINDOW_MANY_LUA: &str = r#"local res = {}
for i = 1, #KEYS do
  local c = redis.call('INCR', KEYS[i])
  if c == 1 then redis.call('PEXPIRE', KEYS[i], ARGV[i]) end
  local t = redis.call('PTTL', KEYS[i])
  if t < 0 then redis.call('PEXPIRE', KEYS[i], ARGV[i]) t = tonumber(ARGV[i]) end
  res[#res + 1] = c
  res[#res + 1] = t
end
return res"#;

#[derive(Debug, thiserror::Error)]
pub enum ValkeyRateLimitError {
    #[error("invalid valkey url: {0}")]
    InvalidUrl(&'static str),
    #[error("valkey operation timed out")]
    Timeout,
    #[error("valkey io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("valkey protocol error: {0}")]
    Protocol(String),
    #[error("valkey server error: {0}")]
    Server(String),
}

impl ValkeyRateLimitError {
    /// Bounded Prometheus error-kind label for `codewire_rate_limit_valkey_errors_total`.
    pub const fn metric_kind(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_url",
            Self::Timeout => "timeout",
            Self::Io(_) => "io",
            Self::Protocol(_) => "protocol",
            Self::Server(_) => "server",
        }
    }

    /// Whether a failure on an already-established pooled socket likely means
    /// the peer closed an idle connection or failed over to a new primary.
    fn is_retryable_on_reused_conn(&self) -> bool {
        match self {
            Self::Io(_) => true,
            Self::Protocol(msg) => msg == "unexpected EOF",
            Self::Server(msg) => msg.starts_with("READONLY"),
            Self::InvalidUrl(_) | Self::Timeout => false,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ValkeyEndpoint {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: Option<u8>,
}

impl fmt::Debug for ValkeyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValkeyEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("db", &self.db)
            .finish()
    }
}

impl ValkeyEndpoint {
    /// Parses `valkey://[user:pass@]host[:port][/db]` or `redis://...`.
    pub fn parse(raw: &str, password_override: Option<&str>) -> Result<Self, ValkeyRateLimitError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("valkey://")
            .or_else(|| trimmed.strip_prefix("redis://"))
            .ok_or(ValkeyRateLimitError::InvalidUrl(
                "scheme must be valkey:// or redis://",
            ))?;
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (rest, None),
        };
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let (username, mut password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((user, pass)) => (
                    (!user.is_empty()).then(|| user.to_owned()),
                    (!pass.is_empty()).then(|| pass.to_owned()),
                ),
                None => (None, (!u.is_empty()).then(|| u.to_owned())),
            },
            None => (None, None),
        };
        if let Some(override_pass) = password_override
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            password = Some(override_pass.to_owned());
        }
        let (host, port) = parse_host_port(hostport)?;
        let db = match path.map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => {
                let parsed = p
                    .parse::<u8>()
                    .map_err(|_| ValkeyRateLimitError::InvalidUrl("invalid db index"))?;
                Some(parsed)
            }
            None => None,
        };
        Ok(Self {
            host,
            port,
            username,
            password,
            db,
        })
    }

    fn socket_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_host_port(hostport: &str) -> Result<(String, u16), ValkeyRateLimitError> {
    if hostport.is_empty() {
        return Err(ValkeyRateLimitError::InvalidUrl("missing host"));
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or(ValkeyRateLimitError::InvalidUrl("unclosed IPv6 host"))?;
        if host.is_empty() {
            return Err(ValkeyRateLimitError::InvalidUrl("empty IPv6 host"));
        }
        let port = match after {
            "" => DEFAULT_VALKEY_PORT,
            p => p
                .strip_prefix(':')
                .ok_or(ValkeyRateLimitError::InvalidUrl("invalid IPv6 port"))?
                .parse::<u16>()
                .map_err(|_| ValkeyRateLimitError::InvalidUrl("invalid port"))?,
        };
        return Ok((host.to_owned(), port));
    }
    match hostport.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| ValkeyRateLimitError::InvalidUrl("invalid port"))?;
            Ok((host.to_owned(), port))
        }
        _ => Ok((hostport.to_owned(), DEFAULT_VALKEY_PORT)),
    }
}

struct PooledConn {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl PooledConn {
    async fn connect(endpoint: &ValkeyEndpoint) -> Result<Self, ValkeyRateLimitError> {
        let stream = TcpStream::connect(endpoint.socket_addr()).await?;
        let _ = stream.set_nodelay(true); // Best-effort low-latency option; failure is non-fatal.
        let (read_half, write_half) = stream.into_split();
        let mut conn = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        };
        if let Some(password) = endpoint.password.as_deref() {
            match endpoint.username.as_deref() {
                Some(user) => conn.send_command(&["AUTH", user, password]).await?,
                None => conn.send_command(&["AUTH", password]).await?,
            }
            conn.read_ok().await?;
        }
        if let Some(db) = endpoint.db
            && db != 0
        {
            let db_str = db.to_string();
            conn.send_command(&["SELECT", &db_str]).await?;
            conn.read_ok().await?;
        }
        Ok(conn)
    }

    async fn send_command(&mut self, args: &[&str]) -> Result<(), ValkeyRateLimitError> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for arg in args {
            buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            buf.extend_from_slice(arg.as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        self.writer.write_all(&buf).await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn read_line(&mut self) -> Result<String, ValkeyRateLimitError> {
        let mut line = String::new();
        let bytes = self.reader.read_line(&mut line).await?;
        if bytes == 0 {
            return Err(ValkeyRateLimitError::Protocol("unexpected EOF".to_owned()));
        }
        if line.ends_with("\r\n") {
            line.truncate(line.len() - 2);
        } else if line.ends_with('\n') {
            line.truncate(line.len() - 1);
        }
        Ok(line)
    }

    async fn read_ok(&mut self) -> Result<(), ValkeyRateLimitError> {
        let line = self.read_line().await?;
        if line.starts_with('+') {
            Ok(())
        } else if let Some(err) = line.strip_prefix('-') {
            Err(ValkeyRateLimitError::Server(err.to_owned()))
        } else {
            Err(ValkeyRateLimitError::Protocol(format!(
                "expected simple string, got {line:?}"
            )))
        }
    }

    async fn read_i64(&mut self) -> Result<i64, ValkeyRateLimitError> {
        let line = self.read_line().await?;
        if let Some(val) = line.strip_prefix(':') {
            val.parse::<i64>().map_err(|_| {
                ValkeyRateLimitError::Protocol(format!("invalid integer reply {line:?}"))
            })
        } else if let Some(len_str) = line.strip_prefix('$') {
            let len = len_str.parse::<usize>().map_err(|_| {
                ValkeyRateLimitError::Protocol(format!("invalid bulk length {line:?}"))
            })?;
            let mut body = vec![0u8; len + 2];
            self.reader.read_exact(&mut body).await?;
            let text = std::str::from_utf8(&body[..len])
                .map_err(|_| ValkeyRateLimitError::Protocol("non-utf8 bulk reply".to_owned()))?;
            text.parse::<i64>().map_err(|_| {
                ValkeyRateLimitError::Protocol(format!("invalid integer bulk reply {text:?}"))
            })
        } else if let Some(err) = line.strip_prefix('-') {
            Err(ValkeyRateLimitError::Server(err.to_owned()))
        } else {
            Err(ValkeyRateLimitError::Protocol(format!(
                "expected integer reply, got {line:?}"
            )))
        }
    }

    async fn eval_fixed_window(
        &mut self,
        key: &str,
        window_ms: i64,
    ) -> Result<(i64, i64), ValkeyRateLimitError> {
        let window_ms_str = window_ms.to_string();
        self.send_command(&["EVAL", FIXED_WINDOW_LUA, "1", key, &window_ms_str])
            .await?;
        let header = self.read_line().await?;
        if let Some(err) = header.strip_prefix('-') {
            return Err(ValkeyRateLimitError::Server(err.to_owned()));
        }
        if header != "*2" {
            return Err(ValkeyRateLimitError::Protocol(format!(
                "expected *2 array reply, got {header:?}"
            )));
        }
        let count = self.read_i64().await?;
        let pttl_ms = self.read_i64().await?;
        Ok((count, pttl_ms))
    }

    async fn eval_fixed_window_pair(
        &mut self,
        first_key: &str,
        first_window_ms: i64,
        second_key: &str,
        second_window_ms: i64,
    ) -> Result<((i64, i64), (i64, i64)), ValkeyRateLimitError> {
        let first_ms_str = first_window_ms.to_string();
        let second_ms_str = second_window_ms.to_string();
        self.send_command(&[
            "EVAL",
            FIXED_WINDOW_PAIR_LUA,
            "2",
            first_key,
            second_key,
            &first_ms_str,
            &second_ms_str,
        ])
        .await?;
        let header = self.read_line().await?;
        if let Some(err) = header.strip_prefix('-') {
            return Err(ValkeyRateLimitError::Server(err.to_owned()));
        }
        if header != "*4" {
            return Err(ValkeyRateLimitError::Protocol(format!(
                "expected *4 array reply, got {header:?}"
            )));
        }
        let c1 = self.read_i64().await?;
        let t1 = self.read_i64().await?;
        let c2 = self.read_i64().await?;
        let t2 = self.read_i64().await?;
        Ok(((c1, t1), (c2, t2)))
    }

    async fn eval_fixed_window_many(
        &mut self,
        items: &[(String, i64)],
    ) -> Result<Vec<(i64, i64)>, ValkeyRateLimitError> {
        let numkeys = items.len().to_string();
        let windows: Vec<String> = items.iter().map(|(_, ms)| ms.to_string()).collect();
        let mut args: Vec<&str> = Vec::with_capacity(3 + items.len() * 2);
        args.push("EVAL");
        args.push(FIXED_WINDOW_MANY_LUA);
        args.push(&numkeys);
        for (key, _) in items {
            args.push(key.as_str());
        }
        for window in &windows {
            args.push(window.as_str());
        }
        self.send_command(&args).await?;
        let header = self.read_line().await?;
        if let Some(err) = header.strip_prefix('-') {
            return Err(ValkeyRateLimitError::Server(err.to_owned()));
        }
        let expected = format!("*{}", items.len() * 2);
        if header != expected {
            return Err(ValkeyRateLimitError::Protocol(format!(
                "expected {expected} array reply, got {header:?}"
            )));
        }
        let mut out = Vec::with_capacity(items.len());
        for _ in 0..items.len() {
            let count = self.read_i64().await?;
            let pttl_ms = self.read_i64().await?;
            out.push((count, pttl_ms));
        }
        Ok(out)
    }
}

fn decision_from_valkey(
    raw_count: i64,
    pttl_ms: i64,
    effective_max: i32,
    now: OffsetDateTime,
) -> Decision {
    let count = i32::try_from(raw_count).unwrap_or(i32::MAX);
    let ttl_ms = pttl_ms.max(0);
    let resets_at = now + time::Duration::milliseconds(ttl_ms);
    Decision {
        allowed: count <= effective_max,
        count,
        max: effective_max,
        resets_at,
    }
}

/// Pooled Valkey rate-limit client with strict per-call timeouts.
pub struct ValkeyRateLimiter {
    endpoint: ValkeyEndpoint,
    slots: Vec<Arc<Mutex<Option<PooledConn>>>>,
    next_slot: AtomicUsize,
    io_timeout: Duration,
}

impl ValkeyRateLimiter {
    /// Creates a new pooled Valkey rate-limit client.
    pub fn new(endpoint: ValkeyEndpoint) -> Self {
        Self::with_options(endpoint, DEFAULT_POOL_SIZE, DEFAULT_IO_TIMEOUT)
    }

    /// Creates a client with explicit pool size and per-operation timeout.
    pub fn with_options(endpoint: ValkeyEndpoint, pool_size: usize, io_timeout: Duration) -> Self {
        let count = pool_size.max(1);
        let slots = (0..count).map(|_| Arc::new(Mutex::new(None))).collect();
        Self {
            endpoint,
            slots,
            next_slot: AtomicUsize::new(0),
            io_timeout,
        }
    }

    /// Reads Valkey rate-limit configuration from the process environment.
    /// Returns `None` when no Valkey URL is configured so deployments without
    /// Valkey keep using Postgres with zero startup breaks.
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var(VALKEY_RATE_LIMIT_URL_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var(VALKEY_RATE_LIMIT_URL_ALIAS_ENV)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })?;
        let password_override = std::env::var(VALKEY_RATE_LIMIT_PASSWORD_ENV).ok();
        match ValkeyEndpoint::parse(&raw, password_override.as_deref()) {
            Ok(endpoint) => {
                tracing::info!(
                    host = %endpoint.host,
                    port = endpoint.port,
                    "valkey hot-path rate limiter enabled"
                );
                Some(Self::new(endpoint))
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "invalid valkey rate-limit url; falling back to postgres rate limits"
                );
                None
            }
        }
    }

    /// Runs `op` against a pooled connection within `self.io_timeout`,
    /// reconnecting once if an idle reused connection fails with EOF, IO, or
    /// `READONLY` (rolling restart / Sentinel failover).
    async fn run_pooled<T, F>(&self, mut op: F) -> Result<T, ValkeyRateLimitError>
    where
        F: for<'a> FnMut(
            &'a mut PooledConn,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, ValkeyRateLimitError>> + Send + 'a>,
        >,
    {
        let idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let slot = &self.slots[idx];
        let mut guard = slot.lock().await;

        let result = tokio::time::timeout(self.io_timeout, async {
            let reused = guard.is_some();
            if guard.is_none() {
                *guard = Some(PooledConn::connect(&self.endpoint).await?);
            }
            let conn = guard
                .as_mut()
                .ok_or_else(|| ValkeyRateLimitError::Protocol("missing connection".to_owned()))?;
            match op(conn).await {
                Ok(val) => Ok(val),
                Err(err) if reused && err.is_retryable_on_reused_conn() => {
                    *guard = None;
                    *guard = Some(PooledConn::connect(&self.endpoint).await?);
                    let fresh = guard.as_mut().ok_or_else(|| {
                        ValkeyRateLimitError::Protocol("missing connection".to_owned())
                    })?;
                    op(fresh).await
                }
                Err(err) => Err(err),
            }
        })
        .await;

        match result {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => {
                *guard = None;
                Err(err)
            }
            Err(_) => {
                *guard = None;
                Err(ValkeyRateLimitError::Timeout)
            }
        }
    }

    /// Atomically increments `limit` for `user_id` and evaluates it against
    /// `effective_max`.
    pub async fn take(
        &self,
        limit: &Limit,
        user_id: &str,
        effective_max: i32,
    ) -> Result<Decision, ValkeyRateLimitError> {
        let key = format!("{KEY_NAMESPACE_PREFIX}{}", limit.key(user_id));
        let window_ms = limit.window_secs.saturating_mul(1_000).max(1_000);
        let (raw_count, pttl_ms) = self
            .run_pooled(|conn| {
                let key = key.clone();
                Box::pin(async move { conn.eval_fixed_window(&key, window_ms).await })
            })
            .await?;
        let now = OffsetDateTime::now_utc();
        Ok(decision_from_valkey(raw_count, pttl_ms, effective_max, now))
    }

    /// Atomically increments two limits for `user_id` (such as per-minute burst
    /// and per-hour quota) in one Valkey round-trip.
    pub async fn take_pair(
        &self,
        first: (&Limit, i32),
        second: (&Limit, i32),
        user_id: &str,
    ) -> Result<(Decision, Decision), ValkeyRateLimitError> {
        let first_key = format!("{KEY_NAMESPACE_PREFIX}{}", first.0.key(user_id));
        let first_window_ms = first.0.window_secs.saturating_mul(1_000).max(1_000);
        let second_key = format!("{KEY_NAMESPACE_PREFIX}{}", second.0.key(user_id));
        let second_window_ms = second.0.window_secs.saturating_mul(1_000).max(1_000);

        let ((c1, t1), (c2, t2)) = self
            .run_pooled(|conn| {
                let first_key = first_key.clone();
                let second_key = second_key.clone();
                Box::pin(async move {
                    conn.eval_fixed_window_pair(
                        &first_key,
                        first_window_ms,
                        &second_key,
                        second_window_ms,
                    )
                    .await
                })
            })
            .await?;
        let now = OffsetDateTime::now_utc();
        Ok((
            decision_from_valkey(c1, t1, first.1, now),
            decision_from_valkey(c2, t2, second.1, now),
        ))
    }

    /// Atomically increments `items` (`(key_without_namespace, window_secs, effective_max)`)
    /// in a single Valkey round-trip.
    pub async fn take_many(
        &self,
        items: &[(String, i64, i32)],
    ) -> Result<Vec<Decision>, ValkeyRateLimitError> {
        let prepared: Vec<(String, i64)> = items
            .iter()
            .map(|(key, window_secs, _)| {
                (
                    format!("{KEY_NAMESPACE_PREFIX}{key}"),
                    window_secs.saturating_mul(1_000).max(1_000),
                )
            })
            .collect();
        let results = self
            .run_pooled(|conn| {
                let prepared = prepared.clone();
                Box::pin(async move { conn.eval_fixed_window_many(&prepared).await })
            })
            .await?;
        let now = OffsetDateTime::now_utc();
        Ok(results
            .into_iter()
            .zip(items.iter())
            .map(|((count, pttl_ms), (_, _, effective_max))| {
                decision_from_valkey(count, pttl_ms, *effective_max, now)
            })
            .collect())
    }
}

/// Exposes Valkey hit/fallback series at zero for hot-path limits before any
/// traffic arrives, so Prometheus `increase()` alerts see the first event.
pub fn expose_valkey_limits(limits: &[&Limit]) {
    let total = crate::metrics::rate_limit_valkey_total();
    for limit in limits {
        total.with_label_values(&[limit.name, OUTCOME_HIT]);
        total.with_label_values(&[limit.name, OUTCOME_FALLBACK]);
    }
}

fn record_valkey_hit(limit: &Limit) {
    crate::metrics::rate_limit_valkey_total()
        .with_label_values(&[limit.name, OUTCOME_HIT])
        .inc();
}

fn record_valkey_fallback(limit: &Limit) {
    crate::metrics::rate_limit_valkey_total()
        .with_label_values(&[limit.name, OUTCOME_FALLBACK])
        .inc();
}

fn record_valkey_error(limit: &Limit, error: &ValkeyRateLimitError) {
    crate::metrics::rate_limit_valkey_errors()
        .with_label_values(&[limit.name, error.metric_kind()])
        .inc();
}

/// Process-wide lazily initialized Valkey rate limiter configured via
/// `CODEWIRE_RATE_LIMIT_VALKEY_URL` (or `VALKEY_RATE_LIMIT_URL`).
pub fn global_valkey_rate_limiter() -> Option<&'static ValkeyRateLimiter> {
    static LIMITER: OnceLock<Option<ValkeyRateLimiter>> = OnceLock::new();
    LIMITER.get_or_init(ValkeyRateLimiter::from_env).as_ref()
}

/// Counts one request by `user_id` against `limit` via Valkey when configured
/// and healthy, falling back cleanly to Postgres (fail-closed) whenever Valkey
/// is unconfigured or unavailable (#8613).
pub async fn take_for_user_with_valkey_fallback(
    valkey: Option<&ValkeyRateLimiter>,
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
    effective_max: i32,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    if let Some(client) = valkey {
        match client.take(limit, user_id, effective_max).await {
            Ok(decision) => {
                record_valkey_hit(limit);
                return counted(limit, Ok(decision));
            }
            Err(error) => {
                record_valkey_error(limit, &error);
                tracing::warn!(
                    %error,
                    limit = limit.name,
                    "valkey rate limit unavailable; falling back to postgres"
                );
            }
        }
    }
    record_valkey_fallback(limit);
    take_for_user_batched_with_default(pool, limit, user_id, default_max).await
}

/// Counts one request by `user_id` against two limits atomically via Valkey
/// when configured and healthy, falling back cleanly to concurrent Postgres
/// counters (fail-closed) whenever Valkey is unconfigured or unavailable (#8613).
pub async fn take_pair_for_user_with_valkey_fallback(
    valkey: Option<&ValkeyRateLimiter>,
    pool: &PgPool,
    first: (&Limit, i32, i32),
    second: (&Limit, i32, i32),
    user_id: &str,
) -> Result<(Decision, Decision), sqlx::Error> {
    let (first_limit, first_effective_max, first_default_max) = first;
    let (second_limit, second_effective_max, second_default_max) = second;
    if let Some(client) = valkey {
        match client
            .take_pair(
                (first_limit, first_effective_max),
                (second_limit, second_effective_max),
                user_id,
            )
            .await
        {
            Ok((d1, d2)) => {
                record_valkey_hit(first_limit);
                record_valkey_hit(second_limit);
                let d1 = counted(first_limit, Ok(d1))?;
                let d2 = counted(second_limit, Ok(d2))?;
                return Ok((d1, d2));
            }
            Err(error) => {
                record_valkey_error(first_limit, &error);
                record_valkey_error(second_limit, &error);
                tracing::warn!(
                    %error,
                    first_limit = first_limit.name,
                    second_limit = second_limit.name,
                    "valkey paired rate limit unavailable; falling back to postgres"
                );
            }
        }
    }
    record_valkey_fallback(first_limit);
    record_valkey_fallback(second_limit);
    tokio::try_join!(
        take_for_user_batched_with_default(pool, first_limit, user_id, first_default_max),
        take_for_user_batched_with_default(pool, second_limit, user_id, second_default_max),
    )
}

/// Counts one request against both per-user and per-org buckets for `limit`
/// atomically via Valkey when configured and healthy, falling back cleanly to
/// concurrent Postgres counters (fail-closed) whenever Valkey is unconfigured
/// or unavailable. Returns `(user_decision, org_decision)`.
#[allow(clippy::too_many_arguments)]
pub async fn take_for_user_and_org_with_valkey_fallback(
    valkey: Option<&ValkeyRateLimiter>,
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
    org_id: &str,
    user_effective_max: i32,
    org_effective_max: i32,
    tier_default_max: i32,
) -> Result<(Decision, Decision), sqlx::Error> {
    if let Some(client) = valkey {
        let items = [
            (limit.key(user_id), limit.window_secs, user_effective_max),
            (limit.org_key(org_id), limit.window_secs, org_effective_max),
        ];
        match client.take_many(&items).await {
            Ok(decisions) if decisions.len() == 2 => {
                record_valkey_hit(limit);
                let user_decision = counted(limit, Ok(decisions[0]))?;
                let org_decision = counted(limit, Ok(decisions[1]))?;
                return Ok((user_decision, org_decision));
            }
            Ok(decisions) => {
                let error = ValkeyRateLimitError::Protocol(format!(
                    "expected 2 decisions from valkey, got {}",
                    decisions.len()
                ));
                record_valkey_error(limit, &error);
                tracing::warn!(
                    %error,
                    limit = limit.name,
                    "valkey user+org rate limit reply truncated; falling back to postgres"
                );
            }
            Err(error) => {
                record_valkey_error(limit, &error);
                tracing::warn!(
                    %error,
                    limit = limit.name,
                    "valkey user+org rate limit unavailable; falling back to postgres"
                );
            }
        }
    }
    record_valkey_fallback(limit);
    tokio::try_join!(
        take_for_user_in_org_batched_with_default(pool, limit, user_id, org_id, tier_default_max),
        take_for_org_batched_with_default(pool, limit, org_id, tier_default_max),
    )
}

/// Counts one request against two limits (`first`, `second`) for both `user_id`
/// and `org_id` (4 buckets) atomically in a single Valkey round-trip when
/// configured and healthy, falling back cleanly to concurrent Postgres counters
/// (fail-closed) whenever Valkey is unconfigured or unavailable.
///
/// Each tuple is `(limit, user_effective_max, org_effective_max, tier_default_max)`.
/// Returns `((first_user, second_user), (first_org, second_org))`.
pub async fn take_pair_for_user_and_org_with_valkey_fallback(
    valkey: Option<&ValkeyRateLimiter>,
    pool: &PgPool,
    first: (&Limit, i32, i32, i32),
    second: (&Limit, i32, i32, i32),
    user_id: &str,
    org_id: &str,
) -> Result<((Decision, Decision), (Decision, Decision)), sqlx::Error> {
    let (first_limit, first_user_max, first_org_max, first_tier_default) = first;
    let (second_limit, second_user_max, second_org_max, second_tier_default) = second;
    if let Some(client) = valkey {
        let items = [
            (
                first_limit.key(user_id),
                first_limit.window_secs,
                first_user_max,
            ),
            (
                second_limit.key(user_id),
                second_limit.window_secs,
                second_user_max,
            ),
            (
                first_limit.org_key(org_id),
                first_limit.window_secs,
                first_org_max,
            ),
            (
                second_limit.org_key(org_id),
                second_limit.window_secs,
                second_org_max,
            ),
        ];
        match client.take_many(&items).await {
            Ok(decisions) if decisions.len() == 4 => {
                record_valkey_hit(first_limit);
                record_valkey_hit(second_limit);
                let u1 = counted(first_limit, Ok(decisions[0]))?;
                let u2 = counted(second_limit, Ok(decisions[1]))?;
                let o1 = counted(first_limit, Ok(decisions[2]))?;
                let o2 = counted(second_limit, Ok(decisions[3]))?;
                return Ok(((u1, u2), (o1, o2)));
            }
            Ok(decisions) => {
                let error = ValkeyRateLimitError::Protocol(format!(
                    "expected 4 decisions from valkey, got {}",
                    decisions.len()
                ));
                record_valkey_error(first_limit, &error);
                record_valkey_error(second_limit, &error);
                tracing::warn!(
                    %error,
                    first_limit = first_limit.name,
                    second_limit = second_limit.name,
                    "valkey paired user+org rate limit reply truncated; falling back to postgres"
                );
            }
            Err(error) => {
                record_valkey_error(first_limit, &error);
                record_valkey_error(second_limit, &error);
                tracing::warn!(
                    %error,
                    first_limit = first_limit.name,
                    second_limit = second_limit.name,
                    "valkey paired user+org rate limit unavailable; falling back to postgres"
                );
            }
        }
    }
    record_valkey_fallback(first_limit);
    record_valkey_fallback(second_limit);
    let (u1, u2, o1, o2) = tokio::try_join!(
        take_for_user_in_org_batched_with_default(
            pool,
            first_limit,
            user_id,
            org_id,
            first_tier_default,
        ),
        take_for_user_in_org_batched_with_default(
            pool,
            second_limit,
            user_id,
            org_id,
            second_tier_default,
        ),
        take_for_org_batched_with_default(pool, first_limit, org_id, first_tier_default),
        take_for_org_batched_with_default(pool, second_limit, org_id, second_tier_default),
    )?;
    Ok(((u1, u2), (o1, o2)))
}

#[cfg(test)]
mod tests;
