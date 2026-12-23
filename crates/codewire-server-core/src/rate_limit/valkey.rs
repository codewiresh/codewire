//! Valkey (Redis-protocol) fixed-window rate limiter with fail-closed Postgres
//! fallback (#8613).
//!
//! Uses a lightweight, zero-dependency RESP2 client over `tokio::net::TcpStream`
//! with an atomic `EVAL` Lua script so hot-path sandbox create/start rate limits
//! run without synchronous Postgres writes. When Valkey is unconfigured or
//! unreachable, callers fall back cleanly to the Postgres batched counter
//! (which itself fails closed on database errors).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use super::batch::take_for_user_batched_with_default;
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

/// Atomic fixed-window counter script.
///
/// Increments `KEYS[1]`, sets `PEXPIRE` on first arrival (and heals any key
/// missing a TTL after a crash between `INCR` and `PEXPIRE`), and returns
/// `{count, pttl_ms}`.
const FIXED_WINDOW_LUA: &str = r#"local c = redis.call('INCR', KEYS[1])
if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local t = redis.call('PTTL', KEYS[1])
if t < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) t = tonumber(ARGV[1]) end
return {c, t}"#;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValkeyEndpoint {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: Option<u8>,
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
        let idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let slot = &self.slots[idx];
        let mut guard = slot.lock().await;

        let result = tokio::time::timeout(self.io_timeout, async {
            if guard.is_none() {
                *guard = Some(PooledConn::connect(&self.endpoint).await?);
            }
            let conn = guard
                .as_mut()
                .ok_or_else(|| ValkeyRateLimitError::Protocol("missing connection".to_owned()))?;
            conn.eval_fixed_window(&key, window_ms).await
        })
        .await;

        let (raw_count, pttl_ms) = match result {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                *guard = None;
                return Err(err);
            }
            Err(_) => {
                *guard = None;
                return Err(ValkeyRateLimitError::Timeout);
            }
        };

        let count = i32::try_from(raw_count).unwrap_or(i32::MAX);
        let now = OffsetDateTime::now_utc();
        let ttl_ms = pttl_ms.max(0);
        let resets_at = now + time::Duration::milliseconds(ttl_ms);
        Ok(Decision {
            allowed: count <= effective_max,
            count,
            max: effective_max,
            resets_at,
        })
    }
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
            Ok(decision) => return counted(limit, Ok(decision)),
            Err(error) => {
                tracing::warn!(
                    %error,
                    limit = limit.name,
                    "valkey rate limit unavailable; falling back to postgres"
                );
            }
        }
    }
    take_for_user_batched_with_default(pool, limit, user_id, default_max).await
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::time::Instant;

    use tokio::net::TcpListener;

    use super::*;
    use crate::rate_limit::SANDBOX_CREATE;

    #[test]
    fn parses_valkey_and_redis_urls_with_optional_auth_db_and_override() {
        let ep = ValkeyEndpoint::parse("valkey://:secret@valkey.codewire-data.svc:6379/2", None)
            .unwrap();
        assert_eq!(ep.host, "valkey.codewire-data.svc");
        assert_eq!(ep.port, 6379);
        assert_eq!(ep.username, None);
        assert_eq!(ep.password.as_deref(), Some("secret"));
        assert_eq!(ep.db, Some(2));

        let ep2 = ValkeyEndpoint::parse("redis://alice:old@127.0.0.1", Some("newpass")).unwrap();
        assert_eq!(ep2.host, "127.0.0.1");
        assert_eq!(ep2.port, 6379);
        assert_eq!(ep2.username.as_deref(), Some("alice"));
        assert_eq!(ep2.password.as_deref(), Some("newpass"));
        assert_eq!(ep2.db, None);

        assert!(ValkeyEndpoint::parse("http://127.0.0.1:6379", None).is_err());
    }

    type MockCounters = Arc<StdMutex<HashMap<String, (i64, Instant, i64)>>>;

    async fn spawn_mock_valkey(
        expected_password: Option<String>,
        fail_eval: bool,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counters: MockCounters = Arc::new(StdMutex::new(HashMap::new()));
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let counters = Arc::clone(&counters);
                let expected_password = expected_password.clone();
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut reader = BufReader::new(r);
                    let mut authed = expected_password.is_none();
                    while let Some(args) = read_resp_command(&mut reader).await {
                        if args.is_empty() {
                            continue;
                        }
                        match args[0].to_ascii_uppercase().as_str() {
                            "AUTH" => {
                                let pass = args.last().map(String::as_str);
                                if expected_password.as_deref() == pass {
                                    authed = true;
                                    let _ = w.write_all(b"+OK\r\n").await;
                                } else {
                                    let _ = w.write_all(b"-WRONGPASS invalid\r\n").await;
                                }
                            }
                            "EVAL" => {
                                if !authed {
                                    let _ = w.write_all(b"-NOAUTH required\r\n").await;
                                    continue;
                                }
                                if fail_eval {
                                    let _ = w.write_all(b"-ERR simulated failure\r\n").await;
                                    continue;
                                }
                                // EVAL script numkeys key window_ms
                                let key = args.get(3).cloned().unwrap_or_default();
                                let window_ms = args
                                    .get(4)
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .unwrap_or(60_000);
                                let (count, pttl) = {
                                    let mut map = counters.lock().unwrap();
                                    let now = Instant::now();
                                    let entry = map.entry(key).or_insert((0, now, window_ms));
                                    let elapsed_ms =
                                        i64::try_from(now.duration_since(entry.1).as_millis())
                                            .unwrap_or(0);
                                    if elapsed_ms >= entry.2 {
                                        *entry = (1, now, window_ms);
                                        (1, window_ms)
                                    } else {
                                        entry.0 += 1;
                                        (entry.0, (entry.2 - elapsed_ms).max(1))
                                    }
                                };
                                let reply = format!("*2\r\n:{count}\r\n:{pttl}\r\n");
                                let _ = w.write_all(reply.as_bytes()).await;
                            }
                            _ => {
                                let _ = w.write_all(b"+OK\r\n").await;
                            }
                        }
                    }
                });
            }
        });
        (port, handle)
    }

    async fn read_resp_command(
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    ) -> Option<Vec<String>> {
        let mut header = String::new();
        if reader.read_line(&mut header).await.ok()? == 0 {
            return None;
        }
        let n: usize = header.trim().strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(n);
        for _ in 0..n {
            let mut len_line = String::new();
            if reader.read_line(&mut len_line).await.ok()? == 0 {
                return None;
            }
            let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0u8; len + 2];
            reader.read_exact(&mut buf).await.ok()?;
            args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        Some(args)
    }

    #[tokio::test]
    async fn valkey_rate_limiter_enforces_exact_cap_with_auth() {
        let (port, server) = spawn_mock_valkey(Some("testpass".to_owned()), false).await;
        let endpoint =
            ValkeyEndpoint::parse(&format!("valkey://:testpass@127.0.0.1:{port}"), None).unwrap();
        let client = ValkeyRateLimiter::with_options(endpoint, 2, Duration::from_secs(1));

        let d1 = client.take(&SANDBOX_CREATE, "user-1", 2).await.unwrap();
        assert!(d1.allowed && d1.count == 1 && d1.max == 2);

        let d2 = client.take(&SANDBOX_CREATE, "user-1", 2).await.unwrap();
        assert!(d2.allowed && d2.count == 2 && d2.max == 2);

        let d3 = client.take(&SANDBOX_CREATE, "user-1", 2).await.unwrap();
        assert!(!d3.allowed && d3.count == 3 && d3.max == 2);

        server.abort();
    }

    #[tokio::test]
    async fn valkey_fallback_fails_closed_when_both_valkey_and_postgres_unavailable() {
        let (port, server) = spawn_mock_valkey(None, true).await;
        let endpoint = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
        let client = ValkeyRateLimiter::with_options(endpoint, 1, Duration::from_secs(1));
        let closed_pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
            .unwrap();
        closed_pool.close().await;

        let err = take_for_user_with_valkey_fallback(
            Some(&client),
            &closed_pool,
            &SANDBOX_CREATE,
            "user-fallback",
            10,
            10,
        )
        .await;
        assert!(
            err.is_err(),
            "when Valkey errors and Postgres fallback is closed, admission must fail closed"
        );
        server.abort();
    }
}
