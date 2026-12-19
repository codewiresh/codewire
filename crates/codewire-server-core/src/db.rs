//! Postgres connection pool helper.
//!
//! Wraps `sqlx::PgPool::connect` with sensible defaults matching the Go
//! side's `pgxpool`: max 25 connections, sane timeouts, lazy connection
//! verification at startup.

use std::sync::OnceLock;
use std::time::Duration;

use prometheus::{IntGaugeVec, Opts, register_int_gauge_vec};
use sqlx::PgPool;
use sqlx::postgres::{PgConnection, PgListener, PgNotification, PgPoolOptions};

/// How a service pool proves its connections are live.
///
/// sqlx's default pings every connection on every acquire. That is one extra
/// database round trip in front of every statement, which doubles the
/// latency of each query when the database is not on the same host: on
/// Production an orchestration query to the primary in another location paid
/// 74 ms instead of 37 ms. sqlx already pings each connection when it is
/// released and closes it if that fails, so a connection idle for less than
/// `reprove_after_idle` was proven live that recently and is used as is. A
/// longer-idle one is pinged first; if the ping fails it is closed and
/// replaced, and the caller never sees the failure.
///
/// A connection that dies within that window (a Postgres restart or failover
/// during active use, which fails in-flight statements anyway) fails the one
/// statement that next uses it and is then discarded on release.
///
/// The credential service uses the same check
/// (`codewire-credential-service` `runtime::database_pool_options`) with a
/// one-second window, which its many acquires per lease keep warm. Service
/// traffic is sparser: the dashboard polls every 5 to 10 seconds and the idle
/// queue hands out the longest-idle connection first, so a one-second window
/// would ping almost every statement after a quiet second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolHealth {
    /// A connection idle at least this long is pinged before it is used.
    pub reprove_after_idle: Duration,
}

impl PoolHealth {
    /// A connection released within the last 30 seconds is used without a
    /// ping. Polling traffic keeps connections inside it, and a connection
    /// lost in a database failover is still found within 30 seconds of idle.
    pub const DEFAULT: Self = Self {
        reprove_after_idle: Duration::from_secs(30),
    };
}

impl Default for PoolHealth {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How long Postgres lets a service connection sit idle inside a transaction
/// before it ends the session and rolls the transaction back (#4089).
///
/// A transaction held across an await that never finishes stays open on a
/// live connection, keeping its locks: on Dev one stalled 178 backends for at
/// least 192 s (#3927). This bounds that stall. It does not protect the
/// transaction's writes, which roll back. 60 s is about three times the longest
/// legitimate idle-in-transaction time seen (18.6 s on Production). It is set
/// on our own connections, not on the database cluster, so other roles, such
/// as the backup dump, keep their own behaviour.
const IDLE_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-statement execution timeout for pooled service connections.
/// Bounds runaway queries and prevents a half-open TCP socket from stalling a
/// connection indefinitely during a CNPG failover.
pub const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on `after_connect` primary verification and session setup.
const CONNECT_INIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on a `before_acquire` primary probe so a dead TCP socket is
/// evicted promptly instead of hanging for the Linux retransmission window.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Server-side TCP keepalive parameters applied to every pooled session so
/// Postgres detects dead clients/links within ~60s (30s + 3 * 10s).
const TCP_KEEPALIVES_IDLE_SECS: u32 = 30;
const TCP_KEEPALIVES_INTERVAL_SECS: u32 = 10;
const TCP_KEEPALIVES_COUNT: u32 = 3;

/// Default idle interval before a [`PgListener`] probes its connection to
/// detect silent TCP blackholes or standby demotion on a CNPG failover.
pub const LISTENER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Upper bound on a [`PgListener`] heartbeat probe before declaring the
/// listener connection lost and reconnecting.
pub const LISTENER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// SQL query returning `true` when the session is attached to a writable
/// primary (not a hot standby in recovery and not a read-only session).
const WRITABLE_PRIMARY_QUERY: &str = "SELECT NOT pg_is_in_recovery() \
    AND current_setting('default_transaction_read_only') <> 'on'";

/// Returns `true` when `connection` responds within [`PROBE_TIMEOUT`] and is
/// attached to a writable primary. A connection on a demoted standby
/// (SQLSTATE `25006`) or a blackholed socket returns `false` so the pool
/// closes and replaces it.
pub async fn is_writable_primary(connection: &mut PgConnection) -> bool {
    matches!(
        tokio::time::timeout(
            PROBE_TIMEOUT,
            sqlx::query_scalar::<_, bool>(WRITABLE_PRIMARY_QUERY)
                .persistent(false)
                .fetch_one(connection),
        )
        .await,
        Ok(Ok(true))
    )
}

/// Waits for the next notification on `listener`, probing the connection every
/// `heartbeat_interval` of silence with a bounded writable-primary check
/// (`probe_timeout`).
///
/// Returns `Ok(None)` when the connection was lost, the heartbeat probe timed
/// out or failed, or the backend is no longer a writable primary. Callers
/// should drop `listener`, reconnect, and resync.
pub async fn recv_with_heartbeat(
    listener: &mut PgListener,
    heartbeat_interval: Duration,
    probe_timeout: Duration,
) -> Result<Option<PgNotification>, sqlx::Error> {
    loop {
        match tokio::time::timeout(heartbeat_interval, listener.try_recv()).await {
            Ok(Ok(Some(notification))) => return Ok(Some(notification)),
            Ok(Ok(None)) => return Ok(None),
            Ok(Err(error)) => return Err(error),
            Err(_elapsed) => {
                // Any notification that arrives while the probe executes is
                // buffered by sqlx and returned by the next `try_recv()`.
                let alive = matches!(
                    tokio::time::timeout(
                        probe_timeout,
                        sqlx::query_scalar::<_, bool>(WRITABLE_PRIMARY_QUERY)
                            .persistent(false)
                            .fetch_one(&mut *listener),
                    )
                    .await,
                    Ok(Ok(true))
                );
                if !alive {
                    return Ok(None);
                }
            }
        }
    }
}

async fn configure_primary_connection(
    connection: &mut PgConnection,
    idle_transaction_timeout: Duration,
    statement_timeout: Duration,
) -> Result<(), sqlx::Error> {
    tokio::time::timeout(CONNECT_INIT_TIMEOUT, async {
        let writable_primary: bool = sqlx::query_scalar(WRITABLE_PRIMARY_QUERY)
            .persistent(false)
            .fetch_one(&mut *connection)
            .await?;
        if !writable_primary {
            return Err(sqlx::Error::Protocol(
                "refusing read-only or standby PostgreSQL connection".into(),
            ));
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET idle_in_transaction_session_timeout = '{}ms'; \
             SET statement_timeout = '{}ms'; \
             SET tcp_keepalives_idle = {TCP_KEEPALIVES_IDLE_SECS}; \
             SET tcp_keepalives_interval = {TCP_KEEPALIVES_INTERVAL_SECS}; \
             SET tcp_keepalives_count = {TCP_KEEPALIVES_COUNT};",
            idle_transaction_timeout.as_millis(),
            statement_timeout.as_millis(),
        )))
        .execute(&mut *connection)
        .await?;
        Ok(())
    })
    .await
    .map_err(|_| {
        sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "PostgreSQL connection initialization timed out",
        ))
    })?
}

/// `PgPoolOptions` for every long-running service pool: rejects read-only /
/// standby backends on connect and bounds idle transactions, statement
/// execution time, and TCP keepalives.
pub fn checked_pool_options() -> PgPoolOptions {
    checked_pool_options_with_timeouts(IDLE_TRANSACTION_TIMEOUT, STATEMENT_TIMEOUT)
}

fn checked_pool_options_with_timeouts(
    idle_transaction_timeout: Duration,
    statement_timeout: Duration,
) -> PgPoolOptions {
    PgPoolOptions::new().after_connect(move |connection, _| {
        Box::pin(configure_primary_connection(
            connection,
            idle_transaction_timeout,
            statement_timeout,
        ))
    })
}

/// A service pool's cap when [`MAX_CONNECTIONS_ENV`] is unset.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 25;

/// A service pool's pre-warmed floor when [`MIN_CONNECTIONS_ENV`] is unset.
pub const DEFAULT_MIN_CONNECTIONS: u32 = 0;

/// Caps a service's own pool ([`connect_published`]), sized per service so
/// every Pod of every service fits the database during a rollout (#6262).
pub const MAX_CONNECTIONS_ENV: &str = "DATABASE_MAX_CONNECTIONS";

/// Minimum idle/open connections kept pre-warmed in a service's own pool
/// ([`connect_published`]) so sudden traffic bursts do not pay cold TCP, TLS,
/// and SCRAM-SHA-256 connection setup simultaneously (#7140).
pub const MIN_CONNECTIONS_ENV: &str = "DATABASE_MIN_CONNECTIONS";

/// How long a pooled connection is reused. A pool hands out its
/// longest-idle connection first, so under steady traffic no connection
/// reaches the idle timeout and a pool keeps every connection a burst
/// opened. Retiring each one after two minutes lets the pool settle at the
/// concurrency it has needed lately, at the cost of one reconnect per
/// connection every two minutes (#6262).
pub const MAX_LIFETIME: Duration = Duration::from_secs(2 * 60);

/// A pool cap from its environment value: `default` when unset, otherwise a
/// whole number above zero.
pub fn max_connections(value: Option<&str>, default: u32) -> Result<u32, InvalidMaxConnections> {
    match value {
        None => Ok(default),
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|cap| *cap > 0)
            .ok_or(InvalidMaxConnections),
    }
}

/// A pool cap that is not a whole number above zero.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("a database pool cap must be a whole number above zero")]
pub struct InvalidMaxConnections;

/// A pool floor from its environment value: [`DEFAULT_MIN_CONNECTIONS`] when
/// unset, otherwise a whole number in `0..=max`.
pub fn min_connections(value: Option<&str>, max: u32) -> Result<u32, InvalidMinConnections> {
    match value {
        None => Ok(DEFAULT_MIN_CONNECTIONS),
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|floor| *floor <= max)
            .ok_or(InvalidMinConnections { max }),
    }
}

/// A pool floor that is not a whole number in `0..=max`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("a database pool minimum must be a whole number between 0 and {max}")]
pub struct InvalidMinConnections {
    pub max: u32,
}

/// The pool options every service shares, with `health` deciding when an
/// idle connection is pinged.
pub fn pool_options(health: PoolHealth) -> PgPoolOptions {
    let reprove_after_idle = health.reprove_after_idle;
    checked_pool_options()
        .max_connections(DEFAULT_MAX_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Some(Duration::from_secs(10 * 60)))
        .max_lifetime(Some(MAX_LIFETIME))
        .test_before_acquire(false)
        .before_acquire(move |connection, metadata| {
            Box::pin(async move {
                // A rejected connection is closed and replaced; the error is
                // not logged, as sqlx's own liveness check does not log it.
                Ok(metadata.idle_for < reprove_after_idle || is_writable_primary(connection).await)
            })
        })
}

/// Returns a connected pool for the given database URL.
pub async fn connect(url: &str) -> anyhow::Result<PgPool> {
    let pool = pool_options(PoolHealth::default()).connect(url).await?;
    Ok(pool)
}

/// [`connect`], capped by [`MAX_CONNECTIONS_ENV`], pre-warmed to
/// [`MIN_CONNECTIONS_ENV`], and published under `name` ([`publish_pool`]): a
/// service's own pool.
pub async fn connect_published(url: &str, name: &'static str) -> anyhow::Result<PgPool> {
    let invalid_max = |error| anyhow::anyhow!("{MAX_CONNECTIONS_ENV}: {error}");
    let cap = match std::env::var(MAX_CONNECTIONS_ENV) {
        Ok(cap) => Some(cap),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err(invalid_max(InvalidMaxConnections)),
    };
    let cap = max_connections(cap.as_deref(), DEFAULT_MAX_CONNECTIONS).map_err(invalid_max)?;
    let invalid_min = |error| anyhow::anyhow!("{MIN_CONNECTIONS_ENV}: {error}");
    let floor = match std::env::var(MIN_CONNECTIONS_ENV) {
        Ok(floor) => Some(floor),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(invalid_min(InvalidMinConnections { max: cap }));
        }
    };
    let floor = min_connections(floor.as_deref(), cap).map_err(invalid_min)?;
    let pool = pool_options(PoolHealth::default())
        .max_connections(cap)
        .min_connections(floor)
        .connect(url)
        .await?;
    publish_pool(name, &pool);
    Ok(pool)
}

/// How often [`publish_pool`] samples a pool. A pool opens connections as
/// concurrent work needs them and keeps them, so its size is the highest
/// concurrency it has met, and a second's sampling reads it (#6262).
const POOL_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

static POOL_CONNECTIONS: OnceLock<IntGaugeVec> = OnceLock::new();
static POOL_MAX_CONNECTIONS: OnceLock<IntGaugeVec> = OnceLock::new();

fn pool_connections() -> &'static IntGaugeVec {
    POOL_CONNECTIONS.get_or_init(|| {
        register_int_gauge_vec!(
            Opts::new(
                "codewire_db_pool_connections",
                "Open connections of a named database pool, idle or in use."
            ),
            &["pool", "state"]
        )
        .expect("database pool metric registration must be unique")
    })
}

fn pool_max_connections() -> &'static IntGaugeVec {
    POOL_MAX_CONNECTIONS.get_or_init(|| {
        register_int_gauge_vec!(
            Opts::new(
                "codewire_db_pool_max_connections",
                "The configured maximum of a named database pool."
            ),
            &["pool"]
        )
        .expect("database pool metric registration must be unique")
    })
}

/// Publishes `pool` on the registry `metrics` serves, sampled every second
/// until the pool closes (docs/CONFIGURATION.md, "Database pools"). `name`
/// is one of a service's fixed pool names, never an identifier.
pub fn publish_pool(name: &'static str, pool: &PgPool) {
    let pool = pool.clone();
    pool_max_connections()
        .with_label_values(&[name])
        .set(i64::from(pool.options().get_max_connections()));
    tokio::spawn(async move {
        let mut sample = tokio::time::interval(POOL_SAMPLE_INTERVAL);
        while !pool.is_closed() {
            sample.tick().await;
            let open = i64::from(pool.size());
            let idle = i64::try_from(pool.num_idle()).unwrap_or(i64::MAX);
            pool_connections()
                .with_label_values(&[name, "idle"])
                .set(idle);
            pool_connections()
                .with_label_values(&[name, "in_use"])
                .set((open - idle).max(0));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #6262: a published pool's maximum and connections are on the shared
    /// registry under its name.
    #[tokio::test]
    async fn a_published_pool_reports_its_maximum_and_connections() {
        use prometheus::{Encoder as _, TextEncoder};
        let pool = pool_options(PoolHealth::default())
            .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
            .unwrap();
        publish_pool("publish-test", &pool);
        let exposition = || {
            let mut rendered = Vec::new();
            TextEncoder::new()
                .encode(&prometheus::gather(), &mut rendered)
                .unwrap();
            String::from_utf8(rendered).unwrap()
        };
        let idle = r#"codewire_db_pool_connections{pool="publish-test",state="idle"} 0"#;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !exposition().contains(idle) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first sample is taken at once");
        // A lazy pool has opened nothing yet.
        let text = exposition();
        assert!(
            text.contains(r#"codewire_db_pool_max_connections{pool="publish-test"} 25"#),
            "{text}"
        );
        assert!(
            text.contains(r#"codewire_db_pool_connections{pool="publish-test",state="in_use"} 0"#),
            "{text}"
        );
        pool.close().await;
    }

    #[test]
    fn a_pool_cap_is_its_default_when_unset_and_otherwise_above_zero() {
        assert_eq!(max_connections(None, 25), Ok(25));
        assert_eq!(max_connections(Some("12"), 25), Ok(12));
        for invalid in ["", "0", "-1", "twelve", " 12", "4294967296"] {
            assert_eq!(
                max_connections(Some(invalid), 25),
                Err(InvalidMaxConnections),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn a_pool_floor_is_zero_when_unset_and_bounded_by_max_connections() {
        assert_eq!(min_connections(None, 100), Ok(0));
        assert_eq!(min_connections(Some("0"), 100), Ok(0));
        assert_eq!(min_connections(Some("25"), 100), Ok(25));
        assert_eq!(min_connections(Some("100"), 100), Ok(100));
        for invalid in ["", "-1", "101", "twenty", " 25", "4294967296"] {
            assert_eq!(
                min_connections(Some(invalid), 100),
                Err(InvalidMinConnections { max: 100 }),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn service_pools_do_not_ping_on_every_acquire() {
        let options = pool_options(PoolHealth::default());
        assert!(!options.get_test_before_acquire());
        assert_eq!(options.get_max_connections(), 25);
        assert_eq!(options.get_acquire_timeout(), Duration::from_secs(5));
        assert_eq!(
            options.get_idle_timeout(),
            Some(Duration::from_secs(10 * 60))
        );
        assert_eq!(options.get_max_lifetime(), Some(Duration::from_secs(120)));
        assert_eq!(
            PoolHealth::default().reprove_after_idle,
            Duration::from_secs(30)
        );
    }

    /// Round trips a statement costs through a link that delays every
    /// client-to-server write by `RTT`, measured in RTTs.
    mod database {
        use std::future::Future as _;
        use std::task::Poll;
        use std::time::Instant;

        use anyhow::{Context as _, Result, ensure};
        use sqlx::Connection as _;
        use sqlx::postgres::PgConnectOptions;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::{TcpListener, TcpStream};

        use super::*;

        const RTT: Duration = Duration::from_millis(40);

        /// A loopback proxy that holds each client write for one `RTT`
        /// before forwarding it, preserving order, so every request and
        /// reply exchange costs one `RTT`.
        async fn delayed_link(upstream: std::net::SocketAddr) -> Result<std::net::SocketAddr> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            tokio::spawn(async move {
                while let Ok((client, _)) = listener.accept().await {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        continue;
                    };
                    let (mut client_read, mut client_write) = client.into_split();
                    let (mut server_read, mut server_write) = server.into_split();
                    let (sender, mut receiver) =
                        tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                    tokio::spawn(async move {
                        let mut buffer = vec![0; 16 * 1024];
                        while let Ok(read) = client_read.read(&mut buffer).await {
                            if read == 0
                                || sender
                                    .send((Instant::now() + RTT, buffer[..read].to_vec()))
                                    .is_err()
                            {
                                break;
                            }
                        }
                    });
                    tokio::spawn(async move {
                        while let Some((due, bytes)) = receiver.recv().await {
                            tokio::time::sleep_until(due.into()).await;
                            if server_write.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        let _ = server_write.shutdown().await;
                    });
                    tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                    });
                }
            });
            Ok(address)
        }

        fn database_options() -> Result<PgConnectOptions> {
            Ok(std::env::var("TEST_DATABASE_URL")
                .context("TEST_DATABASE_URL")?
                .parse::<PgConnectOptions>()?)
        }

        async fn delayed_options() -> Result<PgConnectOptions> {
            let options = database_options()?;
            let upstream = tokio::net::lookup_host((options.get_host(), options.get_port()))
                .await?
                .next()
                .context("database address")?;
            let link = delayed_link(upstream).await?;
            Ok(options
                .host(&link.ip().to_string())
                .port(link.port())
                .ssl_mode(sqlx::postgres::PgSslMode::Disable))
        }

        /// Mean round trips per statement for `statements` serial statements
        /// on an already-open pool.
        async fn round_trips(pool: &PgPool, statements: u32) -> Result<f64> {
            let started = Instant::now();
            for _ in 0..statements {
                sqlx::query_scalar::<_, i32>("SELECT 1")
                    .fetch_one(pool)
                    .await?;
            }
            Ok(started.elapsed().as_secs_f64() / RTT.as_secs_f64() / f64::from(statements))
        }

        async fn warm(options: PgPoolOptions) -> Result<PgPool> {
            let pool = options
                .min_connections(4)
                .max_connections(4)
                .connect_with(delayed_options().await?)
                .await?;
            // Open every connection and prepare the statement on each.
            let mut held = Vec::new();
            for _ in 0..4 {
                let mut connection = pool.acquire().await?;
                sqlx::query_scalar::<_, i32>("SELECT 1")
                    .fetch_one(&mut *connection)
                    .await?;
                held.push(connection);
            }
            drop(held);
            tokio::time::sleep(RTT * 3).await;
            Ok(pool)
        }

        /// A statement on a recently used connection costs one round trip;
        /// sqlx's default costs two. A connection idle past the window is
        /// pinged again.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn recently_used_connections_skip_the_acquire_ping() -> Result<()> {
            let sqlx_default = warm(
                PgPoolOptions::new()
                    .acquire_timeout(Duration::from_secs(5))
                    .test_before_acquire(true),
            )
            .await?;
            let before = round_trips(&sqlx_default, 12).await?;
            sqlx_default.close().await;

            let shared = warm(pool_options(PoolHealth::default())).await?;
            let after = round_trips(&shared, 12).await?;
            // Polling: statements 1.5 s apart, past a one-second window but
            // well inside the shared one, use their connections as they are.
            let mut polled = 0.0;
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                polled += round_trips(&shared, 1).await? / 4.0;
            }
            shared.close().await;

            // Past its window every idle connection is pinged again before
            // its next statement.
            let window = Duration::from_secs(1);
            let short = warm(pool_options(PoolHealth {
                reprove_after_idle: window,
            }))
            .await?;
            tokio::time::sleep(window + RTT * 5).await;
            let after_idle = round_trips(&short, 1).await?;
            short.close().await;

            let always = warm(pool_options(PoolHealth {
                reprove_after_idle: Duration::ZERO,
            }))
            .await?;
            let reproved = round_trips(&always, 12).await?;
            always.close().await;

            println!(
                "round trips per statement: sqlx default {before:.2}, \
                 shared pool {after:.2}, shared pool polled every 1.5 s {polled:.2}, \
                 reprove every acquire {reproved:.2}, first statement past the window {after_idle:.2}"
            );
            ensure!(
                polled < 1.4,
                "polled shared pool cost {polled:.2} round trips"
            );
            ensure!(
                after_idle > 1.8,
                "idle connection cost {after_idle:.2} round trips"
            );
            ensure!(before > 1.8, "sqlx default cost {before:.2} round trips");
            ensure!(after < 1.4, "shared pool cost {after:.2} round trips");
            ensure!(
                reproved > 1.8,
                "reprove-always cost {reproved:.2} round trips"
            );
            Ok(())
        }

        async fn database_backend(pool: &PgPool) -> Result<i32> {
            Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(pool)
                .await?)
        }

        /// Waits until the last statement's connection is back in the pool.
        /// sqlx returns it from a spawned task that pings it first and
        /// discards it if the ping fails, so a backend terminated before then
        /// is discarded unseen and no statement ever meets the dead connection.
        async fn database_connection_released(pool: &PgPool) -> Result<()> {
            tokio::time::timeout(Duration::from_secs(30), async {
                while pool.num_idle() != 1 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .context("connection did not return to the pool")
        }

        /// A pooled connection whose backend died is used by at most one
        /// failing statement and then replaced. Past the reprove window it is
        /// replaced before any statement uses it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn dead_pooled_connection_fails_at_most_one_statement() -> Result<()> {
            let options = database_options()?;
            let mut admin = sqlx::postgres::PgConnection::connect_with(&options).await?;
            for (reprove_after_idle, failed_statements) in
                [(Duration::from_secs(3600), 1), (Duration::ZERO, 0)]
            {
                // One connection, so every statement uses the same backend.
                let pool = pool_options(PoolHealth { reprove_after_idle })
                    .max_connections(1)
                    .connect_with(options.clone())
                    .await?;
                let dead = database_backend(&pool).await?;
                database_connection_released(&pool).await?;
                ensure!(
                    sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1, 5000)")
                        .bind(dead)
                        .fetch_one(&mut admin)
                        .await?,
                    "pooled backend did not terminate"
                );
                let mut failed = 0;
                let replacement = loop {
                    match database_backend(&pool).await {
                        Ok(backend) => break backend,
                        Err(_) if failed == 0 => failed += 1,
                        Err(error) => return Err(error),
                    }
                };
                ensure!(
                    failed == failed_statements && replacement != dead,
                    "reprove after {reprove_after_idle:?}: {failed} failed statements, \
                     replacement {replacement}, dead {dead}"
                );
                pool.close().await;
            }
            admin.close().await?;
            Ok(())
        }

        /// Polls `begin` once, then drops it as a cancelled request does.
        /// Through the delayed link the reply cannot arrive before the drop.
        async fn cancel_begin(pool: &PgPool) -> Result<()> {
            let mut connection = pool.acquire().await?;
            let mut begin = Box::pin(connection.begin());
            let pending =
                std::future::poll_fn(|cx| Poll::Ready(begin.as_mut().poll(cx).is_pending())).await;
            ensure!(pending, "begin finished before it could be cancelled");
            Ok(())
        }

        async fn backend_state(admin: &mut PgConnection, backend: i32) -> Result<Option<String>> {
            Ok(
                sqlx::query_scalar("SELECT state FROM pg_stat_activity WHERE pid = $1")
                    .bind(backend)
                    .fetch_optional(admin)
                    .await?,
            )
        }

        /// Waits for the state of `backend` to satisfy `expected`.
        async fn await_backend_state(
            admin: &mut PgConnection,
            backend: i32,
            expected: impl Fn(Option<&str>) -> bool,
        ) -> Result<()> {
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if expected(backend_state(admin, backend).await?.as_deref()) {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .context("backend did not reach the expected state")?
        }

        /// One connection, so every statement uses the same backend.
        async fn one_connection_pool(options: PgPoolOptions) -> Result<PgPool> {
            let pool = options
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(30))
                .test_before_acquire(false)
                .connect_with(delayed_options().await?)
                .await?;
            database_connection_released(&pool).await?;
            Ok(pool)
        }

        /// sqlx 0.9 claims transaction depth before the `BEGIN` round trip and
        /// queues `ROLLBACK` on drop, so a cancelled `begin` leaves the backend
        /// idle outside any transaction.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn sqlx_rolls_back_a_cancelled_begin() -> Result<()> {
            let mut admin = PgConnection::connect_with(&database_options()?).await?;
            let pool = one_connection_pool(PgPoolOptions::new()).await?;
            let backend = database_backend(&pool).await?;
            database_connection_released(&pool).await?;
            cancel_begin(&pool).await?;
            await_backend_state(&mut admin, backend, |state| state == Some("idle")).await?;
            pool.close().await;
            admin.close().await?;
            Ok(())
        }

        /// A cancelled begin rolls back before any statement can run on the
        /// connection, so the next write commits and locks nothing, and a later
        /// rollback cannot discard it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn a_cancelled_begin_cannot_capture_later_writes() -> Result<()> {
            let mut admin = PgConnection::connect_with(&database_options()?).await?;
            let pool = one_connection_pool(pool_options(PoolHealth::default())).await?;
            let backend = database_backend(&pool).await?;
            database_connection_released(&pool).await?;
            let table = format!("pool_cancelled_begin_{backend}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "DROP TABLE IF EXISTS {table}; \
                 CREATE TABLE {table} (id int PRIMARY KEY, value int); \
                 INSERT INTO {table} VALUES (1, 0)"
            )))
            .execute(&mut admin)
            .await?;

            cancel_begin(&pool).await?;
            await_backend_state(&mut admin, backend, |state| {
                state.is_none() || state == Some("idle")
            })
            .await?;

            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET value = 1 WHERE id = 1"
            )))
            .execute(&pool)
            .await?;
            let committed: i32 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT value FROM {table}")))
                    .fetch_one(&mut admin)
                    .await?;
            ensure!(committed == 1, "the write was not committed: {committed}");
            // Not blocked: the write holds no lock after it returned.
            let mut locked = admin.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '2s'")
                .execute(&mut *locked)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET value = 2 WHERE id = 1"
            )))
            .execute(&mut *locked)
            .await?;
            locked.commit().await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET value = 3 WHERE id = 1"
            )))
            .execute(&pool)
            .await?;
            pool.begin().await?.rollback().await?;
            let survived: i32 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT value FROM {table}")))
                    .fetch_one(&mut admin)
                    .await?;
            ensure!(survived == 3, "a rollback discarded the write: {survived}");

            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
                .execute(&mut admin)
                .await?;
            pool.close().await;
            admin.close().await?;
            Ok(())
        }

        /// Everything else keeps its connection: statements, commits,
        /// rollbacks and a transaction dropped without either.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn ordinary_releases_keep_their_connection() -> Result<()> {
            let pool = one_connection_pool(pool_options(PoolHealth::default())).await?;
            let backend = database_backend(&pool).await?;
            pool.begin().await?.commit().await?;
            ensure!(
                database_backend(&pool).await? == backend,
                "commit closed it"
            );
            pool.begin().await?.rollback().await?;
            ensure!(
                database_backend(&pool).await? == backend,
                "rollback closed it"
            );
            drop(pool.begin().await?);
            ensure!(
                database_backend(&pool).await? == backend,
                "a drop closed it"
            );
            pool.close().await;
            Ok(())
        }

        /// Every service pool's connections carry the idle-transaction bound,
        /// the shared options' and those that build on the checked ones.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn service_connections_bound_idle_transactions() -> Result<()> {
            for options in [pool_options(PoolHealth::default()), checked_pool_options()] {
                let pool = one_connection_pool(options).await?;
                let timeout: String =
                    sqlx::query_scalar("SHOW idle_in_transaction_session_timeout")
                        .fetch_one(&pool)
                        .await?;
                ensure!(timeout == "1min", "idle-transaction bound is {timeout}");
                pool.close().await;
            }
            Ok(())
        }

        /// Postgres ends a transaction left idle past the bound and frees its
        /// locks, instead of letting it hold them indefinitely.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn an_idle_transaction_past_the_bound_is_ended() -> Result<()> {
            let mut admin = PgConnection::connect_with(&database_options()?).await?;
            let pool = one_connection_pool(checked_pool_options_with_timeouts(
                Duration::from_secs(1),
                STATEMENT_TIMEOUT,
            ))
            .await?;
            let backend = database_backend(&pool).await?;
            let table = format!("pool_idle_transaction_{backend}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "DROP TABLE IF EXISTS {table}; \
                 CREATE TABLE {table} (id int PRIMARY KEY, value int); \
                 INSERT INTO {table} VALUES (1, 0)"
            )))
            .execute(&mut admin)
            .await?;

            let mut stalled = pool.begin().await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET value = 1 WHERE id = 1"
            )))
            .execute(&mut *stalled)
            .await?;
            await_backend_state(&mut admin, backend, |state| state.is_none()).await?;
            // Not blocked: the ended session's row lock is gone, and its
            // uncommitted write was rolled back.
            let mut locked = admin.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '2s'")
                .execute(&mut *locked)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET value = 2 WHERE id = 1"
            )))
            .execute(&mut *locked)
            .await?;
            locked.commit().await?;
            let value: i32 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT value FROM {table}")))
                    .fetch_one(&mut admin)
                    .await?;
            ensure!(value == 2, "the stalled write survived: {value}");
            drop(stalled);

            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
                .execute(&mut admin)
                .await?;
            pool.close().await;
            admin.close().await?;
            Ok(())
        }

        /// A loopback TCP proxy with an instant blackhole switch that drops
        /// all forwarding without sending FIN/RST, simulating an abrupt CNPG
        /// primary node crash.
        async fn blackhole_link(
            upstream: std::net::SocketAddr,
            blackhole: std::sync::Arc<std::sync::atomic::AtomicBool>,
        ) -> Result<std::net::SocketAddr> {
            use std::sync::atomic::Ordering;

            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            tokio::spawn(async move {
                while let Ok((client, _)) = listener.accept().await {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        continue;
                    };
                    let (mut client_read, mut client_write) = client.into_split();
                    let (mut server_read, mut server_write) = server.into_split();
                    let blackhole_c2s = std::sync::Arc::clone(&blackhole);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        while let Ok(read) = client_read.read(&mut buf).await {
                            if read == 0 {
                                break;
                            }
                            if blackhole_c2s.load(Ordering::Relaxed) {
                                // Keep the socket open without forwarding.
                                std::future::pending::<()>().await;
                            }
                            if server_write.write_all(&buf[..read]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let blackhole_s2c = std::sync::Arc::clone(&blackhole);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        while let Ok(read) = server_read.read(&mut buf).await {
                            if read == 0 {
                                break;
                            }
                            if blackhole_s2c.load(Ordering::Relaxed) {
                                std::future::pending::<()>().await;
                            }
                            if client_write.write_all(&buf[..read]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            Ok(address)
        }

        /// `after_connect` rejects read-only / standby connections so a CNPG
        /// switchover never poisons `PgPool` with SQLSTATE `25006` sessions.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn checked_pool_rejects_read_only_connections() -> Result<()> {
            let options = database_options()?.options([("default_transaction_read_only", "on")]);
            let result = checked_pool_options()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect_with(options)
                .await;
            ensure!(
                result.is_err(),
                "checked_pool_options must reject read-only/standby connections"
            );
            Ok(())
        }

        /// `before_acquire` evicts a pooled connection that became read-only
        /// and replaces it with a fresh writable primary connection.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn before_acquire_evicts_read_only_connection() -> Result<()> {
            let pool = pool_options(PoolHealth {
                reprove_after_idle: Duration::ZERO,
            })
            .max_connections(1)
            .connect_with(database_options()?)
            .await?;
            let poisoned_pid: i32 = {
                let mut conn = pool.acquire().await?;
                let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *conn)
                    .await?;
                sqlx::query("SET default_transaction_read_only = on")
                    .execute(&mut *conn)
                    .await?;
                pid
            };
            database_connection_released(&pool).await?;

            let mut fresh = pool.acquire().await?;
            let fresh_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *fresh)
                .await?;
            let ro: String = sqlx::query_scalar("SHOW default_transaction_read_only")
                .fetch_one(&mut *fresh)
                .await?;
            ensure!(
                fresh_pid != poisoned_pid && ro == "off",
                "expected read-only connection {poisoned_pid} to be evicted, got {fresh_pid} (ro={ro})"
            );
            drop(fresh);
            pool.close().await;
            Ok(())
        }

        /// Every service pool bounds `statement_timeout` and server-side TCP
        /// keepalives, and Postgres cancels statements that exceed the bound.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn service_connections_bound_statement_timeout_and_keepalives() -> Result<()> {
            for options in [pool_options(PoolHealth::default()), checked_pool_options()] {
                let pool = one_connection_pool(options).await?;
                let statement_timeout: String = sqlx::query_scalar("SHOW statement_timeout")
                    .fetch_one(&pool)
                    .await?;
                let keepalives_idle: String = sqlx::query_scalar("SHOW tcp_keepalives_idle")
                    .fetch_one(&pool)
                    .await?;
                let keepalives_interval: String =
                    sqlx::query_scalar("SHOW tcp_keepalives_interval")
                        .fetch_one(&pool)
                        .await?;
                let keepalives_count: String = sqlx::query_scalar("SHOW tcp_keepalives_count")
                    .fetch_one(&pool)
                    .await?;
                ensure!(
                    statement_timeout == "30s",
                    "statement_timeout is {statement_timeout}"
                );
                ensure!(
                    keepalives_idle == "30"
                        && keepalives_interval == "10"
                        && keepalives_count == "3",
                    "keepalives are idle={keepalives_idle} interval={keepalives_interval} count={keepalives_count}"
                );
                pool.close().await;
            }

            let tight_pool = one_connection_pool(checked_pool_options_with_timeouts(
                IDLE_TRANSACTION_TIMEOUT,
                Duration::from_millis(200),
            ))
            .await?;
            let started = Instant::now();
            let err = sqlx::query("SELECT pg_sleep(2)")
                .execute(&tight_pool)
                .await
                .expect_err("statement past statement_timeout must be canceled");
            ensure!(
                started.elapsed() < Duration::from_secs(2),
                "statement_timeout took too long: {:?}",
                started.elapsed()
            );
            let sqlstate = err
                .as_database_error()
                .and_then(|db_err| db_err.code())
                .map(|code| code.into_owned());
            ensure!(
                sqlstate.as_deref() == Some("57014"),
                "expected query_canceled (57014), got {sqlstate:?} ({err})"
            );
            tight_pool.close().await;
            Ok(())
        }

        /// `recv_with_heartbeat` delivers notifications across idle heartbeat
        /// probes and returns `Ok(None)` promptly when the TCP link is
        /// blackholed without FIN/RST.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn listener_heartbeat_detects_blackholed_connection() -> Result<()> {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, Ordering};

            let base_options = database_options()?;
            let upstream =
                tokio::net::lookup_host((base_options.get_host(), base_options.get_port()))
                    .await?
                    .next()
                    .context("database address")?;
            let blackhole = Arc::new(AtomicBool::new(false));
            let proxy_addr = blackhole_link(upstream, Arc::clone(&blackhole)).await?;
            let proxy_options = base_options
                .clone()
                .host(&proxy_addr.ip().to_string())
                .port(proxy_addr.port())
                .ssl_mode(sqlx::postgres::PgSslMode::Disable);

            let listener_pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(proxy_options)
                .await?;
            let mut notifier = PgConnection::connect_with(&base_options).await?;

            let mut listener = PgListener::connect_with(&listener_pool).await?;
            listener.eager_reconnect(false);
            let channel = "codewire_heartbeat_blackhole_test";
            listener.listen(channel).await?;

            // Let at least one idle heartbeat probe succeed, then send a
            // notification and verify it is still delivered.
            let notify_task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                sqlx::query("SELECT pg_notify($1, 'alive')")
                    .bind(channel)
                    .execute(&mut notifier)
                    .await?;
                Ok::<_, sqlx::Error>(notifier)
            });
            let notice = recv_with_heartbeat(
                &mut listener,
                Duration::from_millis(100),
                Duration::from_millis(500),
            )
            .await?
            .context("expected live notification after idle heartbeat")?;
            ensure!(notice.payload() == "alive", "unexpected payload");
            let notifier = notify_task.await??;

            // Blackhole the socket (no FIN/RST) and verify heartbeat detects it.
            blackhole.store(true, Ordering::Relaxed);
            let started = Instant::now();
            let lost = recv_with_heartbeat(
                &mut listener,
                Duration::from_millis(100),
                Duration::from_millis(200),
            )
            .await?;
            ensure!(
                lost.is_none(),
                "expected Ok(None) on blackholed listener connection"
            );
            ensure!(
                started.elapsed() < Duration::from_secs(2),
                "blackhole detection took too long: {:?}",
                started.elapsed()
            );

            notifier.close().await?;
            Ok(())
        }

        /// `recv_with_heartbeat` returns `Ok(None)` when the listener session
        /// becomes read-only (demoted standby).
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn listener_heartbeat_detects_read_only_demotion() -> Result<()> {
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(database_options()?)
                .await?;
            let mut listener = PgListener::connect_with(&pool).await?;
            listener.eager_reconnect(false);
            listener.listen("codewire_heartbeat_ro_test").await?;
            sqlx::query("SET default_transaction_read_only = on")
                .execute(&mut listener)
                .await?;

            let lost = recv_with_heartbeat(
                &mut listener,
                Duration::from_millis(50),
                Duration::from_millis(500),
            )
            .await?;
            ensure!(
                lost.is_none(),
                "expected Ok(None) when listener session is read-only"
            );
            drop(listener);
            pool.close().await;
            Ok(())
        }
    }
}
