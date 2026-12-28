use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use tokio::net::TcpListener;

use super::*;
use crate::rate_limit::{SANDBOX_CREATE, SANDBOX_CREATE_HOURLY};

#[test]
fn parses_valkey_and_redis_urls_with_optional_auth_db_and_override() {
    let ep =
        ValkeyEndpoint::parse("valkey://:secret@valkey.codewire-data.svc:6379/2", None).unwrap();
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

    let ipv6 = ValkeyEndpoint::parse("valkey://[::1]:6380/1", None).unwrap();
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.port, 6380);
    assert_eq!(ipv6.db, Some(1));
    assert_eq!(ipv6.socket_addr(), "[::1]:6380");

    assert!(ValkeyEndpoint::parse("http://127.0.0.1:6379", None).is_err());
    assert!(ValkeyEndpoint::parse("valkey://", None).is_err());
    assert!(ValkeyEndpoint::parse("valkey://127.0.0.1:notaport", None).is_err());
    assert!(ValkeyEndpoint::parse("valkey://127.0.0.1:6379/999", None).is_err());
}

#[test]
fn debug_redacts_valkey_password() {
    let ep =
        ValkeyEndpoint::parse("valkey://alice:super-secret-pw@127.0.0.1:6379/0", None).unwrap();
    let rendered = format!("{ep:?}");
    assert!(
        !rendered.contains("super-secret-pw"),
        "Debug output leaked password: {rendered}"
    );
    assert!(rendered.contains("[REDACTED]"), "{rendered}");
}

type MockCounters = Arc<StdMutex<HashMap<String, (i64, Instant, i64)>>>;

#[derive(Default)]
struct MockOptions {
    expected_password: Option<String>,
    fail_eval: bool,
    /// Closes the TCP connection after handling this many EVALs on a socket,
    /// simulating an idle timeout or pod restart.
    drop_after_evals: Option<usize>,
    /// Delay before answering EVAL (to trigger client timeout).
    eval_delay: Option<Duration>,
    /// Shared flag that causes subsequent EVALs on an existing connection to
    /// return `-READONLY` once, simulating Sentinel failover.
    readonly_once: Option<Arc<AtomicBool>>,
}

struct MockValkeyServer {
    port: u16,
    eval_calls: Arc<AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockValkeyServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_mock_valkey(options: MockOptions) -> MockValkeyServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counters: MockCounters = Arc::new(StdMutex::new(HashMap::new()));
    let eval_calls = Arc::new(AtomicUsize::new(0));
    let eval_calls_clone = Arc::clone(&eval_calls);
    let options = Arc::new(options);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let counters = Arc::clone(&counters);
            let eval_calls = Arc::clone(&eval_calls_clone);
            let options = Arc::clone(&options);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut reader = BufReader::new(r);
                let mut authed = options.expected_password.is_none();
                let mut conn_evals = 0usize;
                while let Some(args) = read_resp_command(&mut reader).await {
                    if args.is_empty() {
                        continue;
                    }
                    match args[0].to_ascii_uppercase().as_str() {
                        "AUTH" => {
                            let pass = args.last().map(String::as_str);
                            if options.expected_password.as_deref() == pass {
                                authed = true;
                                let _ = w.write_all(b"+OK\r\n").await;
                            } else {
                                let _ = w.write_all(b"-WRONGPASS invalid\r\n").await;
                            }
                        }
                        "SELECT" => {
                            let _ = w.write_all(b"+OK\r\n").await;
                        }
                        "EVAL" => {
                            eval_calls.fetch_add(1, Ordering::Relaxed);
                            if !authed {
                                let _ = w.write_all(b"-NOAUTH required\r\n").await;
                                continue;
                            }
                            if let Some(delay) = options.eval_delay {
                                tokio::time::sleep(delay).await;
                            }
                            if let Some(flag) = &options.readonly_once
                                && flag.swap(false, Ordering::SeqCst)
                            {
                                let _ = w
                                    .write_all(b"-READONLY You can't write against a read only replica.\r\n")
                                    .await;
                                continue;
                            }
                            if options.fail_eval {
                                let _ = w.write_all(b"-ERR simulated failure\r\n").await;
                                continue;
                            }
                            let numkeys = args
                                .get(2)
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1);
                            let mut reply = format!("*{}\r\n", numkeys * 2);
                            for idx in 0..numkeys {
                                let key = args.get(3 + idx).cloned().unwrap_or_default();
                                let window_ms = args
                                    .get(3 + numkeys + idx)
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .unwrap_or(60_000);
                                let (count, pttl) = bump_mock_counter(&counters, key, window_ms);
                                reply.push_str(&format!(":{count}\r\n:{pttl}\r\n"));
                            }
                            let _ = w.write_all(reply.as_bytes()).await;
                            conn_evals += 1;
                            if options.drop_after_evals == Some(conn_evals) {
                                break;
                            }
                        }
                        _ => {
                            let _ = w.write_all(b"+OK\r\n").await;
                        }
                    }
                }
            });
        }
    });
    MockValkeyServer {
        port,
        eval_calls,
        handle,
    }
}

fn bump_mock_counter(counters: &MockCounters, key: String, window_ms: i64) -> (i64, i64) {
    let mut map = counters.lock().unwrap();
    let now = Instant::now();
    let entry = map.entry(key).or_insert((0, now, window_ms));
    let elapsed_ms = i64::try_from(now.duration_since(entry.1).as_millis()).unwrap_or(0);
    if elapsed_ms >= entry.2 {
        *entry = (1, now, window_ms);
        (1, window_ms)
    } else {
        entry.0 += 1;
        (entry.0, (entry.2 - elapsed_ms).max(1))
    }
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
    let server = spawn_mock_valkey(MockOptions {
        expected_password: Some("testpass".to_owned()),
        ..Default::default()
    })
    .await;
    let endpoint = ValkeyEndpoint::parse(
        &format!("valkey://:testpass@127.0.0.1:{}/1", server.port),
        None,
    )
    .unwrap();
    let client = ValkeyRateLimiter::with_options(endpoint, 2, Duration::from_secs(1));

    let d1 = client.take(&SANDBOX_CREATE, "user-1", 2).await.unwrap();
    assert!(d1.allowed && d1.count == 1 && d1.max == 2);

    let d2 = client.take(&SANDBOX_CREATE, "user-1", 2).await.unwrap();
    assert!(d2.allowed && d2.count == 2 && d2.max == 2);

    let d3 = client.take(&SANDBOX_CREATE, "user-1", 2).await.unwrap();
    assert!(!d3.allowed && d3.count == 3 && d3.max == 2);

    // A separate user has an isolated counter.
    let other = client.take(&SANDBOX_CREATE, "user-2", 2).await.unwrap();
    assert!(other.allowed && other.count == 1 && other.max == 2);
}

#[tokio::test]
async fn valkey_take_pair_enforces_burst_and_hourly_atomically_in_one_eval() {
    let server = spawn_mock_valkey(MockOptions::default()).await;
    let endpoint =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", server.port), None).unwrap();
    let client = ValkeyRateLimiter::with_options(endpoint, 2, Duration::from_secs(1));

    // Burst cap 10, hourly cap 2: hourly trips on the 3rd call.
    for expected in 1..=2 {
        let (minute, hour) = client
            .take_pair(
                (&SANDBOX_CREATE, 10),
                (&SANDBOX_CREATE_HOURLY, 2),
                "pair-user",
            )
            .await
            .unwrap();
        assert!(minute.allowed && minute.count == expected && minute.max == 10);
        assert!(hour.allowed && hour.count == expected && hour.max == 2);
    }
    let (minute, hour) = client
        .take_pair(
            (&SANDBOX_CREATE, 10),
            (&SANDBOX_CREATE_HOURLY, 2),
            "pair-user",
        )
        .await
        .unwrap();
    assert!(minute.allowed && minute.count == 3);
    assert!(!hour.allowed && hour.count == 3 && hour.max == 2);
    assert_eq!(
        server.eval_calls.load(Ordering::Relaxed),
        3,
        "each paired take must use exactly one Valkey EVAL round-trip"
    );
}

#[tokio::test]
async fn valkey_concurrent_burst_never_overshoots_cap() {
    let server = spawn_mock_valkey(MockOptions::default()).await;
    let endpoint =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", server.port), None).unwrap();
    let client = Arc::new(ValkeyRateLimiter::with_options(
        endpoint,
        8,
        Duration::from_secs(1),
    ));

    let barrier = Arc::new(tokio::sync::Barrier::new(40));
    let mut tasks = Vec::new();
    for _ in 0..40 {
        let client = Arc::clone(&client);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            client
                .take_pair(
                    (&SANDBOX_CREATE, 15),
                    (&SANDBOX_CREATE_HOURLY, 100),
                    "burst-user",
                )
                .await
                .unwrap()
        }));
    }
    let mut allowed = 0usize;
    let mut refused = 0usize;
    for task in tasks {
        let (minute, hour) = task.await.unwrap();
        assert!(hour.allowed);
        if minute.allowed {
            allowed += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!(allowed, 15);
    assert_eq!(refused, 25);
}

#[tokio::test]
async fn valkey_reconnects_transparently_on_stale_socket_and_readonly_failover() {
    // 1. Server closes TCP socket after every EVAL; pool size 1 forces reuse.
    let eof_server = spawn_mock_valkey(MockOptions {
        drop_after_evals: Some(1),
        ..Default::default()
    })
    .await;
    let endpoint =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", eof_server.port), None).unwrap();
    let client = ValkeyRateLimiter::with_options(endpoint, 1, Duration::from_secs(1));

    let d1 = client
        .take(&SANDBOX_CREATE, "reconnect-user", 5)
        .await
        .unwrap();
    assert!(d1.allowed && d1.count == 1);
    // Second call hits EOF on the reused socket and must transparently reconnect.
    let d2 = client
        .take(&SANDBOX_CREATE, "reconnect-user", 5)
        .await
        .unwrap();
    assert!(d2.allowed && d2.count == 2);

    // 2. Reused socket receives -READONLY once (Sentinel failover), reconnects, succeeds.
    let readonly_once = Arc::new(AtomicBool::new(false));
    let ro_server = spawn_mock_valkey(MockOptions {
        readonly_once: Some(Arc::clone(&readonly_once)),
        ..Default::default()
    })
    .await;
    let ro_endpoint =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", ro_server.port), None).unwrap();
    let ro_client = ValkeyRateLimiter::with_options(ro_endpoint, 1, Duration::from_secs(1));
    let first = ro_client.take(&SANDBOX_CREATE, "ro-user", 5).await.unwrap();
    assert_eq!(first.count, 1);
    readonly_once.store(true, Ordering::SeqCst);
    let second = ro_client.take(&SANDBOX_CREATE, "ro-user", 5).await.unwrap();
    assert_eq!(second.count, 2);
}

#[tokio::test]
async fn valkey_fallback_fails_closed_and_records_prometheus_metrics() {
    const METRIC_LIMIT: Limit = Limit {
        name: "test_valkey_metrics",
        key_prefix: "test_valkey_metrics",
        window_secs: 60,
        default_max: 1,
        paid_default_max: None,
        per_user: true,
        per_org: true,
    };

    let hits = || {
        crate::metrics::rate_limit_valkey_total()
            .with_label_values(&[METRIC_LIMIT.name, OUTCOME_HIT])
            .get()
    };
    let fallbacks = || {
        crate::metrics::rate_limit_valkey_total()
            .with_label_values(&[METRIC_LIMIT.name, OUTCOME_FALLBACK])
            .get()
    };
    let server_errors = || {
        crate::metrics::rate_limit_valkey_errors()
            .with_label_values(&[METRIC_LIMIT.name, "server"])
            .get()
    };
    let timeout_errors = || {
        crate::metrics::rate_limit_valkey_errors()
            .with_label_values(&[METRIC_LIMIT.name, "timeout"])
            .get()
    };

    let closed_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
        .unwrap();
    closed_pool.close().await;

    // 1. Healthy Valkey records a hit (and refusal on 2nd call) without touching Postgres.
    let ok_server = spawn_mock_valkey(MockOptions::default()).await;
    let ok_ep =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", ok_server.port), None).unwrap();
    let ok_client = ValkeyRateLimiter::with_options(ok_ep, 1, Duration::from_secs(1));

    let before_hits = hits();
    let d1 = take_for_user_with_valkey_fallback(
        Some(&ok_client),
        &closed_pool,
        &METRIC_LIMIT,
        "metric-user",
        1,
        1,
    )
    .await
    .unwrap();
    assert!(d1.allowed);
    assert_eq!(hits(), before_hits + 1);

    let d2 = take_for_user_with_valkey_fallback(
        Some(&ok_client),
        &closed_pool,
        &METRIC_LIMIT,
        "metric-user",
        1,
        1,
    )
    .await
    .unwrap();
    assert!(!d2.allowed);
    assert_eq!(hits(), before_hits + 2);

    // 2. Valkey server error records error(server) + fallback and fails closed on closed Postgres.
    let err_server = spawn_mock_valkey(MockOptions {
        fail_eval: true,
        ..Default::default()
    })
    .await;
    let err_ep =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", err_server.port), None).unwrap();
    let err_client = ValkeyRateLimiter::with_options(err_ep, 1, Duration::from_secs(1));

    let before_fb = fallbacks();
    let before_srv_err = server_errors();
    let err = take_for_user_with_valkey_fallback(
        Some(&err_client),
        &closed_pool,
        &METRIC_LIMIT,
        "metric-user",
        10,
        10,
    )
    .await;
    assert!(
        err.is_err(),
        "must fail closed when both Valkey and Postgres fail"
    );
    assert_eq!(server_errors(), before_srv_err + 1);
    assert_eq!(fallbacks(), before_fb + 1);

    // 3. Valkey timeout records error(timeout) + fallback and fails closed on closed Postgres.
    let slow_server = spawn_mock_valkey(MockOptions {
        eval_delay: Some(Duration::from_millis(250)),
        ..Default::default()
    })
    .await;
    let slow_ep =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", slow_server.port), None).unwrap();
    let slow_client = ValkeyRateLimiter::with_options(slow_ep, 1, Duration::from_millis(40));

    let before_to_err = timeout_errors();
    let before_fb2 = fallbacks();
    let timeout_res = take_for_user_with_valkey_fallback(
        Some(&slow_client),
        &closed_pool,
        &METRIC_LIMIT,
        "metric-user",
        10,
        10,
    )
    .await;
    assert!(timeout_res.is_err());
    assert_eq!(timeout_errors(), before_to_err + 1);
    assert_eq!(fallbacks(), before_fb2 + 1);
}

#[test]
fn expose_valkey_limits_registers_zero_hit_and_fallback_series() {
    use prometheus::Encoder;

    const EXPOSED: Limit = Limit {
        name: "test_valkey_exposed",
        key_prefix: "test_valkey_exposed",
        window_secs: 60,
        default_max: 10,
        paid_default_max: None,
        per_user: true,
        per_org: false,
    };

    expose_valkey_limits(&[&EXPOSED]);
    let mut rendered = Vec::new();
    prometheus::TextEncoder::new()
        .encode(&prometheus::gather(), &mut rendered)
        .unwrap();
    let rendered = String::from_utf8(rendered).unwrap();
    for outcome in [OUTCOME_HIT, OUTCOME_FALLBACK] {
        let series = format!(
            "codewire_rate_limit_valkey_total{{limit=\"{}\",outcome=\"{outcome}\"}} 0\n",
            EXPOSED.name
        );
        assert!(rendered.contains(&series), "{series} in {rendered}");
    }
}

#[tokio::test]
async fn valkey_user_and_org_pair_enforces_both_buckets_in_one_round_trip() {
    let server = spawn_mock_valkey(MockOptions::default()).await;
    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", server.port), None).unwrap();
    let client = ValkeyRateLimiter::with_options(ep, 2, Duration::from_secs(1));
    let closed_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
        .unwrap();
    closed_pool.close().await;

    // Org cap is 3/min; each user has cap 10/min. Two users share the org cap.
    for user in ["u1", "u2", "u1"] {
        let ((u_min, u_hr), (o_min, o_hr)) = take_pair_for_user_and_org_with_valkey_fallback(
            Some(&client),
            &closed_pool,
            (&SANDBOX_CREATE, 10, 3, 10),
            (&SANDBOX_CREATE_HOURLY, 60, 60, 60),
            user,
            "shared-org",
        )
        .await
        .unwrap();
        assert!(u_min.allowed && u_hr.allowed && o_min.allowed && o_hr.allowed);
    }
    // 4th request from u2 is allowed for u2 (count 2/10) but refused for shared-org (count 4/3).
    let ((u_min, u_hr), (o_min, o_hr)) = take_pair_for_user_and_org_with_valkey_fallback(
        Some(&client),
        &closed_pool,
        (&SANDBOX_CREATE, 10, 3, 10),
        (&SANDBOX_CREATE_HOURLY, 60, 60, 60),
        "u2",
        "shared-org",
    )
    .await
    .unwrap();
    assert!(u_min.allowed && u_hr.allowed && o_hr.allowed);
    assert!(!o_min.allowed);
    assert_eq!(o_min.count, 4);
    assert_eq!(o_min.max, 3);
    assert_eq!(
        server.eval_calls.load(Ordering::Relaxed),
        4,
        "each 4-bucket check must use exactly one Valkey EVAL round-trip"
    );
}

#[tokio::test]
async fn valkey_cancelled_call_drops_socket_instead_of_desyncing_next_caller() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_slow = Arc::new(tokio::sync::Notify::new());
    let release_slow = Arc::new(tokio::sync::Notify::new());
    let connections = Arc::new(AtomicUsize::new(0));

    let seen_bg = Arc::clone(&seen_slow);
    let release_bg = Arc::clone(&release_slow);
    let connections_bg = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            connections_bg.fetch_add(1, Ordering::SeqCst);
            let seen_slow = Arc::clone(&seen_bg);
            let release_slow = Arc::clone(&release_bg);
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                while let Some(args) = read_resp_command(&mut reader).await {
                    let key = args.get(3).map(String::as_str).unwrap_or_default();
                    let reply: &[u8] = if key.ends_with("slow-user") {
                        seen_slow.notify_one();
                        release_slow.notified().await;
                        b"*2\r\n:99\r\n:60000\r\n"
                    } else {
                        b"*2\r\n:1\r\n:60000\r\n"
                    };
                    if writer.write_all(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
    let client = Arc::new(ValkeyRateLimiter::with_options(
        ep,
        1,
        Duration::from_secs(2),
    ));

    // Warm the single pooled slot.
    let d0 = client.take(&SANDBOX_CREATE, "warm-user", 10).await.unwrap();
    assert_eq!(d0.count, 1);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // Abort a call mid-flight after the server has received EVAL.
    let client_a = Arc::clone(&client);
    let handle = tokio::spawn(async move { client_a.take(&SANDBOX_CREATE, "slow-user", 10).await });
    seen_slow.notified().await;
    handle.abort();
    let _ = handle.await;

    // Release the server so it writes count=99 onto the abandoned socket.
    release_slow.notify_one();

    // Next caller must reconnect on a fresh socket and receive count=1, never 99.
    let d_next = client.take(&SANDBOX_CREATE, "next-user", 10).await.unwrap();
    assert_eq!(d_next.count, 1);
    assert!(d_next.allowed);
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "cancelled run_pooled must drop the socket so the next caller reconnects"
    );

    server.abort();
}
