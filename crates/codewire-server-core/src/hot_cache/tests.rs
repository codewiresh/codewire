use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use super::*;

#[derive(Clone, Default)]
struct MockOptions {
    required_password: Option<String>,
    drop_first_command_eof: bool,
    delay: Duration,
    fail_all_commands: bool,
}

#[derive(Default)]
struct MockStore {
    values: HashMap<String, (String, Option<Instant>)>,
    get_count: usize,
    mget_count: usize,
    set_count: usize,
    del_count: usize,
}

struct MockValkeyServer {
    port: u16,
    store: Arc<Mutex<MockStore>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockValkeyServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock_valkey(options: MockOptions) -> MockValkeyServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = Arc::new(Mutex::new(MockStore::default()));
    let dropped_once = Arc::new(AtomicUsize::new(0));
    let store_bg = Arc::clone(&store);

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let store = Arc::clone(&store_bg);
            let options = options.clone();
            let dropped_once = Arc::clone(&dropped_once);
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut authed = options.required_password.is_none();

                while let Ok(Some(args)) = read_resp_command(&mut reader).await {
                    if !options.delay.is_zero() {
                        tokio::time::sleep(options.delay).await;
                    }
                    let cmd = args.first().map(|s| s.to_ascii_uppercase());
                    match cmd.as_deref() {
                        Some("AUTH") => {
                            let provided = args.last().map(String::as_str).unwrap_or_default();
                            if options.required_password.as_deref() == Some(provided) {
                                authed = true;
                                let _ = writer.write_all(b"+OK\r\n").await;
                            } else {
                                let _ = writer.write_all(b"-WRONGPASS invalid password\r\n").await;
                            }
                        }
                        Some("SELECT") => {
                            if !authed {
                                let _ = writer
                                    .write_all(b"-NOAUTH Authentication required.\r\n")
                                    .await;
                            } else {
                                let _ = writer.write_all(b"+OK\r\n").await;
                            }
                        }
                        Some(other) => {
                            if !authed {
                                let _ = writer
                                    .write_all(b"-NOAUTH Authentication required.\r\n")
                                    .await;
                                continue;
                            }
                            if options.drop_first_command_eof
                                && dropped_once.fetch_add(1, Ordering::SeqCst) == 0
                            {
                                return;
                            }
                            if options.fail_all_commands {
                                let _ = writer.write_all(b"-ERR injected failure\r\n").await;
                                continue;
                            }
                            match other {
                                "GET" => {
                                    let key = args.get(1).map(String::as_str).unwrap_or_default();
                                    let mut guard = store.lock().await;
                                    guard.get_count += 1;
                                    let val = lookup_live(&mut guard.values, key);
                                    drop(guard);
                                    let reply = encode_bulk(val.as_deref());
                                    if writer.write_all(&reply).await.is_err() {
                                        return;
                                    }
                                }
                                "MGET" => {
                                    let mut guard = store.lock().await;
                                    guard.mget_count += 1;
                                    let mut out = format!("*{}\r\n", args.len().saturating_sub(1))
                                        .into_bytes();
                                    for key in args.iter().skip(1) {
                                        let val = lookup_live(&mut guard.values, key);
                                        out.extend_from_slice(&encode_bulk(val.as_deref()));
                                    }
                                    drop(guard);
                                    if writer.write_all(&out).await.is_err() {
                                        return;
                                    }
                                }
                                "SET" => {
                                    let key = args.get(1).cloned().unwrap_or_default();
                                    let val = args.get(2).cloned().unwrap_or_default();
                                    let mut expires_at = None;
                                    if args.get(3).is_some_and(|s| s.eq_ignore_ascii_case("EX"))
                                        && let Some(secs) =
                                            args.get(4).and_then(|s| s.parse::<u64>().ok())
                                    {
                                        expires_at =
                                            Some(Instant::now() + Duration::from_secs(secs));
                                    }
                                    let mut guard = store.lock().await;
                                    guard.set_count += 1;
                                    guard.values.insert(key, (val, expires_at));
                                    drop(guard);
                                    if writer.write_all(b"+OK\r\n").await.is_err() {
                                        return;
                                    }
                                }
                                "DEL" => {
                                    let mut guard = store.lock().await;
                                    guard.del_count += 1;
                                    let mut removed = 0usize;
                                    for key in args.iter().skip(1) {
                                        if guard.values.remove(key).is_some() {
                                            removed += 1;
                                        }
                                    }
                                    drop(guard);
                                    let reply = format!(":{removed}\r\n");
                                    if writer.write_all(reply.as_bytes()).await.is_err() {
                                        return;
                                    }
                                }
                                _ => {
                                    let _ = writer.write_all(b"-ERR unknown command\r\n").await;
                                }
                            }
                        }
                        None => return,
                    }
                }
            });
        }
    });

    MockValkeyServer { port, store, task }
}

fn lookup_live(
    values: &mut HashMap<String, (String, Option<Instant>)>,
    key: &str,
) -> Option<String> {
    let now = Instant::now();
    match values.get(key) {
        Some((_, Some(exp))) if now >= *exp => {
            values.remove(key);
            None
        }
        Some((val, _)) => Some(val.clone()),
        None => None,
    }
}

fn encode_bulk(val: Option<&str>) -> Vec<u8> {
    match val {
        Some(v) => format!("${}\r\n{v}\r\n", v.len()).into_bytes(),
        None => b"$-1\r\n".to_vec(),
    }
}

async fn read_resp_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> std::io::Result<Option<Vec<String>>> {
    let mut header = String::new();
    let n = reader.read_line(&mut header).await?;
    if n == 0 {
        return Ok(None);
    }
    let count: usize = header
        .trim()
        .strip_prefix('*')
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad array header"))?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await?;
        let len: usize = len_line
            .trim()
            .strip_prefix('$')
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad bulk header")
            })?;
        let mut buf = vec![0u8; len + 2];
        reader.read_exact(&mut buf).await?;
        buf.truncate(len);
        args.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(Some(args))
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SamplePayload {
    org_id: String,
    limit: i32,
}

#[test]
fn parse_endpoint_prefers_hot_cache_url_and_falls_back_to_rate_limit_url() {
    let ep = parse_endpoint_from_env(|key| match key {
        HOT_CACHE_VALKEY_URL_ENV => Some("valkey://127.0.0.1:6380/2".into()),
        VALKEY_RATE_LIMIT_URL_ENV => Some("valkey://127.0.0.1:6379/0".into()),
        HOT_CACHE_VALKEY_PASSWORD_ENV => Some("hot-pass".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(ep.port, 6380);
    assert_eq!(ep.db, Some(2));
    assert_eq!(ep.password.as_deref(), Some("hot-pass"));

    let fallback = parse_endpoint_from_env(|key| match key {
        VALKEY_RATE_LIMIT_URL_ENV => Some("valkey://127.0.0.1:6379/1".into()),
        VALKEY_RATE_LIMIT_PASSWORD_ENV => Some("rl-pass".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(fallback.port, 6379);
    assert_eq!(fallback.db, Some(1));
    assert_eq!(fallback.password.as_deref(), Some("rl-pass"));

    assert!(parse_endpoint_from_env(|_| None).is_none());
}

#[tokio::test]
async fn get_set_mget_del_round_trip_with_auth_and_db_select() {
    let server = spawn_mock_valkey(MockOptions {
        required_password: Some("secret-pw".into()),
        ..Default::default()
    })
    .await;
    let ep = ValkeyEndpoint::parse(
        &format!("valkey://:secret-pw@127.0.0.1:{}/1", server.port),
        None,
    )
    .unwrap();
    let cache = ValkeyHotCache::with_options(ep, 2, Duration::from_secs(1), Duration::from_secs(5));

    let key_a = org_entitlements_key("org-a");
    let key_b = org_member_key("org-a", "user-1");

    // Initial miss.
    assert_eq!(
        cache
            .get_json::<SamplePayload>(NS_ORG_ENTITLEMENTS, &key_a)
            .await,
        None
    );

    // Populate and hit.
    let payload = SamplePayload {
        org_id: "org-a".into(),
        limit: 42,
    };
    cache
        .set_json(&key_a, &payload, ORG_ENTITLEMENTS_TTL_SECS)
        .await;
    cache.set_raw(&key_b, "owner", ORG_MEMBER_TTL_SECS).await;

    assert_eq!(
        cache
            .get_json::<SamplePayload>(NS_ORG_ENTITLEMENTS, &key_a)
            .await,
        Some(payload.clone())
    );

    // Single MGET round-trip fetches both keys plus a missing key.
    let missing_key = org_member_key("org-a", "user-missing");
    let mget = cache
        .mget_raw(NS_ORG_ENTITLEMENTS, &[&key_a, &key_b, &missing_key])
        .await
        .expect("mget succeeds");
    assert_eq!(mget.len(), 3);
    assert_eq!(
        serde_json::from_str::<SamplePayload>(mget[0].as_deref().unwrap()).unwrap(),
        payload
    );
    assert_eq!(mget[1].as_deref(), Some("owner"));
    assert_eq!(mget[2], None);

    // Explicit invalidation removes both keys immediately.
    cache.del_many(NS_ORG_ENTITLEMENTS, &[&key_a, &key_b]).await;
    assert_eq!(
        cache
            .get_json::<SamplePayload>(NS_ORG_ENTITLEMENTS, &key_a)
            .await,
        None
    );
    assert_eq!(cache.get_raw(NS_ORG_MEMBER, &key_b).await, None);

    let counts = server.store.lock().await;
    assert_eq!(counts.mget_count, 1);
    assert_eq!(counts.del_count, 1);
}

#[tokio::test]
async fn fail_open_on_timeout_and_unreachable_trips_circuit_breaker_and_recovers() {
    let slow_server = spawn_mock_valkey(MockOptions {
        delay: Duration::from_millis(120),
        ..Default::default()
    })
    .await;
    let ep =
        ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", slow_server.port), None).unwrap();
    let cache =
        ValkeyHotCache::with_options(ep, 1, Duration::from_millis(25), Duration::from_millis(150));

    // 3 consecutive timeouts open the circuit breaker, failing open to None.
    for _ in 0..3 {
        assert_eq!(cache.get_raw(NS_AUTH_API_KEY, "k1").await, None);
    }
    assert!(cache.is_circuit_open());

    // While circuit is open, calls bypass Valkey immediately without waiting for IO timeout.
    let started = Instant::now();
    assert_eq!(cache.get_raw(NS_AUTH_API_KEY, "k1").await, None);
    assert_eq!(
        cache.mget_raw(NS_ORG_ENTITLEMENTS, &["k1", "k2"]).await,
        None
    );
    assert!(started.elapsed() < Duration::from_millis(15));

    // After the cooldown elapses, circuit closes so Valkey can be retried.
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert!(!cache.is_circuit_open());
}

#[tokio::test]
async fn corrupt_json_fails_open_and_stale_socket_reconnects_transparently() {
    let server = spawn_mock_valkey(MockOptions {
        drop_first_command_eof: true,
        ..Default::default()
    })
    .await;
    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", server.port), None).unwrap();
    let cache = ValkeyHotCache::with_options(ep, 1, Duration::from_secs(1), Duration::from_secs(5));

    // First command hits EOF on fresh connect (not reused), next call reconnects cleanly.
    let _ = cache.get_raw(NS_AUTH_API_KEY, "seed").await;
    cache.set_raw("corrupt-key", "{not-valid-json", 10).await;
    assert_eq!(
        cache
            .get_json::<SamplePayload>(NS_ORG_ENTITLEMENTS, "corrupt-key")
            .await,
        None
    );

    // Oversized value (> 64 KiB) is never written.
    let huge = "x".repeat(MAX_VALUE_BYTES + 1);
    cache.set_raw("huge-key", &huge, 10).await;
    assert_eq!(cache.get_raw(NS_ORG_ENTITLEMENTS, "huge-key").await, None);
}

async fn closed_test_pool() -> sqlx::PgPool {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://127.0.0.1:1/codewire_closed_test")
        .expect("lazy pool");
    pool.close().await;
    pool
}

#[tokio::test]
async fn auth_api_key_and_org_membership_cache_hit_invalidation_isolation_and_fail_open() {
    use sha2::{Digest, Sha256};

    let server = spawn_mock_valkey(MockOptions::default()).await;
    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{}", server.port), None).unwrap();
    let cache = ValkeyHotCache::with_options(ep, 2, Duration::from_secs(1), Duration::from_secs(5));
    let closed_pool = closed_test_pool().await;

    let raw_token = "cw_12345678_secret_payload_for_test";
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let key = auth_api_key_key(&hex);

    // 1. Seed valid API key metadata in Valkey -> cache hit authenticates without Postgres.
    let future_exp = time::OffsetDateTime::now_utc().unix_timestamp() + 300;
    let cached_json = serde_json::json!({
        "key_hash": hex,
        "id": "key-1",
        "name": "ci-key",
        "user_id": "user-1",
        "org_id": "org-a",
        "scopes": ["environments:write"],
        "permissions": null,
        "expires_at_unix": future_exp,
    });
    cache
        .set_json(&key, &cached_json, AUTH_API_KEY_TTL_SECS)
        .await;

    let auth = crate::auth::authenticate_api_key_with_cache(&closed_pool, raw_token, Some(&cache))
        .await
        .expect("Valkey cache hit must authenticate without touching Postgres");
    assert_eq!(auth.user.user_id, "user-1");
    assert_eq!(auth.user.org_id.as_deref(), Some("org-a"));
    assert!(auth.user.via_api_key);
    assert!(!auth.user.is_admin);

    // 1b. Cached API key with mismatched key_hash is rejected and fails closed to Postgres.
    let mismatched_json = serde_json::json!({
        "key_hash": "0".repeat(64),
        "id": "key-other",
        "name": "other-tenant-key",
        "user_id": "user-other",
        "org_id": "org-other",
        "scopes": ["environments:write"],
        "permissions": null,
        "expires_at_unix": future_exp,
    });
    cache
        .set_json(&key, &mismatched_json, AUTH_API_KEY_TTL_SECS)
        .await;
    let err = crate::auth::authenticate_api_key_with_cache(&closed_pool, raw_token, Some(&cache))
        .await
        .expect_err("mismatched key_hash must be rejected and fall back to Postgres");
    assert!(
        !matches!(err, crate::AppError::Unauthorized),
        "expected DB fallback error from closed pool, got {err:?}"
    );

    // 1c. Legacy cached API key missing key_hash fails decode and falls back to Postgres.
    let missing_hash_json = serde_json::json!({
        "id": "key-1",
        "name": "ci-key",
        "user_id": "user-1",
        "org_id": "org-a",
        "scopes": ["environments:write"],
        "permissions": null,
        "expires_at_unix": future_exp,
    });
    cache
        .set_json(&key, &missing_hash_json, AUTH_API_KEY_TTL_SECS)
        .await;
    let err = crate::auth::authenticate_api_key_with_cache(&closed_pool, raw_token, Some(&cache))
        .await
        .expect_err("entry missing key_hash must be rejected and fall back to Postgres");
    assert!(
        !matches!(err, crate::AppError::Unauthorized),
        "expected DB fallback error from closed pool, got {err:?}"
    );

    // 2. Explicit invalidation (revoke/delete) forces miss-to-DB fallback immediately.
    cache.del(NS_AUTH_API_KEY, &key).await;
    let err = crate::auth::authenticate_api_key_with_cache(&closed_pool, raw_token, Some(&cache))
        .await
        .expect_err("invalidated key must miss Valkey and fall back to Postgres");
    assert!(
        !matches!(err, crate::AppError::Unauthorized),
        "expected DB connection error from closed pool, got {err:?}"
    );

    // 3. Expired cached key is rejected on read and falls back to Postgres.
    let expired_json = serde_json::json!({
        "key_hash": hex,
        "id": "key-1",
        "name": "ci-key",
        "user_id": "user-1",
        "org_id": "org-a",
        "scopes": [],
        "permissions": null,
        "expires_at_unix": time::OffsetDateTime::now_utc().unix_timestamp() - 5,
    });
    cache
        .set_json(&key, &expired_json, AUTH_API_KEY_TTL_SECS)
        .await;
    let err = crate::auth::authenticate_api_key_with_cache(&closed_pool, raw_token, Some(&cache))
        .await
        .expect_err("expired cached key must not authenticate");
    assert!(
        !matches!(err, crate::AppError::Unauthorized),
        "expected DB fallback error from closed pool, got {err:?}"
    );

    // 4. Org membership cache hit + strict cross-org tenant isolation + key binding.
    let member_key = org_member_key("org-a", "user-1");
    cache
        .set_json(
            &member_key,
            &CachedOrgMember {
                org_id: "org-a".into(),
                user_id: "user-1".into(),
                role: "admin".into(),
            },
            ORG_MEMBER_TTL_SECS,
        )
        .await;
    let same_org_user = crate::auth::AuthUser {
        user_id: "user-1".into(),
        org_id: Some("org-a".into()),
        is_admin: false,
        via_api_key: true,
    };
    assert_eq!(
        crate::org::user_org_role_with_cache(&closed_pool, &same_org_user, "org-a", Some(&cache))
            .await
            .expect("cached org membership hit"),
        Some("admin".to_owned())
    );
    // Mismatched org_id/user_id inside CachedOrgMember fails closed to Postgres.
    cache
        .set_json(
            &member_key,
            &CachedOrgMember {
                org_id: "org-other".into(),
                user_id: "user-1".into(),
                role: "owner".into(),
            },
            ORG_MEMBER_TTL_SECS,
        )
        .await;
    assert!(
        crate::org::user_org_role_with_cache(&closed_pool, &same_org_user, "org-a", Some(&cache))
            .await
            .is_err(),
        "mismatched CachedOrgMember org_id must fail closed to Postgres"
    );
    let other_org_user = crate::auth::AuthUser {
        user_id: "user-1".into(),
        org_id: Some("org-b".into()),
        is_admin: false,
        via_api_key: true,
    };
    assert_eq!(
        crate::org::user_org_role_with_cache(&closed_pool, &other_org_user, "org-a", Some(&cache))
            .await
            .expect("cross-org API key must be refused before cache"),
        None
    );

    // 5. Org active stream admission hit + key binding + invalidation.
    let active_key = org_active_key("org-a");
    cache
        .set_json(
            &active_key,
            &CachedOrgActive {
                org_id: "org-a".into(),
                active: true,
            },
            ORG_ACTIVE_TTL_SECS,
        )
        .await;
    assert!(
        crate::org::org_admits_streams_with_cache(&closed_pool, "org-a", Some(&cache))
            .await
            .expect("cached org_active hit")
    );
    cache
        .set_json(
            &active_key,
            &CachedOrgActive {
                org_id: "org-other".into(),
                active: true,
            },
            ORG_ACTIVE_TTL_SECS,
        )
        .await;
    assert!(
        crate::org::org_admits_streams_with_cache(&closed_pool, "org-a", Some(&cache))
            .await
            .is_err(),
        "mismatched CachedOrgActive org_id must fail closed to Postgres"
    );
    cache.del(NS_ORG_ACTIVE, &active_key).await;
    assert!(
        crate::org::org_admits_streams_with_cache(&closed_pool, "org-a", Some(&cache))
            .await
            .is_err(),
        "invalidated org_active must fall back to Postgres"
    );

    // 6. Fail-open when Valkey is completely unreachable.
    let down_ep = ValkeyEndpoint::parse("valkey://127.0.0.1:1", None).unwrap();
    let down_cache = ValkeyHotCache::with_options(
        down_ep,
        1,
        Duration::from_millis(50),
        Duration::from_secs(5),
    );
    assert!(
        crate::org::user_org_role_with_cache(
            &closed_pool,
            &same_org_user,
            "org-a",
            Some(&down_cache)
        )
        .await
        .is_err(),
        "unreachable Valkey must fail open to Postgres"
    );
}

#[tokio::test]
async fn cancelled_round_trip_drops_socket_instead_of_desyncing_next_caller() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_a = Arc::new(tokio::sync::Notify::new());
    let release_a = Arc::new(tokio::sync::Notify::new());
    let connections = Arc::new(AtomicUsize::new(0));

    let seen_a_bg = Arc::clone(&seen_a);
    let release_a_bg = Arc::clone(&release_a);
    let connections_bg = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            connections_bg.fetch_add(1, Ordering::SeqCst);
            let seen_a = Arc::clone(&seen_a_bg);
            let release_a = Arc::clone(&release_a_bg);
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                while let Ok(Some(args)) = read_resp_command(&mut reader).await {
                    let key = args.get(1).map(String::as_str).unwrap_or_default();
                    let reply = match key {
                        "key-a" => {
                            seen_a.notify_one();
                            release_a.notified().await;
                            encode_bulk(Some("value-a"))
                        }
                        "key-b" => encode_bulk(Some("value-b")),
                        _ => encode_bulk(None),
                    };
                    if writer.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
    let cache = Arc::new(ValkeyHotCache::with_options(
        ep,
        1,
        Duration::from_secs(2),
        Duration::from_secs(5),
    ));

    // Warm the single pooled slot so we test cancelling on an established socket.
    assert_eq!(cache.get_raw(NS_AUTH_API_KEY, "warm").await, None);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // Start caller A, wait until the server has received GET key-a, then abort
    // caller A mid-flight before the server sends value-a.
    let cache_a = Arc::clone(&cache);
    let handle_a = tokio::spawn(async move { cache_a.get_raw(NS_AUTH_API_KEY, "key-a").await });
    seen_a.notified().await;
    handle_a.abort();
    let _ = handle_a.await;

    // Release the server so it attempts to write value-a onto the old socket.
    release_a.notify_one();

    // Caller B must open a fresh socket and receive value-b, never value-a.
    let got_b = cache.get_raw(NS_AUTH_API_KEY, "key-b").await;
    assert_eq!(got_b.as_deref(), Some("value-b"));
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "cancelled round_trip must drop the socket so the next caller reconnects"
    );

    server.abort();
}
