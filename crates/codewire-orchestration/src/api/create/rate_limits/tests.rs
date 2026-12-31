use super::*;

fn facts<'a>(
    billing_plan: &'a str,
    billing_status: &'a str,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: &'a str,
    plan_limits: Option<(i32, i32, i32)>,
) -> OrgRateLimitFacts<'a> {
    OrgRateLimitFacts {
        sub_plan: None,
        sub_status: None,
        billing_plan,
        billing_status,
        billing_exempt,
        has_payment_method,
        rate_card,
        plan_limits: plan_limits.map(|(cpm, cph, spm)| SandboxRateLimits {
            creates_per_minute: cpm,
            creates_per_hour: cph,
            starts_per_minute: spm,
        }),
    }
}

#[test]
fn free_and_inactive_no_card_orgs_stay_at_free_limits() {
    assert_eq!(
        classify_sandbox_rate_policy(facts("none", "none", false, false, "regular", None)),
        SandboxRatePolicy::FREE
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts("", "", false, false, "discounted", None)),
        SandboxRatePolicy::FREE
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "free",
            "active",
            false,
            false,
            "regular",
            Some((120, 1_200, 120))
        )),
        SandboxRatePolicy::FREE
    );
    for plan in ["payg", "pro", "max", "ultra"] {
        for status in ["none", "", "canceled", "unpaid", "incomplete", "paused"] {
            assert_eq!(
                classify_sandbox_rate_policy(facts(plan, status, false, false, "regular", None)),
                SandboxRatePolicy::FREE
            );
        }
    }
}

#[test]
fn active_paid_plans_and_org_subscriptions_use_plan_definition_limits() {
    for (plan, cpm, cph, spm) in [
        ("payg", 20, 200, 20),
        ("pro", 120, 1_200, 120),
        ("max", 360, 4_500, 360),
        ("ultra", 720, 15_000, 720),
    ] {
        for status in ["active", "trialing", "past_due"] {
            let expected = SandboxRatePolicy::bounded_uniform(SandboxRateLimits {
                creates_per_minute: cpm,
                creates_per_hour: cph,
                starts_per_minute: spm,
            });
            assert_eq!(
                classify_sandbox_rate_policy(facts(
                    plan,
                    status,
                    false,
                    true,
                    "regular",
                    Some((cpm, cph, spm))
                )),
                expected
            );
            let mut via_sub = facts(
                "none",
                "none",
                false,
                false,
                "regular",
                Some((cpm, cph, spm)),
            );
            via_sub.sub_plan = Some(plan);
            via_sub.sub_status = Some(status);
            assert_eq!(classify_sandbox_rate_policy(via_sub), expected);
        }
    }
    let mut canceled_sub = facts("pro", "active", false, false, "regular", None);
    canceled_sub.sub_plan = Some("pro");
    canceled_sub.sub_status = Some("canceled");
    assert_eq!(
        classify_sandbox_rate_policy(canceled_sub),
        SandboxRatePolicy::FREE
    );
}

#[test]
fn card_on_file_exempt_and_unlimited_rate_card_policies() {
    assert_eq!(
        classify_sandbox_rate_policy(facts("none", "none", false, true, "regular", None)),
        SandboxRatePolicy::bounded_uniform(SandboxRateLimits::CARD_ON_FILE)
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "pro",
            "canceled",
            false,
            true,
            "regular",
            Some((25, 250, 25))
        )),
        SandboxRatePolicy::bounded_uniform(SandboxRateLimits {
            creates_per_minute: 25,
            creates_per_hour: 250,
            starts_per_minute: 25,
        })
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "none",
            "none",
            true,
            false,
            "regular",
            Some((800, 18_000, 800))
        )),
        SandboxRatePolicy::bounded_uniform(SandboxRateLimits {
            creates_per_minute: 800,
            creates_per_hour: 18_000,
            starts_per_minute: 800,
        })
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts("none", "none", false, false, "unlimited", None)),
        SandboxRatePolicy::Unlimited
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "payg",
            "active",
            false,
            true,
            "unlimited",
            Some((20, 200, 20))
        )),
        SandboxRatePolicy::Unlimited
    );
}

#[tokio::test]
async fn closed_pool_fails_closed_with_rate_limit_unavailable() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    for err in [
        take_create_limits(&pool, "u1", "org1")
            .await
            .expect_err("closed pool must fail closed for create"),
        take_start_limit(&pool, "u1", "org1")
            .await
            .expect_err("closed pool must fail closed for start"),
    ] {
        match err {
            codewire_server_core::AppError::Coded { status, code, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(code, "rate_limit_unavailable");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}

async fn spawn_mock_valkey_pair_server() -> (u16, tokio::task::JoinHandle<()>) {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    type MockCounters = Arc<Mutex<HashMap<String, (i64, Instant, i64)>>>;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counters: MockCounters = Arc::new(Mutex::new(HashMap::new()));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let counters = Arc::clone(&counters);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut reader = BufReader::new(r);
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let Some(n) = header.trim().strip_prefix('*').and_then(|s| s.parse().ok())
                    else {
                        break;
                    };
                    let mut args = Vec::with_capacity(n);
                    let mut ok = true;
                    for _ in 0..n {
                        let mut len_line = String::new();
                        if reader.read_line(&mut len_line).await.unwrap_or(0) == 0 {
                            ok = false;
                            break;
                        }
                        let Some(len) = len_line
                            .trim()
                            .strip_prefix('$')
                            .and_then(|s| s.parse::<usize>().ok())
                        else {
                            ok = false;
                            break;
                        };
                        let mut buf = vec![0u8; len + 2];
                        if reader.read_exact(&mut buf).await.is_err() {
                            ok = false;
                            break;
                        }
                        args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
                    }
                    if !ok || args.is_empty() {
                        break;
                    }
                    if args[0].eq_ignore_ascii_case("EVAL") {
                        let numkeys: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
                        let bump = |key: String, window_ms: i64| -> (i64, i64) {
                            let mut map = counters.lock().unwrap();
                            let now = Instant::now();
                            let entry = map.entry(key).or_insert((0, now, window_ms));
                            let elapsed =
                                i64::try_from(now.duration_since(entry.1).as_millis()).unwrap_or(0);
                            if elapsed >= entry.2 {
                                *entry = (1, now, window_ms);
                                (1, window_ms)
                            } else {
                                entry.0 += 1;
                                (entry.0, (entry.2 - elapsed).max(1))
                            }
                        };
                        let mut reply = format!("*{}\r\n", numkeys * 2);
                        for idx in 0..numkeys {
                            let key = args.get(3 + idx).cloned().unwrap_or_default();
                            let window_ms = args
                                .get(3 + numkeys + idx)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(60_000);
                            let (c, t) = bump(key, window_ms);
                            reply.push_str(&format!(":{c}\r\n:{t}\r\n"));
                        }
                        let _ = w.write_all(reply.as_bytes()).await;
                    } else {
                        let _ = w.write_all(b"+OK\r\n").await;
                    }
                }
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn valkey_create_limits_enforce_burst_hourly_isolation_and_unlimited_bypass() {
    let (port, server) = spawn_mock_valkey_pair_server().await;
    let endpoint =
        rate_limit::ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
    let valkey =
        rate_limit::ValkeyRateLimiter::with_options(endpoint, 4, std::time::Duration::from_secs(1));
    // Closed Postgres pool proves Valkey handles the entire hot path with zero DB hits.
    let closed_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
        .unwrap();
    closed_pool.close().await;

    // 1. Burst (per-minute) cap trips at 3rd create when hourly is higher.
    let burst_policy = SandboxRatePolicy::bounded_uniform(SandboxRateLimits {
        creates_per_minute: 2,
        creates_per_hour: 10,
        starts_per_minute: 2,
    });
    for _ in 0..2 {
        take_create_limits_with_defaults_and_valkey(
            &closed_pool,
            "valkey-burst-user",
            "valkey-burst-org",
            burst_policy,
            Some(&valkey),
        )
        .await
        .expect("within burst cap");
    }
    let burst_err = take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-burst-user",
        "valkey-burst-org",
        burst_policy,
        Some(&valkey),
    )
    .await
    .expect_err("3rd create must trip per-minute burst cap");
    match burst_err {
        codewire_server_core::AppError::Coded {
            status,
            code,
            detail,
        } => {
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(code, "rate_limited");
            assert!(
                detail.starts_with("at most 2 sandbox creates a minute; try again after "),
                "{detail}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // 2. Hourly cap trips when hourly < per-minute.
    let hourly_policy = SandboxRatePolicy::bounded_uniform(SandboxRateLimits {
        creates_per_minute: 50,
        creates_per_hour: 2,
        starts_per_minute: 10,
    });
    for _ in 0..2 {
        take_create_limits_with_defaults_and_valkey(
            &closed_pool,
            "valkey-hourly-user",
            "valkey-hourly-org",
            hourly_policy,
            Some(&valkey),
        )
        .await
        .expect("within hourly cap");
    }
    let hourly_err = take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-hourly-user",
        "valkey-hourly-org",
        hourly_policy,
        Some(&valkey),
    )
    .await
    .expect_err("3rd create must trip hourly cap");
    match hourly_err {
        codewire_server_core::AppError::Coded {
            status,
            code,
            detail,
        } => {
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(code, "rate_limited");
            assert!(
                detail.starts_with("at most 2 sandbox creates an hour; try again after "),
                "{detail}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // 2b. Per-org cap trips across distinct users sharing an organization.
    let shared_org_policy = SandboxRatePolicy::Bounded {
        user: SandboxRateLimits {
            creates_per_minute: 10,
            creates_per_hour: 60,
            starts_per_minute: 10,
        },
        org: SandboxRateLimits {
            creates_per_minute: 2,
            creates_per_hour: 60,
            starts_per_minute: 10,
        },
        tier_default: SandboxRateLimits::FREE,
    };
    take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-org-user-a",
        "valkey-shared-org",
        shared_org_policy,
        Some(&valkey),
    )
    .await
    .expect("first user in shared org admitted");
    take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-org-user-b",
        "valkey-shared-org",
        shared_org_policy,
        Some(&valkey),
    )
    .await
    .expect("second user in shared org admitted");
    let org_err = take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-org-user-c",
        "valkey-shared-org",
        shared_org_policy,
        Some(&valkey),
    )
    .await
    .expect_err("third user must trip per-org burst cap");
    match org_err {
        codewire_server_core::AppError::Coded {
            status,
            code,
            detail,
        } => {
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(code, "rate_limited");
            assert!(
                detail.starts_with(
                    "at most 2 organization sandbox creates a minute; try again after "
                ),
                "{detail}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // 3. Unlimited policy bypasses Valkey and Postgres completely.
    let unreachable_ep = rate_limit::ValkeyEndpoint::parse("valkey://127.0.0.1:1", None).unwrap();
    let down_valkey = rate_limit::ValkeyRateLimiter::with_options(
        unreachable_ep,
        1,
        std::time::Duration::from_millis(50),
    );
    take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-unlimited-user",
        "valkey-unlimited-org",
        SandboxRatePolicy::Unlimited,
        Some(&down_valkey),
    )
    .await
    .expect("unlimited policy must bypass Valkey and Postgres");

    // 4. When Valkey is unreachable AND Postgres is closed, admission fails closed (503).
    let err = take_create_limits_with_defaults_and_valkey(
        &closed_pool,
        "valkey-down-user",
        "valkey-down-org",
        SandboxRatePolicy::FREE,
        Some(&down_valkey),
    )
    .await
    .expect_err("unreachable Valkey + closed Postgres must fail closed");
    match err {
        codewire_server_core::AppError::Coded { status, code, .. } => {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(code, "rate_limit_unavailable");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    server.abort();
}

async fn spawn_kv_valkey_mock() -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::<
        String,
        String,
    >::new()));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let store = std::sync::Arc::clone(&store);
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                loop {
                    let mut header = String::new();
                    let Ok(n) = reader.read_line(&mut header).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let Some(argc) = header
                        .trim()
                        .strip_prefix('*')
                        .and_then(|s| s.parse::<usize>().ok())
                    else {
                        return;
                    };
                    let mut args = Vec::with_capacity(argc);
                    for _ in 0..argc {
                        let mut len_line = String::new();
                        if reader.read_line(&mut len_line).await.is_err() {
                            return;
                        }
                        let Some(len) = len_line
                            .trim()
                            .strip_prefix('$')
                            .and_then(|s| s.parse::<usize>().ok())
                        else {
                            return;
                        };
                        let mut buf = vec![0u8; len + 2];
                        if reader.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        buf.truncate(len);
                        args.push(String::from_utf8_lossy(&buf).into_owned());
                    }
                    let cmd = args.first().map(|s| s.to_ascii_uppercase());
                    match cmd.as_deref() {
                        Some("SET") => {
                            if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
                                store.lock().await.insert(k.clone(), v.clone());
                            }
                            if writer.write_all(b"+OK\r\n").await.is_err() {
                                return;
                            }
                        }
                        Some("GET") => {
                            let val = args.get(1).and_then(|k| {
                                store.try_lock().ok().and_then(|g| g.get(k).cloned())
                            });
                            let reply = match val {
                                Some(v) => format!("${}\r\n{v}\r\n", v.len()).into_bytes(),
                                None => b"$-1\r\n".to_vec(),
                            };
                            if writer.write_all(&reply).await.is_err() {
                                return;
                            }
                        }
                        Some("MGET") => {
                            let guard = store.lock().await;
                            let mut out =
                                format!("*{}\r\n", args.len().saturating_sub(1)).into_bytes();
                            for k in args.iter().skip(1) {
                                match guard.get(k) {
                                    Some(v) => out.extend_from_slice(
                                        format!("${}\r\n{v}\r\n", v.len()).as_bytes(),
                                    ),
                                    None => out.extend_from_slice(b"$-1\r\n"),
                                }
                            }
                            drop(guard);
                            if writer.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                        Some("DEL") => {
                            let mut guard = store.lock().await;
                            let mut removed = 0usize;
                            for k in args.iter().skip(1) {
                                if guard.remove(k).is_some() {
                                    removed += 1;
                                }
                            }
                            drop(guard);
                            if writer
                                .write_all(format!(":{removed}\r\n").as_bytes())
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        _ => {
                            let _ = writer.write_all(b"-ERR unsupported\r\n").await;
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn org_admission_context_valkey_hit_invalidation_isolation_and_fail_open() {
    let (port, server) = spawn_kv_valkey_mock().await;
    let ep =
        rate_limit::ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
    let cache = codewire_server_core::hot_cache::ValkeyHotCache::with_options(
        ep,
        2,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(5),
    );
    let closed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://127.0.0.1:1/codewire_closed_test")
        .expect("lazy pool");
    closed_pool.close().await;

    let org_id = "org-hot-1";
    let user_id = "user-hot-1";
    let user = AuthUser {
        user_id: user_id.into(),
        org_id: Some(org_id.into()),
        is_admin: false,
        via_api_key: true,
    };

    let entitlements = CachedOrgEntitlements {
        org_id: org_id.into(),
        org_active: true,
        gvisor_environments_enabled: true,
        nested_kvm_enabled: false,
        sub_plan: Some("pro".into()),
        sub_status: Some("active".into()),
        billing_plan: "pro".into(),
        billing_status: "active".into(),
        billing_exempt: false,
        has_payment_method: true,
        rate_card: "regular".into(),
        quota_row: crate::quota::OrgQuotaRow {
            rate_card: "regular".into(),
            max_concurrent_environments: Some(50),
            max_concurrent_sandbox: Some(50),
            max_cpu_millicores: Some(200_000),
            max_memory_mb: Some(409_600),
            plan_key: Some("pro".into()),
            plan_max_concurrent_sandboxes: Some(50),
            plan_max_vcpu: Some(8),
            plan_max_memory_gib: Some(16),
            default_max_environments: None,
            default_max_sandbox: None,
            default_max_cpu_millicores: None,
            default_max_memory_mb: None,
        },
        plan_creates_per_minute: Some(60),
        plan_creates_per_hour: Some(600),
        plan_starts_per_minute: Some(60),
        org_override_creates_per_minute: Some(120),
        org_override_creates_per_hour: None,
        org_override_starts_per_minute: None,
    };
    let user_ov = CachedTripleOverrides {
        scope: user_id.into(),
        creates_per_minute: Some(150),
        creates_per_hour: None,
        starts_per_minute: None,
    };
    let global_ov = CachedTripleOverrides {
        scope: GLOBAL_OVERRIDES_SCOPE.into(),
        ..CachedTripleOverrides::default()
    };

    let ent_key = codewire_server_core::hot_cache::org_entitlements_key(org_id);
    let member_key = codewire_server_core::hot_cache::org_member_key(org_id, user_id);
    let user_rl_key = codewire_server_core::hot_cache::user_rate_limit_overrides_key(user_id);
    let global_rl_key = codewire_server_core::hot_cache::global_rate_limit_overrides_key();

    cache.set_json(&ent_key, &entitlements, 15).await;
    cache
        .set_json(
            &member_key,
            &codewire_server_core::hot_cache::CachedOrgMember {
                org_id: org_id.into(),
                user_id: user_id.into(),
                role: "owner".into(),
            },
            15,
        )
        .await;
    cache.set_json(&user_rl_key, &user_ov, 15).await;
    cache.set_json(global_rl_key, &global_ov, 15).await;

    // 1. Warm Valkey MGET hit resolves full admission context with zero Postgres queries.
    let ctx =
        load_create_org_admission_context_with_cache(&closed_pool, &user, org_id, Some(&cache))
            .await
            .expect("Valkey hit must resolve admission context without Postgres");
    assert!(ctx.org_active);
    assert!(ctx.gvisor_environments_enabled);
    assert!(ctx.dedicated_cpu_allowed);
    assert_eq!(ctx.quota_row.max_concurrent_environments, Some(50));
    match ctx.rate_limits {
        SandboxRatePolicy::Bounded { user, org, .. } => {
            assert_eq!(user.creates_per_minute, 150);
            assert_eq!(org.creates_per_minute, 120);
            assert_eq!(org.creates_per_hour, 600);
        }
        SandboxRatePolicy::Unlimited => panic!("expected bounded policy"),
    }

    // 2. Cross-org API key is refused BEFORE touching Valkey.
    let other_org_user = AuthUser {
        user_id: user_id.into(),
        org_id: Some("org-other".into()),
        is_admin: false,
        via_api_key: true,
    };
    let err = load_create_org_admission_context_with_cache(
        &closed_pool,
        &other_org_user,
        org_id,
        Some(&cache),
    )
    .await
    .err()
    .expect("cross-org API key must be refused");
    assert!(matches!(
        err,
        codewire_server_core::AppError::Coded {
            status: StatusCode::NOT_FOUND,
            code: "org_not_found",
            ..
        }
    ));

    // 2b. Mismatched org_id in cached entitlements fails closed to Postgres.
    let mut wrong_ent = entitlements.clone();
    wrong_ent.org_id = "org-other".into();
    cache.set_json(&ent_key, &wrong_ent, 15).await;
    assert!(
        load_create_org_admission_context_with_cache(&closed_pool, &user, org_id, Some(&cache))
            .await
            .is_err(),
        "mismatched CachedOrgEntitlements org_id must fail closed to Postgres"
    );
    cache.set_json(&ent_key, &entitlements, 15).await;

    // 2c. Mismatched user_id in cached org membership fails closed to Postgres.
    cache
        .set_json(
            &member_key,
            &codewire_server_core::hot_cache::CachedOrgMember {
                org_id: org_id.into(),
                user_id: "user-other".into(),
                role: "owner".into(),
            },
            15,
        )
        .await;
    assert!(
        load_create_org_admission_context_with_cache(&closed_pool, &user, org_id, Some(&cache))
            .await
            .is_err(),
        "mismatched CachedOrgMember user_id must fail closed to Postgres"
    );

    // 3. Explicit invalidation of org entitlements forces immediate DB fallback.
    cache
        .del(
            codewire_server_core::hot_cache::NS_ORG_ENTITLEMENTS,
            &ent_key,
        )
        .await;
    assert!(
        load_create_org_admission_context_with_cache(&closed_pool, &user, org_id, Some(&cache))
            .await
            .is_err(),
        "invalidated org entitlements must fall back to Postgres"
    );

    // 4. Unreachable Valkey fails open cleanly to Postgres.
    let down_ep = rate_limit::ValkeyEndpoint::parse("valkey://127.0.0.1:1", None).unwrap();
    let down_cache = codewire_server_core::hot_cache::ValkeyHotCache::with_options(
        down_ep,
        1,
        std::time::Duration::from_millis(50),
        std::time::Duration::from_secs(5),
    );
    assert!(
        load_create_org_admission_context_with_cache(
            &closed_pool,
            &user,
            org_id,
            Some(&down_cache)
        )
        .await
        .is_err(),
        "unreachable Valkey must fail open to Postgres"
    );

    server.abort();
}
