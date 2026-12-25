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
