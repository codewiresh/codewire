//! The create limits against PostgreSQL (#3297): Sandbox creates stop at the
//! hourly count as well as the per-minute one, and organization creates stop
//! at the daily count, each refusing with the limit and when it resets.

use super::*;
use crate::api::organizations::create_organization;
use crate::test_database_support::TestDatabase;

async fn set_count(pool: &PgPool, name: &str, max: i32) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO rate_limit_settings (name, max_requests, updated_by) \
         VALUES ($1, $2, 'create-limit-test')",
    )
    .bind(name)
    .bind(max)
    .execute(pool)
    .await?;
    Ok(())
}

/// The refusal's code and detail, or None when the request was admitted.
fn refusal(outcome: AppResult<()>) -> Option<(String, String)> {
    match outcome {
        Ok(()) => None,
        Err(AppError::Coded { code, detail, .. }) => Some((code.to_owned(), detail.into_owned())),
        Err(other) => Some(("other".into(), format!("{other:?}"))),
    }
}

async fn seed_user(pool: &PgPool, user_id: &str) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified) \
         VALUES ($1, $1 || '@example.test', $1, true)",
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

struct OrgBillingSeed<'a> {
    plan: &'a str,
    status: &'a str,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: &'a str,
}

impl OrgBillingSeed<'static> {
    const FREE: Self = Self {
        plan: "none",
        status: "none",
        billing_exempt: false,
        has_payment_method: false,
        rate_card: "regular",
    };
}

async fn seed_org(
    pool: &PgPool,
    org_id: &str,
    owner_id: &str,
    billing: OrgBillingSeed<'_>,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO organizations \
             (id, name, slug, created_by, billing_plan, billing_status, \
              billing_exempt, has_payment_method, rate_card) \
         VALUES ($1, $1, $1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(org_id)
    .bind(owner_id)
    .bind(billing.plan)
    .bind(billing.status)
    .bind(billing.billing_exempt)
    .bind(billing.has_payment_method)
    .bind(billing.rate_card)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_sandbox_creates_stop_at_the_hourly_count_under_the_per_minute_one() -> anyhow::Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "create-limit-user").await?;
        seed_org(
            pool,
            "create-limit-org",
            "create-limit-user",
            OrgBillingSeed::FREE,
        )
        .await?;
        // Room a minute, two an hour: the hourly count is the one that stops.
        set_count(pool, "sandbox_create", 100).await?;
        set_count(pool, "sandbox_create_hourly", 2).await?;
        for n in 0..2 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "create-limit-user", "create-limit-org").await)
                    .is_none(),
                "create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "create-limit-user", "create-limit-org").await)
                .ok_or_else(|| anyhow::anyhow!("the third create was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 2 sandbox creates an hour; try again after "),
            "{detail}"
        );
        // Another user has their own allowance.
        anyhow::ensure!(
            refusal(take_create_limits(pool, "create-limit-other", "create-limit-org").await)
                .is_none()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_free_org_stays_capped_at_ten_per_minute_and_sixty_per_hour() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "free-min-user").await?;
        seed_user(pool, "free-hr-user").await?;
        seed_org(
            pool,
            "free-no-card-org",
            "free-min-user",
            OrgBillingSeed::FREE,
        )
        .await?;

        // Free org admits exactly 10/min and refuses the 11th.
        for n in 0..10 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "free-min-user", "free-no-card-org").await)
                    .is_none(),
                "free org create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "free-min-user", "free-no-card-org").await)
                .ok_or_else(|| anyhow::anyhow!("11th create on free org was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 10 sandbox creates a minute; try again after "),
            "{detail}"
        );

        // Lifting only the per-minute setting on a fresh free org proves the
        // free hourly cap stays at 60/hr.
        seed_org(
            pool,
            "free-hr-no-card-org",
            "free-hr-user",
            OrgBillingSeed::FREE,
        )
        .await?;
        sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('free-hr-no-card-org', 'sandbox_create', 200, 'admin')",
        )
        .execute(pool)
        .await?;
        for n in 0..60 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "free-hr-user", "free-hr-no-card-org").await)
                    .is_none(),
                "free org hourly create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "free-hr-user", "free-hr-no-card-org").await)
                .ok_or_else(|| anyhow::anyhow!("61st hourly create on free org was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 60 sandbox creates an hour; try again after "),
            "{detail}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_plan_based_create_and_start_rate_limits_enforce_per_tier_caps() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;

        // 1. Pro org admits Burst-100 concurrently without manual rate_limit_overrides,
        // caps creates at 120/min, and scales sandbox_start to 120/min.
        seed_user(pool, "pro-burst-user").await?;
        seed_org(
            pool,
            "pro-burst-org",
            "pro-burst-user",
            OrgBillingSeed {
                plan: "pro",
                status: "active",
                has_payment_method: true,
                ..OrgBillingSeed::FREE
            },
        )
        .await?;

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(100));
        let mut tasks = Vec::with_capacity(100);
        for _ in 0..100 {
            let pool = pool.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                take_create_limits(&pool, "pro-burst-user", "pro-burst-org").await
            }));
        }
        for (idx, task) in tasks.into_iter().enumerate() {
            anyhow::ensure!(
                refusal(task.await?).is_none(),
                "burst-100 create {idx} was refused on Pro org"
            );
        }
        for n in 100..120 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "pro-burst-user", "pro-burst-org").await)
                    .is_none(),
                "create {n} under 120/min Pro cap was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "pro-burst-user", "pro-burst-org").await)
                .ok_or_else(|| anyhow::anyhow!("121st create on Pro org was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 120 sandbox creates a minute; try again after "),
            "{detail}"
        );

        // 2. Card-on-file without an active plan and active PAYG both cap at 20/min
        // for creates and 20/min for starts.
        for (org_id, user_id, billing) in [
            (
                "card-only-org",
                "card-only-user",
                OrgBillingSeed {
                    has_payment_method: true,
                    ..OrgBillingSeed::FREE
                },
            ),
            (
                "payg-org",
                "payg-user",
                OrgBillingSeed {
                    plan: "payg",
                    status: "active",
                    ..OrgBillingSeed::FREE
                },
            ),
        ] {
            seed_user(pool, user_id).await?;
            seed_org(pool, org_id, user_id, billing).await?;
            for n in 0..20 {
                anyhow::ensure!(
                    refusal(take_create_limits(pool, user_id, org_id).await).is_none(),
                    "{org_id} create {n} was refused"
                );
                anyhow::ensure!(
                    refusal(take_start_limit(pool, user_id, org_id).await).is_none(),
                    "{org_id} start {n} was refused"
                );
            }
            let (code, detail) = refusal(take_create_limits(pool, user_id, org_id).await)
                .ok_or_else(|| anyhow::anyhow!("{org_id} exceeded 20/min create cap"))?;
            anyhow::ensure!(code == "rate_limited", "{code}");
            anyhow::ensure!(
                detail.starts_with("at most 20 sandbox creates a minute; try again after "),
                "{detail}"
            );
            let (code, detail) = refusal(take_start_limit(pool, user_id, org_id).await)
                .ok_or_else(|| anyhow::anyhow!("{org_id} exceeded 20/min start cap"))?;
            anyhow::ensure!(code == "rate_limited", "{code}");
            anyhow::ensure!(
                detail.starts_with("at most 20 sandbox starts a minute; try again after "),
                "{detail}"
            );
        }

        // 3. Max (360/min), Ultra (720/min), and billing_exempt (720/min)
        // enforce their higher create and start caps. Pre-seed the counter to
        // cap - 1 so each tier verifies its exact boundary without hundreds of
        // serial round-trips.
        let high_tier_cases = [
            (
                "max-org",
                "max-user",
                OrgBillingSeed {
                    plan: "max",
                    status: "past_due",
                    ..OrgBillingSeed::FREE
                },
                360_i32,
            ),
            (
                "ultra-org",
                "ultra-user",
                OrgBillingSeed {
                    plan: "ultra",
                    status: "active",
                    ..OrgBillingSeed::FREE
                },
                720_i32,
            ),
            (
                "exempt-org",
                "exempt-user",
                OrgBillingSeed {
                    billing_exempt: true,
                    ..OrgBillingSeed::FREE
                },
                720_i32,
            ),
        ];
        for (org_id, user_id, billing, expected_per_min) in high_tier_cases {
            seed_user(pool, user_id).await?;
            seed_org(pool, org_id, user_id, billing).await?;
            let now_ms: i64 = sqlx::query_scalar(
                "SELECT (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000))::bigint",
            )
            .fetch_one(pool)
            .await?;
            for (prefix, id_suffix) in [("env_create", "c"), ("env_start", "s")] {
                sqlx::query(
                    "INSERT INTO rate_limit (id, key, count, last_request) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(format!("rl-{user_id}-{id_suffix}"))
                .bind(format!("{prefix}:{user_id}"))
                .bind(expected_per_min - 1)
                .bind(now_ms)
                .execute(pool)
                .await?;
            }
            // The `expected_per_min`-th create and start are admitted; the next is refused.
            anyhow::ensure!(
                refusal(take_create_limits(pool, user_id, org_id).await).is_none(),
                "{org_id} {expected_per_min}th create was refused"
            );
            let (code, detail) = refusal(take_create_limits(pool, user_id, org_id).await)
                .ok_or_else(|| {
                    anyhow::anyhow!("{org_id} exceeded {expected_per_min}/min create cap")
                })?;
            anyhow::ensure!(code == "rate_limited", "{code}");
            anyhow::ensure!(
                detail.starts_with(&format!(
                    "at most {expected_per_min} sandbox creates a minute; try again after "
                )),
                "{detail}"
            );

            anyhow::ensure!(
                refusal(take_start_limit(pool, user_id, org_id).await).is_none(),
                "{org_id} {expected_per_min}th start was refused"
            );
            let (code, detail) = refusal(take_start_limit(pool, user_id, org_id).await)
                .ok_or_else(|| {
                    anyhow::anyhow!("{org_id} exceeded {expected_per_min}/min start cap")
                })?;
            anyhow::ensure!(code == "rate_limited", "{code}");
            anyhow::ensure!(
                detail.starts_with(&format!(
                    "at most {expected_per_min} sandbox starts a minute; try again after "
                )),
                "{detail}"
            );
        }

        // 4. Canceled plan without a card stays at the free 10/min create and start caps.
        seed_user(pool, "canceled-user").await?;
        seed_org(
            pool,
            "canceled-pro-org",
            "canceled-user",
            OrgBillingSeed {
                plan: "pro",
                status: "canceled",
                ..OrgBillingSeed::FREE
            },
        )
        .await?;
        for n in 0..10 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "canceled-user", "canceled-pro-org").await)
                    .is_none(),
                "canceled org create {n} was refused"
            );
            anyhow::ensure!(
                refusal(take_start_limit(pool, "canceled-user", "canceled-pro-org").await)
                    .is_none(),
                "canceled org start {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "canceled-user", "canceled-pro-org").await)
                .ok_or_else(|| anyhow::anyhow!("canceled org exceeded free 10/min create cap"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 10 sandbox creates a minute; try again after "),
            "{detail}"
        );
        let (code, detail) =
            refusal(take_start_limit(pool, "canceled-user", "canceled-pro-org").await)
                .ok_or_else(|| anyhow::anyhow!("canceled org exceeded free 10/min start cap"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 10 sandbox starts a minute; try again after "),
            "{detail}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_plan_rate_limits_honor_org_subscriptions_and_live_plan_definition_updates()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;

        let seed_member = |org_id: &'static str, user_id: &'static str| async move {
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) \
                 VALUES ($1, $2, $3, 'owner')",
            )
            .bind(format!("m-{org_id}-{user_id}"))
            .bind(org_id)
            .bind(user_id)
            .execute(pool)
            .await?;
            Ok::<_, anyhow::Error>(())
        };

        // 1. Authoritative active org_subscriptions row elevates an org even when
        // denormalized organizations.billing_plan is unset ('none').
        seed_user(pool, "os-pro-user").await?;
        seed_org(pool, "os-pro-org", "os-pro-user", OrgBillingSeed::FREE).await?;
        seed_member("os-pro-org", "os-pro-user").await?;
        sqlx::query(
            "INSERT INTO org_subscriptions (org_id, plan, status) \
             VALUES ('os-pro-org', 'pro', 'active')",
        )
        .execute(pool)
        .await?;

        let auth_os_pro = AuthUser {
            user_id: "os-pro-user".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let ctx = load_create_org_admission_context(pool, &auth_os_pro, "os-pro-org").await?;
        anyhow::ensure!(
            ctx.rate_limits
                == rate_limits::SandboxRatePolicy::bounded_uniform(
                    rate_limits::SandboxRateLimits {
                        creates_per_minute: 120,
                        creates_per_hour: 1_200,
                        starts_per_minute: 120,
                    },
                ),
            "expected Pro rate limits from active org_subscriptions in admission context, got {:?}",
            ctx.rate_limits
        );
        for n in 0..15 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "os-pro-user", "os-pro-org").await).is_none(),
                "active org_subscriptions Pro create {n} was refused"
            );
            anyhow::ensure!(
                refusal(take_start_limit(pool, "os-pro-user", "os-pro-org").await).is_none(),
                "active org_subscriptions Pro start {n} was refused"
            );
        }

        // 2. Canceled org_subscriptions row prevents stale organizations.billing_plan='pro'
        // from granting paid limits without a card on file.
        seed_user(pool, "os-canceled-user").await?;
        seed_org(
            pool,
            "os-canceled-org",
            "os-canceled-user",
            OrgBillingSeed {
                plan: "pro",
                status: "active",
                ..OrgBillingSeed::FREE
            },
        )
        .await?;
        seed_member("os-canceled-org", "os-canceled-user").await?;
        sqlx::query(
            "INSERT INTO org_subscriptions (org_id, plan, status) \
             VALUES ('os-canceled-org', 'pro', 'canceled')",
        )
        .execute(pool)
        .await?;

        let auth_os_canceled = AuthUser {
            user_id: "os-canceled-user".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let canceled_ctx =
            load_create_org_admission_context(pool, &auth_os_canceled, "os-canceled-org").await?;
        anyhow::ensure!(
            canceled_ctx.rate_limits == rate_limits::SandboxRatePolicy::FREE,
            "canceled org_subscriptions without card must drop to FREE, got {:?}",
            canceled_ctx.rate_limits
        );
        for n in 0..10 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "os-canceled-user", "os-canceled-org").await)
                    .is_none(),
                "canceled org_subscriptions create {n} under 10/min was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "os-canceled-user", "os-canceled-org").await)
                .ok_or_else(|| {
                    anyhow::anyhow!("canceled org_subscriptions exceeded free 10/min create cap")
                })?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 10 sandbox creates a minute; try again after "),
            "{detail}"
        );

        // 3. Updating billing_plan_definitions rows for payg and ultra immediately
        // governs card-on-file and billing_exempt organizations.
        sqlx::query(
            "UPDATE billing_plan_definitions \
             SET max_creates_per_minute = 25, max_creates_per_hour = 250, max_starts_per_minute = 25 \
             WHERE plan_key = 'payg'",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "UPDATE billing_plan_definitions \
             SET max_creates_per_minute = 800, max_creates_per_hour = 18000, max_starts_per_minute = 800 \
             WHERE plan_key = 'ultra'",
        )
        .execute(pool)
        .await?;

        for (org_id, user_id, billing, expected) in [
            (
                "live-card-org",
                "live-card-user",
                OrgBillingSeed {
                    has_payment_method: true,
                    ..OrgBillingSeed::FREE
                },
                rate_limits::SandboxRateLimits {
                    creates_per_minute: 25,
                    creates_per_hour: 250,
                    starts_per_minute: 25,
                },
            ),
            (
                "live-exempt-org",
                "live-exempt-user",
                OrgBillingSeed {
                    billing_exempt: true,
                    ..OrgBillingSeed::FREE
                },
                rate_limits::SandboxRateLimits {
                    creates_per_minute: 800,
                    creates_per_hour: 18_000,
                    starts_per_minute: 800,
                },
            ),
        ] {
            seed_user(pool, user_id).await?;
            seed_org(pool, org_id, user_id, billing).await?;
            seed_member(org_id, user_id).await?;
            let auth = AuthUser {
                user_id: user_id.into(),
                org_id: None,
                is_admin: false,
                via_api_key: false,
            };
            let ctx = load_create_org_admission_context(pool, &auth, org_id).await?;
            anyhow::ensure!(
                ctx.rate_limits == rate_limits::SandboxRatePolicy::bounded_uniform(expected),
                "{org_id} admission context expected {expected:?}, got {:?}",
                ctx.rate_limits
            );

            let now_ms: i64 = sqlx::query_scalar(
                "SELECT (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000))::bigint",
            )
            .fetch_one(pool)
            .await?;
            for (prefix, id_suffix) in [("env_create", "c"), ("env_start", "s")] {
                sqlx::query(
                    "INSERT INTO rate_limit (id, key, count, last_request) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(format!("rl-{user_id}-{id_suffix}"))
                .bind(format!("{prefix}:{user_id}"))
                .bind(expected.creates_per_minute - 1)
                .bind(now_ms)
                .execute(pool)
                .await?;
            }
            anyhow::ensure!(
                refusal(take_create_limits(pool, user_id, org_id).await).is_none(),
                "{org_id} create at live cap {} was refused",
                expected.creates_per_minute
            );
            let (code, detail) = refusal(take_create_limits(pool, user_id, org_id).await)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{org_id} exceeded live {} create cap",
                        expected.creates_per_minute
                    )
                })?;
            anyhow::ensure!(code == "rate_limited", "{code}");
            anyhow::ensure!(
                detail.starts_with(&format!(
                    "at most {} sandbox creates a minute; try again after ",
                    expected.creates_per_minute
                )),
                "{detail}"
            );
            anyhow::ensure!(
                refusal(take_start_limit(pool, user_id, org_id).await).is_none(),
                "{org_id} start at live cap {} was refused",
                expected.starts_per_minute
            );
            let (code, detail) = refusal(take_start_limit(pool, user_id, org_id).await)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{org_id} exceeded live {} start cap",
                        expected.starts_per_minute
                    )
                })?;
            anyhow::ensure!(code == "rate_limited", "{code}");
            anyhow::ensure!(
                detail.starts_with(&format!(
                    "at most {} sandbox starts a minute; try again after ",
                    expected.starts_per_minute
                )),
                "{detail}"
            );
        }

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_rate_limit_overrides_and_settings_precedence_over_paid_tier() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        for user in ["throttled-paid", "setting-paid", "boosted-paid"] {
            seed_user(pool, user).await?;
        }
        seed_org(
            pool,
            "precedence-paid-org",
            "throttled-paid",
            OrgBillingSeed {
                plan: "pro",
                status: "active",
                has_payment_method: true,
                ..OrgBillingSeed::FREE
            },
        )
        .await?;

        // 1. Per-user override throttles a paid user down to 3/min.
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('throttled-paid', 'sandbox_create', 3, 'admin')",
        )
        .execute(pool)
        .await?;
        for n in 0..3 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "throttled-paid", "precedence-paid-org").await)
                    .is_none(),
                "throttled user create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "throttled-paid", "precedence-paid-org").await)
                .ok_or_else(|| anyhow::anyhow!("throttled user exceeded per-user override"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 3 sandbox creates a minute; try again after "),
            "{detail}"
        );

        // 2. Global rate_limit_settings overrides the paid default (120 -> 15).
        set_count(pool, "sandbox_create", 15).await?;
        for n in 0..15 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "setting-paid", "precedence-paid-org").await)
                    .is_none(),
                "setting-capped user create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "setting-paid", "precedence-paid-org").await)
                .ok_or_else(|| anyhow::anyhow!("setting-capped user exceeded global setting"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 15 sandbox creates a minute; try again after "),
            "{detail}"
        );

        // 3. Per-user override still wins over global rate_limit_settings (130 > 15)
        // when the organization's own cap permits it (via org override).
        seed_org(
            pool,
            "precedence-boosted-org",
            "boosted-paid",
            OrgBillingSeed {
                plan: "pro",
                status: "active",
                has_payment_method: true,
                ..OrgBillingSeed::FREE
            },
        )
        .await?;
        sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('precedence-boosted-org', 'sandbox_create', 200, 'admin')",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('boosted-paid', 'sandbox_create', 130, 'admin')",
        )
        .execute(pool)
        .await?;
        for n in 0..130 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "boosted-paid", "precedence-boosted-org").await)
                    .is_none(),
                "boosted user create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "boosted-paid", "precedence-boosted-org").await)
                .ok_or_else(|| anyhow::anyhow!("boosted user exceeded 130/min override"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 130 sandbox creates a minute; try again after "),
            "{detail}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Creates an organization through the same path the API does, after the
/// name and slug are valid.
async fn create_org(pool: &PgPool, user_id: &str, slug: &str) -> AppResult<()> {
    create_organization(pool, user_id, "Limit Lab", slug)
        .await
        .map(|_| ())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_organization_creates_stop_at_the_daily_count_and_a_taken_slug_spends_none()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        for id in ["org-limit-user", "org-limit-other"] {
            sqlx::query(
                "INSERT INTO users (id, email, name, email_verified) \
                 VALUES ($1, $1 || '@example.test', $1, true)",
            )
            .bind(id)
            .execute(pool)
            .await?;
        }
        set_count(pool, "org_create", 2).await?;
        anyhow::ensure!(refusal(create_org(pool, "org-limit-user", "limit-lab-a").await).is_none());
        // A slug that is taken is refused before the create counts.
        match create_org(pool, "org-limit-user", "limit-lab-a").await {
            Err(AppError::Conflict(_)) => {}
            other => anyhow::bail!("a taken slug was not refused as taken: {other:?}"),
        }
        anyhow::ensure!(
            refusal(create_org(pool, "org-limit-user", "limit-lab-b").await).is_none(),
            "the taken slug spent a create"
        );
        let (code, detail) = refusal(create_org(pool, "org-limit-user", "limit-lab-c").await)
            .ok_or_else(|| anyhow::anyhow!("the third organization create was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 2 organization creates a day; try again after "),
            "{detail}"
        );
        let refused: i64 =
            sqlx::query_scalar("SELECT count(*) FROM organizations WHERE slug = 'limit-lab-c'")
                .fetch_one(pool)
                .await?;
        anyhow::ensure!(refused == 0, "the refused create wrote its organization");
        // Another user has their own allowance.
        anyhow::ensure!(
            refusal(create_org(pool, "org-limit-other", "limit-lab-d").await).is_none()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[allow(clippy::too_many_arguments)]
async fn seed_spawn_env(
    pool: &PgPool,
    id: &str,
    org_id: &str,
    user_id: &str,
    name: &str,
    state: &str,
    parent_id: Option<&str>,
    root_id: Option<&str>,
    depth: i32,
    max_depth: i32,
    max_children: i32,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO environments \
             (id, org_id, created_by, name, type, state, desired_state, project_spec, \
              parent_environment_id, root_environment_id, \
              spawn_depth, spawn_max_depth, spawn_max_children) \
         VALUES ($1, $2, $3, $4, 'sandbox', $5, 'started', \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb, \
                 $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(org_id)
    .bind(user_id)
    .bind(name)
    .bind(state)
    .bind(parent_id)
    .bind(root_id)
    .bind(depth)
    .bind(max_depth)
    .bind(max_children)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_sandbox_spawn_enforces_depth_count_egress_and_descendant_isolation()
-> anyhow::Result<()> {
    use crate::api::spawn::{
        SpawnConfig, enforce_root_child_cap_in, list_descendants_for_cascade,
        prepare_sandbox_spawn_create, resolve_strict_descendant_id,
    };
    use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};

    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "spawn-user").await?;
        seed_org(pool, "spawn-org", "spawn-user", OrgBillingSeed::FREE).await?;
        seed_org(pool, "other-org", "spawn-user", OrgBillingSeed::FREE).await?;

        seed_spawn_env(
            pool,
            "env-root",
            "spawn-org",
            "spawn-user",
            "root",
            "running",
            None,
            None,
            0,
            2,
            2,
        )
        .await?;
        seed_spawn_env(
            pool,
            "env-sibling",
            "spawn-org",
            "spawn-user",
            "sibling",
            "running",
            None,
            None,
            0,
            0,
            0,
        )
        .await?;
        seed_spawn_env(
            pool,
            "env-other",
            "other-org",
            "spawn-user",
            "other",
            "running",
            None,
            None,
            0,
            0,
            0,
        )
        .await?;
        sqlx::query(
            "INSERT INTO platform_environment_network_policies (environment_id, builtin) \
             VALUES ('env-root', 'locked')",
        )
        .execute(pool)
        .await?;

        let principal = |env_id: &str, name: &str| SandboxPrincipal {
            environment_id: env_id.into(),
            environment_name: Some(name.into()),
            pod_uid: "pod-1".into(),
            org_id: "spawn-org".into(),
            creator_user_id: "spawn-user".into(),
            generation: 1,
            capabilities: SandboxCapabilities::self_read().with_spawn(true),
        };
        let mut child_body = CreateEnvironmentBody {
            project_spec: codewire_project::ProjectSpec {
                image: "debian:bookworm-slim".into(),
                working_directory: "/workspace".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        prepare_sandbox_spawn_create(pool, &principal("env-root", "root"), &mut child_body).await?;
        anyhow::ensure!(child_body.network_policy.as_deref() == Some("locked"));
        anyhow::ensure!(
            child_body.spawn
                == SpawnConfig {
                    parent_environment_id: Some("env-root".into()),
                    root_environment_id: Some("env-root".into()),
                    spawn_depth: 1,
                    spawn_max_depth: 2,
                    spawn_max_children: 2,
                }
        );

        let mut open_escape = child_body.clone();
        open_escape.network_policy = Some("open".into());
        anyhow::ensure!(
            refusal(
                prepare_sandbox_spawn_create(
                    pool,
                    &principal("env-root", "root"),
                    &mut open_escape
                )
                .await
            )
            .is_some_and(|(code, _)| code == "sandbox_permission_denied")
        );

        seed_spawn_env(
            pool,
            "env-c1",
            "spawn-org",
            "spawn-user",
            "child-1",
            "running",
            Some("env-root"),
            Some("env-root"),
            1,
            2,
            2,
        )
        .await?;
        seed_spawn_env(
            pool,
            "env-gc1",
            "spawn-org",
            "spawn-user",
            "grandchild-1",
            "running",
            Some("env-c1"),
            Some("env-root"),
            2,
            2,
            2,
        )
        .await?;

        let mut leaf_attempt = CreateEnvironmentBody::default();
        leaf_attempt.project_spec.image = "debian:bookworm-slim".into();
        anyhow::ensure!(
            refusal(
                prepare_sandbox_spawn_create(
                    pool,
                    &principal("env-gc1", "grandchild-1"),
                    &mut leaf_attempt
                )
                .await
            )
            .is_some_and(|(code, detail)| code == "sandbox_permission_denied"
                && detail.contains("depth limit"))
        );

        let mut tx = pool.begin().await?;
        anyhow::ensure!(
            refusal(enforce_root_child_cap_in(&mut tx, "env-root", 2).await)
                .is_some_and(|(code, detail)| code == "sandbox_permission_denied"
                    && detail.contains("descendant limit"))
        );
        tx.rollback().await?;
        sqlx::query("UPDATE environments SET state = 'destroyed' WHERE id = 'env-gc1'")
            .execute(pool)
            .await?;
        let mut tx = pool.begin().await?;
        enforce_root_child_cap_in(&mut tx, "env-root", 2).await?;
        tx.rollback().await?;

        anyhow::ensure!(
            resolve_strict_descendant_id(pool, "spawn-org", "env-root", "child-1")
                .await?
                .as_deref()
                == Some("env-c1")
        );
        anyhow::ensure!(
            resolve_strict_descendant_id(pool, "spawn-org", "env-root", "env-gc1")
                .await?
                .as_deref()
                == Some("env-gc1")
        );
        for forbidden in ["self", "env-root", "env-sibling", "sibling", "env-other"] {
            anyhow::ensure!(
                resolve_strict_descendant_id(pool, "spawn-org", "env-root", forbidden)
                    .await?
                    .is_none(),
                "{forbidden}"
            );
        }
        anyhow::ensure!(
            resolve_strict_descendant_id(pool, "spawn-org", "env-c1", "env-root")
                .await?
                .is_none()
        );
        anyhow::ensure!(
            list_descendants_for_cascade(pool, "spawn-org", "env-root", true).await?
                == vec!["env-c1"]
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_sandbox_spawn_refuses_preset_repositories_while_allowing_image_presets()
-> anyhow::Result<()> {
    use crate::api::spawn::SpawnConfig;

    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "spawn-preset-user").await?;
        seed_org(pool, "spawn-preset-org", "spawn-preset-user", OrgBillingSeed::FREE).await?;
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, slug, official, project_spec) VALUES \
             ('preset-repo', 'spawn-preset-org', 'Repo Preset', 'repo-preset', false, \
              '{\"schema_version\":1,\"image\":\"debian:bookworm-slim\",\"working_directory\":\"/workspace/app\",\"repositories\":[{\"source\":\"https://github.com/org/private.git\",\"destination\":\"/workspace/app\"}]}'::jsonb), \
             ('preset-clean', 'spawn-preset-org', 'Clean Preset', 'clean-preset', false, \
              '{\"schema_version\":1,\"image\":\"debian:bookworm-slim\",\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .execute(pool)
        .await?;

        let user = AuthUser {
            user_id: "spawn-preset-user".into(),
            org_id: Some("spawn-preset-org".into()),
            is_admin: false,
            via_api_key: true,
        };
        let spawned = SpawnConfig {
            parent_environment_id: Some("env-parent".into()),
            root_environment_id: Some("env-parent".into()),
            spawn_depth: 1,
            spawn_max_depth: 1,
            spawn_max_children: 2,
        };
        let mut repo_preset_body = CreateEnvironmentBody {
            preset_id: Some("preset-repo".into()),
            spawn: spawned.clone(),
            ..Default::default()
        };
        anyhow::ensure!(
            refusal(
                resolve_create_defaults(
                    pool,
                    &user,
                    "spawn-preset-org",
                    &mut repo_preset_body,
                    "standard",
                    None,
                    None,
                )
                .await
                .map(|_| ())
            )
            .is_some_and(|(code, _)| code == "sandbox_permission_denied")
        );

        let mut clean_preset_body = CreateEnvironmentBody {
            preset_id: Some("preset-clean".into()),
            spawn: spawned,
            ..Default::default()
        };
        resolve_create_defaults(
            pool,
            &user,
            "spawn-preset-org",
            &mut clean_preset_body,
            "standard",
            None,
            None,
        )
        .await?;
        anyhow::ensure!(clean_preset_body.project_spec.repositories.is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_unlimited_rate_card_is_never_rate_limited_on_create_hourly_or_start()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "unlimited-user").await?;
        seed_org(
            pool,
            "unlimited-org",
            "unlimited-user",
            OrgBillingSeed {
                rate_card: "unlimited",
                ..OrgBillingSeed::FREE
            },
        )
        .await?;
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) \
             VALUES ('m-unlimited', 'unlimited-org', 'unlimited-user', 'owner')",
        )
        .execute(pool)
        .await?;

        // Seed counters well above Ultra's 720/min and 15,000/hr caps plus
        // max_requests = 1 global settings and per-user overrides on all three
        // limits to prove the unlimited rate card is never rate limited.
        let now_ms: i64 = sqlx::query_scalar(
            "SELECT (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000))::bigint",
        )
        .fetch_one(pool)
        .await?;
        for (name, prefix, count) in [
            ("sandbox_create", "env_create", 50_000_i32),
            ("sandbox_create_hourly", "env_create_hourly", 100_000_i32),
            ("sandbox_start", "env_start", 50_000_i32),
        ] {
            set_count(pool, name, 1).await?;
            sqlx::query(
                "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
                 VALUES ('unlimited-user', $1, 1, 'admin')",
            )
            .bind(name)
            .execute(pool)
            .await?;
            sqlx::query(
                "INSERT INTO rate_limit (id, key, count, last_request) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(format!("rl-unlimited-{name}"))
            .bind(format!("{prefix}:unlimited-user"))
            .bind(count)
            .bind(now_ms)
            .execute(pool)
            .await?;
        }

        let auth = AuthUser {
            user_id: "unlimited-user".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let ctx = load_create_org_admission_context(pool, &auth, "unlimited-org").await?;
        anyhow::ensure!(
            ctx.rate_limits == rate_limits::SandboxRatePolicy::Unlimited,
            "expected SandboxRatePolicy::Unlimited for unlimited rate card, got {:?}",
            ctx.rate_limits
        );
        for n in 0..5 {
            anyhow::ensure!(
                refusal(
                    rate_limits::take_create_limits_with_defaults(
                        pool,
                        "unlimited-user",
                        "unlimited-org",
                        ctx.rate_limits,
                    )
                    .await
                )
                .is_none(),
                "unlimited rate card admission-context create {n} was rate limited"
            );
            anyhow::ensure!(
                refusal(take_create_limits(pool, "unlimited-user", "unlimited-org").await)
                    .is_none(),
                "unlimited rate card create {n} was rate limited"
            );
            anyhow::ensure!(
                refusal(take_start_limit(pool, "unlimited-user", "unlimited-org").await).is_none(),
                "unlimited rate card start {n} was rate limited"
            );
        }

        // Non-active organizations fail closed to FREE rather than bypassing limits.
        sqlx::query(
            "UPDATE organizations \
             SET deletion_state = 'deleting', deletion_generation = 1, \
                 deletion_operation_id = 'op-1', deletion_workflow_id = 'wf-1', \
                 deletion_requested_at = now(), deletion_phase = 'fencing' \
             WHERE id = 'unlimited-org'",
        )
        .execute(pool)
        .await?;
        let deleting_ctx = load_create_org_admission_context(pool, &auth, "unlimited-org").await?;
        anyhow::ensure!(deleting_ctx.rate_limits == rate_limits::SandboxRatePolicy::FREE);
        anyhow::ensure!(
            refusal(take_create_limits(pool, "unlimited-user", "unlimited-org").await)
                .is_some_and(|(code, _)| code == "rate_limited")
        );
        anyhow::ensure!(
            refusal(take_start_limit(pool, "unlimited-user", "unlimited-org").await)
                .is_some_and(|(code, _)| code == "rate_limited")
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_valkey_unreachable_falls_back_to_postgres_and_enforces_exact_caps() -> anyhow::Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "valkey-fallback-user").await?;
        seed_org(
            pool,
            "valkey-fallback-org",
            "valkey-fallback-user",
            OrgBillingSeed::FREE,
        )
        .await?;

        // Point Valkey at an unreachable local port so every call errors and
        // must fall back cleanly to live Postgres.
        let down_ep = codewire_server_core::rate_limit::ValkeyEndpoint::parse(
            "valkey://127.0.0.1:1",
            None,
        )?;
        let down_valkey = codewire_server_core::rate_limit::ValkeyRateLimiter::with_options(
            down_ep,
            1,
            std::time::Duration::from_millis(50),
        );
        let policy = rate_limits::SandboxRatePolicy::bounded_uniform(
            rate_limits::SandboxRateLimits {
                creates_per_minute: 2,
                creates_per_hour: 10,
                starts_per_minute: 2,
            },
        );

        let fallbacks_before = codewire_server_core::metrics::rate_limit_valkey_total()
            .with_label_values(&[
                codewire_server_core::rate_limit::SANDBOX_CREATE.name,
                "fallback",
            ])
            .get();

        for n in 0..2 {
            anyhow::ensure!(
                refusal(
                    rate_limits::take_create_limits_with_defaults_and_valkey(
                        pool,
                        "valkey-fallback-user",
                        "valkey-fallback-org",
                        policy,
                        Some(&down_valkey),
                    )
                    .await
                )
                .is_none(),
                "fallback create {n} was unexpectedly refused"
            );
        }
        let (code, detail) = refusal(
            rate_limits::take_create_limits_with_defaults_and_valkey(
                pool,
                "valkey-fallback-user",
                "valkey-fallback-org",
                policy,
                Some(&down_valkey),
            )
            .await,
        )
        .ok_or_else(|| anyhow::anyhow!("3rd create should be refused by Postgres fallback"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 2 sandbox creates a minute; try again after "),
            "{detail}"
        );

        let fallbacks_after = codewire_server_core::metrics::rate_limit_valkey_total()
            .with_label_values(&[
                codewire_server_core::rate_limit::SANDBOX_CREATE.name,
                "fallback",
            ])
            .get();
        anyhow::ensure!(
            fallbacks_after >= fallbacks_before + 3,
            "expected at least 3 fallback metric increments, before={fallbacks_before}, after={fallbacks_after}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_per_org_rate_limit_overrides_enforce_shared_caps_and_preserve_user_limits()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        for user in [
            "org-rl-u1",
            "org-rl-u2",
            "org-rl-boosted-u1",
            "org-rl-boosted-u2",
        ] {
            seed_user(pool, user).await?;
        }
        // 1. Two users in a free org share the org's 10/min default cap.
        seed_org(pool, "shared-free-org", "org-rl-u1", OrgBillingSeed::FREE).await?;
        for n in 0..6 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "org-rl-u1", "shared-free-org").await).is_none(),
                "u1 create {n} was refused"
            );
        }
        for n in 0..4 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "org-rl-u2", "shared-free-org").await).is_none(),
                "u2 create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "org-rl-u2", "shared-free-org").await)
                .ok_or_else(|| anyhow::anyhow!("11th org create was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail
                .starts_with("at most 10 organization sandbox creates a minute; try again after "),
            "{detail}"
        );

        // 2. Per-org override throttles a Pro org down to 2 starts/min across members.
        seed_org(
            pool,
            "throttled-pro-org",
            "org-rl-u1",
            OrgBillingSeed {
                plan: "pro",
                status: "active",
                has_payment_method: true,
                ..OrgBillingSeed::FREE
            },
        )
        .await?;
        sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('throttled-pro-org', 'sandbox_start', 2, 'admin')",
        )
        .execute(pool)
        .await?;
        anyhow::ensure!(
            refusal(take_start_limit(pool, "org-rl-u1", "throttled-pro-org").await).is_none()
        );
        anyhow::ensure!(
            refusal(take_start_limit(pool, "org-rl-u2", "throttled-pro-org").await).is_none()
        );
        let (code, detail) =
            refusal(take_start_limit(pool, "org-rl-u2", "throttled-pro-org").await)
                .ok_or_else(|| anyhow::anyhow!("3rd throttled org start was admitted"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 2 organization sandbox starts a minute; try again after "),
            "{detail}"
        );

        // 3. Per-org override boosts a Free org to 15/min, while a per-user
        // override of 2/min still throttles one individual member.
        seed_org(
            pool,
            "boosted-free-org",
            "org-rl-boosted-u1",
            OrgBillingSeed::FREE,
        )
        .await?;
        sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('boosted-free-org', 'sandbox_create', 15, 'admin')",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('org-rl-boosted-u2', 'sandbox_create', 2, 'admin')",
        )
        .execute(pool)
        .await?;
        for n in 0..12 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "org-rl-boosted-u1", "boosted-free-org").await)
                    .is_none(),
                "boosted org create {n} was refused"
            );
        }
        // Individual user override stops org-rl-boosted-u2 at 2/min while org has 3 left.
        for n in 0..2 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "org-rl-boosted-u2", "boosted-free-org").await)
                    .is_none(),
                "u2 create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "org-rl-boosted-u2", "boosted-free-org").await)
                .ok_or_else(|| anyhow::anyhow!("u2 exceeded per-user override of 2"))?;
        anyhow::ensure!(code == "rate_limited", "{code}");
        anyhow::ensure!(
            detail.starts_with("at most 2 sandbox creates a minute; try again after "),
            "{detail}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_wirevm_org_gate_enforces_allowlist_for_create_and_slug_lookup() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        seed_user(pool, "wirevm-owner").await?;
        seed_user(pool, "wirevm-customer").await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES \
             ('org-wirevm-internal', 'Internal', 'codewire-internal', 'wirevm-owner'), \
             ('org-wirevm-external', 'External', 'customer-acme', 'wirevm-customer')",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES \
             ($1, 'org-wirevm-internal', 'wirevm-owner', 'owner'), \
             ($2, 'org-wirevm-external', 'wirevm-customer', 'owner')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) VALUES \
             ('preset-wirevm-ext', 'org-wirevm-external', 'Wirevm Preset', 'ready', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\",\"image\":\"ghcr.io/example/dev:latest\",\"vmm\":\"wirevm\"}'::jsonb)",
        )
        .execute(pool)
        .await?;

        let state = crate::api::test_state::offline(pool.clone()).await;
        let customer = AuthUser {
            user_id: "wirevm-customer".to_owned(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };

        // 1. Direct vmm="wirevm" fails closed with 403 wirevm_not_enabled and zero DB writes.
        let mut explicit_body = CreateEnvironmentBody::default();
        explicit_body.project_spec.image = "ghcr.io/example/dev:latest".to_owned();
        explicit_body.project_spec.vmm = Some("wirevm".to_owned());
        let err = Box::pin(create_environment_core(
            &state,
            &customer,
            "org-wirevm-external",
            explicit_body,
        ))
        .await
        .expect_err("external org must be refused explicit wirevm");
        match err {
            AppError::Coded { status, code, .. } => {
                anyhow::ensure!(status == StatusCode::FORBIDDEN, "status={status}");
                anyhow::ensure!(code == "wirevm_not_enabled", "code={code}");
            }
            other => anyhow::bail!("expected 403 wirevm_not_enabled, got {other:?}"),
        }

        // 2. Preset-inherited vmm="wirevm" also fails closed with zero DB writes.
        let preset_body = CreateEnvironmentBody {
            preset_id: Some("preset-wirevm-ext".to_owned()),
            ..Default::default()
        };
        let err = Box::pin(create_environment_core(
            &state,
            &customer,
            "org-wirevm-external",
            preset_body,
        ))
        .await
        .expect_err("external org must be refused preset-inherited wirevm");
        match err {
            AppError::Coded { status, code, .. } => {
                anyhow::ensure!(status == StatusCode::FORBIDDEN, "status={status}");
                anyhow::ensure!(code == "wirevm_not_enabled", "code={code}");
            }
            other => anyhow::bail!("expected 403 wirevm_not_enabled, got {other:?}"),
        }

        let env_count: i64 = sqlx::query_scalar("SELECT count(*) FROM environments")
            .fetch_one(pool)
            .await?;
        anyhow::ensure!(env_count == 0, "denied wirevm creates must write zero rows");

        // 3. Slug- and ID-based allowlist resolution against live Postgres `organizations.slug`.
        let allow_by_slug = |k: &str| {
            (k == wirevm::CW_WIREVM_ALLOWED_ORGS_ENV).then(|| "codewire-internal".to_owned())
        };
        wirevm::admit_wirevm_for_org_with_env(
            pool,
            "org-wirevm-internal",
            Some("wirevm"),
            "standard",
            allow_by_slug,
        )
        .await?;
        let err = wirevm::admit_wirevm_for_org_with_env(
            pool,
            "org-wirevm-external",
            Some("wirevm"),
            "standard",
            allow_by_slug,
        )
        .await
        .expect_err("external org slug must fail closed");
        anyhow::ensure!(
            matches!(err, AppError::Coded { status: StatusCode::FORBIDDEN, code: "wirevm_not_enabled", .. }),
            "unexpected error: {err:?}"
        );

        // 4. Default cloud-hypervisor create is unaffected for external orgs.
        let mut ch_body = CreateEnvironmentBody::default();
        ch_body.project_spec.image = "ghcr.io/example/dev:latest".to_owned();
        ch_body.project_spec.vmm = Some("cloud-hypervisor".to_owned());
        if let Err(error) = Box::pin(create_environment_core(
            &state,
            &customer,
            "org-wirevm-external",
            ch_body,
        ))
        .await
        {
            anyhow::ensure!(
                error
                    .to_string()
                    .contains("failed to start environment lifecycle"),
                "expected offline temporal error after commit, got: {error}"
            );
        }
        let env_count: i64 = sqlx::query_scalar("SELECT count(*) FROM environments")
            .fetch_one(pool)
            .await?;
        anyhow::ensure!(env_count == 1, "cloud-hypervisor create must succeed");
        Ok(())
    }
    .await;
    db.finish(result).await
}
