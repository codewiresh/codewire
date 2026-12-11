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

        // Lifting only the per-minute setting proves the free hourly cap stays at 60/hr.
        set_count(pool, "sandbox_create", 200).await?;
        for n in 0..60 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "free-hr-user", "free-no-card-org").await)
                    .is_none(),
                "free org hourly create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "free-hr-user", "free-no-card-org").await)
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

        // 3. Max (360/min), Ultra (720/min), billing_exempt (720/min), and
        // unlimited rate card (720/min) enforce their higher create and start caps.
        // Pre-seed the counter to cap - 1 so each tier verifies its exact boundary
        // without hundreds of serial round-trips.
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
            (
                "unlimited-org",
                "unlimited-user",
                OrgBillingSeed {
                    rate_card: "unlimited",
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

        // 3. Per-user override still wins over global rate_limit_settings (130 > 15).
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('boosted-paid', 'sandbox_create', 130, 'admin')",
        )
        .execute(pool)
        .await?;
        for n in 0..130 {
            anyhow::ensure!(
                refusal(take_create_limits(pool, "boosted-paid", "precedence-paid-org").await)
                    .is_none(),
                "boosted user create {n} was refused"
            );
        }
        let (code, detail) =
            refusal(take_create_limits(pool, "boosted-paid", "precedence-paid-org").await)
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
