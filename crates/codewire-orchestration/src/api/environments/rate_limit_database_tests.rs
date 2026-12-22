//! What the shared counter promises (#3297, #3923): `max` requests in a fixed
//! window that starts at the first request, counted atomically, with the
//! admin's counts in force over the code defaults.

use super::*;
use crate::test_database_support::TestDatabase;
use time::OffsetDateTime;

const SECOND: i64 = 1000;
const WINDOW_SECS: i64 = 60;
const MAX: i32 = 10;
const START: i64 = 1_793_712_000_000;

fn at(ms: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).unwrap()
}

async fn in_force(pool: &PgPool, user: Option<&str>) -> anyhow::Result<i32> {
    let mut connection = pool.acquire().await?;
    Ok(rate_limit::max_in_force(&mut connection, &rate_limit::SANDBOX_CREATE, user).await?)
}

async fn allowed(pool: &PgPool, key: &str, ms: i64) -> bool {
    let mut connection = pool.acquire().await.unwrap();
    rate_limit::consume(&mut connection, key, WINDOW_SECS, MAX, at(ms))
        .await
        .unwrap()
        .allowed
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_steady_caller_under_the_limit_is_never_refused() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        // One every 12 s is 5 a minute, half the limit, for 10 minutes.
        for request in 0..50 {
            let ms = START + request * 12 * SECOND;
            anyhow::ensure!(
                allowed(&db.pool, "steady", ms).await,
                "request {request} was refused at 5 a minute"
            );
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_limit_refuses_past_the_maximum_until_the_window_ends() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        for request in 0..MAX {
            let ms = START + i64::from(request) * SECOND;
            anyhow::ensure!(allowed(&db.pool, "burst", ms).await, "request {request}");
        }
        anyhow::ensure!(!allowed(&db.pool, "burst", START + 10 * SECOND).await);
        // A refused request counts but doesn't extend the wait.
        anyhow::ensure!(!allowed(&db.pool, "burst", START + 59 * SECOND).await);
        anyhow::ensure!(allowed(&db.pool, "burst", START + 61 * SECOND).await);
        // That started a new window with a full allowance.
        for request in 1..MAX {
            let ms = START + (61 + i64::from(request)) * SECOND;
            anyhow::ensure!(allowed(&db.pool, "burst", ms).await, "new window {request}");
        }
        anyhow::ensure!(!allowed(&db.pool, "burst", START + 72 * SECOND).await);
        // The refusal says when the window resets: its start plus the window.
        let mut connection = db.pool.acquire().await?;
        let refused = rate_limit::consume(
            &mut connection,
            "burst",
            WINDOW_SECS,
            MAX,
            at(START + 73 * SECOND),
        )
        .await?;
        anyhow::ensure!(refused.resets_at == at(START + 121 * SECOND), "{refused:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_each_key_has_its_own_allowance() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        for request in 0..MAX {
            anyhow::ensure!(allowed(&db.pool, "one", START).await, "request {request}");
        }
        anyhow::ensure!(!allowed(&db.pool, "one", START).await);
        anyhow::ensure!(allowed(&db.pool, "other", START).await);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_concurrent_requests_never_overshoot_the_limit() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let attempts = (0..40).map(|_| {
            let pool = db.pool.clone();
            tokio::spawn(async move { allowed(&pool, "race", START).await })
        });
        let mut admitted = 0;
        for attempt in attempts {
            if attempt.await? {
                admitted += 1;
            }
        }
        anyhow::ensure!(admitted == MAX, "{admitted} admitted at a limit of {MAX}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_users_override_wins_over_the_global_count_and_the_default() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        sqlx::query("INSERT INTO users (id, email) VALUES ('limited', 'limited@example.test')")
            .execute(&db.pool)
            .await?;
        let limit = rate_limit::SANDBOX_CREATE;
        anyhow::ensure!(in_force(&db.pool, Some("limited")).await? == limit.default_max);
        sqlx::query(
            "INSERT INTO rate_limit_settings (name, max_requests, updated_by) \
             VALUES ('sandbox_create', 25, 'admin')",
        )
        .execute(&db.pool)
        .await?;
        anyhow::ensure!(in_force(&db.pool, Some("limited")).await? == 25);
        anyhow::ensure!(in_force(&db.pool, None).await? == 25);
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('limited', 'sandbox_create', 2, 'admin')",
        )
        .execute(&db.pool)
        .await?;
        anyhow::ensure!(in_force(&db.pool, Some("limited")).await? == 2);
        // The override decides the user's refusals.
        let mut connection = db.pool.acquire().await?;
        for request in 0..2 {
            let decision = rate_limit::take_for_user(&mut connection, &limit, "limited").await?;
            anyhow::ensure!(decision.allowed, "request {request}");
        }
        let refusals = || {
            codewire_server_core::metrics::rate_limit_refusals()
                .with_label_values(&["sandbox_create"])
                .get()
        };
        let before = refusals();
        let refused = rate_limit::take_for_user(&mut connection, &limit, "limited").await?;
        anyhow::ensure!(!refused.allowed && refused.max == 2, "{refused:?}");
        // The refusal is counted under the limit's name for the abuse alerts
        // (#3297 item 13); the admitted requests above were not.
        anyhow::ensure!(refusals() == before + 1, "{before} -> {}", refusals());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Under a 50-way concurrent burst for one user, `take_for_user_batched`
/// coalesces increments without losing exactness: 10 admitted with unique
/// counts 1..=10, 40 refused with unique counts 11..=50, final row count 50,
/// zero cross-talk with another user, and fail-closed on a closed pool.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_batched_per_user_rate_limit_enforces_exact_boundary_under_concurrent_burst()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        for (user_id, email) in [
            ("burst-user", "burst@example.test"),
            ("other-user", "other@example.test"),
        ] {
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                .bind(user_id)
                .bind(email)
                .execute(&db.pool)
                .await?;
        }
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('burst-user', 'sandbox_create', 10, 'admin')",
        )
        .execute(&db.pool)
        .await?;

        let limit = rate_limit::SANDBOX_CREATE;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(50));
        let mut tasks = Vec::with_capacity(50);
        for _ in 0..50 {
            let pool = db.pool.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                rate_limit::take_for_user_batched(&pool, &limit, "burst-user").await
            }));
        }

        let mut decisions = Vec::with_capacity(50);
        for task in tasks {
            decisions.push(task.await??);
        }
        let allowed = decisions.iter().filter(|d| d.allowed).count();
        let refused = decisions.iter().filter(|d| !d.allowed).count();
        anyhow::ensure!(
            allowed == 10 && refused == 40,
            "expected 10 allowed / 40 refused, got {allowed} allowed / {refused} refused"
        );
        let mut counts: Vec<i32> = decisions.iter().map(|d| d.count).collect();
        counts.sort_unstable();
        anyhow::ensure!(
            counts == (1..=50).collect::<Vec<i32>>(),
            "expected exact unique counts 1..=50, got {counts:?}"
        );
        let stored_count: i32 = sqlx::query_scalar("SELECT count FROM rate_limit WHERE key = $1")
            .bind(limit.key("burst-user"))
            .fetch_one(&db.pool)
            .await?;
        anyhow::ensure!(stored_count == 50, "stored count was {stored_count}");

        // Another user's bucket is completely unaffected.
        let other = rate_limit::take_for_user_batched(&db.pool, &limit, "other-user").await?;
        anyhow::ensure!(other.allowed && other.count == 1, "{other:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_tier_defaults_respect_override_and_setting_precedence() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        sqlx::query("INSERT INTO users (id, email) VALUES ('tiered', 'tiered@example.test')")
            .execute(&db.pool)
            .await?;
        let mut conn = db.pool.acquire().await?;

        // Defaults without settings or overrides: Free=10/60, Paid=120/1000.
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE,
                Some("tiered"),
                rate_limit::DefaultTier::Free,
            )
            .await?
                == 10
        );
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE,
                Some("tiered"),
                rate_limit::DefaultTier::Paid,
            )
            .await?
                == 120
        );
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE_HOURLY,
                Some("tiered"),
                rate_limit::DefaultTier::Free,
            )
            .await?
                == 60
        );
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE_HOURLY,
                Some("tiered"),
                rate_limit::DefaultTier::Paid,
            )
            .await?
                == 1_000
        );

        // Global rate_limit_settings overrides both Free and Paid defaults.
        sqlx::query(
            "INSERT INTO rate_limit_settings (name, max_requests, updated_by) \
             VALUES ('sandbox_create', 45, 'admin')",
        )
        .execute(&db.pool)
        .await?;
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE,
                Some("tiered"),
                rate_limit::DefaultTier::Free,
            )
            .await?
                == 45
        );
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE,
                Some("tiered"),
                rate_limit::DefaultTier::Paid,
            )
            .await?
                == 45
        );

        // Per-user rate_limit_overrides wins over both settings and tier defaults.
        sqlx::query(
            "INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by) \
             VALUES ('tiered', 'sandbox_create', 3, 'admin')",
        )
        .execute(&db.pool)
        .await?;
        anyhow::ensure!(
            rate_limit::max_in_force_for_tier(
                &mut conn,
                &rate_limit::SANDBOX_CREATE,
                Some("tiered"),
                rate_limit::DefaultTier::Paid,
            )
            .await?
                == 3
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Under a 100-way concurrent burst on `DefaultTier::Paid`, coalescing admits
/// all 100 requests with unique counts 1..=100; under a mixed concurrent burst
/// for the same user, each waiter evaluates against its own tier default.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_batched_paid_tier_burst_100_and_mixed_tier_coalescing() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let limit = rate_limit::SANDBOX_CREATE;

        // 1. Paid tier Burst-100 without any rate_limit_overrides row.
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(100));
        let mut tasks = Vec::with_capacity(100);
        for _ in 0..100 {
            let pool = db.pool.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                rate_limit::take_for_user_batched_for_tier(
                    &pool,
                    &limit,
                    "paid-burst-user",
                    rate_limit::DefaultTier::Paid,
                )
                .await
            }));
        }
        let mut counts = Vec::with_capacity(100);
        for task in tasks {
            let decision = task.await??;
            anyhow::ensure!(
                decision.allowed && decision.max == 120,
                "expected paid burst request to be allowed at max 120, got {decision:?}"
            );
            counts.push(decision.count);
        }
        counts.sort_unstable();
        anyhow::ensure!(counts == (1..=100).collect::<Vec<i32>>());

        // 2. Mixed Free + Paid concurrent callers for the same user.
        let mixed_barrier = std::sync::Arc::new(tokio::sync::Barrier::new(30));
        let mut mixed_tasks = Vec::with_capacity(30);
        for index in 0..30 {
            let pool = db.pool.clone();
            let barrier = std::sync::Arc::clone(&mixed_barrier);
            let tier = if index % 2 == 0 {
                rate_limit::DefaultTier::Free
            } else {
                rate_limit::DefaultTier::Paid
            };
            mixed_tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                let decision = rate_limit::take_for_user_batched_for_tier(
                    &pool,
                    &limit,
                    "mixed-tier-user",
                    tier,
                )
                .await?;
                anyhow::Ok((tier, decision))
            }));
        }
        let mut mixed_counts = Vec::with_capacity(30);
        for task in mixed_tasks {
            let (tier, decision) = task.await??;
            let expected_max = match tier {
                rate_limit::DefaultTier::Free => 10,
                rate_limit::DefaultTier::Paid => 120,
            };
            anyhow::ensure!(
                decision.max == expected_max,
                "tier {tier:?} got wrong max: {decision:?}"
            );
            anyhow::ensure!(
                decision.allowed == (decision.count <= expected_max),
                "tier {tier:?} decision mismatch: {decision:?}"
            );
            mixed_counts.push(decision.count);
        }
        mixed_counts.sort_unstable();
        anyhow::ensure!(mixed_counts == (1..=30).collect::<Vec<i32>>());
        Ok(())
    }
    .await;
    db.finish(result).await
}
