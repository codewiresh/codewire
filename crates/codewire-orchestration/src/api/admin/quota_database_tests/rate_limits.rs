//! Disposable-PostgreSQL proof for platform-admin rate-limit management
//! (`rate_limit_settings`, `rate_limit_overrides`, and active `rate_limit`
//! windows) (#7540).

use anyhow::{Result, ensure};
use codewire_server_core::rate_limit;
use sqlx::PgPool;
use time::OffsetDateTime;

use super::super::rate_limits::{
    EffectiveCapSource, clear_global_rate_limit_core, clear_org_rate_limit_override_core,
    clear_user_rate_limit_override_core, get_rate_limits_core, set_global_rate_limit_core,
    set_org_rate_limit_override_core, set_user_rate_limit_override_core,
};
use codewire_server_core::AppError;

use crate::test_database_support::TestDatabase;

const ADMIN: &str = "rl-admin";
const ALICE: &str = "rl-alice";
const BOB: &str = "rl-bob";

async fn seed(db: &TestDatabase) -> Result<()> {
    sqlx::query(
        "INSERT INTO users (id, email, name, is_admin, email_verified, enabled) \
         VALUES ($1, 'rl-admin@example.test', 'Admin One', true, true, true), \
                ($2, 'alice.ops@example.test', 'Alice Ops', false, true, true), \
                ($3, 'bob_100%@example.test', 'Bob Percent', false, true, true)",
    )
    .bind(ADMIN)
    .bind(ALICE)
    .bind(BOB)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn audit_entries(pool: &PgPool) -> Result<Vec<(String, String, serde_json::Value)>> {
    Ok(sqlx::query_as(
        "SELECT action, user_id, metadata FROM audit_logs \
         WHERE action LIKE 'admin.rate_limit.%' AND severity = 'warn' \
         ORDER BY timestamp, id",
    )
    .fetch_all(pool)
    .await?)
}

fn app_error(error: AppError) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_global_rate_limits_list_set_clear_enforce_and_audit() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let pool = &db.pool;

        let initial = get_rate_limits_core(pool, "", "", 100)
            .await
            .map_err(app_error)?;
        ensure!(initial.global_limits.len() == rate_limit::LIMITS.len());
        ensure!(
            initial
                .global_limits
                .iter()
                .all(|l| l.override_max.is_none())
        );
        ensure!(initial.user_overrides.is_empty());

        // Set global override on snapshot_create, then update it, then clear it.
        let first = set_global_rate_limit_core(pool, ADMIN, "snapshot_create", 25)
            .await
            .map_err(app_error)?;
        ensure!(first.override_max == Some(25));
        ensure!(first.updated_by.as_deref() == Some(ADMIN));
        ensure!(first.updated_at.is_some());

        let mut conn = pool.acquire().await?;
        ensure!(
            rate_limit::max_in_force(&mut conn, &rate_limit::SNAPSHOT_CREATE, None).await? == 25
        );
        drop(conn);

        let zeroed = set_global_rate_limit_core(pool, ADMIN, "snapshot_create", 0)
            .await
            .map_err(app_error)?;
        ensure!(zeroed.override_max == Some(0));

        // Clearing an unset limit changes nothing and writes no audit row.
        ensure!(
            !clear_global_rate_limit_core(pool, ADMIN, "org_create")
                .await
                .map_err(app_error)?
        );
        ensure!(
            clear_global_rate_limit_core(pool, ADMIN, "snapshot_create")
                .await
                .map_err(app_error)?
        );

        let mut conn = pool.acquire().await?;
        ensure!(
            rate_limit::max_in_force(&mut conn, &rate_limit::SNAPSHOT_CREATE, None).await?
                == rate_limit::SNAPSHOT_CREATE.default_max
        );
        drop(conn);

        // Fixed security caps and negative counts are strictly refused.
        for bad in [
            set_global_rate_limit_core(pool, ADMIN, "admin_account_delete", 999).await,
            set_global_rate_limit_core(pool, ADMIN, "user_token_issue", 999).await,
            set_global_rate_limit_core(pool, ADMIN, "not_a_real_limit", 10).await,
            set_global_rate_limit_core(pool, ADMIN, "snapshot_create", -1).await,
        ] {
            ensure!(matches!(bad, Err(AppError::Validation { .. })), "{bad:?}");
        }
        ensure!(matches!(
            clear_global_rate_limit_core(pool, ADMIN, "admin_account_delete").await,
            Err(AppError::Validation { .. })
        ));

        let entries = audit_entries(pool).await?;
        ensure!(entries.len() == 3, "{entries:?}");
        ensure!(entries[0].0 == "admin.rate_limit.global_set");
        ensure!(entries[0].1 == ADMIN);
        ensure!(entries[0].2["limit_name"] == "snapshot_create");
        ensure!(entries[0].2["previous_max_requests"].is_null());
        ensure!(entries[0].2["max_requests"] == 25);

        ensure!(entries[1].0 == "admin.rate_limit.global_set");
        ensure!(entries[1].2["previous_max_requests"] == 25);
        ensure!(entries[1].2["max_requests"] == 0);

        ensure!(entries[2].0 == "admin.rate_limit.global_clear");
        ensure!(entries[2].2["limit_name"] == "snapshot_create");
        ensure!(entries[2].2["previous_max_requests"] == 0);

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_user_overrides_search_set_throttle_clear_and_audit() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let pool = &db.pool;

        // Raise Alice above default, then throttle to 2.
        let raised = set_user_rate_limit_override_core(pool, ADMIN, ALICE, "sandbox_create", 250)
            .await
            .map_err(app_error)?;
        ensure!(raised.user_id == ALICE);
        ensure!(raised.user_email == "alice.ops@example.test");
        ensure!(raised.max_requests == 250);

        let throttled = set_user_rate_limit_override_core(pool, ADMIN, ALICE, "sandbox_create", 2)
            .await
            .map_err(app_error)?;
        ensure!(throttled.max_requests == 2);

        // Non-per-user limits, fixed limits, negative counts, and missing users are refused.
        for bad in [
            set_user_rate_limit_override_core(pool, ADMIN, ALICE, "signup", 500).await,
            set_user_rate_limit_override_core(pool, ADMIN, ALICE, "signup_address", 500).await,
            set_user_rate_limit_override_core(pool, ADMIN, ALICE, "admin_account_delete", 500)
                .await,
            set_user_rate_limit_override_core(pool, ADMIN, ALICE, "sandbox_create", -1).await,
        ] {
            ensure!(matches!(bad, Err(AppError::Validation { .. })), "{bad:?}");
        }
        ensure!(matches!(
            set_user_rate_limit_override_core(pool, ADMIN, "no-such-user", "sandbox_create", 50)
                .await,
            Err(AppError::NotFound(_))
        ));

        // Search filters overrides and matching users; LIKE metacharacters are escaped.
        let search_alice = get_rate_limits_core(pool, "alice.ops", "", 100)
            .await
            .map_err(app_error)?;
        ensure!(search_alice.user_overrides.len() == 1);
        ensure!(search_alice.user_overrides[0].user_id == ALICE);
        ensure!(
            search_alice
                .matching_users
                .iter()
                .any(|u| u.user_id == ALICE)
        );

        let search_percent = get_rate_limits_core(pool, "100%", "", 100)
            .await
            .map_err(app_error)?;
        ensure!(search_percent.user_overrides.is_empty());
        ensure!(search_percent.matching_users.len() == 1);
        ensure!(search_percent.matching_users[0].user_id == BOB);

        // Clear override and verify no-op second clear does not audit.
        ensure!(
            clear_user_rate_limit_override_core(pool, ADMIN, ALICE, "sandbox_create")
                .await
                .map_err(app_error)?
        );
        ensure!(
            !clear_user_rate_limit_override_core(pool, ADMIN, ALICE, "sandbox_create")
                .await
                .map_err(app_error)?
        );

        let entries = audit_entries(pool).await?;
        ensure!(entries.len() == 3, "{entries:?}");
        ensure!(entries[0].0 == "admin.rate_limit.override_set");
        ensure!(entries[0].2["target_user_id"] == ALICE);
        ensure!(entries[0].2["previous_max_requests"].is_null());
        ensure!(entries[0].2["max_requests"] == 250);

        ensure!(entries[1].0 == "admin.rate_limit.override_set");
        ensure!(entries[1].2["previous_max_requests"] == 250);
        ensure!(entries[1].2["max_requests"] == 2);

        ensure!(entries[2].0 == "admin.rate_limit.override_clear");
        ensure!(entries[2].2["target_user_id"] == ALICE);
        ensure!(entries[2].2["previous_max_requests"] == 2);

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_live_active_windows_resolve_caps_filter_expired_and_sort_by_utilization() -> Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let pool = &db.pool;

        // Give Bob an active Pro org so his sandbox_create cap resolves to Pro's plan default (120).
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, billing_plan, billing_status, deletion_state) \
             VALUES ('org-bob-pro', 'Bob Pro', 'bob-pro', $1, 'pro', 'active', 'active')",
        )
        .bind(BOB)
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) \
             VALUES ('m-bob', 'org-bob-pro', $1, 'owner')",
        )
        .bind(BOB)
        .execute(pool)
        .await?;

        // Give Alice a per-user override of 5 on sandbox_create and set global snapshot_create = 40.
        set_user_rate_limit_override_core(pool, ADMIN, ALICE, "sandbox_create", 5)
            .await
            .map_err(app_error)?;
        set_global_rate_limit_core(pool, ADMIN, "snapshot_create", 40)
            .await
            .map_err(app_error)?;

        let now_ms = codewire_orchestration_core::time_util::unix_timestamp_millis(
            OffsetDateTime::now_utc(),
        );
        let active_ms = now_ms - 5_000;
        let expired_ms = now_ms - 120_000; // > 60s window for env_create

        sqlx::query(
            "INSERT INTO rate_limit (id, key, count, last_request) VALUES \
             ('w1', $1, 5, $5), \
             ('w2', $2, 60, $5), \
             ('w3', $3, 4, $5), \
             ('w4', $4, 9, $6), \
             ('w5', 'signup:all', 10, $5)",
        )
        .bind(rate_limit::SANDBOX_CREATE.key(ALICE))
        .bind(rate_limit::SANDBOX_CREATE.key(BOB))
        .bind(rate_limit::SNAPSHOT_CREATE.key(BOB))
        .bind(rate_limit::SANDBOX_START.key(ALICE))
        .bind(active_ms)
        .bind(expired_ms)
        .execute(pool)
        .await?;

        let overview = get_rate_limits_core(pool, "", "", 100)
            .await
            .map_err(app_error)?;

        // Expired env_start window (w4) must be filtered out; 4 active windows remain.
        ensure!(
            overview.active_windows.len() == 4,
            "{:?}",
            overview.active_windows
        );

        // Highest utilization first: Alice 5/5 (100%), Bob env_create 60/120 (50%),
        // then snapshot_create 4/40 (10%) & signup:all 10/100 (10%).
        let first = &overview.active_windows[0];
        ensure!(first.key == rate_limit::SANDBOX_CREATE.key(ALICE));
        ensure!(first.count == 5);
        ensure!(first.effective_cap == Some(5));
        ensure!(first.cap_source == EffectiveCapSource::UserOverride);
        ensure!(first.user_email.as_deref() == Some("alice.ops@example.test"));

        let second = &overview.active_windows[1];
        ensure!(second.key == rate_limit::SANDBOX_CREATE.key(BOB));
        ensure!(second.count == 60);
        ensure!(second.effective_cap == Some(120));
        ensure!(second.cap_source == EffectiveCapSource::PlanDefault);
        ensure!(second.user_email.as_deref() == Some("bob_100%@example.test"));

        let snapshot = overview
            .active_windows
            .iter()
            .find(|w| w.key == rate_limit::SNAPSHOT_CREATE.key(BOB))
            .expect("snapshot window present");
        ensure!(snapshot.effective_cap == Some(40));
        ensure!(snapshot.cap_source == EffectiveCapSource::GlobalSetting);

        let signup = overview
            .active_windows
            .iter()
            .find(|w| w.key == "signup:all")
            .expect("signup window present");
        ensure!(signup.effective_cap == Some(rate_limit::SIGNUP.default_max));
        ensure!(signup.cap_source == EffectiveCapSource::Default);
        ensure!(signup.user_id.is_none());

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_org_rate_limit_overrides_set_search_active_window_clear_and_audit() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let pool = &db.pool;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, billing_plan, billing_status) \
             VALUES ('org-alpha', 'Alpha Robotics', 'alpha-robotics', $1, 'pro', 'active'), \
                    ('org-beta', 'Beta Studio', 'beta-studio', $1, 'free', 'none')",
        )
        .bind(ALICE)
        .execute(pool)
        .await?;

        // Non-org and fixed limits are rejected.
        ensure!(
            set_org_rate_limit_override_core(pool, ADMIN, "org-alpha", "signup", 50)
                .await
                .is_err()
        );
        ensure!(
            set_org_rate_limit_override_core(pool, ADMIN, "org-alpha", "org_create", 50)
                .await
                .is_err()
        );
        ensure!(
            set_org_rate_limit_override_core(pool, ADMIN, "org-alpha", "environment_restore", 50)
                .await
                .is_err()
        );
        ensure!(
            set_org_rate_limit_override_core(pool, ADMIN, "org-missing", "sandbox_create", 50)
                .await
                .is_err()
        );

        let saved =
            set_org_rate_limit_override_core(pool, ADMIN, "org-alpha", "sandbox_create", 400)
                .await
                .map_err(app_error)?;
        ensure!(saved.org_id == "org-alpha");
        ensure!(saved.org_name == "Alpha Robotics");
        ensure!(saved.org_slug == "alpha-robotics");
        ensure!(saved.max_requests == 400);

        // Record active org counters so get_rate_limits resolves both OrgOverride and PlanDefault.
        let now_ms = codewire_orchestration_core::time_util::unix_timestamp_millis(
            OffsetDateTime::now_utc(),
        );
        sqlx::query(
            "INSERT INTO rate_limit (id, key, count, last_request) \
             VALUES ('rl-org-1', $1, 200, $3), ('rl-org-2', $2, 5, $3)",
        )
        .bind(rate_limit::SANDBOX_CREATE.org_key("org-alpha"))
        .bind(rate_limit::SANDBOX_START.org_key("org-alpha"))
        .bind(now_ms)
        .execute(pool)
        .await?;

        let overview = get_rate_limits_core(pool, "", "alpha", 100)
            .await
            .map_err(app_error)?;
        ensure!(overview.org_overrides.len() == 1);
        ensure!(overview.org_overrides[0].org_id == "org-alpha");
        ensure!(overview.matching_orgs.len() == 1);
        ensure!(overview.matching_orgs[0].org_id == "org-alpha");

        let create_win = overview
            .active_windows
            .iter()
            .find(|w| w.key == rate_limit::SANDBOX_CREATE.org_key("org-alpha"))
            .expect("org sandbox_create window present");
        ensure!(create_win.org_id.as_deref() == Some("org-alpha"));
        ensure!(create_win.org_name.as_deref() == Some("Alpha Robotics"));
        ensure!(create_win.effective_cap == Some(400));
        ensure!(create_win.cap_source == EffectiveCapSource::OrgOverride);

        let start_win = overview
            .active_windows
            .iter()
            .find(|w| w.key == rate_limit::SANDBOX_START.org_key("org-alpha"))
            .expect("org sandbox_start window present");
        ensure!(start_win.effective_cap == Some(120));
        ensure!(start_win.cap_source == EffectiveCapSource::PlanDefault);

        // Clear removes row and audits once; second clear is a no-op.
        ensure!(
            clear_org_rate_limit_override_core(pool, ADMIN, "org-alpha", "sandbox_create")
                .await
                .map_err(app_error)?
        );
        ensure!(
            !clear_org_rate_limit_override_core(pool, ADMIN, "org-alpha", "sandbox_create")
                .await
                .map_err(app_error)?
        );

        let audits = audit_entries(pool).await?;
        let actions: Vec<&str> = audits.iter().map(|(a, _, _)| a.as_str()).collect();
        ensure!(
            actions
                == vec![
                    "admin.rate_limit.org_override_set",
                    "admin.rate_limit.org_override_clear",
                ],
            "unexpected audit actions: {actions:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
