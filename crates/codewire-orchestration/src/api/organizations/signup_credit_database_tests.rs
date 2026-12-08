//! A user account gets the sign-up credit current at creation of their first
//! organization while enabled, at most once across all organizations they ever
//! create, and nothing while the setting is 0 (#3381, #7411). Only a sign-in
//! creates one; an API key is refused (#5863).

use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use sqlx::PgPool;

use super::CreateOrgBody;
use super::create::{create_organization_core, grant_signup_credit};
use crate::api::runtime_lease_test_support::LeaseFixture;

async fn set_signup_credit(pool: &PgPool, cents: i32) {
    sqlx::query(
        "UPDATE billing_catalog_settings SET int_value = $1 \
          WHERE setting_key = 'signup_credit_cents'",
    )
    .bind(cents)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_user(pool: &PgPool, user_id: &str) {
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(pool)
        .await
        .unwrap();
}

/// Creates an organization the way `create_organization_core` does and
/// returns what it was granted.
async fn create(pool: &PgPool, owner: &str, id: &str) -> Option<i64> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $1, $1, $2)")
        .bind(id)
        .bind(owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    let granted = grant_signup_credit(&mut tx, id, owner).await.unwrap();
    tx.commit().await.unwrap();
    granted
}

async fn slug_exists(pool: &PgPool, slug: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organizations WHERE slug = $1)")
        .bind(slug)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn credit(pool: &PgPool, id: &str) -> (i64, Vec<(String, i64, String)>) {
    let balance: Option<i64> = sqlx::query_scalar(
        "SELECT balance_nano_eur FROM billing_credit_balances WHERE organization_id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .unwrap();
    let rows = sqlx::query_as(
        "SELECT entry_kind, amount_nano_eur, idempotency_key FROM billing_credit_ledger \
          WHERE organization_id = $1",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .unwrap();
    (balance.unwrap_or(0), rows)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_a_new_organization_gets_the_current_signup_credit_once() {
    let fixture = LeaseFixture::seed("synthetic-signup-credit").await;
    let pool = &fixture.pool;
    let (default_org, repeat_org, recreated_org, off, on, later, race_a, race_b) = (
        format!("{}-def", fixture.id),
        format!("{}-rep", fixture.id),
        format!("{}-rec", fixture.id),
        format!("{}-off", fixture.id),
        format!("{}-on", fixture.id),
        format!("{}-later", fixture.id),
        format!("{}-ra", fixture.id),
        format!("{}-rb", fixture.id),
    );
    let user_off_on = format!("{}-u1", fixture.id);
    let user_later = format!("{}-u2", fixture.id);
    let user_race = format!("{}-u3", fixture.id);
    for u in [&user_off_on, &user_later, &user_race] {
        seed_user(pool, u).await;
    }

    // Default ($20, #7411): one idempotent grant of $20 and cloud sandbox
    // admission succeeds immediately without a saved card or paid plan.
    assert_eq!(
        create(pool, &fixture.id, &default_org).await,
        Some(20_000_000_000)
    );
    let default_granted = (
        20_000_000_000,
        vec![(
            "grant".to_owned(),
            20_000_000_000,
            "signup_credit".to_owned(),
        )],
    );
    assert_eq!(credit(pool, &default_org).await, default_granted);
    let mut tx = pool.begin().await.unwrap();
    codewire_orchestration_core::quota::admission::check_credit_in(&mut tx, &default_org)
        .await
        .expect("$20 sign-up credit must admit cloud sandboxes without a card");
    tx.rollback().await.unwrap();

    // (a) Repeat org creation by the same user receives $0 (no farming).
    assert_eq!(create(pool, &fixture.id, &repeat_org).await, None);
    assert_eq!(credit(pool, &repeat_org).await, (0, Vec::new()));

    // (b) Deleting the first org and recreating another still receives $0
    // because users.signup_credit_granted_at is durable on users.
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&default_org)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(create(pool, &fixture.id, &recreated_org).await, None);
    assert_eq!(credit(pool, &recreated_org).await, (0, Vec::new()));

    // (c) Concurrent org creates by the same user grant $20 to at most one org.
    let (r_a, r_b) = tokio::join!(
        create(pool, &user_race, &race_a),
        create(pool, &user_race, &race_b),
    );
    let granted_count =
        usize::from(r_a == Some(20_000_000_000)) + usize::from(r_b == Some(20_000_000_000));
    let none_count = usize::from(r_a.is_none()) + usize::from(r_b.is_none());
    assert_eq!(
        (granted_count, none_count),
        (1, 1),
        "concurrent creates must grant $20 to exactly one org: r_a={r_a:?}, r_b={r_b:?}"
    );
    assert_eq!(
        credit(pool, &race_a).await.0 + credit(pool, &race_b).await.0,
        20_000_000_000
    );

    // Off (0): no row, no balance, and does NOT burn the user's eligibility.
    set_signup_credit(pool, 0).await;
    assert_eq!(create(pool, &user_off_on, &off).await, None);
    assert_eq!(credit(pool, &off).await, (0, Vec::new()));

    // Enabling $10 afterwards grants $10 to that same user's next org once.
    set_signup_credit(pool, 1_000).await;
    assert_eq!(create(pool, &user_off_on, &on).await, Some(10_000_000_000));
    let granted = (
        10_000_000_000,
        vec![(
            "grant".to_owned(),
            10_000_000_000,
            "signup_credit".to_owned(),
        )],
    );
    assert_eq!(credit(pool, &on).await, granted);

    // Defense-in-depth: a second grant for the same organization is still
    // refused by UNIQUE (organization_id, idempotency_key) even if another
    // eligible user_id is passed.
    let mut tx = pool.begin().await.unwrap();
    assert!(
        grant_signup_credit(&mut tx, &on, &user_later)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    assert_eq!(credit(pool, &on).await, granted);

    // A later change applies to new users created after it, never before.
    set_signup_credit(pool, 2_500).await;
    assert_eq!(
        create(pool, &user_later, &later).await,
        Some(25_000_000_000)
    );
    assert_eq!(credit(pool, &on).await, granted);
    assert_eq!(credit(pool, &off).await, (0, Vec::new()));

    set_signup_credit(pool, 2_000).await;
    for id in [
        &repeat_org,
        &recreated_org,
        &off,
        &on,
        &later,
        &race_a,
        &race_b,
    ] {
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
    for u in [&user_off_on, &user_later, &user_race] {
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(u)
            .execute(pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_an_api_key_cannot_create_an_organization_and_a_sign_in_can() {
    let fixture = LeaseFixture::seed("synthetic-org-create-credential").await;
    let state = crate::api::test_state::offline(fixture.pool.clone()).await;
    let body = |slug: &str| CreateOrgBody {
        name: "Scratch organization".into(),
        slug: slug.into(),
    };
    let session = AuthUser {
        user_id: fixture.id.clone(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };
    let api_key = AuthUser {
        org_id: Some(fixture.id.clone()),
        via_api_key: true,
        ..session.clone()
    };
    let keyed = format!("key-{}", &fixture.id[6..18]);
    let signed_in = format!("signed-in-{}", &fixture.id[6..18]);

    let refused = create_organization_core(state.clone(), api_key, body(&keyed)).await;
    match refused {
        Err(AppError::Coded { code, detail, .. }) => {
            assert_eq!(code, "api_key_scope_violation");
            assert!(
                detail.contains("organizations are made from a sign-in"),
                "{detail}"
            );
        }
        other => panic!("an API key's create must be refused, got {other:?}"),
    }
    assert!(!slug_exists(&fixture.pool, &keyed).await);

    let created = create_organization_core(state, session, body(&signed_in))
        .await
        .unwrap();
    assert!(
        created.agent_chat,
        "new organizations default agent_chat to true"
    );
    assert!(slug_exists(&fixture.pool, &signed_in).await);

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&created.id)
        .execute(&fixture.pool)
        .await
        .unwrap();
}
