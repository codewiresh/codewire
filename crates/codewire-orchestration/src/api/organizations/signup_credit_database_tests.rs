//! Bare organization creation grants no sign-up compute credit (#7411); the
//! one-time `$20` credit is granted only when a payment card is attached in
//! `codewire-billing`. Only a sign-in creates an organization; an API key is
//! refused (#5863).

use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use sqlx::PgPool;

use super::CreateOrgBody;
use super::create::{create_organization, create_organization_core};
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
async fn db_organization_creation_defaults_to_active_payg_and_grants_signup_credit_once_per_user() {
    let fixture = LeaseFixture::seed("synthetic-signup-credit").await;
    let pool = &fixture.pool;
    set_signup_credit(pool, 300).await;

    let slug = format!("payg-{}", &fixture.id[6..18]);
    let org = create_organization(pool, &fixture.id, "PAYG Signup Org", &slug)
        .await
        .unwrap();

    // New organizations default to payg (active) in both organizations and org_subscriptions.
    let org_billing: (String, String) =
        sqlx::query_as("SELECT billing_plan, billing_status FROM organizations WHERE id = $1")
            .bind(&org.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(org_billing, ("payg".to_owned(), "active".to_owned()));
    let sub_billing: (String, String) =
        sqlx::query_as("SELECT plan, status FROM org_subscriptions WHERE org_id = $1")
            .bind(&org.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(sub_billing, ("payg".to_owned(), "active".to_owned()));

    // First organization for this user receives the $3 (300 cents) sign-up credit.
    assert_eq!(
        credit(pool, &org.id).await,
        (
            3_000_000_000,
            vec![(
                "grant".to_owned(),
                3_000_000_000,
                "signup_credit".to_owned()
            )]
        )
    );
    let granted_at_set: bool =
        sqlx::query_scalar("SELECT signup_credit_granted_at IS NOT NULL FROM users WHERE id = $1")
            .bind(&fixture.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(
        granted_at_set,
        "first organization creation must claim users.signup_credit_granted_at"
    );

    // Second organization for the same user also defaults to active payg, with $0 credit.
    let second_slug = format!("payg2-{}", &fixture.id[6..18]);
    let second_org = create_organization(pool, &fixture.id, "Second Org", &second_slug)
        .await
        .unwrap();
    assert_eq!(credit(pool, &second_org.id).await, (0, Vec::new()));

    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&org.id)
        .bind(&second_org.id)
        .execute(pool)
        .await
        .unwrap();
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
    assert_eq!(
        credit(&fixture.pool, &created.id).await,
        (
            3_000_000_000,
            vec![(
                "grant".to_owned(),
                3_000_000_000,
                "signup_credit".to_owned()
            )]
        )
    );

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&created.id)
        .execute(&fixture.pool)
        .await
        .unwrap();
}
