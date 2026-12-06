//! Synthetic database proof for platform-admin organization deletion routes
//! (`GET /api/admin/organizations/{org_id}/deletion-plan` and
//! `POST /api/admin/organizations/{org_id}/delete`, #4541, journey
//! `org-admin-delete`).

use axum::Router;
use codewire_server_core::auth::AuthState;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    Call, Enrolled, HANG, ORIGIN, PASSWORD, Response, access_request, admin_cleanup, apps, call,
    cleanup, code_at, enrolled, enrolled_admin, forget_steps, organization, organization_cleanup,
    pool, sandbox, wrong_code,
};

const ADMIN_ORG_DELETE: &str = "/api/admin/organizations";

fn admin_org_delete_app(pool: PgPool) -> Router {
    codewire_idp::organization_admin_delete::router(
        pool.clone(),
        super::SESSION_SECRET.into(),
        ORIGIN.into(),
        AuthState { pool },
    )
    .layer(axum::Extension(
        codewire_idp::two_factor::TwoFactorReplacementBounds {
            request: HANG,
            statement: HANG,
        },
    ))
}

async fn org_plan_as(app: &Router, caller: &Enrolled, org_id: &str) -> Response {
    call(
        app,
        "GET",
        &format!("{ADMIN_ORG_DELETE}/{org_id}/deletion-plan"),
        Call {
            cookie: Some(&caller.session),
            ..Default::default()
        },
        Value::Null,
    )
    .await
}

async fn delete_org_as(
    app: &Router,
    caller: &Enrolled,
    org_id: &str,
    confirm_slug: &str,
    proof: &str,
) -> Response {
    call(
        app,
        "POST",
        &format!("{ADMIN_ORG_DELETE}/{org_id}/delete"),
        Call {
            cookie: Some(&caller.session),
            origin: Some(ORIGIN),
            ..Default::default()
        },
        json!({"confirm_slug": confirm_slug, "password": PASSWORD, "proof": proof}),
    )
    .await
}

async fn org_deletion_state(pool: &PgPool, org_id: &str) -> Option<(String, Option<String>)> {
    sqlx::query_as("SELECT deletion_state, deletion_requested_by FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn full_org_cleanup(pool: &PgPool, ids: &[&str]) {
    for statement in [
        "DELETE FROM api_keys WHERE org_id = ANY($1)",
        "DELETE FROM organization_deletion_operations WHERE organization_id = ANY($1)",
        "DELETE FROM audit_logs WHERE metadata->>'organization_id' = ANY($1)",
    ] {
        sqlx::query(statement)
            .bind(ids)
            .execute(pool)
            .await
            .unwrap();
    }
    organization_cleanup(pool, ids).await;
}

#[tokio::test]
async fn an_admin_sees_what_deleting_an_organization_would_do() {
    let Some(pool) = pool().await else { return };
    let apps = apps(&pool);
    let app = admin_org_delete_app(pool.clone());
    let admin = enrolled_admin(&pool, &apps, "admin-org-plan").await;
    let member = enrolled(&pool, &apps, "admin-org-plan-member").await;
    let (owner, owner_email) = access_request(&pool, "admin-org-plan-owner").await;
    let org_id = "admin-org-plan-target";
    full_org_cleanup(&pool, &[org_id]).await;
    organization(
        &pool,
        org_id,
        "Target Lab",
        &[(&owner, "owner"), (&member.user_id, "member")],
    )
    .await;
    sandbox(&pool, org_id, &owner).await;

    let plan = org_plan_as(&app, &admin, org_id).await;
    assert_eq!(plan.status, 200, "{}", plan.body);
    assert_eq!(plan.headers["cache-control"], "no-store");
    assert_eq!(
        plan.body,
        json!({
            "id": org_id,
            "name": "Target Lab",
            "slug": org_id,
            "members": 2,
            "sandboxes": 1,
            "deletionState": "active",
            "deletionRunning": false,
        })
    );
    // Reading the plan changes nothing.
    assert_eq!(
        org_deletion_state(&pool, org_id).await,
        Some(("active".into(), None))
    );

    let not_admin = org_plan_as(&app, &member, org_id).await;
    assert_eq!(not_admin.status, 403, "not an admin: {}", not_admin.body);

    let signed_out = call(
        &app,
        "GET",
        &format!("{ADMIN_ORG_DELETE}/{org_id}/deletion-plan"),
        Call::default(),
        Value::Null,
    )
    .await;
    assert_eq!(signed_out.status, 401, "signed out: {}", signed_out.body);

    for unknown in ["org_missing_4541", "a%20b"] {
        let missing = org_plan_as(&app, &admin, unknown).await;
        assert_eq!(missing.status, 404, "{unknown}: {}", missing.body);
    }

    full_org_cleanup(&pool, &[org_id]).await;
    admin_cleanup(&pool, &owner, &owner_email).await;
    for enrolled in [&admin, &member] {
        cleanup(&pool, &enrolled.email).await;
    }
}

#[tokio::test]
async fn an_admin_with_a_fresh_code_deletes_an_organization_once_and_replays_fail() {
    let Some(pool) = pool().await else { return };
    let apps = apps(&pool);
    let app = admin_org_delete_app(pool.clone());
    let admin = enrolled_admin(&pool, &apps, "admin-org-del").await;
    let owner = enrolled(&pool, &apps, "admin-org-del-owner").await;
    let org_a = "admin-org-del-a";
    let org_b = "admin-org-del-b";
    let org_c = "admin-org-del-c";
    full_org_cleanup(&pool, &[org_a, org_b, org_c]).await;
    organization(&pool, org_a, "Scratch A", &[(&owner.user_id, "owner")]).await;
    organization(&pool, org_b, "Scratch B", &[(&owner.user_id, "owner")]).await;
    organization(&pool, org_c, "Scratch C", &[(&owner.user_id, "owner")]).await;

    let api_key_id = "ak_admin_org_del_a";
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, org_id, name, key_prefix, key_hash) \
         VALUES ($1, $2, $3, 'org-a-key', 'cw_aod', 'hash_admin_org_del_a')",
    )
    .bind(api_key_id)
    .bind(&owner.user_id)
    .bind(org_a)
    .execute(&pool)
    .await
    .unwrap();

    // Admin is not a member of org_a; fresh TOTP + case-insensitive slug succeeds.
    let code = code_at(&admin.secret, &admin.email, 0);
    let deleted = delete_org_as(&app, &admin, org_a, &org_a.to_uppercase(), &code).await;
    assert_eq!(deleted.status, 200, "{}", deleted.body);
    assert_eq!(deleted.headers["cache-control"], "no-store");
    assert_eq!(deleted.body["organizationId"], org_a);
    assert_eq!(deleted.body["state"], "deleting");
    assert_eq!(
        deleted.body["operationId"],
        format!("organization-deletion/{org_a}/1")
    );
    assert_eq!(
        org_deletion_state(&pool, org_a).await,
        Some(("deleting".into(), Some(admin.user_id.clone())))
    );
    let key_disabled: bool =
        sqlx::query_scalar("SELECT disabled_at IS NOT NULL FROM api_keys WHERE id = $1")
            .bind(api_key_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(key_disabled, "org API key must be disabled on admin delete");

    let plan_after = org_plan_as(&app, &admin, org_a).await;
    assert_eq!(plan_after.status, 200, "{}", plan_after.body);
    assert_eq!(plan_after.body["deletionState"], "deleting");
    assert_eq!(plan_after.body["deletionRunning"], true);

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE user_id = $1 \
         AND metadata->>'organization_id' = $2 \
         AND action IN ('admin.organization.deletion_requested', 'org.deletion_requested')",
    )
    .bind(&admin.user_id)
    .bind(org_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);

    // The same TOTP time step is spent: replaying it for another org fails.
    let replayed = delete_org_as(&app, &admin, org_b, org_b, &code).await;
    assert_eq!(replayed.status, 422, "{}", replayed.body);
    assert_eq!(
        org_deletion_state(&pool, org_b).await,
        Some(("active".into(), None))
    );

    // An unused recovery code succeeds and is consumed.
    let recovery = &admin.codes[0];
    let with_recovery = delete_org_as(&app, &admin, org_c, org_c, recovery).await;
    assert_eq!(with_recovery.status, 200, "{}", with_recovery.body);
    let proof_kind: String = sqlx::query_scalar(
        "SELECT metadata->>'proof' FROM audit_logs \
         WHERE user_id = $1 AND action = 'admin.organization.deletion_requested' \
           AND metadata->>'organization_id' = $2",
    )
    .bind(&admin.user_id)
    .bind(org_c)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(proof_kind, "recovery_code");

    let reused_recovery = delete_org_as(&app, &admin, org_b, org_b, recovery).await;
    assert_eq!(reused_recovery.status, 422, "{}", reused_recovery.body);
    assert_eq!(
        org_deletion_state(&pool, org_b).await,
        Some(("active".into(), None))
    );

    full_org_cleanup(&pool, &[org_a, org_b, org_c]).await;
    for enrolled in [&admin, &owner] {
        cleanup(&pool, &enrolled.email).await;
    }
}

#[tokio::test]
async fn an_admin_organization_delete_is_refused_without_proof_authority_origin_or_slug() {
    let Some(pool) = pool().await else { return };
    let apps = apps(&pool);
    let app = admin_org_delete_app(pool.clone());
    let admin = enrolled_admin(&pool, &apps, "admin-org-refused").await;
    let member = enrolled(&pool, &apps, "admin-org-refused-member").await;
    let (owner, owner_email) = access_request(&pool, "admin-org-refused-owner").await;
    let org_id = "admin-org-refused-target";
    full_org_cleanup(&pool, &[org_id]).await;
    organization(&pool, org_id, "Refused Lab", &[(&owner, "owner")]).await;

    // Wrong code: 422, counts against lockout, writes refusal audit.
    let wrong = delete_org_as(
        &app,
        &admin,
        org_id,
        org_id,
        &wrong_code(&admin.secret, &admin.email),
    )
    .await;
    assert_eq!(wrong.status, 422, "wrong code: {}", wrong.body);
    let failures: i32 =
        sqlx::query_scalar("SELECT COALESCE(failed_login_attempts, 0) FROM users WHERE id = $1")
            .bind(&admin.user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(failures, 1);
    let refused_audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE user_id = $1 \
         AND action = 'admin.organization.deletion_refused' \
         AND metadata->>'organization_id' = $2 \
         AND metadata->>'reason' = 'proof_rejected'",
    )
    .bind(&admin.user_id)
    .bind(org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(refused_audit, 1);

    // Non-admin: 403.
    let not_admin = delete_org_as(
        &app,
        &member,
        org_id,
        org_id,
        &code_at(&member.secret, &member.email, 0),
    )
    .await;
    assert_eq!(not_admin.status, 403, "not admin: {}", not_admin.body);

    // Signed out: 401.
    let signed_out = call(
        &app,
        "POST",
        &format!("{ADMIN_ORG_DELETE}/{org_id}/delete"),
        Call {
            origin: Some(ORIGIN),
            ..Default::default()
        },
        json!({"confirm_slug": org_id, "password": PASSWORD, "proof": "000000"}),
    )
    .await;
    assert_eq!(signed_out.status, 401, "signed out: {}", signed_out.body);

    // Wrong Origin: 403.
    let bad_origin = call(
        &app,
        "POST",
        &format!("{ADMIN_ORG_DELETE}/{org_id}/delete"),
        Call {
            cookie: Some(&admin.session),
            origin: Some("https://evil.example.test"),
            ..Default::default()
        },
        json!({
            "confirm_slug": org_id,
            "password": PASSWORD,
            "proof": code_at(&admin.secret, &admin.email, 0),
        }),
    )
    .await;
    assert_eq!(bad_origin.status, 403, "bad origin: {}", bad_origin.body);

    // Unknown organization ID: 404, and TOTP step rolls back unspent.
    forget_steps(&pool, &admin.user_id).await;
    let code = code_at(&admin.secret, &admin.email, 0);
    let missing = delete_org_as(&app, &admin, "org_missing_4541", "org_missing_4541", &code).await;
    assert_eq!(missing.status, 404, "missing org: {}", missing.body);

    // Wrong confirm_slug: 400, org untouched, AND TOTP step rolls back unspent.
    let wrong_slug = delete_org_as(&app, &admin, org_id, "different-slug", &code).await;
    assert_eq!(wrong_slug.status, 400, "wrong slug: {}", wrong_slug.body);
    assert_eq!(
        org_deletion_state(&pool, org_id).await,
        Some(("active".into(), None))
    );

    // Because the prior refusals rolled back the transaction, the exact same
    // TOTP code still succeeds with the right slug.
    let accepted = delete_org_as(&app, &admin, org_id, org_id, &code).await;
    assert_eq!(
        accepted.status, 200,
        "unspent code after rollback should succeed: {}",
        accepted.body
    );

    full_org_cleanup(&pool, &[org_id]).await;
    admin_cleanup(&pool, &owner, &owner_email).await;
    for enrolled in [&admin, &member] {
        cleanup(&pool, &enrolled.email).await;
    }
}

#[tokio::test]
async fn an_admin_may_ask_for_ten_organization_deletions_an_hour() {
    let Some(pool) = pool().await else { return };
    let apps = apps(&pool);
    let app = admin_org_delete_app(pool.clone());
    let admin = enrolled_admin(&pool, &apps, "admin-org-capped").await;
    let (owner, owner_email) = access_request(&pool, "admin-org-capped-owner").await;
    let org_id = "admin-org-capped-target";
    full_org_cleanup(&pool, &[org_id]).await;
    organization(&pool, org_id, "Capped Lab", &[(&owner, "owner")]).await;

    let key = codewire_server_core::rate_limit::ADMIN_ORGANIZATION_DELETE.key(&admin.user_id);
    let now_ms: i64 =
        sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint")
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO rate_limit (id, key, count, last_request) VALUES ($1, $2, 10, $3) \
         ON CONFLICT (key) DO UPDATE SET count = 10, last_request = $3",
    )
    .bind(format!("rl_org_{}", admin.user_id))
    .bind(&key)
    .bind(now_ms)
    .execute(&pool)
    .await
    .unwrap();

    let capped = delete_org_as(
        &app,
        &admin,
        org_id,
        org_id,
        &code_at(&admin.secret, &admin.email, 0),
    )
    .await;
    assert_eq!(capped.status, 429, "{}", capped.body);
    assert_eq!(capped.body["code"], "rate_limited", "{}", capped.body);
    assert_eq!(
        org_deletion_state(&pool, org_id).await,
        Some(("active".into(), None))
    );

    sqlx::query("DELETE FROM rate_limit WHERE key = $1")
        .bind(&key)
        .execute(&pool)
        .await
        .unwrap();
    full_org_cleanup(&pool, &[org_id]).await;
    admin_cleanup(&pool, &owner, &owner_email).await;
    cleanup(&pool, &admin.email).await;
}
