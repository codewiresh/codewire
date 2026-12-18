//! Synthetic database proof for native OAuth sign-in inventory and revocation
//! (both cookie-only user controls and audited global-admin controls, #6180).

// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]

use axum::http::{HeaderMap, Request};
use axum::{Router, body::Body};
use codewire_idp::auth_session::{
    SessionInventoryBounds, SignupInvitePolicy, router_with_signup_delivery,
};
use codewire_idp::provisioning::{ensure_cli_client, ensure_desktop_client, ensure_ios_client};
use codewire_idp::sign_in_admin;
use codewire_server_core::auth::{AuthState, hash_oauth_token, hash_session_token};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

const ORIGIN: &str = "https://app.codewire.test";
const HANG: std::time::Duration = std::time::Duration::from_secs(60);

async fn pool() -> Option<PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL unset — skipping native sign-in inventory DB proof");
        return None;
    };
    codewire_server_core::migrate::ensure_schema(&url)
        .await
        .unwrap();
    Some(
        PgPoolOptions::new()
            .max_connections(6)
            .connect(&url)
            .await
            .unwrap(),
    )
}

fn app(pool: PgPool) -> Router {
    let bounds = SessionInventoryBounds {
        request: HANG,
        statement: HANG,
    };
    let auth = AuthState { pool: pool.clone() };
    Router::new()
        .merge(router_with_signup_delivery(
            pool.clone(),
            true,
            SignupInvitePolicy::open(),
            ORIGIN.into(),
            codewire_email::EmailClient::disabled(),
            String::new(),
            String::new(),
            "synthetic-client-address-key".to_owned(),
        ))
        .merge(sign_in_admin::router(pool, ORIGIN.into(), auth))
        .layer(axum::Extension(bounds))
}

async fn ensure_native_clients(pool: &PgPool) {
    ensure_cli_client(pool).await.unwrap();
    ensure_desktop_client(pool).await.unwrap();
    ensure_ios_client(pool).await.unwrap();
}

async fn cleanup_user(pool: &PgPool, id: &str) {
    for sql in [
        "DELETE FROM audit_logs WHERE user_id = $1 OR target_user_id = $1",
        "DELETE FROM credential_revocations WHERE user_id = $1",
        "DELETE FROM oidc_user_tokens WHERE user_id = $1",
        "DELETE FROM oidc_access_tokens WHERE user_id = $1",
        "DELETE FROM oidc_refresh_tokens WHERE user_id = $1",
        "DELETE FROM sessions WHERE user_id = $1",
        "DELETE FROM users WHERE id = $1",
    ] {
        sqlx::query(sql).bind(id).execute(pool).await.unwrap();
    }
}

async fn create_user(pool: &PgPool, id: &str, is_admin: bool) {
    cleanup_user(pool, id).await;
    sqlx::query(
        "INSERT INTO users (id, email, enabled, two_factor_enabled, is_admin) \
         VALUES ($1, $2, true, true, $3)",
    )
    .bind(id)
    .bind(format!("{id}@synthetic.test"))
    .bind(is_admin)
    .execute(pool)
    .await
    .unwrap();
}

async fn create_session(pool: &PgPool, owner: &str, id: &str, token: &str) {
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at, ip_address, user_agent) \
         VALUES ($1, $2, $3, clock_timestamp() + interval '8 hours', 'ip-canary', 'ua-canary')",
    )
    .bind(id)
    .bind(owner)
    .bind(hash_session_token(token))
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_access_token(
    pool: &PgPool,
    user_id: &str,
    client_id: &str,
    sign_in_id: Option<&str>,
    raw_token: &str,
    expires_hours: i64,
) -> String {
    let hash = hash_oauth_token(raw_token);
    sqlx::query(
        "INSERT INTO oidc_access_tokens \
         (token_hash, client_id, user_id, scopes, expires_at, sign_in_id) \
         VALUES ($1, $2, $3, ARRAY['openid','codewire.api'], \
                 clock_timestamp() + ($4::bigint * interval '1 hour'), $5)",
    )
    .bind(&hash)
    .bind(client_id)
    .bind(user_id)
    .bind(expires_hours)
    .bind(sign_in_id)
    .execute(pool)
    .await
    .unwrap();
    hash
}

async fn insert_refresh_token(
    pool: &PgPool,
    id: &str,
    user_id: &str,
    client_id: &str,
    sign_in_id: Option<&str>,
    raw_token: &str,
    expires_hours: Option<i64>,
) {
    let hash = hash_oauth_token(raw_token);
    sqlx::query(
        "INSERT INTO oidc_refresh_tokens \
         (id, token_hash, client_id, user_id, scopes, auth_time, expires_at, sign_in_id) \
         VALUES ($1, $2, $3, $4, ARRAY['openid','offline_access','codewire.api'], \
                 clock_timestamp() - interval '2 hours', \
                 CASE WHEN $5::bigint IS NULL THEN NULL \
                      ELSE clock_timestamp() + ($5::bigint * interval '1 hour') END, \
                 $6)",
    )
    .bind(id)
    .bind(hash)
    .bind(client_id)
    .bind(user_id)
    .bind(expires_hours)
    .bind(sign_in_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_user_token(
    pool: &PgPool,
    id: &str,
    user_id: &str,
    sign_in_id: &str,
    raw_token: &str,
    expires_hours: Option<i64>,
) {
    let hash = hash_oauth_token(raw_token);
    sqlx::query(
        "INSERT INTO oidc_user_tokens \
         (id, token_hash, client_id, user_id, sign_in_id, scopes, expires_at) \
         VALUES ($1, $2, 'codewire-cli', $3, $4, ARRAY['codewire.api'], \
                 CASE WHEN $5::bigint IS NULL THEN NULL \
                      ELSE clock_timestamp() + ($5::bigint * interval '1 hour') END)",
    )
    .bind(id)
    .bind(hash)
    .bind(user_id)
    .bind(sign_in_id)
    .bind(expires_hours)
    .execute(pool)
    .await
    .unwrap();
}

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    cookie_token: Option<&str>,
    body: Value,
    origins: &[&str],
    bearer: bool,
) -> (u16, Value, HeaderMap) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = cookie_token {
        builder = builder.header("cookie", format!("codewire.session_token={token}"));
    }
    for origin in origins {
        builder = builder.header("origin", *origin);
    }
    if bearer {
        builder = builder.header("authorization", "Bearer synthetic-bearer-canary");
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json, headers)
}

#[tokio::test]
async fn lists_native_sign_ins_across_clients_and_pages_without_exposing_capabilities() {
    let Some(pool) = pool().await else { return };
    ensure_native_clients(&pool).await;
    let owner = "nsi-list-owner";
    let foreign = "nsi-list-foreign";
    create_user(&pool, owner, false).await;
    create_user(&pool, foreign, false).await;
    create_session(&pool, owner, "nsi-list-sess", "nsi-list-cookie-canary").await;

    let mut expected_ids = Vec::new();
    for i in 0..55_usize {
        let sign_in_id = format!("signin_{i:03}");
        let client_id = match i % 3 {
            0 => "codewire-cli",
            1 => "codewire-desktop",
            _ => "codewire-ios",
        };
        insert_access_token(
            &pool,
            owner,
            client_id,
            Some(&sign_in_id),
            &format!("raw-access-canary-{i}"),
            1,
        )
        .await;
        insert_refresh_token(
            &pool,
            &format!("rt-nsi-list-{i}"),
            owner,
            client_id,
            Some(&sign_in_id),
            &format!("raw-refresh-canary-{i}"),
            Some(2160),
        )
        .await;
        expected_ids.push(sign_in_id);
    }
    // Add two live user tokens to signin_000 and one expired user token.
    insert_user_token(
        &pool,
        "ut-nsi-list-1",
        owner,
        "signin_000",
        "raw-ut-canary-1",
        Some(24),
    )
    .await;
    insert_user_token(
        &pool,
        "ut-nsi-list-2",
        owner,
        "signin_000",
        "raw-ut-canary-2",
        None,
    )
    .await;
    insert_user_token(
        &pool,
        "ut-nsi-list-exp",
        owner,
        "signin_000",
        "raw-ut-canary-exp",
        Some(-1),
    )
    .await;
    // Expired sign-in, legacy null-sign-in token, and foreign sign-in must not appear.
    insert_access_token(
        &pool,
        owner,
        "codewire-cli",
        Some("signin_expired"),
        "raw-expired-canary",
        -2,
    )
    .await;
    insert_access_token(&pool, owner, "codewire-cli", None, "raw-legacy-canary", 1).await;
    insert_access_token(
        &pool,
        foreign,
        "codewire-cli",
        Some("signin_foreign"),
        "raw-foreign-canary",
        1,
    )
    .await;

    let app = app(pool.clone());
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    let mut page_count = 0;

    loop {
        let path = match &cursor {
            Some(c) => format!("/api/auth/sign-ins?account_id={owner}&cursor={c}"),
            None => format!("/api/auth/sign-ins?account_id={owner}"),
        };
        let (status, body, headers) = request(
            &app,
            "GET",
            &path,
            Some("nsi-list-cookie-canary"),
            Value::Null,
            &[],
            false,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
        assert_eq!(body["account_id"], owner);
        let serialized = body.to_string();
        for forbidden in [
            "raw-access-canary",
            "raw-refresh-canary",
            "raw-ut-canary",
            "nsi-list-cookie-canary",
            "ip-canary",
            "ua-canary",
            "token_hash",
            "signin_expired",
            "signin_foreign",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "unexpected secret/excluded marker {forbidden}"
            );
        }
        let rows = body["sign_ins"].as_array().unwrap();
        assert!(rows.len() <= 50);
        for row in rows {
            collected.push(row.clone());
        }
        page_count += 1;
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }

    assert_eq!(page_count, 2);
    let actual_ids: Vec<&str> = collected
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(actual_ids, expected_ids);

    // Check first row metadata (codewire-cli with 2 active user tokens).
    assert_eq!(collected[0]["client_id"], "codewire-cli");
    assert_eq!(collected[0]["client_name"], "Codewire CLI");
    assert_eq!(collected[0]["active_user_tokens"], 2);
    assert!(collected[0]["expires_at"].is_null()); // one user token never expires
    assert_eq!(collected[1]["client_id"], "codewire-desktop");
    assert_eq!(collected[1]["client_name"], "Codewire Desktop");
    assert_eq!(collected[2]["client_id"], "codewire-ios");
    assert_eq!(collected[2]["client_name"], "Codewire iOS");

    cleanup_user(&pool, owner).await;
    cleanup_user(&pool, foreign).await;
}

#[tokio::test]
async fn user_revoking_one_sign_in_ends_only_that_sign_in_and_fences_streams() {
    let Some(pool) = pool().await else { return };
    ensure_native_clients(&pool).await;
    let owner = "nsi-revoke-owner";
    let foreign = "nsi-revoke-foreign";
    create_user(&pool, owner, false).await;
    create_user(&pool, foreign, false).await;
    create_session(&pool, owner, "nsi-rev-sess", "nsi-rev-cookie").await;

    let hash_a = insert_access_token(
        &pool,
        owner,
        "codewire-cli",
        Some("sign-in-a"),
        "raw-token-a-access",
        1,
    )
    .await;
    insert_refresh_token(
        &pool,
        "rt-nsi-rev-a",
        owner,
        "codewire-cli",
        Some("sign-in-a"),
        "raw-token-a-refresh",
        Some(2160),
    )
    .await;
    insert_user_token(
        &pool,
        "ut-nsi-rev-a",
        owner,
        "sign-in-a",
        "raw-token-a-user",
        Some(24),
    )
    .await;

    // A second sign-in for the SAME client must survive.
    let hash_b = insert_access_token(
        &pool,
        owner,
        "codewire-cli",
        Some("sign-in-b"),
        "raw-token-b-access",
        1,
    )
    .await;
    insert_refresh_token(
        &pool,
        "rt-nsi-rev-b",
        owner,
        "codewire-cli",
        Some("sign-in-b"),
        "raw-token-b-refresh",
        Some(2160),
    )
    .await;

    // Foreign user's sign-in and an already-expired sign-in.
    insert_access_token(
        &pool,
        foreign,
        "codewire-cli",
        Some("sign-in-foreign"),
        "raw-token-foreign",
        1,
    )
    .await;
    insert_access_token(
        &pool,
        owner,
        "codewire-ios",
        Some("sign-in-expired"),
        "raw-token-expired",
        -1,
    )
    .await;

    let app = app(pool.clone());

    // Missing Origin -> 403, mixed bearer -> 401, wrong account_id -> 403.
    let (status, _, _) = request(
        &app,
        "POST",
        "/api/auth/sign-ins/revoke",
        Some("nsi-rev-cookie"),
        json!({"account_id": owner, "sign_in_id": "sign-in-a"}),
        &[],
        false,
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = request(
        &app,
        "POST",
        "/api/auth/sign-ins/revoke",
        Some("nsi-rev-cookie"),
        json!({"account_id": owner, "sign_in_id": "sign-in-a"}),
        &[ORIGIN],
        true,
    )
    .await;
    assert_eq!(status, 401);

    let (status, _, _) = request(
        &app,
        "POST",
        "/api/auth/sign-ins/revoke",
        Some("nsi-rev-cookie"),
        json!({"account_id": foreign, "sign_in_id": "sign-in-foreign"}),
        &[ORIGIN],
        false,
    )
    .await;
    assert_eq!(status, 403);

    // Revoke sign-in-a -> 200 with exact counts.
    let (status, body, headers) = request(
        &app,
        "POST",
        "/api/auth/sign-ins/revoke",
        Some("nsi-rev-cookie"),
        json!({"account_id": owner, "sign_in_id": "sign-in-a"}),
        &[ORIGIN],
        false,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        body,
        json!({
            "revoked": true,
            "access_tokens_revoked": 1,
            "refresh_tokens_revoked": 1,
            "user_tokens_revoked": 1,
        })
    );

    // sign-in-b and the browser session remain intact.
    let remaining_b: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM oidc_access_tokens WHERE token_hash = $1) \
              + (SELECT count(*) FROM oidc_refresh_tokens WHERE id = 'rt-nsi-rev-b') \
              + (SELECT count(*) FROM sessions WHERE id = 'nsi-rev-sess')",
    )
    .bind(&hash_b)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_b, 3);

    // Stream revocation log recorded oauth_token for hash_a and user_token for ut-nsi-rev-a,
    // and did NOT record oauth_grant or hash_b.
    let revocations: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, credential_id FROM credential_revocations WHERE user_id = $1 ORDER BY kind, credential_id",
    )
    .bind(owner)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        revocations,
        vec![
            ("oauth_token".to_owned(), hash_a),
            ("user_token".to_owned(), "ut-nsi-rev-a".to_owned()),
        ]
    );

    // Audit row recorded with counts and never a token.
    let audit: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_logs WHERE user_id = $1 AND action = 'user.sign_in.revoked'",
    )
    .bind(owner)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit,
        json!({
            "sign_in_id": "sign-in-a",
            "client_id": "codewire-cli",
            "access_tokens_revoked": 1,
            "refresh_tokens_revoked": 1,
            "user_tokens_revoked": 1,
        })
    );

    // Re-revoking sign-in-a, revoking expired, foreign, or missing all return 404.
    for target in [
        "sign-in-a",
        "sign-in-expired",
        "sign-in-foreign",
        "sign-in-missing",
    ] {
        let (status, _, _) = request(
            &app,
            "POST",
            "/api/auth/sign-ins/revoke",
            Some("nsi-rev-cookie"),
            json!({"account_id": owner, "sign_in_id": target}),
            &[ORIGIN],
            false,
        )
        .await;
        assert_eq!(status, 404, "expected 404 for {target}");
    }

    cleanup_user(&pool, owner).await;
    cleanup_user(&pool, foreign).await;
}

#[tokio::test]
async fn admin_lists_and_revokes_exact_user_sign_in_with_audit_and_counts() {
    let Some(pool) = pool().await else { return };
    ensure_native_clients(&pool).await;
    let admin = "nsi-admin-actor";
    let non_admin = "nsi-non-admin-actor";
    let target = "nsi-admin-target";
    create_user(&pool, admin, true).await;
    create_user(&pool, non_admin, false).await;
    create_user(&pool, target, false).await;
    create_session(&pool, admin, "nsi-admin-sess", "nsi-admin-cookie").await;
    create_session(
        &pool,
        non_admin,
        "nsi-non-admin-sess",
        "nsi-non-admin-cookie",
    )
    .await;

    let hash_a = insert_access_token(
        &pool,
        target,
        "codewire-desktop",
        Some("admin-sign-in-a"),
        "raw-admin-a-access",
        1,
    )
    .await;
    insert_refresh_token(
        &pool,
        "rt-nsi-admin-a",
        target,
        "codewire-desktop",
        Some("admin-sign-in-a"),
        "raw-admin-a-refresh",
        Some(2160),
    )
    .await;
    insert_access_token(
        &pool,
        target,
        "codewire-ios",
        Some("admin-sign-in-b"),
        "raw-admin-b-access",
        1,
    )
    .await;

    let app = app(pool.clone());

    // Non-admin is refused with 403.
    let (status, _, _) = request(
        &app,
        "GET",
        &format!("/api/admin/accounts/{target}/sign-ins"),
        Some("nsi-non-admin-cookie"),
        Value::Null,
        &[],
        false,
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = request(
        &app,
        "POST",
        &format!("/api/admin/accounts/{target}/sign-ins/revoke"),
        Some("nsi-non-admin-cookie"),
        json!({"sign_in_id": "admin-sign-in-a"}),
        &[ORIGIN],
        false,
    )
    .await;
    assert_eq!(status, 403);

    // Admin lists target user's sign-ins without exposing tokens.
    let (status, body, headers) = request(
        &app,
        "GET",
        &format!("/api/admin/accounts/{target}/sign-ins"),
        Some("nsi-admin-cookie"),
        Value::Null,
        &[],
        false,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(body["user_id"], target);
    assert_eq!(body["sign_ins"].as_array().unwrap().len(), 2);
    assert!(!body.to_string().contains("raw-admin-"));

    // Admin revoke without Origin is refused with 403.
    let (status, _, _) = request(
        &app,
        "POST",
        &format!("/api/admin/accounts/{target}/sign-ins/revoke"),
        Some("nsi-admin-cookie"),
        json!({"sign_in_id": "admin-sign-in-a", "reason": "lost laptop"}),
        &[],
        false,
    )
    .await;
    assert_eq!(status, 403);

    // Admin revokes admin-sign-in-a with reason -> 200 with counts, never a token.
    let (status, body, headers) = request(
        &app,
        "POST",
        &format!("/api/admin/accounts/{target}/sign-ins/revoke"),
        Some("nsi-admin-cookie"),
        json!({"sign_in_id": "admin-sign-in-a", "reason": "lost laptop"}),
        &[ORIGIN],
        false,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        body,
        json!({
            "revoked": true,
            "user_id": target,
            "sign_in_id": "admin-sign-in-a",
            "client_id": "codewire-desktop",
            "access_tokens_revoked": 1,
            "refresh_tokens_revoked": 1,
            "user_tokens_revoked": 0,
        })
    );
    assert!(!body.to_string().contains("raw-admin-"));

    // Stream revocation fired for hash_a only, and admin-sign-in-b survived.
    let revocations: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, credential_id FROM credential_revocations WHERE user_id = $1")
            .bind(target)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(revocations, vec![("oauth_token".to_owned(), hash_a)]);

    let surviving_b: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oidc_access_tokens WHERE user_id = $1 AND sign_in_id = 'admin-sign-in-b'",
    )
    .bind(target)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(surviving_b, 1);

    // Audited with actor, target_user_id, reason, and counts (never a token).
    let (audit_actor, audit_target, audit_meta): (String, String, Value) = sqlx::query_as(
        "SELECT user_id, target_user_id, metadata FROM audit_logs \
         WHERE action = 'admin.account.sign_in_revoked' AND target_user_id = $1",
    )
    .bind(target)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_actor, admin);
    assert_eq!(audit_target, target);
    assert_eq!(
        audit_meta,
        json!({
            "sign_in_id": "admin-sign-in-a",
            "client_id": "codewire-desktop",
            "reason": "lost laptop",
            "access_tokens_revoked": 1,
            "refresh_tokens_revoked": 1,
            "user_tokens_revoked": 0,
        })
    );

    // Missing account or already-revoked sign-in -> 404.
    let (status, _, _) = request(
        &app,
        "GET",
        "/api/admin/accounts/does-not-exist/sign-ins",
        Some("nsi-admin-cookie"),
        Value::Null,
        &[],
        false,
    )
    .await;
    assert_eq!(status, 404);

    let (status, _, _) = request(
        &app,
        "POST",
        &format!("/api/admin/accounts/{target}/sign-ins/revoke"),
        Some("nsi-admin-cookie"),
        json!({"sign_in_id": "admin-sign-in-a"}),
        &[ORIGIN],
        false,
    )
    .await;
    assert_eq!(status, 404);

    cleanup_user(&pool, admin).await;
    cleanup_user(&pool, non_admin).await;
    cleanup_user(&pool, target).await;
}
