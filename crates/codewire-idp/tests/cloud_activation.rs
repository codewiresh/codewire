//! Database integration proof for open sign-up with capacity-gated cloud
//! activation (`IDP_SIGNUP=capacity-gated`, docs/journeys/onboarding.md).
//!
//! Skipped unless `DATABASE_URL` is set.
#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use codewire_idp::auth_session::{SignupInvitePolicy, SignupMode};
use codewire_server_core::auth::AuthState;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

async fn pool() -> Option<(String, PgPool)> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL unset — skipping cloud activation DB proof");
        return None;
    };
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    Some((url, pool))
}

async fn send(
    app: &Router,
    request: Request<Body>,
) -> (StatusCode, serde_json::Value, Option<String>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body, cookie)
}

fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[tokio::test]
async fn capacity_gated_signup_and_admin_activation_flow() {
    let Some((url, pool)) = pool().await else {
        return;
    };
    codewire_server_core::migrate::ensure_schema(&url)
        .await
        .unwrap();

    let nonce = format!(
        "{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let short = &nonce[nonce.len().saturating_sub(10)..];
    let prefix = format!("cloud-act-{short}-");
    let admin_id = format!("{prefix}admin");
    let admin_email = format!("{prefix}admin@example.test");
    let admin_session_id = format!("{prefix}admin-sess");
    let admin_token = format!("{prefix}admin-token");
    let active_org_id = format!("{prefix}active-org");
    let waiting_org_id = format!("{prefix}waiting-org");
    let waiting_email = format!("{prefix}waiting@example.test");
    let invited_active_email = format!("{prefix}invited-active@example.test");
    let invited_waiting_email = format!("{prefix}invited-waiting@example.test");

    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified, is_admin, enabled, cloud_activated_at) \
         VALUES ($1, $2, 'Admin', true, true, true, NOW())",
    )
    .bind(&admin_id)
    .bind(&admin_email)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at, updated_at) \
         VALUES ($1, $2, $3, NOW() + interval '1 day', NOW(), NOW())",
    )
    .bind(&admin_session_id)
    .bind(&admin_id)
    .bind(sha256_hex(&admin_token))
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by, cloud_activated_at) \
         VALUES ($1, 'Active Org', $2, $3, NOW())",
    )
    .bind(&active_org_id)
    .bind(format!("active-{short}"))
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by, cloud_activated_at) \
         VALUES ($1, 'Waiting Org', $2, $3, NULL)",
    )
    .bind(&waiting_org_id)
    .bind(format!("waiting-{short}"))
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    let active_invite_token = format!("{prefix}active-inv");
    let waiting_invite_token = format!("{prefix}waiting-inv");
    sqlx::query(
        "INSERT INTO org_invitations (id, org_id, email, role, token_hash, invited_by, status, expires_at) \
         VALUES ($1, $2, $3, 'member', $4, $5, 'pending', NOW() + interval '1 day')",
    )
    .bind(format!("{prefix}inv-a"))
    .bind(&active_org_id)
    .bind(&invited_active_email)
    .bind(sha256_hex(&active_invite_token))
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_invitations (id, org_id, email, role, token_hash, invited_by, status, expires_at) \
         VALUES ($1, $2, $3, 'member', $4, $5, 'pending', NOW() + interval '1 day')",
    )
    .bind(format!("{prefix}inv-w"))
    .bind(&waiting_org_id)
    .bind(&invited_waiting_email)
    .bind(sha256_hex(&waiting_invite_token))
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    let (mail, outbox) = codewire_email::EmailClient::recording();
    let policy = SignupInvitePolicy::default().with_mode(SignupMode::CapacityGated);
    let app = codewire_idp::auth_session::router_with_email(
        pool.clone(),
        false,
        policy.clone(),
        "https://app.codewire.test".to_owned(),
        mail.clone(),
    )
    .merge(codewire_idp::access_admin::router(
        pool.clone(),
        "https://app.codewire.test".to_owned(),
        mail.clone(),
        AuthState { pool: pool.clone() },
    ))
    .merge(codewire_idp::auth_session::signup_policy::mode_router(
        &policy,
    ));

    // 1. Public mode endpoint publishes capacity-gated with no reason required.
    let (status, mode_body, _) = send(
        &app,
        Request::get("/api/auth/sign-up/mode")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mode_body["mode"], "capacity-gated");
    assert_eq!(mode_body["reason"], false);

    // 2. Open sign-up without invite creates an enabled user waiting for cloud activation.
    let (status, body, _) = send(
        &app,
        Request::post("/api/auth/sign-up")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "email": waiting_email,
                    "password": "CorrectHorse9#xy",
                    "name": "Waiting User",
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body:?}");
    assert!(
        !body
            .get("accessPending")
            .and_then(|value| value.as_bool())
            .unwrap_or(false)
    );
    assert_eq!(body["verificationPending"], true);

    let (waiting_user_id, enabled, cloud_activated): (String, bool, bool) = sqlx::query_as(
        "SELECT id, enabled, cloud_activated_at IS NOT NULL FROM users WHERE email = $1",
    )
    .bind(&waiting_email)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(enabled, "capacity-gated sign-up must enable the account");
    assert!(
        !cloud_activated,
        "uninvited sign-up must wait for cloud activation"
    );

    // Verify email and sign in -> session user reports cloud_activated: false.
    sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
        .bind(&waiting_user_id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, signin_body, cookie) = send(
        &app,
        Request::post("/api/auth/sign-in")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "email": waiting_email,
                    "password": "CorrectHorse9#xy",
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{signin_body:?}");
    assert_eq!(signin_body["user"]["cloud_activated"], false);
    let user_cookie = cookie.expect("sign-in must issue a session cookie");

    let (status, session_body, _) = send(
        &app,
        Request::get("/api/auth/get-session")
            .header(header::COOKIE, &user_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{session_body:?}");
    assert_eq!(session_body["user"]["cloud_activated"], false);

    // 3. Invited user to an active org is cloud-activated immediately.
    let (status, body, _) = send(
        &app,
        Request::post("/api/auth/sign-up")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "email": invited_active_email,
                    "password": "CorrectHorse9#xy",
                    "name": "Invited Active",
                    "invitation_token": active_invite_token,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body:?}");
    let invited_active_cloud: bool =
        sqlx::query_scalar("SELECT cloud_activated_at IS NOT NULL FROM users WHERE email = $1")
            .bind(&invited_active_email)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        invited_active_cloud,
        "invite to active org must activate immediately"
    );

    // 4. Invited user to a waiting org still waits for activation.
    let (status, body, _) = send(
        &app,
        Request::post("/api/auth/sign-up")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "email": invited_waiting_email,
                    "password": "CorrectHorse9#xy",
                    "name": "Invited Waiting",
                    "invitation_token": waiting_invite_token,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body:?}");
    let invited_waiting_cloud: bool =
        sqlx::query_scalar("SELECT cloud_activated_at IS NOT NULL FROM users WHERE email = $1")
            .bind(&invited_waiting_email)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !invited_waiting_cloud,
        "invite to waiting org must keep waiting"
    );

    // 5. Waiting user owns an organization with a reserved Pro plan.
    let user_org_id = format!("{prefix}user-org");
    let user_org_slug = format!("acme-{short}");
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by, cloud_activated_at, pending_plan) \
         VALUES ($1, 'Acme Labs', $2, $3, NULL, 'pro')",
    )
    .bind(&user_org_id)
    .bind(&user_org_slug)
    .bind(&waiting_user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')")
        .bind(format!("{prefix}member"))
        .bind(&user_org_id)
        .bind(&waiting_user_id)
        .execute(&pool)
        .await
        .unwrap();

    // Admin lists accounts -> sees waiting user with owned org & pending_plan.
    let admin_cookie = format!("codewire.session_token={admin_token}");
    let (status, list_body, _) = send(
        &app,
        Request::get("/api/admin/accounts")
            .header(header::COOKIE, &admin_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list_body:?}");
    let listed = list_body["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == waiting_user_id)
        .expect("waiting account must appear in admin list");
    assert_eq!(listed["cloudActivated"], false);
    assert_eq!(listed["organizations"][0]["id"], user_org_id);
    assert_eq!(listed["organizations"][0]["pendingPlan"], "pro");
    assert_eq!(listed["organizations"][0]["hasPaymentMethod"], false);
    assert_eq!(listed["organizations"][0]["creditBalanceNanoEur"], 0);

    // 6. Admin activates the account -> user + owned org are activated.
    let (status, act_body, _) = send(
        &app,
        Request::post(format!("/api/admin/accounts/{waiting_user_id}/activation"))
            .header(header::COOKIE, &admin_cookie)
            .header(header::ORIGIN, "https://app.codewire.test")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "active": true,
                    "sendEmail": false,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act_body:?}");
    assert_eq!(act_body["activated"], true);
    assert_eq!(act_body["organizations"][0]["id"], user_org_id);
    assert_eq!(act_body["organizations"][0]["pendingPlan"], "pro");

    let org_activated: bool = sqlx::query_scalar(
        "SELECT cloud_activated_at IS NOT NULL FROM organizations WHERE id = $1",
    )
    .bind(&user_org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        org_activated,
        "owned org must be activated when owner is activated"
    );

    // Admin triggers activation email with plan summary.
    let (status, email_body, _) = send(
        &app,
        Request::post(format!(
            "/api/admin/accounts/{waiting_user_id}/activation-email"
        ))
        .header(header::COOKIE, &admin_cookie)
        .header(header::ORIGIN, "https://app.codewire.test")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "orgName": "Acme Labs",
                "orgSlug": user_org_slug,
                "planSummary": "Pro ($20/month)",
                "billingNote": "Your Pro plan is now active for Acme Labs.",
            })
            .to_string(),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{email_body:?}");
    assert_eq!(email_body["sent"], true);

    let sent_emails = outbox.sent();
    assert!(
        sent_emails.iter().any(|msg| {
            msg.to == waiting_email
                && msg.subject.to_lowercase().contains("activated")
                && msg.text.contains("Your Pro plan is now active")
        }),
        "expected activation email in outbox: {sent_emails:?}"
    );

    // Clean up test rows.
    for id in [&user_org_id, &active_org_id, &waiting_org_id] {
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM users WHERE email LIKE $1")
        .bind(format!("{prefix}%"))
        .execute(&pool)
        .await
        .unwrap();
}
