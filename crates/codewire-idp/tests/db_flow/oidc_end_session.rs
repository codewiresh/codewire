//! Postgres integration proof for host-aware RP-initiated OIDC logout
//! (`/api/oauth/end_session`, codewire/codewire#8605).

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use codewire_idp::{IdpConfig, auth_session::SignupInvitePolicy, build_provider};
use codewire_server_core::auth::hash_session_token;
use sqlx::PgPool;
use tower::ServiceExt;

const END_SESSION_CLIENT: &str = "rp-end-session-e2e";
const END_SESSION_REDIRECT: &str = "https://rp.example/callback";
const END_SESSION_POST_LOGOUT: &str = "https://rp.example/signed-out";

#[tokio::test]
async fn oidc_end_session_tears_down_browser_session_safely_against_postgres() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL unset — skipping idp oidc end_session e2e");
        return;
    };
    super::in_own_database(
        &url,
        "cw_idp_oidc_end_session",
        oidc_end_session_tears_down_browser_session_safely,
    )
    .await;
}

async fn oidc_end_session_tears_down_browser_session_safely(pool: PgPool) {
    let alice_id = "u_end_session_alice";
    let bob_id = "u_end_session_bob";
    let alice_tok = "tok_end_session_alice";
    let bob_tok = "tok_end_session_bob";

    for (uid, email) in [
        (alice_id, "end-session-alice@example.test"),
        (bob_id, "end-session-bob@example.test"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, email, name, email_verified, is_admin, enabled) \
             VALUES ($1, $2, 'End Session User', true, false, true)",
        )
        .bind(uid)
        .bind(email)
        .execute(&pool)
        .await
        .unwrap();
    }

    for (sid, uid, tok) in [
        ("s_end_session_alice", alice_id, alice_tok),
        ("s_end_session_bob", bob_id, bob_tok),
    ] {
        sqlx::query(
            "INSERT INTO sessions (id, user_id, token_hash, expires_at) \
             VALUES ($1, $2, $3, NOW() + interval '8 hours')",
        )
        .bind(sid)
        .bind(uid)
        .bind(hash_session_token(tok))
        .execute(&pool)
        .await
        .unwrap();
    }

    sqlx::query(
        r#"
        INSERT INTO oidc_clients (
            id, name, application_type, auth_method,
            redirect_uris, post_logout_redirect_uris,
            grant_types, response_types, scopes,
            skip_consent, disabled
        ) VALUES (
            $1, 'End Session E2E', 'native', 'none',
            ARRAY[$2], ARRAY[$3],
            ARRAY['authorization_code'], ARRAY['code'], ARRAY['openid'],
            true, false
        )
        "#,
    )
    .bind(END_SESSION_CLIENT)
    .bind(END_SESSION_REDIRECT)
    .bind(END_SESSION_POST_LOGOUT)
    .execute(&pool)
    .await
    .unwrap();

    let cfg = IdpConfig {
        issuer: "https://idp.example".into(),
        frontend_url: "https://app.example".into(),
        turnstile_secret_key: String::new(),
        turnstile_bypass_email: String::new(),
        signup_invite_policy: SignupInvitePolicy::open(),
        revoke_reused_refresh_tokens: false,
        operator_email: None,
        dcr_unused_grace_secs: codewire_idp::mcp_clients::DEFAULT_DCR_UNUSED_GRACE_SECS,
        dcr_max_unclaimed_clients: codewire_idp::mcp_clients::DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS,
        oauth_rate_limits: codewire_idp::oauth_rate_limit::OAuthInitiationRateLimits::default(),
        scopes_supported: vec!["openid".into()],
    };
    let provider = build_provider(
        pool.clone(),
        &cfg,
        super::test_signing_keyring(),
        super::TEST_CAPABILITY_HMAC_SECRET,
    )
    .await
    .unwrap();
    let app = codewire_idp::service::router(provider, pool.clone(), true);

    // Mint an ID token for Alice through /api/oauth/authorize + /api/oauth/token.
    let alice_cookie = format!("codewire.session_token={alice_tok}");
    let auth_uri = format!(
        "/api/oauth/authorize?client_id={END_SESSION_CLIENT}&redirect_uri={}&response_type=code&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding::encode(END_SESSION_REDIRECT),
        super::CHALLENGE,
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(auth_uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let location = auth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let tok_form = format!(
        "grant_type=authorization_code&client_id={END_SESSION_CLIENT}&code={}&redirect_uri={}&code_verifier={}",
        urlencoding::encode(&code),
        urlencoding::encode(END_SESSION_REDIRECT),
        super::VERIFIER,
    );
    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let alice_id_token = tok_json["id_token"].as_str().unwrap();

    // 1. Matching id_token_hint deletes Alice's sessions row, writes
    //    user.signout audit log, clears cookie, redirects, and preserves Bob.
    let logout_uri = format!(
        "/api/oauth/end_session?id_token_hint={}&post_logout_redirect_uri={}&state=pg1",
        urlencoding::encode(alice_id_token),
        urlencoding::encode(END_SESSION_POST_LOGOUT),
    );
    let logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(logout_uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::FOUND);
    assert_eq!(
        logout_resp.headers().get(header::LOCATION).unwrap(),
        "https://rp.example/signed-out?state=pg1"
    );
    assert_eq!(
        logout_resp.headers().get(header::SET_COOKIE).unwrap(),
        "codewire.session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
    );

    let alice_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(alice_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let bob_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(bob_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let alice_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'user.signout' AND user_id = $1",
    )
    .bind(alice_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(alice_rows, 0, "Alice's session row must be deleted");
    assert_eq!(bob_rows, 1, "Bob's session row must remain intact");
    assert_eq!(alice_audits, 1, "Alice's user.signout audit row must exist");

    // 2. GET without id_token_hint for Bob keeps Bob's session alive and
    //    requires CSRF-bound POST confirmation.
    let bob_cookie = format!("codewire.session_token={bob_tok}");
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &bob_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert!(get_resp.headers().get(header::SET_COOKIE).is_none());
    let html = String::from_utf8(
        axum::body::to_bytes(get_resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("You are now signed out."));
    let needle = "name=\"csrf_token\" value=\"";
    let start = html.find(needle).unwrap() + needle.len();
    let csrf = &html[start..start + html[start..].find('"').unwrap()];

    let bob_rows_before_confirm: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(bob_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bob_rows_before_confirm, 1);

    let post_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &bob_cookie)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf_token={csrf}&decision=sign_out")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    assert_eq!(
        post_resp.headers().get(header::SET_COOKIE).unwrap(),
        "codewire.session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
    );

    let bob_rows_after: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(bob_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let bob_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'user.signout' AND user_id = $1",
    )
    .bind(bob_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bob_rows_after, 0);
    assert_eq!(bob_audits, 1);
}
