// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use codewire_server_core::auth::AuthState;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

fn lazy_pool() -> PgPool {
    PgPool::connect_lazy("postgres://codewire:codewire@127.0.0.1:1/codewire")
        .expect("lazy postgres pool")
}

async fn post_json(app: Router, path: &str, body: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

#[tokio::test]
async fn sign_up_type_errors_use_rust_validation_envelope() {
    let pool = lazy_pool();
    let app = codewire_idp::auth_session::router(
        pool,
        false,
        codewire_idp::auth_session::SignupInvitePolicy::open(),
    );

    let (status, body) = post_json(
        app,
        "/api/auth/sign-up",
        r#"{"email":7,"password":"long-enough-password"}"#,
    )
    .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["status"], 422);
    assert_eq!(body["title"], "Unprocessable Entity");
    assert_eq!(body["detail"], "validation failed");
    assert_eq!(body["errors"].as_array().unwrap()[0]["path"], "/email");
}

#[tokio::test]
async fn sign_up_missing_required_fields_uses_rust_validation_envelope() {
    let pool = lazy_pool();
    let app = codewire_idp::auth_session::router(
        pool,
        false,
        codewire_idp::auth_session::SignupInvitePolicy::open(),
    );

    let (status, body) = post_json(app, "/api/auth/sign-up", r#"{"email":"n@example.com"}"#).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["status"], 422);
    assert_eq!(body["title"], "Unprocessable Entity");
    assert_eq!(body["detail"], "validation failed");
    assert!(
        body["errors"].as_array().unwrap()[0]["message"]
            .as_str()
            .unwrap()
            .contains("password")
    );
}

#[tokio::test]
async fn unmatched_signup_invites_enter_review_before_database_access() {
    let pool = lazy_pool();
    let accepted_hash = format!("{:x}", Sha256::digest(b"synthetic-accepted-invite"));
    let policy =
        codewire_idp::auth_session::SignupInvitePolicy::from_sha256_hashes(Some(&accepted_hash))
            .unwrap();
    let app = codewire_idp::auth_session::router(pool, false, policy);

    for invite_code in ["", "synthetic-rejected-invite"] {
        let body = format!(
            r#"{{"email":"n@example.com","password":"CorrectHorse9#xy","invite_code":"{invite_code}","reason":"Evaluate isolated agent environments"}}"#
        );
        let (status, body) = post_json(app.clone(), "/api/auth/sign-up", &body).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["detail"],
            "Email verification is temporarily unavailable"
        );
    }
}

#[tokio::test]
async fn reset_password_missing_token_uses_rust_validation_envelope() {
    let pool = lazy_pool();
    let app = codewire_idp::email_password::router(
        pool.clone(),
        "https://app.codewire.test".to_string(),
        codewire_email::EmailClient::disabled(),
        AuthState { pool },
        None,
    );

    let (status, body) = post_json(
        app,
        "/api/auth/reset-password",
        r#"{"newPassword":"long-enough-password"}"#,
    )
    .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["status"], 422);
    assert_eq!(body["detail"], "validation failed");
    assert!(
        body["errors"].as_array().unwrap()[0]["message"]
            .as_str()
            .unwrap()
            .contains("token")
    );
}

#[tokio::test]
async fn two_factor_validate_missing_token_uses_rust_validation_envelope() {
    let pool = lazy_pool();
    let app = codewire_idp::two_factor::router(
        pool.clone(),
        "validation-test-secret".to_string(),
        false,
        AuthState { pool },
    );

    let (status, body) =
        post_json(app, "/api/auth/two-factor/validate", r#"{"code":"123456"}"#).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["status"], 422);
    assert_eq!(body["detail"], "validation failed");
    assert!(
        body["errors"].as_array().unwrap()[0]["message"]
            .as_str()
            .unwrap()
            .contains("token")
    );
}

#[tokio::test]
async fn disposable_email_domain_is_refused_before_database_access() {
    let pool = lazy_pool();
    let app = codewire_idp::auth_session::router(
        pool,
        false,
        codewire_idp::auth_session::SignupInvitePolicy::open(),
    );

    for email in [
        "AAEF50160E34@deadsimpleemail.com",
        "burner@sub.deadsimpleemail.com",
        "burner@DEADSIMPLEEMAIL.COM.",
        "burner@mailinator.com",
        "burner@guerrillamail.com",
        "burner@10minutemail.com",
    ] {
        let payload = format!(r#"{{"email":"{email}","password":"CorrectHorse9#xy"}}"#);
        let (status, body) = post_json(app.clone(), "/api/auth/sign-up", &payload).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{email}: {body}");
        assert_eq!(body["code"], "disposable_email", "{email}: {body}");
        assert!(
            body["detail"]
                .as_str()
                .unwrap()
                .contains("Disposable or temporary email"),
            "{email}: {body}"
        );
    }
}

#[tokio::test]
async fn allowed_agentmail_and_privacy_relays_pass_domain_check() {
    let pool = lazy_pool();
    let app = codewire_idp::auth_session::router(
        pool,
        false,
        codewire_idp::auth_session::SignupInvitePolicy::open(),
    );

    for email in [
        "agent@agentmail.to",
        "random123@privaterelay.appleid.com",
        "masked.42@fastmail.com",
        "alias@simplelogin.com",
        "alias@passmail.net",
        "alias@aleeas.com",
        "person@example.com",
    ] {
        let payload = format!(r#"{{"email":"{email}","password":"CorrectHorse9#xy"}}"#);
        let (status, body) = post_json(app.clone(), "/api/auth/sign-up", &payload).await;

        // Mail is disabled in this lazy-pool test router, so reaching 503 proves
        // the address passed email-domain validation.
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{email}: {body}");
        assert_eq!(
            body["detail"],
            "Email verification is temporarily unavailable"
        );
    }
}

#[tokio::test]
async fn operator_allowlist_and_blocklist_overrides_apply_at_signup() {
    let pool = lazy_pool();
    let domain_policy =
        codewire_idp::auth_session::SignupEmailDomainPolicy::from_values(|key| match key {
            "IDP_SIGNUP_EMAIL_DOMAIN_ALLOWLIST" => Some("deadsimpleemail.com".into()),
            "IDP_SIGNUP_EMAIL_DOMAIN_BLOCKLIST" => Some("custom-burner.example".into()),
            _ => None,
        })
        .unwrap();
    let policy = codewire_idp::auth_session::SignupInvitePolicy::open()
        .with_email_domain_policy(domain_policy);
    let app = codewire_idp::auth_session::router(pool, false, policy);

    let (status, body) = post_json(
        app.clone(),
        "/api/auth/sign-up",
        r#"{"email":"user@deadsimpleemail.com","password":"CorrectHorse9#xy"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    let (status, body) = post_json(
        app,
        "/api/auth/sign-up",
        r#"{"email":"user@custom-burner.example","password":"CorrectHorse9#xy"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "disposable_email", "{body}");
}

#[tokio::test]
async fn restricted_allowed_email_domains_fail_closed_before_database_access() {
    let pool = lazy_pool();
    let domain_policy =
        codewire_idp::auth_session::SignupEmailDomainPolicy::from_values(|key| match key {
            "IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS" => Some("corp.example, team.example".into()),
            _ => None,
        })
        .unwrap();
    let policy = codewire_idp::auth_session::SignupInvitePolicy::open()
        .with_email_domain_policy(domain_policy);
    let app = codewire_idp::auth_session::router(pool, false, policy);

    for allowed in ["alice@corp.example", "BOB@TEAM.EXAMPLE"] {
        let payload = format!(r#"{{"email":"{allowed}","password":"CorrectHorse9#xy"}}"#);
        let (status, body) = post_json(app.clone(), "/api/auth/sign-up", &payload).await;
        // Mail is disabled in this lazy-pool test router, so reaching 503 proves
        // the allowlisted address passed domain validation.
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{allowed}: {body}");
    }

    for refused in [
        "outsider@gmail.com",
        "outsider@sub.corp.example",
        "outsider@notcorp.example",
        "agent@agentmail.to",
        "malformed-address",
        "a@b@corp.example",
    ] {
        let payload = format!(r#"{{"email":"{refused}","password":"CorrectHorse9#xy"}}"#);
        let (status, body) = post_json(app.clone(), "/api/auth/sign-up", &payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}: {body}");
        assert_eq!(
            body["code"], "email_domain_not_allowed",
            "{refused}: {body}"
        );
        assert!(
            body["detail"]
                .as_str()
                .unwrap()
                .contains("restricted to approved email domains"),
            "{refused}: {body}"
        );
    }
}
