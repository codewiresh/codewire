//! Registered-route tests for Settings native sign-in inventory/revocation
//! (`/settings/#sign-ins`, `POST /settings/_actions/sign-ins/revoke`) and the
//! global-admin audited equivalent (`/admin/accounts/{user_id}/sign-ins`,
//! `POST /admin/accounts/_actions/sign-ins/revoke`, #6180).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::IntoResponse,
    routing::any,
};

const ACCOUNT: &str = "account-native-1";
const TARGET: &str = "target-user-1";
const ORIGIN: &str = "https://dashboard.example.test";

type CapturedCalls = Arc<Mutex<Vec<(String, Option<String>, serde_json::Value)>>>;

struct FakeUpstream {
    is_admin: bool,
    sign_ins_status: StatusCode,
    revoke_status: StatusCode,
    admin_list_status: StatusCode,
    admin_revoke_status: StatusCode,
}

impl Default for FakeUpstream {
    fn default() -> Self {
        Self {
            is_admin: false,
            sign_ins_status: StatusCode::OK,
            revoke_status: StatusCode::OK,
            admin_list_status: StatusCode::OK,
            admin_revoke_status: StatusCode::OK,
        }
    }
}

struct TestServer {
    origin: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(router: Router) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    TestServer { origin, task }
}

fn config(upstream: &str) -> crate::Config {
    crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: ORIGIN.into(),
        api_origin: upstream.parse().unwrap(),
        credential_origin: upstream.parse().unwrap(),
        identity_origin_string: upstream.into(),
        browser_api_origin: ORIGIN.into(),
        billing_origin: upstream.parse().unwrap(),
        docs_root: std::path::PathBuf::new(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    }
}

async fn start_upstream(cfg: FakeUpstream) -> (TestServer, CapturedCalls) {
    let calls: CapturedCalls = Arc::new(Mutex::new(Vec::new()));
    let captured = calls.clone();
    let cfg = Arc::new(cfg);
    let router = Router::new().fallback(any(move |request: Request<Body>| {
        let calls = captured.clone();
        let cfg = cfg.clone();
        async move {
            let path = request.uri().path().to_owned();
            assert!(!request.headers().contains_key(header::AUTHORIZATION));
            assert_eq!(
                request.headers()[header::COOKIE],
                "codewire.session_token=synthetic-session"
            );
            let origin = request
                .headers()
                .get(header::ORIGIN)
                .map(|value| value.to_str().unwrap().to_owned());
            let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
            let json = serde_json::from_slice(&body).unwrap_or_default();
            calls.lock().unwrap().push((path.clone(), origin, json));

            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({"user": {
                    "id": ACCOUNT,
                    "name": "Synthetic Owner",
                    "email": "owner@example.test",
                    "email_verified": true,
                    "created_at": "2026-12-01T00:00:00Z",
                    "two_factor_enabled": true,
                    "is_admin": cfg.is_admin,
                }}))
                .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                return ([(header::CONTENT_TYPE, "application/proto")], Vec::<u8>::new())
                    .into_response();
            }
            if path == "/api/auth/sessions" {
                return Json(serde_json::json!({
                    "account_id": ACCOUNT,
                    "current_session": {"id": "session-current", "expires_at": "2026-12-30T00:00:00Z"},
                    "sessions": [{"id": "session-current", "created_at": "2026-12-18T00:00:00Z", "expires_at": "2026-12-30T00:00:00Z"}],
                    "next_cursor": null
                }))
                .into_response();
            }
            if path == "/api/auth/oauth/identities" {
                return Json(serde_json::json!({
                    "account_id": ACCOUNT,
                    "providers": [],
                    "password": true,
                    "identities": []
                }))
                .into_response();
            }
            if path == "/api/auth/sign-ins" {
                if cfg.sign_ins_status != StatusCode::OK {
                    return cfg.sign_ins_status.into_response();
                }
                return Json(serde_json::json!({
                    "account_id": ACCOUNT,
                    "sign_ins": [
                        {
                            "id": "signin_cli_001",
                            "client_id": "codewire-cli",
                            "client_name": "Codewire CLI",
                            "created_at": "2026-12-18T01:00:00Z",
                            "last_used_at": "2026-12-18T02:30:00Z",
                            "expires_at": "2027-03-18T02:30:00Z",
                            "active_user_tokens": 2
                        },
                        {
                            "id": "signin_ios_002",
                            "client_id": "codewire-ios",
                            "client_name": null,
                            "created_at": "2026-12-18T03:00:00Z",
                            "last_used_at": "2026-12-18T04:00:00Z",
                            "expires_at": null,
                            "active_user_tokens": 0
                        }
                    ],
                    "next_cursor": null
                }))
                .into_response();
            }
            if path == "/api/auth/sign-ins/revoke" {
                if cfg.revoke_status != StatusCode::OK {
                    return cfg.revoke_status.into_response();
                }
                return Json(serde_json::json!({
                    "revoked": true,
                    "access_tokens_revoked": 1,
                    "refresh_tokens_revoked": 1,
                    "user_tokens_revoked": 2
                }))
                .into_response();
            }
            if path == format!("/api/admin/accounts/{TARGET}/sign-ins") {
                if cfg.admin_list_status != StatusCode::OK {
                    return cfg.admin_list_status.into_response();
                }
                return Json(serde_json::json!({
                    "user_id": TARGET,
                    "sign_ins": [
                        {
                            "id": "signin_desktop_001",
                            "client_id": "codewire-desktop",
                            "client_name": "Codewire Desktop",
                            "created_at": "2026-12-18T01:00:00Z",
                            "last_used_at": "2026-12-18T05:00:00Z",
                            "expires_at": "2027-03-18T05:00:00Z",
                            "active_user_tokens": 1
                        }
                    ],
                    "next_cursor": null
                }))
                .into_response();
            }
            if path == format!("/api/admin/accounts/{TARGET}/sign-ins/revoke") {
                if cfg.admin_revoke_status != StatusCode::OK {
                    return cfg.admin_revoke_status.into_response();
                }
                return Json(serde_json::json!({
                    "revoked": true,
                    "user_id": TARGET,
                    "sign_in_id": "signin_desktop_001",
                    "client_id": "codewire-desktop",
                    "access_tokens_revoked": 2,
                    "refresh_tokens_revoked": 1,
                    "user_tokens_revoked": 1
                }))
                .into_response();
            }
            StatusCode::NOT_FOUND.into_response()
        }
    }));

    (serve(router).await, calls)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn get(app: &TestServer, path: &str, csrf: &str) -> reqwest::Response {
    client()
        .get(format!("{}{path}", app.origin))
        .header(
            header::COOKIE,
            format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}"),
        )
        .send()
        .await
        .unwrap()
}

async fn post_form(
    app: &TestServer,
    path: &str,
    csrf: &str,
    origin: Option<&str>,
    form_body: &str,
) -> reqwest::Response {
    let mut req = client()
        .post(format!("{}{path}", app.origin))
        .header(
            header::COOKIE,
            format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}"),
        )
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body.to_owned());
    if let Some(origin) = origin {
        req = req.header(header::ORIGIN, origin);
    }
    req.send().await.unwrap()
}

#[tokio::test]
async fn settings_lists_native_sign_ins_and_revokes_one_by_id() {
    let csrf = crate::security::new_csrf_token();
    let (upstream, calls) = start_upstream(FakeUpstream::default()).await;
    let app = serve(crate::app(config(&upstream.origin))).await;

    let response = get(&app, "/settings/", &csrf).await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = response.text().await.unwrap();
    assert!(html.contains("id=\"sign-ins\""));
    assert!(html.contains("Codewire CLI"));
    assert!(html.contains("signin_cli_001"));
    assert!(html.contains("Codewire iOS"));
    assert!(html.contains("signin_ios_002"));
    assert!(html.contains("/settings/_actions/sign-ins/revoke"));

    // Revoke one sign-in cleanly.
    let response = post_form(
        &app,
        "/settings/_actions/sign-ins/revoke",
        &csrf,
        Some(ORIGIN),
        &format!("_csrf={csrf}&account_id={ACCOUNT}&sign_in_id=signin_cli_001"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        "/settings/?message=sign-in-revoked#sign-ins"
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let recorded = calls.lock().unwrap();
    let revoke_call = recorded
        .iter()
        .find(|(path, _, _)| path == "/api/auth/sign-ins/revoke")
        .expect("revoke call forwarded");
    assert_eq!(revoke_call.1.as_deref(), Some(ORIGIN));
    assert_eq!(revoke_call.2["account_id"], ACCOUNT);
    assert_eq!(revoke_call.2["sign_in_id"], "signin_cli_001");
}

#[tokio::test]
async fn settings_revoke_rejects_bad_origin_account_mismatch_and_unknown_fields() {
    let csrf = crate::security::new_csrf_token();
    let (upstream, calls) = start_upstream(FakeUpstream::default()).await;
    let app = serve(crate::app(config(&upstream.origin))).await;

    // Wrong Origin -> 403 CSRF rejected, no IdP revoke call.
    let bad_origin = post_form(
        &app,
        "/settings/_actions/sign-ins/revoke",
        &csrf,
        Some("https://evil.example.test"),
        &format!("_csrf={csrf}&account_id={ACCOUNT}&sign_in_id=signin_cli_001"),
    )
    .await;
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // Unknown form field -> 403.
    let unknown_field = post_form(
        &app,
        "/settings/_actions/sign-ins/revoke",
        &csrf,
        Some(ORIGIN),
        &format!("_csrf={csrf}&account_id={ACCOUNT}&sign_in_id=signin_cli_001&token=nope"),
    )
    .await;
    assert_eq!(unknown_field.status(), StatusCode::FORBIDDEN);

    // Account mismatch -> redirects with sign-in-account-changed, no IdP revoke call.
    let wrong_account = post_form(
        &app,
        "/settings/_actions/sign-ins/revoke",
        &csrf,
        Some(ORIGIN),
        &format!("_csrf={csrf}&account_id=someone-else&sign_in_id=signin_cli_001"),
    )
    .await;
    assert_eq!(wrong_account.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        wrong_account.headers()[header::LOCATION],
        "/settings/?error=sign-in-account-changed#sign-ins"
    );

    assert!(
        !calls
            .lock()
            .unwrap()
            .iter()
            .any(|(path, _, _)| path == "/api/auth/sign-ins/revoke")
    );
}

#[tokio::test]
async fn admin_lists_and_revokes_target_native_sign_in_with_counts_and_audit_reason() {
    let csrf = crate::security::new_csrf_token();
    let (upstream, calls) = start_upstream(FakeUpstream {
        is_admin: true,
        ..Default::default()
    })
    .await;
    let app = serve(crate::app(config(&upstream.origin))).await;

    let response = get(&app, &format!("/admin/accounts/{TARGET}/sign-ins"), &csrf).await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = response.text().await.unwrap();
    assert!(html.contains("Codewire Desktop"));
    assert!(html.contains("signin_desktop_001"));
    assert!(html.contains("/admin/accounts/_actions/sign-ins/revoke"));

    // Audited revoke with reason.
    let revoke = post_form(
        &app,
        "/admin/accounts/_actions/sign-ins/revoke",
        &csrf,
        Some(ORIGIN),
        &format!(
            "_csrf={csrf}&user_id={TARGET}&sign_in_id=signin_desktop_001&reason=stolen+laptop"
        ),
    )
    .await;
    assert_eq!(revoke.status(), StatusCode::SEE_OTHER);
    let location = revoke.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        location,
        format!("/admin/accounts/{TARGET}/sign-ins?revoked=1&access=2&refresh=1&user_tokens=1")
    );

    // Follow redirect and confirm counts are rendered.
    let after = get(&app, &location, &csrf).await;
    assert_eq!(after.status(), StatusCode::OK);
    let after_html = after.text().await.unwrap();
    assert!(after_html.contains(
        "Sign-in ended and audited: revoked 2 access token(s), 1 refresh token(s), and 1 user token(s)."
    ));

    let recorded = calls.lock().unwrap();
    let admin_call = recorded
        .iter()
        .find(|(path, _, _)| path == &format!("/api/admin/accounts/{TARGET}/sign-ins/revoke"))
        .expect("admin revoke forwarded");
    assert_eq!(admin_call.1.as_deref(), Some(ORIGIN));
    assert_eq!(admin_call.2["sign_in_id"], "signin_desktop_001");
    assert_eq!(admin_call.2["reason"], "stolen laptop");
}

#[tokio::test]
async fn admin_sign_ins_refuses_non_admin_caller() {
    let csrf = crate::security::new_csrf_token();
    let (upstream, calls) = start_upstream(FakeUpstream {
        is_admin: false,
        ..Default::default()
    })
    .await;
    let app = serve(crate::app(config(&upstream.origin))).await;

    let response = get(&app, &format!("/admin/accounts/{TARGET}/sign-ins"), &csrf).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/dashboard/");
    assert!(
        !calls
            .lock()
            .unwrap()
            .iter()
            .any(|(path, _, _)| path.contains("/api/admin/accounts/"))
    );
}
