//! Registered-route proof for a platform admin's "Delete organization"
//! (#4541, journey `org-admin-delete`) against a synthetic identity service.
//! No real organization, password or code is used, and nothing is deleted.

use axum::{
    Json, Router,
    body::to_bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::any,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ADMIN: &str = "synthetic-admin";
const ORG_ID: &str = "org_synthetic_4541";
const ORG_NAME: &str = "Scratch Org";
const ORG_SLUG: &str = "scratch-org";
const ACTION: &str = "/admin/organizations/_actions/delete";
const CAP: &str = "at most 10 organization deletions an hour; try again after 14:05:00 UTC";

/// What the synthetic IdP received: method, path, Origin and body.
type Calls = Arc<Mutex<Vec<(String, String, Option<String>, Vec<u8>)>>>;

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

fn plan(mode: &str) -> Value {
    let deletion_state = match mode {
        "running" | "unavailable-running" => "deleting",
        "failed" => "delete_failed",
        _ => "active",
    };
    json!({
        "id": ORG_ID,
        "name": ORG_NAME,
        "slug": ORG_SLUG,
        "members": 2,
        "sandboxes": 1,
        "deletionState": deletion_state,
        "deletionRunning": deletion_state == "deleting",
    })
}

fn failure(status: StatusCode, code: &str, detail: &str) -> Response {
    (status, Json(json!({"code": code, "detail": detail}))).into_response()
}

fn deletion(mode: &str) -> Response {
    let canary = "upstream-private-canary";
    match mode {
        "proof" => failure(StatusCode::UNPROCESSABLE_ENTITY, "proof_rejected", canary),
        "locked" => failure(StatusCode::TOO_MANY_REQUESTS, "account_locked", canary),
        "limited" => failure(StatusCode::TOO_MANY_REQUESTS, "rate_limited", CAP),
        "slug" => failure(StatusCode::BAD_REQUEST, "", canary),
        "gone" => failure(StatusCode::NOT_FOUND, "", canary),
        "unavailable" | "unavailable-running" => {
            failure(StatusCode::SERVICE_UNAVAILABLE, "", canary)
        }
        "malformed-ok" => Json(json!({"operationId": "not-an-org-op"})).into_response(),
        _ => Json(json!({
            "operationId": format!("organization-deletion/{ORG_ID}/1"),
            "organizationId": ORG_ID,
            "state": "deleting",
        }))
        .into_response(),
    }
}

async fn upstream(mode: &'static str) -> (TestServer, Calls) {
    let calls = Calls::default();
    let captured = calls.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let calls = captured.clone();
        async move {
            let method = request.method().to_string();
            let path = request.uri().path().to_owned();
            let origin = request
                .headers()
                .get(header::ORIGIN)
                .map(|value| value.to_str().unwrap().to_owned());
            let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
            calls
                .lock()
                .unwrap()
                .push((method, path.clone(), origin, body.to_vec()));
            if path == "/api/auth/get-session" {
                let is_admin = mode != "non-admin";
                if mode == "signed-out" {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                return Json(json!({"user": {
                    "id": ADMIN,
                    "email": "synthetic.admin@example.test",
                    "is_admin": is_admin,
                    "two_factor_enabled": true
                }}))
                .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                return (
                    [(header::CONTENT_TYPE, "application/proto")],
                    Vec::<u8>::new(),
                )
                    .into_response();
            }
            if path == format!("/api/admin/organizations/{ORG_ID}/deletion-plan") {
                if mode == "plan-gone" {
                    return StatusCode::NOT_FOUND.into_response();
                }
                return Json(plan(mode)).into_response();
            }
            if path == format!("/api/admin/organizations/{ORG_ID}/delete") {
                return deletion(mode);
            }
            (StatusCode::NOT_FOUND, "unexpected").into_response()
        }
    }));
    (serve(router).await, calls)
}

fn authority(csrf: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}")
            .parse()
            .unwrap(),
    );
    headers
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
}

struct Page {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: String,
}

async fn send(request: reqwest::RequestBuilder) -> Page {
    let response = request.send().await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.text().await.unwrap();
    Page {
        status,
        headers,
        body,
    }
}

async fn get(dashboard: &TestServer, path: &str, csrf: &str) -> Page {
    send(
        client()
            .get(format!("{}{path}", dashboard.origin))
            .headers(authority(csrf)),
    )
    .await
}

async fn post(dashboard: &TestServer, headers: HeaderMap, form: &[(&str, &str)]) -> Page {
    send(
        client()
            .post(format!("{}{ACTION}", dashboard.origin))
            .headers(headers)
            .form(form),
    )
    .await
}

fn form(csrf: &str) -> Vec<(&str, &str)> {
    vec![
        ("_csrf", csrf),
        ("organization_id", ORG_ID),
        ("confirm_slug", ORG_SLUG),
        ("password", "synthetic-password"),
        ("proof", "123456"),
    ]
}

fn escaped(text: &str) -> String {
    text.replace('\'', "&#39;")
}

fn delete_calls(calls: &Calls) -> Vec<(Option<String>, Vec<u8>)> {
    calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, path, _, _)| method == "POST" && path.ends_with("/delete"))
        .map(|(_, _, origin, body)| (origin.clone(), body.clone()))
        .collect()
}

#[tokio::test]
async fn the_confirmation_page_shows_affected_counts_and_names_no_money() {
    let (services, calls) = upstream("plan").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let csrf = crate::security::new_csrf_token();
    let page = get(
        &dashboard,
        &format!("/admin/organizations/{ORG_ID}/delete"),
        &csrf,
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for text in [
        "<title>Delete organization · Codewire</title>",
        "Delete Scratch Org</h2>",
        "API keys stop working at once.",
        "<code>scratch-org</code> · 2 members · 1 Sandbox",
        "Everything in this organization is removed permanently. This can't be undone.",
        "action=\"/admin/organizations/_actions/delete\"",
        "pattern=\"scratch-org\"",
        "<label class=\"cw-label\" for=\"delete-organization-password\">Your password</label>",
        "<label class=\"cw-label\" for=\"delete-organization-proof\">Authenticator or recovery code</label>",
        &format!(
            "<a class=\"cw-button cw-button--outline\" href=\"/admin/organizations/{ORG_ID}/\">Cancel</a>"
        ),
        "<button class=\"cw-button cw-danger-button\" type=\"submit\">Delete organization</button>",
    ] {
        assert!(page.body.contains(text), "missing {text}");
    }
    for money_word in ["credit", "EUR", "€", "$", "balance"] {
        assert!(
            !page
                .body
                .to_ascii_lowercase()
                .contains(&money_word.to_ascii_lowercase()),
            "must not mention {money_word}"
        );
    }
    assert!(delete_calls(&calls).is_empty(), "a page view deleted");
}

#[tokio::test]
async fn already_deleting_and_failed_retry_states_render_cleanly() {
    let csrf = crate::security::new_csrf_token();

    let (services, _) = upstream("running").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let running = get(
        &dashboard,
        &format!("/admin/organizations/{ORG_ID}/delete"),
        &csrf,
    )
    .await;
    assert_eq!(running.status, StatusCode::OK, "{}", running.body);
    assert!(
        running
            .body
            .contains("Scratch Org is already being deleted")
    );
    assert!(
        !running
            .body
            .contains("action=\"/admin/organizations/_actions/delete\"")
    );

    let (services, _) = upstream("failed").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let retry = get(
        &dashboard,
        &format!("/admin/organizations/{ORG_ID}/delete"),
        &csrf,
    )
    .await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.body);
    assert!(retry.body.contains(
        "A previous deletion attempt failed. Submitting this form starts a new deletion attempt."
    ));
    assert!(
        retry
            .body
            .contains("action=\"/admin/organizations/_actions/delete\"")
    );
}

#[tokio::test]
async fn valid_confirmation_forwards_to_idp_and_redirects_to_organizations() {
    let (services, calls) = upstream("ok").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let csrf = crate::security::new_csrf_token();
    let response = post(&dashboard, authority(&csrf), &form(&csrf)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
    assert_eq!(
        response.headers[header::LOCATION],
        format!("/admin/organizations/?message=deletion-started&deleted={ORG_ID}")
    );
    let sent = delete_calls(&calls);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0.as_deref(), Some(ORIGIN));
    let payload: Value = serde_json::from_slice(&sent[0].1).unwrap();
    assert_eq!(
        payload,
        json!({
            "confirm_slug": ORG_SLUG,
            "password": "synthetic-password",
            "proof": "123456",
        })
    );
}

#[tokio::test]
async fn refusals_render_closed_messages_never_leak_upstream_canaries_and_log() {
    use crate::admin_organization_deletion::REFUSALS_LOGGED;

    let csrf = crate::security::new_csrf_token();
    let cases = [
        (
            "proof",
            "Your password or code is incorrect. Nothing was deleted.",
            "proof_rejected",
        ),
        (
            "locked",
            "Your account is locked after too many failed attempts. Try again later. Nothing was deleted.",
            "locked",
        ),
        (
            "limited",
            "You've reached the limit: at most 10 organization deletions an hour; try again after 14:05:00 UTC. Nothing was deleted.",
            "rate_limited",
        ),
        (
            "slug",
            "The slug you typed is not this organization's. Nothing was deleted.",
            "refused",
        ),
        (
            "unavailable",
            "The organization could not be deleted. Try again.",
            "identity_unavailable",
        ),
        (
            "malformed-ok",
            "The organization could not be deleted. Try again.",
            "identity_answer_unreadable",
        ),
    ];

    for (mode, expected, reason) in cases {
        REFUSALS_LOGGED.with(|logged| logged.borrow_mut().clear());
        let (services, _) = upstream(mode).await;
        let dashboard = serve(crate::app(config(&services.origin))).await;
        let response = post(&dashboard, authority(&csrf), &form(&csrf)).await;
        assert_eq!(response.status, StatusCode::OK, "{mode}: {}", response.body);
        assert!(
            response.body.contains(&escaped(expected)),
            "{mode}: missing {expected} in {}",
            response.body
        );
        assert!(
            !response.body.contains("upstream-private-canary"),
            "{mode}: leaked canary"
        );
        let logged = REFUSALS_LOGGED.with(|logged| logged.borrow().clone());
        assert_eq!(
            logged,
            vec![("identity_service", reason, ORG_ID.to_owned())],
            "{mode}"
        );
    }

    // If the IdP timed out after starting the deletion, the fresh plan shows
    // the already-deleting notice with no stale error banner.
    let (services, _) = upstream("unavailable-running").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let running = post(&dashboard, authority(&csrf), &form(&csrf)).await;
    assert_eq!(running.status, StatusCode::OK, "{}", running.body);
    assert!(
        running
            .body
            .contains("Scratch Org is already being deleted")
    );
    assert!(!running.body.contains("cw-alert--error"));
}

#[tokio::test]
async fn csrf_origin_authz_and_missing_org_boundaries_hold() {
    use crate::admin_organization_deletion::REFUSALS_LOGGED;

    let csrf = crate::security::new_csrf_token();

    // Bad CSRF is rejected before touching the IdP.
    REFUSALS_LOGGED.with(|logged| logged.borrow_mut().clear());
    let (services, calls) = upstream("ok").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let mut bad_csrf = form(&csrf);
    bad_csrf[0] = ("_csrf", "wrong");
    let rejected = post(&dashboard, authority(&csrf), &bad_csrf).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    assert!(delete_calls(&calls).is_empty());
    let logged = REFUSALS_LOGGED.with(|logged| logged.borrow().clone());
    assert_eq!(
        logged,
        vec![("dashboard", "origin_or_csrf", ORG_ID.to_owned())]
    );

    // Wrong Origin is rejected before touching the IdP.
    let mut wrong_origin = authority(&csrf);
    wrong_origin.insert(header::ORIGIN, "https://evil.invalid".parse().unwrap());
    let rejected = post(&dashboard, wrong_origin, &form(&csrf)).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    assert!(delete_calls(&calls).is_empty());

    // Non-admin is redirected away from admin routes before touching the IdP.
    let (services, calls) = upstream("non-admin").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let get_resp = get(
        &dashboard,
        &format!("/admin/organizations/{ORG_ID}/delete"),
        &csrf,
    )
    .await;
    assert_eq!(get_resp.status, StatusCode::SEE_OTHER);
    assert_eq!(get_resp.headers[header::LOCATION], "/dashboard/");
    let post_resp = post(&dashboard, authority(&csrf), &form(&csrf)).await;
    assert_eq!(post_resp.status, StatusCode::SEE_OTHER);
    assert_eq!(post_resp.headers[header::LOCATION], "/dashboard/");
    assert!(delete_calls(&calls).is_empty());

    // Signed-out caller is redirected to /login.
    let (services, calls) = upstream("signed-out").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let get_resp = get(
        &dashboard,
        &format!("/admin/organizations/{ORG_ID}/delete"),
        &csrf,
    )
    .await;
    assert_eq!(get_resp.status, StatusCode::SEE_OTHER);
    assert!(
        get_resp.headers[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/login?")
    );
    assert!(delete_calls(&calls).is_empty());

    // Missing organization on GET or POST redirects to /admin/organizations/?error=not-found.
    let (services, _) = upstream("plan-gone").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let missing = get(
        &dashboard,
        &format!("/admin/organizations/{ORG_ID}/delete"),
        &csrf,
    )
    .await;
    assert_eq!(missing.status, StatusCode::SEE_OTHER);
    assert_eq!(
        missing.headers[header::LOCATION],
        "/admin/organizations/?error=not-found"
    );

    let (services, _) = upstream("gone").await;
    let dashboard = serve(crate::app(config(&services.origin))).await;
    let missing_post = post(&dashboard, authority(&csrf), &form(&csrf)).await;
    assert_eq!(missing_post.status, StatusCode::SEE_OTHER);
    assert_eq!(
        missing_post.headers[header::LOCATION],
        "/admin/organizations/?error=not-found"
    );
}

#[test]
fn deletion_started_message_names_the_organization_when_present() {
    use crate::admin_connect::{AdminOrganizationRow, AdminOrganizations};

    let organizations = AdminOrganizations {
        rows: vec![AdminOrganizationRow {
            name: ORG_NAME.into(),
            slug: ORG_SLUG.into(),
            billing_plan: "pro".into(),
            billing_status: "active".into(),
            has_payment_method: true,
            credit_balance_nano_eur: 20_000_000_000,
            usage_discount_bps: 0,
            created: "2026-12-06".into(),
            created_timestamp: 1_796_515_200,
            url: format!("/admin/organizations/{ORG_ID}/"),
            confidential_environments: None,
            sandboxes: None,
            suspended: false,
            suspended_at: None,
            suspended_reason: None,
            abuse_score: 0,
            abuse_level: "low".into(),
        }],
        sandbox_totals: None,
    };

    let matched = super::deletion_started_message(
        &crate::routes::admin::AdminQuery {
            message: "deletion-started".into(),
            deleted: ORG_ID.into(),
            ..Default::default()
        },
        &organizations,
    );
    assert_eq!(
        matched.as_deref(),
        Some("Deletion started for Scratch Org.")
    );

    let fallback = super::deletion_started_message(
        &crate::routes::admin::AdminQuery {
            message: "deletion-started".into(),
            deleted: "org_already_removed".into(),
            ..Default::default()
        },
        &organizations,
    );
    assert_eq!(fallback.as_deref(), Some("Organization deletion started."));

    let other = super::deletion_started_message(
        &crate::routes::admin::AdminQuery {
            message: "defaults-saved".into(),
            deleted: ORG_ID.into(),
            ..Default::default()
        },
        &organizations,
    );
    assert_eq!(other, None);
}
