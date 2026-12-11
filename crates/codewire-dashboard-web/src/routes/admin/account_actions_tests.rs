//! Registered-route tests for the Admin Account Access actions
//! (`enabled`, `resend-verification`, `activate`, `suspend`, `unsuspend`)
//! against synthetic identity, orchestration, and billing upstreams.

use std::sync::{Arc, Mutex, PoisonError};

use axum::{
    Json, Router,
    body::to_bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::any,
};
use buffa::Message as _;
use codewire_admin_proto::codewire::admin::v1::{
    SuspendAccountRequest, SuspendAccountResponse, UnsuspendAccountRequest,
    UnsuspendAccountResponse,
};
use codewire_proto::codewire::console::v1::{
    ActivatePendingPlanRequest, ActivatePendingPlanResponse,
};
use serde_json::{Value, json};

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ADMIN_ID: &str = "synthetic-admin";
const TARGET_ID: &str = "synthetic-member";
const ORG_ID: &str = "org_synthetic_1";

const ENABLED_ACTION: &str = "/admin/accounts/_actions/enabled";
const RESEND_ACTION: &str = "/admin/accounts/_actions/resend-verification";
const ACTIVATE_ACTION: &str = "/admin/accounts/_actions/activate";
const SUSPEND_ACTION: &str = "/admin/accounts/_actions/suspend";
const UNSUSPEND_ACTION: &str = "/admin/accounts/_actions/unsuspend";

const ALL_ACTIONS: [&str; 5] = [
    ENABLED_ACTION,
    RESEND_ACTION,
    ACTIVATE_ACTION,
    SUSPEND_ACTION,
    UNSUSPEND_ACTION,
];

#[derive(Clone, Copy)]
enum SessionMode {
    Admin,
    NonAdmin,
    SignedOut,
    NoTwoFactor,
}

#[derive(Clone, Copy)]
enum IdentityReply {
    Success,
    Status(StatusCode),
    ActivationWithPendingPlan { email_ok: bool },
    ActivationWithoutPendingPlan { email_ok: bool },
}

#[derive(Clone, Copy)]
enum OrchestrationReply {
    Ok { shared_orgs: bool },
    Error(StatusCode, &'static str),
}

#[derive(Clone, Copy)]
enum BillingReply {
    Ok { payment_action_required: bool },
    Unavailable,
}

#[derive(Clone, Copy)]
struct Scenario {
    session: SessionMode,
    identity: IdentityReply,
    orchestration: OrchestrationReply,
    billing: BillingReply,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            session: SessionMode::Admin,
            identity: IdentityReply::Success,
            orchestration: OrchestrationReply::Ok { shared_orgs: false },
            billing: BillingReply::Ok {
                payment_action_required: false,
            },
        }
    }
}

#[derive(Clone, Debug)]
struct RecordedCall {
    method: String,
    path: String,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct RecordedUpstreams {
    identity: Arc<Mutex<Vec<RecordedCall>>>,
    orchestration: Arc<Mutex<Vec<RecordedCall>>>,
    billing: Arc<Mutex<Vec<RecordedCall>>>,
}

impl RecordedUpstreams {
    fn identity_all(&self) -> Vec<RecordedCall> {
        self.identity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn identity_actions(&self) -> Vec<RecordedCall> {
        self.identity_all()
            .into_iter()
            .filter(|call| call.path != "/api/auth/get-session")
            .collect()
    }

    fn orchestration_all(&self) -> Vec<RecordedCall> {
        self.orchestration
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn orchestration_actions(&self) -> Vec<RecordedCall> {
        self.orchestration_all()
            .into_iter()
            .filter(|call| !call.path.ends_with("/ListOrganizations"))
            .collect()
    }

    fn billing_all(&self) -> Vec<RecordedCall> {
        self.billing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn assert_no_upstream_calls(&self, context: &str) {
        assert!(
            self.identity_all().is_empty(),
            "{context}: unexpected identity calls: {:?}",
            self.identity_all()
        );
        assert!(
            self.orchestration_all().is_empty(),
            "{context}: unexpected orchestration calls: {:?}",
            self.orchestration_all()
        );
        assert!(
            self.billing_all().is_empty(),
            "{context}: unexpected billing calls: {:?}",
            self.billing_all()
        );
    }

    fn assert_no_action_calls(&self, context: &str) {
        assert!(
            self.identity_actions().is_empty(),
            "{context}: unexpected identity action calls: {:?}",
            self.identity_actions()
        );
        assert!(
            self.orchestration_actions().is_empty(),
            "{context}: unexpected orchestration action calls: {:?}",
            self.orchestration_actions()
        );
        assert!(
            self.billing_all().is_empty(),
            "{context}: unexpected billing calls: {:?}",
            self.billing_all()
        );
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

struct Harness {
    _identity: TestServer,
    _orchestration: TestServer,
    _billing: TestServer,
    dashboard: TestServer,
    calls: RecordedUpstreams,
}

async fn serve(router: Router) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    TestServer { origin, task }
}

fn proto(bytes: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, "application/proto")], bytes).into_response()
}

fn connect_error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "code": code, "message": message }))).into_response()
}

fn session_response(mode: SessionMode) -> Response {
    match mode {
        SessionMode::SignedOut => StatusCode::UNAUTHORIZED.into_response(),
        SessionMode::Admin => Json(json!({
            "user": {
                "id": ADMIN_ID,
                "email": "synthetic.admin@example.test",
                "is_admin": true,
                "two_factor_enabled": true,
            }
        }))
        .into_response(),
        SessionMode::NonAdmin => Json(json!({
            "user": {
                "id": "synthetic-regular-user",
                "email": "synthetic.user@example.test",
                "is_admin": false,
                "two_factor_enabled": true,
            }
        }))
        .into_response(),
        SessionMode::NoTwoFactor => Json(json!({
            "user": {
                "id": ADMIN_ID,
                "email": "synthetic.admin@example.test",
                "is_admin": true,
                "two_factor_enabled": false,
            }
        }))
        .into_response(),
    }
}

fn activation_body(pending_plan: Option<&str>) -> Value {
    json!({
        "organizations": [{
            "id": ORG_ID,
            "name": "Synthetic Lab",
            "slug": "synthetic-lab",
            "pendingPlan": pending_plan,
        }]
    })
}

fn identity_action_response(path: &str, body: &[u8], reply: IdentityReply) -> Response {
    if path == format!("/api/admin/accounts/{TARGET_ID}/enabled") {
        return match reply {
            IdentityReply::Success => {
                let parsed: Value = serde_json::from_slice(body).unwrap();
                Json(json!({ "enabled": parsed["enabled"] })).into_response()
            }
            IdentityReply::Status(status) => status.into_response(),
            _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    if path == format!("/api/admin/accounts/{TARGET_ID}/resend-verification") {
        return match reply {
            IdentityReply::Success => Json(json!({ "sent": true })).into_response(),
            IdentityReply::Status(status) => status.into_response(),
            _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    if path == format!("/api/admin/accounts/{TARGET_ID}/activation") {
        return match reply {
            IdentityReply::Success | IdentityReply::ActivationWithoutPendingPlan { .. } => (
                [(
                    header::SET_COOKIE,
                    "codewire.session_token=refreshed-session; Path=/; HttpOnly",
                )],
                Json(activation_body(None)),
            )
                .into_response(),
            IdentityReply::ActivationWithPendingPlan { .. } => (
                [(
                    header::SET_COOKIE,
                    "codewire.session_token=refreshed-session; Path=/; HttpOnly",
                )],
                Json(activation_body(Some("pro"))),
            )
                .into_response(),
            IdentityReply::Status(status) => status.into_response(),
        };
    }
    if path == format!("/api/admin/accounts/{TARGET_ID}/activation-email") {
        return match reply {
            IdentityReply::Success
            | IdentityReply::ActivationWithPendingPlan { email_ok: true }
            | IdentityReply::ActivationWithoutPendingPlan { email_ok: true } => {
                Json(json!({ "sent": true })).into_response()
            }
            IdentityReply::ActivationWithPendingPlan { email_ok: false }
            | IdentityReply::ActivationWithoutPendingPlan { email_ok: false } => {
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
            _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    (StatusCode::NOT_FOUND, "unexpected identity path").into_response()
}

async fn start_identity(scenario: Scenario, recorded: Arc<Mutex<Vec<RecordedCall>>>) -> TestServer {
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let recorded = recorded.clone();
        async move {
            let method = request.method().to_string();
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
            recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(RecordedCall {
                    method,
                    path: path.clone(),
                    body: body.to_vec(),
                });
            if path == "/api/auth/get-session" {
                return session_response(scenario.session);
            }
            identity_action_response(&path, &body, scenario.identity)
        }
    }));
    serve(router).await
}

async fn start_orchestration(
    reply: OrchestrationReply,
    recorded: Arc<Mutex<Vec<RecordedCall>>>,
) -> TestServer {
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let recorded = recorded.clone();
        async move {
            let method = request.method().to_string();
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
            recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(RecordedCall {
                    method,
                    path: path.clone(),
                    body: body.to_vec(),
                });
            if path.ends_with("/ListOrganizations") {
                return proto(Vec::new());
            }
            if path == "/codewire.admin.v1.AdminService/SuspendAccount" {
                return match reply {
                    OrchestrationReply::Ok { shared_orgs } => proto(
                        SuspendAccountResponse {
                            account_id: TARGET_ID.into(),
                            shared_organization_ids: if shared_orgs {
                                vec![ORG_ID.into()]
                            } else {
                                Vec::new()
                            },
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
                    OrchestrationReply::Error(status, code) => {
                        connect_error(status, code, "refused")
                    }
                };
            }
            if path == "/codewire.admin.v1.AdminService/UnsuspendAccount" {
                return match reply {
                    OrchestrationReply::Ok { .. } => proto(
                        UnsuspendAccountResponse {
                            account_id: TARGET_ID.into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
                    OrchestrationReply::Error(status, code) => {
                        connect_error(status, code, "refused")
                    }
                };
            }
            (StatusCode::NOT_FOUND, "unexpected orchestration path").into_response()
        }
    }));
    serve(router).await
}

async fn start_billing(reply: BillingReply, recorded: Arc<Mutex<Vec<RecordedCall>>>) -> TestServer {
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let recorded = recorded.clone();
        async move {
            let method = request.method().to_string();
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
            recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(RecordedCall {
                    method,
                    path: path.clone(),
                    body: body.to_vec(),
                });
            if path == "/codewire.console.v1.BillingService/ActivatePendingPlan" {
                return match reply {
                    BillingReply::Ok {
                        payment_action_required,
                    } => proto(
                        ActivatePendingPlanResponse {
                            plan: "pro".into(),
                            status: "active".into(),
                            payment_action_required,
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
                    BillingReply::Unavailable => {
                        connect_error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "down")
                    }
                };
            }
            (StatusCode::NOT_FOUND, "unexpected billing path").into_response()
        }
    }));
    serve(router).await
}

async fn start(scenario: Scenario) -> Harness {
    let calls = RecordedUpstreams::default();
    let identity = start_identity(scenario, calls.identity.clone()).await;
    let orchestration =
        start_orchestration(scenario.orchestration, calls.orchestration.clone()).await;
    let billing = start_billing(scenario.billing, calls.billing.clone()).await;
    let config = crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: ORIGIN.into(),
        api_origin: orchestration.origin.parse().unwrap(),
        credential_origin: orchestration.origin.parse().unwrap(),
        identity_origin_string: identity.origin.clone(),
        browser_api_origin: ORIGIN.into(),
        billing_origin: billing.origin.parse().unwrap(),
        docs_root: std::path::PathBuf::new(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    };
    let dashboard = serve(crate::app(config)).await;
    Harness {
        _identity: identity,
        _orchestration: orchestration,
        _billing: billing,
        dashboard,
        calls,
    }
}

fn browser_headers(csrf: Option<&str>, origin: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(origin) = origin {
        headers.insert(header::ORIGIN, origin.parse().unwrap());
    }
    let cookie = match csrf {
        Some(token) => {
            format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={token}")
        }
        None => "codewire.session_token=synthetic-session".to_owned(),
    };
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    headers
}

fn valid_form<'a>(action: &str, csrf: &'a str) -> Vec<(&'static str, &'a str)> {
    match action {
        ENABLED_ACTION => vec![("_csrf", csrf), ("user_id", TARGET_ID), ("enabled", "true")],
        RESEND_ACTION | ACTIVATE_ACTION | UNSUSPEND_ACTION => {
            vec![("_csrf", csrf), ("user_id", TARGET_ID)]
        }
        SUSPEND_ACTION => vec![
            ("_csrf", csrf),
            ("user_id", TARGET_ID),
            ("reason", "policy abuse"),
        ],
        other => panic!("unexpected action {other}"),
    }
}

struct ActionResponse {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl ActionResponse {
    fn location(&self) -> Option<&str> {
        self.headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
    }
}

async fn post_action(
    dashboard: &TestServer,
    action: &str,
    headers: HeaderMap,
    form: &[(&str, &str)],
) -> ActionResponse {
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
        .post(format!("{}{action}", dashboard.origin))
        .headers(headers)
        .form(form)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.text().await.unwrap();
    ActionResponse {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn non_admin_session_is_rejected_for_every_account_action_without_calling_upstreams() {
    let csrf = crate::security::new_csrf_token();
    for action in ALL_ACTIONS {
        let harness = start(Scenario {
            session: SessionMode::NonAdmin,
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            action,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(action, &csrf),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::SEE_OTHER,
            "{action}: {}",
            response.body
        );
        assert_eq!(response.location(), Some("/dashboard/"), "{action}");
        harness.calls.assert_no_action_calls(action);
    }
}

#[tokio::test]
async fn signed_out_and_missing_two_factor_sessions_are_rejected_for_every_account_action() {
    let csrf = crate::security::new_csrf_token();
    for action in ALL_ACTIONS {
        let signed_out = start(Scenario {
            session: SessionMode::SignedOut,
            ..Default::default()
        })
        .await;
        let response = post_action(
            &signed_out.dashboard,
            action,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(action, &csrf),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::SEE_OTHER,
            "{action} signed-out"
        );
        assert_eq!(
            response.location(),
            Some("/login?return_to=%2Fadmin%2Faccounts%2F"),
            "{action} signed-out"
        );
        signed_out.calls.assert_no_action_calls(action);

        let no_2fa = start(Scenario {
            session: SessionMode::NoTwoFactor,
            ..Default::default()
        })
        .await;
        let response = post_action(
            &no_2fa.dashboard,
            action,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(action, &csrf),
        )
        .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{action} no-2fa");
        assert!(
            response
                .location()
                .is_some_and(|location| location.starts_with("/setup-2fa")),
            "{action} no-2fa: {:?}",
            response.location()
        );
        no_2fa.calls.assert_no_action_calls(action);
    }
}

#[tokio::test]
async fn missing_or_wrong_csrf_and_foreign_origin_are_refused_before_any_upstream_call() {
    let csrf = crate::security::new_csrf_token();
    let other_csrf = crate::security::new_csrf_token();
    for action in ALL_ACTIONS {
        let harness = start(Scenario::default()).await;
        let cases = [
            (
                "wrong csrf",
                browser_headers(Some(&csrf), Some(ORIGIN)),
                valid_form(action, &other_csrf),
            ),
            (
                "empty csrf",
                browser_headers(Some(&csrf), Some(ORIGIN)),
                valid_form(action, ""),
            ),
            (
                "missing csrf cookie",
                browser_headers(None, Some(ORIGIN)),
                valid_form(action, &csrf),
            ),
            (
                "foreign origin",
                browser_headers(Some(&csrf), Some("https://evil.invalid")),
                valid_form(action, &csrf),
            ),
            (
                "missing origin",
                browser_headers(Some(&csrf), None),
                valid_form(action, &csrf),
            ),
        ];
        for (label, headers, form) in cases {
            let response = post_action(&harness.dashboard, action, headers, &form).await;
            assert_eq!(
                response.status,
                StatusCode::FORBIDDEN,
                "{action} ({label}): {}",
                response.body
            );
            harness
                .calls
                .assert_no_upstream_calls(&format!("{action} ({label})"));
        }
    }
}

#[tokio::test]
async fn set_account_enabled_calls_identity_once_and_maps_upstream_outcomes() {
    let csrf = crate::security::new_csrf_token();
    for (enabled_str, enabled_bool, expected_message) in [
        ("true", true, "account-enabled"),
        ("false", false, "account-disabled"),
    ] {
        let harness = start(Scenario::default()).await;
        let response = post_action(
            &harness.dashboard,
            ENABLED_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &[
                ("_csrf", csrf.as_str()),
                ("user_id", TARGET_ID),
                ("enabled", enabled_str),
            ],
        )
        .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert_eq!(
            response.location(),
            Some(format!("/admin/accounts/?message={expected_message}").as_str())
        );
        let calls = harness.calls.identity_actions();
        assert_eq!(calls.len(), 1, "expected exactly one identity action call");
        assert_eq!(calls[0].method, "POST");
        assert_eq!(
            calls[0].path,
            format!("/api/admin/accounts/{TARGET_ID}/enabled")
        );
        let sent: Value = serde_json::from_slice(&calls[0].body).unwrap();
        assert_eq!(sent, json!({ "enabled": enabled_bool }));
        assert!(harness.calls.orchestration_actions().is_empty());
        assert!(harness.calls.billing_all().is_empty());
    }

    // Invalid user_id is rejected before calling identity.
    let harness = start(Scenario::default()).await;
    let invalid = post_action(
        &harness.dashboard,
        ENABLED_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &[
            ("_csrf", csrf.as_str()),
            ("user_id", "bad\nid"),
            ("enabled", "true"),
        ],
    )
    .await;
    assert_eq!(invalid.status, StatusCode::SEE_OTHER);
    assert_eq!(invalid.location(), Some("/admin/accounts/?error=invalid"));
    harness.calls.assert_no_action_calls("enabled invalid id");

    // Upstream status mapping.
    for (upstream_status, expected_status, expected_location) in [
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::SEE_OTHER,
            Some("/login?return_to=%2Fadmin%2Faccounts%2F"),
        ),
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN, None),
        (
            StatusCode::NOT_FOUND,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=not-found"),
        ),
        (
            StatusCode::BAD_REQUEST,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=invalid"),
        ),
        (
            StatusCode::CONFLICT,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=suspended"),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=email-unavailable"),
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=unavailable"),
        ),
    ] {
        let harness = start(Scenario {
            identity: IdentityReply::Status(upstream_status),
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            ENABLED_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(ENABLED_ACTION, &csrf),
        )
        .await;
        assert_eq!(response.status, expected_status, "{upstream_status}");
        assert_eq!(response.location(), expected_location, "{upstream_status}");
        assert_eq!(
            harness.calls.identity_actions().len(),
            1,
            "{upstream_status}"
        );
    }
}

#[tokio::test]
async fn resend_verification_calls_identity_once_and_maps_upstream_outcomes() {
    let csrf = crate::security::new_csrf_token();
    let harness = start(Scenario::default()).await;
    let response = post_action(
        &harness.dashboard,
        RESEND_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &valid_form(RESEND_ACTION, &csrf),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location(),
        Some("/admin/accounts/?message=verification-sent")
    );
    let calls = harness.calls.identity_actions();
    assert_eq!(calls.len(), 1, "expected exactly one identity action call");
    assert_eq!(calls[0].method, "POST");
    assert_eq!(
        calls[0].path,
        format!("/api/admin/accounts/{TARGET_ID}/resend-verification")
    );
    let sent: Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(sent, json!({}));
    assert!(harness.calls.orchestration_actions().is_empty());
    assert!(harness.calls.billing_all().is_empty());

    // Invalid user_id is rejected before calling identity.
    let harness = start(Scenario::default()).await;
    let invalid = post_action(
        &harness.dashboard,
        RESEND_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &[("_csrf", csrf.as_str()), ("user_id", "bad\nid")],
    )
    .await;
    assert_eq!(invalid.status, StatusCode::SEE_OTHER);
    assert_eq!(invalid.location(), Some("/admin/accounts/?error=not-found"));
    harness.calls.assert_no_action_calls("resend invalid id");

    // Upstream refusal mapping.
    for (reply, expected_status, expected_location) in [
        (
            IdentityReply::Status(StatusCode::UNAUTHORIZED),
            StatusCode::SEE_OTHER,
            Some("/login?return_to=%2Fadmin%2Faccounts%2F"),
        ),
        (
            IdentityReply::Status(StatusCode::FORBIDDEN),
            StatusCode::FORBIDDEN,
            None,
        ),
        (
            IdentityReply::Status(StatusCode::NOT_FOUND),
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=not-found"),
        ),
        (
            IdentityReply::Status(StatusCode::CONFLICT),
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=already-verified"),
        ),
        (
            IdentityReply::Status(StatusCode::SERVICE_UNAVAILABLE),
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=verification-unavailable"),
        ),
        (
            IdentityReply::Status(StatusCode::INTERNAL_SERVER_ERROR),
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=unavailable"),
        ),
    ] {
        let harness = start(Scenario {
            identity: reply,
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            RESEND_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(RESEND_ACTION, &csrf),
        )
        .await;
        assert_eq!(response.status, expected_status);
        assert_eq!(response.location(), expected_location);
        assert_eq!(harness.calls.identity_actions().len(), 1);
    }
}

#[tokio::test]
async fn activate_account_calls_identity_and_email_without_billing_when_no_plan_is_pending() {
    let csrf = crate::security::new_csrf_token();
    let harness = start(Scenario {
        identity: IdentityReply::ActivationWithoutPendingPlan { email_ok: true },
        ..Default::default()
    })
    .await;
    let response = post_action(
        &harness.dashboard,
        ACTIVATE_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &valid_form(ACTIVATE_ACTION, &csrf),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location(),
        Some("/admin/accounts/?message=account-activated")
    );
    assert!(
        response
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|value| value.to_str().unwrap_or("").contains("refreshed-session")),
        "expected activation response Set-Cookie to be forwarded"
    );

    let id_calls = harness.calls.identity_actions();
    assert_eq!(id_calls.len(), 2);
    assert_eq!(
        id_calls[0].path,
        format!("/api/admin/accounts/{TARGET_ID}/activation")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&id_calls[0].body).unwrap(),
        json!({ "active": true, "sendEmail": false })
    );
    assert_eq!(
        id_calls[1].path,
        format!("/api/admin/accounts/{TARGET_ID}/activation-email")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&id_calls[1].body).unwrap(),
        json!({
            "orgName": "Synthetic Lab",
            "orgSlug": "synthetic-lab",
            "planSummary": null,
            "billingNote": null,
            "paymentActionRequired": false,
        })
    );
    assert!(harness.calls.billing_all().is_empty());
    assert!(harness.calls.orchestration_actions().is_empty());
}

#[tokio::test]
async fn activate_account_starts_pending_plan_and_maps_billing_and_identity_outcomes() {
    let csrf = crate::security::new_csrf_token();

    // Pending plan activates cleanly on billing.
    let harness = start(Scenario {
        identity: IdentityReply::ActivationWithPendingPlan { email_ok: true },
        billing: BillingReply::Ok {
            payment_action_required: false,
        },
        ..Default::default()
    })
    .await;
    let response = post_action(
        &harness.dashboard,
        ACTIVATE_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &valid_form(ACTIVATE_ACTION, &csrf),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location(),
        Some("/admin/accounts/?message=account-activated")
    );
    let billing_calls = harness.calls.billing_all();
    assert_eq!(billing_calls.len(), 1);
    assert_eq!(
        billing_calls[0].path,
        "/codewire.console.v1.BillingService/ActivatePendingPlan"
    );
    let billing_req =
        ActivatePendingPlanRequest::decode_from_slice(&billing_calls[0].body).unwrap();
    assert_eq!(billing_req.org_id, ORG_ID);
    let email_body: Value =
        serde_json::from_slice(&harness.calls.identity_actions()[1].body).unwrap();
    assert_eq!(email_body["planSummary"], "Pro ($40/month)");
    assert_eq!(email_body["paymentActionRequired"], false);
    assert_eq!(
        email_body["billingNote"],
        "Your Pro ($40/month) plan is now active for Synthetic Lab."
    );

    // Billing needs card confirmation or is unavailable: account stays active, payment action flagged.
    for billing_reply in [
        BillingReply::Ok {
            payment_action_required: true,
        },
        BillingReply::Unavailable,
    ] {
        let harness = start(Scenario {
            identity: IdentityReply::ActivationWithPendingPlan { email_ok: true },
            billing: billing_reply,
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            ACTIVATE_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(ACTIVATE_ACTION, &csrf),
        )
        .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert_eq!(
            response.location(),
            Some("/admin/accounts/?message=account-activated-payment-action")
        );
        let email_body: Value =
            serde_json::from_slice(&harness.calls.identity_actions()[1].body).unwrap();
        assert_eq!(email_body["paymentActionRequired"], true);
        assert_eq!(email_body["planSummary"], "Pro ($40/month)");
    }

    // Activation email failure reports email-unavailable.
    let harness = start(Scenario {
        identity: IdentityReply::ActivationWithoutPendingPlan { email_ok: false },
        ..Default::default()
    })
    .await;
    let response = post_action(
        &harness.dashboard,
        ACTIVATE_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &valid_form(ACTIVATE_ACTION, &csrf),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location(),
        Some("/admin/accounts/?error=email-unavailable")
    );

    // Invalid user_id is rejected before calling identity.
    let harness = start(Scenario::default()).await;
    let invalid = post_action(
        &harness.dashboard,
        ACTIVATE_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &[("_csrf", csrf.as_str()), ("user_id", "bad\nid")],
    )
    .await;
    assert_eq!(invalid.status, StatusCode::SEE_OTHER);
    assert_eq!(invalid.location(), Some("/admin/accounts/?error=invalid"));
    harness.calls.assert_no_action_calls("activate invalid id");

    // Upstream activation refusals stop before billing and email.
    for (upstream_status, expected_status, expected_location) in [
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::SEE_OTHER,
            Some("/login?return_to=%2Fadmin%2Faccounts%2F"),
        ),
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN, None),
        (
            StatusCode::NOT_FOUND,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=not-found"),
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=unavailable"),
        ),
    ] {
        let harness = start(Scenario {
            identity: IdentityReply::Status(upstream_status),
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            ACTIVATE_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(ACTIVATE_ACTION, &csrf),
        )
        .await;
        assert_eq!(response.status, expected_status, "{upstream_status}");
        assert_eq!(response.location(), expected_location, "{upstream_status}");
        assert_eq!(
            harness.calls.identity_actions().len(),
            1,
            "{upstream_status}"
        );
        assert!(harness.calls.billing_all().is_empty(), "{upstream_status}");
    }
}

#[tokio::test]
async fn suspend_account_calls_orchestration_once_and_maps_guards_and_refusals() {
    let csrf = crate::security::new_csrf_token();

    // Solo organizations only vs shared organizations.
    for (shared_orgs, expected_message) in [
        (false, "account-suspended"),
        (true, "account-suspended-shared"),
    ] {
        let harness = start(Scenario {
            orchestration: OrchestrationReply::Ok { shared_orgs },
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            SUSPEND_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &[
                ("_csrf", csrf.as_str()),
                ("user_id", TARGET_ID),
                ("reason", "  policy abuse  "),
            ],
        )
        .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert_eq!(
            response.location(),
            Some(format!("/admin/accounts/?message={expected_message}").as_str())
        );
        let calls = harness.calls.orchestration_actions();
        assert_eq!(calls.len(), 1, "expected exactly one SuspendAccount call");
        assert_eq!(
            calls[0].path,
            "/codewire.admin.v1.AdminService/SuspendAccount"
        );
        let req = SuspendAccountRequest::decode_from_slice(&calls[0].body).unwrap();
        assert_eq!(req.account_id, TARGET_ID);
        assert_eq!(req.reason, "policy abuse");
        assert!(harness.calls.identity_actions().is_empty());
        assert!(harness.calls.billing_all().is_empty());
    }

    // Local guards reject before any SuspendAccount RPC.
    let harness = start(Scenario::default()).await;
    for (label, user_id, reason, expected_error) in [
        ("invalid id", "bad\nid", "abuse", "not-found"),
        ("own account", ADMIN_ID, "abuse", "suspend-own"),
        ("blank reason", TARGET_ID, "   ", "suspend-reason"),
    ] {
        let response = post_action(
            &harness.dashboard,
            SUSPEND_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &[
                ("_csrf", csrf.as_str()),
                ("user_id", user_id),
                ("reason", reason),
            ],
        )
        .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{label}");
        assert_eq!(
            response.location(),
            Some(format!("/admin/accounts/?error={expected_error}").as_str()),
            "{label}"
        );
        harness.calls.assert_no_action_calls(label);
    }

    // Upstream ConnectRPC refusal mapping.
    for (rpc_status, rpc_code, expected_status, expected_location) in [
        (
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            StatusCode::SEE_OTHER,
            Some("/login?return_to=%2Fadmin%2Faccounts%2F"),
        ),
        (
            StatusCode::FORBIDDEN,
            "permission_denied",
            StatusCode::FORBIDDEN,
            None,
        ),
        (
            StatusCode::NOT_FOUND,
            "not_found",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=not-found"),
        ),
        (
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=suspend-reason"),
        ),
        (
            StatusCode::CONFLICT,
            "failed_precondition",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=suspension-changed"),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=unavailable"),
        ),
    ] {
        let harness = start(Scenario {
            orchestration: OrchestrationReply::Error(rpc_status, rpc_code),
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            SUSPEND_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(SUSPEND_ACTION, &csrf),
        )
        .await;
        assert_eq!(response.status, expected_status, "{rpc_code}");
        assert_eq!(response.location(), expected_location, "{rpc_code}");
        assert_eq!(harness.calls.orchestration_actions().len(), 1, "{rpc_code}");
    }
}

#[tokio::test]
async fn unsuspend_account_calls_orchestration_once_and_maps_guards_and_refusals() {
    let csrf = crate::security::new_csrf_token();
    let harness = start(Scenario::default()).await;
    let response = post_action(
        &harness.dashboard,
        UNSUSPEND_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &valid_form(UNSUSPEND_ACTION, &csrf),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location(),
        Some("/admin/accounts/?message=account-unsuspended")
    );
    let calls = harness.calls.orchestration_actions();
    assert_eq!(calls.len(), 1, "expected exactly one UnsuspendAccount call");
    assert_eq!(
        calls[0].path,
        "/codewire.admin.v1.AdminService/UnsuspendAccount"
    );
    let req = UnsuspendAccountRequest::decode_from_slice(&calls[0].body).unwrap();
    assert_eq!(req.account_id, TARGET_ID);
    assert!(harness.calls.identity_actions().is_empty());
    assert!(harness.calls.billing_all().is_empty());

    // Invalid user_id is rejected before calling orchestration.
    let harness = start(Scenario::default()).await;
    let invalid = post_action(
        &harness.dashboard,
        UNSUSPEND_ACTION,
        browser_headers(Some(&csrf), Some(ORIGIN)),
        &[("_csrf", csrf.as_str()), ("user_id", "bad\nid")],
    )
    .await;
    assert_eq!(invalid.status, StatusCode::SEE_OTHER);
    assert_eq!(invalid.location(), Some("/admin/accounts/?error=not-found"));
    harness.calls.assert_no_action_calls("unsuspend invalid id");

    // Upstream ConnectRPC refusal mapping.
    for (rpc_status, rpc_code, expected_status, expected_location) in [
        (
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            StatusCode::SEE_OTHER,
            Some("/login?return_to=%2Fadmin%2Faccounts%2F"),
        ),
        (
            StatusCode::FORBIDDEN,
            "permission_denied",
            StatusCode::FORBIDDEN,
            None,
        ),
        (
            StatusCode::NOT_FOUND,
            "not_found",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=not-found"),
        ),
        (
            StatusCode::CONFLICT,
            "failed_precondition",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=suspension-changed"),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            StatusCode::SEE_OTHER,
            Some("/admin/accounts/?error=unavailable"),
        ),
    ] {
        let harness = start(Scenario {
            orchestration: OrchestrationReply::Error(rpc_status, rpc_code),
            ..Default::default()
        })
        .await;
        let response = post_action(
            &harness.dashboard,
            UNSUSPEND_ACTION,
            browser_headers(Some(&csrf), Some(ORIGIN)),
            &valid_form(UNSUSPEND_ACTION, &csrf),
        )
        .await;
        assert_eq!(response.status, expected_status, "{rpc_code}");
        assert_eq!(response.location(), expected_location, "{rpc_code}");
        assert_eq!(harness.calls.orchestration_actions().len(), 1, "{rpc_code}");
    }
}
