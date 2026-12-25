//! Registered-route proof for `/admin/rate-limits/` and the `/admin/accounts/`
//! per-user rate-limit overrides section (#7540) against synthetic identity,
//! orchestration, and billing upstreams.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::to_bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::any,
};
use buffa::Message as _;
use codewire_admin_proto::codewire::admin::v1::{
    ActiveRateLimitWindow, ClearGlobalRateLimitRequest, ClearGlobalRateLimitResponse,
    ClearOrgRateLimitOverrideRequest, ClearOrgRateLimitOverrideResponse,
    ClearUserRateLimitOverrideRequest, ClearUserRateLimitOverrideResponse, GetRateLimitsResponse,
    GlobalRateLimit, ListPlanDefinitionsResponse, OrgRateLimitOverride, PlanDefinition,
    RateLimitOrgMatch, RateLimitUserMatch, SetGlobalRateLimitRequest, SetGlobalRateLimitResponse,
    SetOrgRateLimitOverrideRequest, SetOrgRateLimitOverrideResponse,
    SetUserRateLimitOverrideRequest, SetUserRateLimitOverrideResponse, UpdatePlanDefinitionRequest,
    UpdatePlanDefinitionResponse, UserRateLimitOverride,
};
use serde_json::json;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const VERSION: &str = "1795392000.123456000";

const GLOBAL_SET: &str = "/admin/rate-limits/_actions/global/set";
const GLOBAL_CLEAR: &str = "/admin/rate-limits/_actions/global/clear";
const OVERRIDE_SET: &str = "/admin/rate-limits/_actions/override/set";
const OVERRIDE_CLEAR: &str = "/admin/rate-limits/_actions/override/clear";
const ORG_OVERRIDE_SET: &str = "/admin/rate-limits/_actions/org-override/set";
const ORG_OVERRIDE_CLEAR: &str = "/admin/rate-limits/_actions/org-override/clear";
const ORG_DETAIL_OVERRIDE_SET: &str = "/admin/organizations/_actions/rate-limits/set";
const ORG_DETAIL_OVERRIDE_CLEAR: &str = "/admin/organizations/_actions/rate-limits/clear";
const PLAN_UPDATE: &str = "/admin/rate-limits/_actions/plan/update";
const ACCOUNTS_OVERRIDE_CLEAR: &str = "/admin/accounts/_actions/rate-limit/clear";

#[derive(Clone, Copy)]
struct Scenario {
    admin: bool,
    rate_limits_unavailable: bool,
    plans_unavailable: bool,
    plan_update: &'static str,
}

const ADMIN: Scenario = Scenario {
    admin: true,
    rate_limits_unavailable: false,
    plans_unavailable: false,
    plan_update: "ok",
};

#[derive(Clone, Default)]
struct Calls {
    paths: Arc<Mutex<Vec<String>>>,
    global_sets: Arc<Mutex<Vec<SetGlobalRateLimitRequest>>>,
    global_clears: Arc<Mutex<Vec<ClearGlobalRateLimitRequest>>>,
    override_sets: Arc<Mutex<Vec<SetUserRateLimitOverrideRequest>>>,
    override_clears: Arc<Mutex<Vec<ClearUserRateLimitOverrideRequest>>>,
    org_override_sets: Arc<Mutex<Vec<SetOrgRateLimitOverrideRequest>>>,
    org_override_clears: Arc<Mutex<Vec<ClearOrgRateLimitOverrideRequest>>>,
    plan_updates: Arc<Mutex<Vec<UpdatePlanDefinitionRequest>>>,
}

impl Calls {
    fn count(&self, method: &str) -> usize {
        self.paths
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.ends_with(&format!("/{method}")))
            .count()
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

fn proto(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/proto")],
        bytes,
    )
        .into_response()
}

fn connect_error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "code": code, "message": message }))).into_response()
}

fn sample_plan(key: &str) -> PlanDefinition {
    let (display_name, cents, nano_usd, c_min, c_hr, s_min) = match key {
        "payg" => ("Pay as you go", 0, 0, 20, 200, 20),
        "pro" => ("Pro", 2_000, 20_000_000_000, 120, 1_200, 120),
        "max" => ("Max", 10_000, 100_000_000_000, 360, 4_500, 360),
        _ => ("Ultra", 25_000, 250_000_000_000, 720, 15_000, 720),
    };
    let mut plan = PlanDefinition {
        plan_key: key.into(),
        display_name: display_name.into(),
        monthly_price_cents: cents,
        included_compute_nano_usd: nano_usd,
        max_concurrent_sandboxes: Some(5),
        max_vcpu: 8,
        max_memory_gib: 16,
        max_disk_gib: 120,
        max_team_members: Some(5),
        max_creates_per_minute: c_min,
        max_creates_per_hour: c_hr,
        max_starts_per_minute: s_min,
        ..Default::default()
    };
    let updated_at = plan.updated_at.get_or_insert_default();
    updated_at.seconds = 1_795_392_000;
    updated_at.nanos = 123_456_000;
    plan
}

fn sample_rate_limits() -> GetRateLimitsResponse {
    let updated = buffa_types::Timestamp {
        seconds: 1_795_392_000,
        ..Default::default()
    };
    let resets = buffa_types::Timestamp {
        seconds: 1_795_392_060,
        ..Default::default()
    };
    GetRateLimitsResponse {
        global_limits: vec![
            GlobalRateLimit {
                name: "sandbox_create".into(),
                key_prefix: "env_create".into(),
                window_secs: 60,
                default_max: 10,
                paid_default_max: Some(120),
                per_user: true,
                per_org: true,
                override_max: None,
                ..Default::default()
            },
            GlobalRateLimit {
                name: "snapshot_create".into(),
                key_prefix: "snapshot_create".into(),
                window_secs: 60,
                default_max: 10,
                per_user: true,
                per_org: true,
                override_max: Some(25),
                updated_by: Some("admin-1".into()),
                updated_at: Some(updated.clone()).into(),
                ..Default::default()
            },
        ],
        user_overrides: vec![UserRateLimitOverride {
            user_id: "user-alice".into(),
            user_email: "alice@example.test".into(),
            user_name: "Alice Ops".into(),
            name: "sandbox_create".into(),
            max_requests: 250,
            updated_by: "admin-1".into(),
            updated_at: Some(updated.clone()).into(),
            ..Default::default()
        }],
        org_overrides: vec![OrgRateLimitOverride {
            org_id: "org-acme".into(),
            org_name: "Acme Lab".into(),
            org_slug: "acme-lab".into(),
            name: "sandbox_create".into(),
            max_requests: 500,
            updated_by: "admin-1".into(),
            updated_at: Some(updated).into(),
            ..Default::default()
        }],
        active_windows: vec![
            ActiveRateLimitWindow {
                key: "env_create:user-alice".into(),
                limit_name: "sandbox_create".into(),
                subject: "user-alice".into(),
                user_id: Some("user-alice".into()),
                user_email: Some("alice@example.test".into()),
                count: 250,
                effective_cap: Some(250),
                cap_source: "user_override".into(),
                window_secs: 60,
                resets_at: Some(resets.clone()).into(),
                ..Default::default()
            },
            ActiveRateLimitWindow {
                key: "env_create:org:org-acme".into(),
                limit_name: "sandbox_create".into(),
                subject: "org:org-acme".into(),
                org_id: Some("org-acme".into()),
                org_name: Some("Acme Lab".into()),
                count: 420,
                effective_cap: Some(500),
                cap_source: "org_override".into(),
                window_secs: 60,
                resets_at: Some(resets).into(),
                ..Default::default()
            },
        ],
        matching_users: vec![RateLimitUserMatch {
            user_id: "user-alice".into(),
            email: "alice@example.test".into(),
            name: "Alice Ops".into(),
            ..Default::default()
        }],
        matching_orgs: vec![RateLimitOrgMatch {
            org_id: "org-acme".into(),
            name: "Acme Lab".into(),
            slug: "acme-lab".into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

async fn start(scenario: Scenario) -> (TestServer, TestServer, Calls) {
    let calls = Calls::default();
    let recorded = calls.clone();
    let upstream =
        serve(
            Router::new().fallback(any(move |request: axum::extract::Request| {
                let recorded = recorded.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    recorded.paths.lock().unwrap().push(path.clone());
                    let body = to_bytes(request.into_body(), 1024 * 64).await.unwrap();

                    if path == "/api/auth/get-session" {
                        return Json(json!({
                            "session": { "id": "s1" },
                            "user": {
                                "id": "admin-1",
                                "email": "admin@example.test",
                                "name": "Admin One",
                                "is_admin": scenario.admin,
                                "two_factor_enabled": true,
                            }
                        }))
                        .into_response();
                    }
                    if path == "/api/admin/accounts" {
                        return Json(json!({
                            "accounts": [{
                                "id": "user-alice",
                                "email": "alice@example.test",
                                "name": "Alice Ops",
                                "emailVerified": true,
                                "enabled": true,
                                "cloudActivated": true,
                                "createdAt": "2026-11-12T23:10:00Z"
                            }]
                        }))
                        .into_response();
                    }
                    if path.ends_with("/ListOrganizations") {
                        return proto(Vec::new());
                    }
                    if path.ends_with("/GetRateLimits") {
                        if scenario.rate_limits_unavailable {
                            return connect_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "unavailable",
                                "down",
                            );
                        }
                        return proto(sample_rate_limits().encode_to_vec());
                    }
                    if path.ends_with("/SetGlobalRateLimit") {
                        recorded
                            .global_sets
                            .lock()
                            .unwrap()
                            .push(SetGlobalRateLimitRequest::decode_from_slice(&body).unwrap());
                        return proto(SetGlobalRateLimitResponse::default().encode_to_vec());
                    }
                    if path.ends_with("/ClearGlobalRateLimit") {
                        recorded
                            .global_clears
                            .lock()
                            .unwrap()
                            .push(ClearGlobalRateLimitRequest::decode_from_slice(&body).unwrap());
                        return proto(
                            ClearGlobalRateLimitResponse {
                                name: "snapshot_create".into(),
                                cleared: true,
                                ..Default::default()
                            }
                            .encode_to_vec(),
                        );
                    }
                    if path.ends_with("/SetUserRateLimitOverride") {
                        recorded.override_sets.lock().unwrap().push(
                            SetUserRateLimitOverrideRequest::decode_from_slice(&body).unwrap(),
                        );
                        return proto(SetUserRateLimitOverrideResponse::default().encode_to_vec());
                    }
                    if path.ends_with("/ClearUserRateLimitOverride") {
                        recorded.override_clears.lock().unwrap().push(
                            ClearUserRateLimitOverrideRequest::decode_from_slice(&body).unwrap(),
                        );
                        return proto(
                            ClearUserRateLimitOverrideResponse {
                                user_id: "user-alice".into(),
                                name: "sandbox_create".into(),
                                cleared: true,
                                ..Default::default()
                            }
                            .encode_to_vec(),
                        );
                    }
                    if path.ends_with("/SetOrgRateLimitOverride") {
                        recorded.org_override_sets.lock().unwrap().push(
                            SetOrgRateLimitOverrideRequest::decode_from_slice(&body).unwrap(),
                        );
                        return proto(SetOrgRateLimitOverrideResponse::default().encode_to_vec());
                    }
                    if path.ends_with("/ClearOrgRateLimitOverride") {
                        recorded.org_override_clears.lock().unwrap().push(
                            ClearOrgRateLimitOverrideRequest::decode_from_slice(&body).unwrap(),
                        );
                        return proto(
                            ClearOrgRateLimitOverrideResponse {
                                org_id: "org-acme".into(),
                                name: "sandbox_create".into(),
                                cleared: true,
                                ..Default::default()
                            }
                            .encode_to_vec(),
                        );
                    }
                    if path.ends_with("/ListPlanDefinitions") {
                        if scenario.plans_unavailable {
                            return connect_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "unavailable",
                                "billing down",
                            );
                        }
                        return proto(
                            ListPlanDefinitionsResponse {
                                plans: vec![
                                    sample_plan("payg"),
                                    sample_plan("pro"),
                                    sample_plan("max"),
                                    sample_plan("ultra"),
                                ],
                                ..Default::default()
                            }
                            .encode_to_vec(),
                        );
                    }
                    if path.ends_with("/UpdatePlanDefinition") {
                        recorded
                            .plan_updates
                            .lock()
                            .unwrap()
                            .push(UpdatePlanDefinitionRequest::decode_from_slice(&body).unwrap());
                        return match scenario.plan_update {
                            "stale" => connect_error(
                                StatusCode::PRECONDITION_FAILED,
                                "failed_precondition",
                                "stale",
                            ),
                            "invalid" => connect_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_argument",
                                "bad rate limit",
                            ),
                            _ => proto(UpdatePlanDefinitionResponse::default().encode_to_vec()),
                        };
                    }
                    StatusCode::NOT_FOUND.into_response()
                }
            })),
        )
        .await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    (dashboard, upstream, calls)
}

struct Reply {
    status: StatusCode,
    location: String,
    body: String,
}

async fn get(dashboard: &TestServer, path: &str) -> Reply {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(format!("{}{path}", dashboard.origin))
        .header(
            header::COOKIE,
            format!("codewire.session_token=s; codewire_ssr_csrf={CSRF}"),
        )
        .send()
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let body = response.text().await.unwrap();
    Reply {
        status,
        location,
        body,
    }
}

async fn post_form(
    dashboard: &TestServer,
    path: &str,
    fields: &[(&str, &str)],
    origin: Option<&str>,
    cookie_csrf: Option<&str>,
) -> Reply {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut headers = HeaderMap::new();
    let cookie = match cookie_csrf {
        Some(token) => format!("codewire.session_token=s; codewire_ssr_csrf={token}"),
        None => "codewire.session_token=s".to_owned(),
    };
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    if let Some(origin) = origin {
        headers.insert(header::ORIGIN, origin.parse().unwrap());
    }
    let response = client
        .post(format!("{}{path}", dashboard.origin))
        .headers(headers)
        .form(fields)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let body = response.text().await.unwrap();
    Reply {
        status,
        location,
        body,
    }
}

#[tokio::test]
async fn non_admin_and_csrf_violations_are_refused_without_calling_upstreams() {
    let (dashboard, _upstream, calls) = start(Scenario {
        admin: false,
        ..ADMIN
    })
    .await;
    let page = get(&dashboard, "/admin/rate-limits/").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location, "/dashboard/");
    assert_eq!(calls.count("GetRateLimits"), 0);

    let (admin_dash, _admin_up, admin_calls) = start(ADMIN).await;
    for (path, fields) in [
        (
            GLOBAL_SET,
            vec![
                ("_csrf", "wrong"),
                ("name", "sandbox_create"),
                ("max_requests", "50"),
            ],
        ),
        (
            GLOBAL_CLEAR,
            vec![("_csrf", "wrong"), ("name", "snapshot_create")],
        ),
        (
            OVERRIDE_SET,
            vec![
                ("_csrf", "wrong"),
                ("user_id", "user-alice"),
                ("name", "sandbox_create"),
                ("max_requests", "200"),
            ],
        ),
        (
            OVERRIDE_CLEAR,
            vec![
                ("_csrf", "wrong"),
                ("user_id", "user-alice"),
                ("name", "sandbox_create"),
            ],
        ),
        (
            PLAN_UPDATE,
            vec![
                ("_csrf", "wrong"),
                ("plan_key", "pro"),
                ("expected_updated_at", VERSION),
                ("max_vcpu", "8"),
                ("max_memory_gib", "16"),
                ("max_disk_gib", "120"),
                ("max_creates_per_minute", "120"),
                ("max_creates_per_hour", "1200"),
                ("max_starts_per_minute", "120"),
            ],
        ),
        (
            ACCOUNTS_OVERRIDE_CLEAR,
            vec![
                ("_csrf", "wrong"),
                ("user_id", "user-alice"),
                ("name", "sandbox_create"),
            ],
        ),
    ] {
        let bad_csrf = post_form(&admin_dash, path, &fields, Some(ORIGIN), Some(CSRF)).await;
        assert_eq!(
            bad_csrf.status,
            StatusCode::FORBIDDEN,
            "CSRF check on {path}"
        );
        let mut valid_csrf_fields = fields.clone();
        valid_csrf_fields[0] = ("_csrf", CSRF);
        let bad_origin = post_form(
            &admin_dash,
            path,
            &valid_csrf_fields,
            Some("https://evil.invalid"),
            Some(CSRF),
        )
        .await;
        assert_eq!(
            bad_origin.status,
            StatusCode::FORBIDDEN,
            "Origin check on {path}"
        );
    }
    assert_eq!(admin_calls.count("SetGlobalRateLimit"), 0);
    assert_eq!(admin_calls.count("ClearGlobalRateLimit"), 0);
    assert_eq!(admin_calls.count("SetUserRateLimitOverride"), 0);
    assert_eq!(admin_calls.count("ClearUserRateLimitOverride"), 0);
    assert_eq!(admin_calls.count("UpdatePlanDefinition"), 0);
}

#[tokio::test]
async fn admin_rate_limits_page_renders_all_four_sections_and_handles_unavailable() {
    let (dashboard, _upstream, _calls) = start(ADMIN).await;
    let slash = get(&dashboard, "/admin/rate-limits").await;
    assert_eq!(slash.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(slash.location, "/admin/rate-limits/");

    let page = get(&dashboard, "/admin/rate-limits/").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body
            .contains("<a class=\"cw-nav-link\" href=\"/admin/rate-limits/\" aria-current=\"page\">Rate limits</a>")
    );
    assert!(page.body.contains("Global limits"));
    assert!(page.body.contains("Per-user overrides"));
    assert!(page.body.contains("Plan defaults"));
    assert!(page.body.contains("Live active windows"));
    assert!(page.body.contains("snapshot_create"));
    assert!(page.body.contains("alice@example.test"));
    assert!(page.body.contains("env_create:user-alice"));
    assert!(page.body.contains("250 / 250"));
    assert!(page.body.contains("data-plan-rate-limits-form=\"ultra\""));

    let (down, _down_up, _down_calls) = start(Scenario {
        rate_limits_unavailable: true,
        plans_unavailable: true,
        ..ADMIN
    })
    .await;
    let unavailable = get(&down, "/admin/rate-limits/").await;
    assert_eq!(unavailable.status, StatusCode::OK);
    assert!(
        unavailable
            .body
            .contains("Rate limits can&#39;t be loaded right now.")
    );
}

#[tokio::test]
async fn admin_rate_limits_mutations_forward_requests_and_accounts_shows_overrides() {
    let (dashboard, _upstream, calls) = start(ADMIN).await;

    let set_global = post_form(
        &dashboard,
        GLOBAL_SET,
        &[
            ("_csrf", CSRF),
            ("name", "snapshot_create"),
            ("max_requests", "35"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(set_global.status, StatusCode::SEE_OTHER);
    assert_eq!(
        set_global.location,
        "/admin/rate-limits/?message=global-saved&limit=snapshot_create"
    );
    assert_eq!(calls.global_sets.lock().unwrap()[0].max_requests, 35);

    let bad_count = post_form(
        &dashboard,
        GLOBAL_SET,
        &[
            ("_csrf", CSRF),
            ("name", "snapshot_create"),
            ("max_requests", "-1"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(
        bad_count.location,
        "/admin/rate-limits/?error=invalid-count"
    );
    assert_eq!(calls.global_sets.lock().unwrap().len(), 1);

    let clear_global = post_form(
        &dashboard,
        GLOBAL_CLEAR,
        &[("_csrf", CSRF), ("name", "snapshot_create")],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(
        clear_global.location,
        "/admin/rate-limits/?message=global-cleared&limit=snapshot_create"
    );
    assert_eq!(
        calls.global_clears.lock().unwrap()[0].name,
        "snapshot_create"
    );

    let set_override = post_form(
        &dashboard,
        OVERRIDE_SET,
        &[
            ("_csrf", CSRF),
            ("user_id", "user-alice"),
            ("name", "sandbox_create"),
            ("max_requests", "300"),
            ("q", "alice"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(
        set_override.location,
        "/admin/rate-limits/?message=override-saved&limit=sandbox_create&q=alice"
    );
    assert_eq!(calls.override_sets.lock().unwrap()[0].max_requests, 300);

    let update_plan = post_form(
        &dashboard,
        PLAN_UPDATE,
        &[
            ("_csrf", CSRF),
            ("plan_key", "pro"),
            ("expected_updated_at", VERSION),
            ("max_vcpu", "8"),
            ("max_memory_gib", "16"),
            ("max_disk_gib", "120"),
            ("max_concurrent_sandboxes", "5"),
            ("max_team_members", "5"),
            ("max_creates_per_minute", "150"),
            ("max_creates_per_hour", "1500"),
            ("max_starts_per_minute", "140"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(
        update_plan.location,
        "/admin/rate-limits/?message=plan-saved&plan=pro"
    );
    {
        let updates = calls.plan_updates.lock().unwrap();
        let sent = &updates[0];
        assert_eq!(sent.max_creates_per_minute, Some(150));
        assert_eq!(sent.max_creates_per_hour, Some(1500));
        assert_eq!(sent.max_starts_per_minute, Some(140));
    }

    // /admin/accounts/ surfaces active per-user overrides and allows removing them.
    let accounts = get(&dashboard, "/admin/accounts/").await;
    assert_eq!(accounts.status, StatusCode::OK);
    assert!(accounts.body.contains("Per-user rate-limit overrides"));
    assert!(accounts.body.contains("sandbox_create: 250"));

    let clear_from_accounts = post_form(
        &dashboard,
        ACCOUNTS_OVERRIDE_CLEAR,
        &[
            ("_csrf", CSRF),
            ("user_id", "user-alice"),
            ("name", "sandbox_create"),
            ("account", "user-alice"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(clear_from_accounts.status, StatusCode::SEE_OTHER);
    assert_eq!(
        clear_from_accounts.location,
        "/admin/accounts/?account=user-alice&message=rate-limit-override-cleared"
    );
    assert_eq!(calls.override_clears.lock().unwrap().len(), 1);

    let (stale_dash, _stale_up, _stale_calls) = start(Scenario {
        plan_update: "stale",
        ..ADMIN
    })
    .await;
    let stale = post_form(
        &stale_dash,
        PLAN_UPDATE,
        &[
            ("_csrf", CSRF),
            ("plan_key", "pro"),
            ("expected_updated_at", VERSION),
            ("max_vcpu", "8"),
            ("max_memory_gib", "16"),
            ("max_disk_gib", "120"),
            ("max_creates_per_minute", "150"),
            ("max_creates_per_hour", "1500"),
            ("max_starts_per_minute", "140"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(stale.location, "/admin/rate-limits/?error=plan-stale");
}

#[tokio::test]
async fn per_org_rate_limit_override_actions_on_rate_limits_and_org_detail_pages() {
    let (dashboard, _up, calls) = start(ADMIN).await;

    let page = get(&dashboard, "/admin/rate-limits/").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Per-organization overrides"));
    assert!(page.body.contains("data-org-override-form"));
    assert!(page.body.contains("Acme Lab"));
    assert!(
        page.body
            .contains("href=\"/admin/organizations/org-acme/\"")
    );
    assert!(page.body.contains("Org override"));

    // 1. Set & clear from /admin/rate-limits/
    let saved = post_form(
        &dashboard,
        ORG_OVERRIDE_SET,
        &[
            ("_csrf", CSRF),
            ("org_id", "org-acme"),
            ("name", "sandbox_create"),
            ("max_requests", "500"),
            ("org_q", "acme"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    assert_eq!(
        saved.location,
        "/admin/rate-limits/?message=org-override-saved&limit=sandbox_create&org_q=acme"
    );
    {
        let sets = calls.org_override_sets.lock().unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].org_id, "org-acme");
        assert_eq!(sets[0].name, "sandbox_create");
        assert_eq!(sets[0].max_requests, 500);
    }

    let cleared = post_form(
        &dashboard,
        ORG_OVERRIDE_CLEAR,
        &[
            ("_csrf", CSRF),
            ("org_id", "org-acme"),
            ("name", "sandbox_create"),
            ("org_q", "acme"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(cleared.status, StatusCode::SEE_OTHER);
    assert_eq!(
        cleared.location,
        "/admin/rate-limits/?message=org-override-cleared&limit=sandbox_create&org_q=acme"
    );

    // 2. Set & clear from /admin/organizations/{org_id}/
    let detail_saved = post_form(
        &dashboard,
        ORG_DETAIL_OVERRIDE_SET,
        &[
            ("_csrf", CSRF),
            ("org_id", "org-acme"),
            ("name", "sandbox_create_hourly"),
            ("max_requests", "2500"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(detail_saved.status, StatusCode::SEE_OTHER);
    assert_eq!(
        detail_saved.location,
        "/admin/organizations/org-acme/?message=rate-limit-saved"
    );

    let detail_bad = post_form(
        &dashboard,
        ORG_DETAIL_OVERRIDE_SET,
        &[
            ("_csrf", CSRF),
            ("org_id", "org-acme"),
            ("name", "sandbox_create_hourly"),
            ("max_requests", "-5"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(detail_bad.status, StatusCode::SEE_OTHER);
    assert_eq!(
        detail_bad.location,
        "/admin/organizations/org-acme/?error=rate-limit-invalid-count"
    );

    let detail_cleared = post_form(
        &dashboard,
        ORG_DETAIL_OVERRIDE_CLEAR,
        &[
            ("_csrf", CSRF),
            ("org_id", "org-acme"),
            ("name", "sandbox_create_hourly"),
        ],
        Some(ORIGIN),
        Some(CSRF),
    )
    .await;
    assert_eq!(detail_cleared.status, StatusCode::SEE_OTHER);
    assert_eq!(
        detail_cleared.location,
        "/admin/organizations/org-acme/?message=rate-limit-cleared"
    );
    assert_eq!(calls.count("SetOrgRateLimitOverride"), 2);
    assert_eq!(calls.count("ClearOrgRateLimitOverride"), 2);
}
