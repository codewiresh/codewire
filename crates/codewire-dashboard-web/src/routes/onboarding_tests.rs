use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use askama::Template as _;
use axum::{
    Router,
    body::to_bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::IntoResponse,
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::{
    console::v1::{GetBillingOverviewResponse, ListPaymentMethodsResponse},
    v1::{ListOrganizationsResponse, OrgRole, Organization, OrganizationMembership},
};

use super::*;
use crate::security::new_csrf_token;

#[derive(Default)]
struct MockBackend {
    two_factor_enabled: AtomicBool,
    onboarding_completed: AtomicBool,
    billing_enabled: AtomicBool,
    has_org: AtomicBool,
    fail_complete_onboarding: AtomicBool,
    complete_onboarding_calls: AtomicUsize,
    two_factor_enable_calls: AtomicUsize,
}

async fn spawn_mock(backend: Arc<MockBackend>) -> (AppState, tokio::task::JoinHandle<()>) {
    let router = Router::new().fallback(any(move |uri: Uri| {
        let backend = backend.clone();
        async move {
            let path = uri.path();
            if path == "/api/auth/get-session" {
                let body = serde_json::json!({
                    "user": {
                        "id": "user-1",
                        "email": "test@example.test",
                        "name": "Test User",
                        "two_factor_enabled": backend.two_factor_enabled.load(Ordering::SeqCst),
                        "onboarding_completed": backend.onboarding_completed.load(Ordering::SeqCst),
                    }
                });
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response();
            }
            if path == "/api/auth/complete-onboarding" {
                backend
                    .complete_onboarding_calls
                    .fetch_add(1, Ordering::SeqCst);
                if backend.fail_complete_onboarding.load(Ordering::SeqCst) {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"completed":true}"#,
                )
                    .into_response();
            }
            if path == "/api/auth/two-factor/enable" {
                backend
                    .two_factor_enable_calls
                    .fetch_add(1, Ordering::SeqCst);
                let mock_code = "AAAA".repeat(4);
                let body = serde_json::json!({
                    "totpUri": format!("otpauth://totp/Codewire:live?secret={mock_code}&issuer=Codewire"),
                    "secret": mock_code,
                });
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                let organizations = if backend.has_org.load(Ordering::SeqCst) {
                    vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: "org-1".into(),
                            name: "Example Org".into(),
                            slug: "example-org".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Owner.into(),
                        ..Default::default()
                    }]
                } else {
                    Vec::new()
                };
                let bytes = ListOrganizationsResponse {
                    organizations,
                    ..Default::default()
                }
                .encode_to_vec();
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response();
            }
            if path.ends_with("/GetBillingOverview") {
                let bytes = GetBillingOverviewResponse {
                    billing_enabled: backend.billing_enabled.load(Ordering::SeqCst),
                    ..Default::default()
                }
                .encode_to_vec();
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response();
            }
            if path.ends_with("/ListPaymentMethods") {
                let bytes = ListPaymentMethodsResponse::default().encode_to_vec();
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response();
            }
            StatusCode::NOT_FOUND.into_response()
        }
    }));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let state = AppState::new(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: origin.clone(),
        billing_origin: origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    (state, server)
}

fn browser_headers() -> (HeaderMap, String) {
    let csrf = new_csrf_token();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!(
            "codewire.session_token=synthetic; codewire_ssr_csrf={csrf}"
        ))
        .unwrap(),
    );
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://app.example.test"),
    );
    (headers, csrf)
}

async fn body_string(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn totp_secret_formats_grouped_and_masked() {
    let (grouped, masked) = format_totp_secret("jbswy3dpehpk3pxp");
    assert_eq!(grouped, "JBSW Y3DP EHPK 3PXP");
    assert_eq!(masked, "JBSW •••• •••• 3PXP");
}

#[test]
fn private_card_json_sets_no_store_and_vary_cookie() {
    let response = private_card_json(
        StatusCode::OK,
        CardSetupAnswer {
            client_secret: "seti_secret_test".into(),
            ..Default::default()
        },
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(response.headers().get(header::VARY).unwrap(), "Cookie");
}

#[test]
fn all_five_onboarding_templates_render_close_button_and_clickable_step_dots() {
    let chrome_with_org = |step| OnboardingChrome {
        step,
        email: "user@example.test".into(),
        org_slug: "example-org".into(),
        csrf_token: "csrf-token".into(),
    };
    let form = OrganizationFormView::default();
    let c1 = chrome_with_org(1);
    let c2 = chrome_with_org(2);
    let c3 = chrome_with_org(3);
    let c4 = chrome_with_org(4);
    let c5 = chrome_with_org(5);
    let pages = [
        (
            1,
            OnboardingWorkspaceTemplate {
                chrome: &c1,
                form: &form,
            }
            .render()
            .unwrap(),
        ),
        (
            2,
            OnboardingPlanTemplate {
                chrome: &c2,
                billing_enabled: true,
                has_payment_method: false,
                stripe_publishable_key: "",
                error: "",
            }
            .render()
            .unwrap(),
        ),
        (
            3,
            OnboardingTwoFactorTemplate {
                chrome: &c3,
                two_factor_enabled: false,
                qr_svg: "<svg></svg>",
                secret: "AAAAAAAAAAAAAAAA",
                grouped_secret: "AAAA AAAA AAAA AAAA",
                masked_secret: "AAAA •••• •••• AAAA",
                error: "",
            }
            .render()
            .unwrap(),
        ),
        (
            4,
            OnboardingCodeTemplate {
                chrome: &c4,
                github_connected: false,
                ssh_connected: false,
                error: "",
            }
            .render()
            .unwrap(),
        ),
        (
            5,
            OnboardingAiTemplate {
                chrome: &c5,
                claude_connected: false,
                codex_connected: false,
                antigravity_connected: false,
                api_key_connected: false,
            }
            .render()
            .unwrap(),
        ),
    ];
    for (step, html) in pages {
        assert!(
            html.contains(
                r#"<form class="cw-onboarding-close" method="post" action="/onboarding/_actions/dismiss">"#
            ),
            "step {step} missing dismiss form"
        );
        assert!(
            html.contains(r#"aria-label="Close onboarding""#),
            "step {step} missing close button label"
        );
        assert_eq!(
            html.matches(r#"<a class="cw-onboarding-step-dot""#).count(),
            5,
            "step {step} expected 5 clickable step dot links"
        );
        for href in [
            r#"href="/onboarding/workspace""#,
            r#"href="/example-org/onboarding/plan""#,
            r#"href="/example-org/onboarding/2fa""#,
            r#"href="/example-org/onboarding/code""#,
            r#"href="/example-org/onboarding/ai""#,
        ] {
            assert!(html.contains(href), "step {step} missing {href}");
        }
        assert_eq!(
            html.matches(r#"aria-current="step""#).count(),
            1,
            "step {step} expected exactly one active step"
        );
    }

    // A brand-new user with no organization yet gets a clickable Step 1 dot and <span> fallbacks for Steps 2-5.
    let no_org = OnboardingChrome {
        step: 1,
        email: "new@example.test".into(),
        org_slug: String::new(),
        csrf_token: "csrf-token".into(),
    };
    let html = OnboardingWorkspaceTemplate {
        chrome: &no_org,
        form: &form,
    }
    .render()
    .unwrap();
    assert_eq!(
        html.matches(r#"<a class="cw-onboarding-step-dot""#).count(),
        1
    );
    assert_eq!(
        html.matches(r#"<span class="cw-onboarding-step-dot""#)
            .count(),
        4
    );
}

#[tokio::test]
async fn workspace_page_populates_first_org_slug_for_step_dots() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        ..Default::default()
    });
    let (state, server) = spawn_mock(backend).await;
    let (headers, _) = browser_headers();
    let response = workspace_page(State(state), headers).await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert_eq!(
        html.matches(r#"<a class="cw-onboarding-step-dot""#).count(),
        5
    );
    assert!(html.contains(r#"href="/example-org/onboarding/plan""#));
    assert!(html.contains(r#"href="/example-org/onboarding/ai""#));
    server.abort();
}

#[tokio::test]
async fn dismiss_action_validates_csrf_marks_complete_best_effort_and_redirects() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        onboarding_completed: AtomicBool::new(false),
        ..Default::default()
    });
    let (state, server) = spawn_mock(backend.clone()).await;
    let (headers, csrf) = browser_headers();

    // Missing/wrong CSRF is rejected.
    let rejected = dismiss_action(
        State(state.clone()),
        headers.clone(),
        Form(crate::view::CsrfSubmission {
            csrf: "wrong".into(),
        }),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(backend.complete_onboarding_calls.load(Ordering::SeqCst), 0);

    // Valid CSRF calls complete-onboarding and redirects to /{org_slug}/sandboxes/.
    let response = dismiss_action(
        State(state.clone()),
        headers.clone(),
        Form(crate::view::CsrfSubmission { csrf: csrf.clone() }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "/example-org/sandboxes/"
    );
    assert_eq!(backend.complete_onboarding_calls.load(Ordering::SeqCst), 1);

    // Even if complete-onboarding fails and the user has no org, dismiss still redirects cleanly to /.
    backend
        .fail_complete_onboarding
        .store(true, Ordering::SeqCst);
    backend.has_org.store(false, Ordering::SeqCst);
    let fallback = dismiss_action(
        State(state),
        headers,
        Form(crate::view::CsrfSubmission { csrf }),
    )
    .await;
    assert_eq!(fallback.status(), StatusCode::SEE_OTHER);
    assert_eq!(fallback.headers().get(header::LOCATION).unwrap(), "/");
    server.abort();
}

#[tokio::test]
async fn direct_visits_to_plan_and_2fa_render_even_for_already_enrolled_users() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(true),
        billing_enabled: AtomicBool::new(false),
        ..Default::default()
    });
    let (state, server) = spawn_mock(backend.clone()).await;
    let (headers, csrf) = browser_headers();

    // GET /{slug}/onboarding/plan renders the plan cards even when billing is disabled.
    let plan = plan_page(
        State(state.clone()),
        Path("example-org".into()),
        Query(PlanQuery::default()),
        headers.clone(),
    )
    .await;
    assert_eq!(plan.status(), StatusCode::OK);
    let plan_html = body_string(plan).await;
    assert!(plan_html.contains("Choose a plan to unlock Cloud"));

    // GET /{slug}/onboarding/2fa renders an honest read-only enabled state without mutating 2FA or showing a fake setup form.
    let two_fa = two_factor_page(
        State(state.clone()),
        Path("example-org".into()),
        headers.clone(),
    )
    .await;
    assert_eq!(two_fa.status(), StatusCode::OK);
    let two_fa_html = body_string(two_fa).await;
    assert!(two_fa_html.contains("Secure your account"));
    assert!(two_fa_html.contains("Two-factor authentication is enabled on your account"));
    assert!(two_fa_html.contains(r#"href="/example-org/onboarding/code""#));
    assert!(two_fa_html.contains(r#"href="/settings/security/""#));
    assert!(!two_fa_html.contains("/setup-2fa/_actions/verify"));
    assert!(!two_fa_html.contains("data-totp-secret-display"));
    assert_eq!(backend.two_factor_enable_calls.load(Ordering::SeqCst), 0);

    // When 2FA is not yet enabled, GET /{slug}/onboarding/2fa initiates live TOTP setup.
    backend.two_factor_enabled.store(false, Ordering::SeqCst);
    let two_fa_setup = two_factor_page(
        State(state.clone()),
        Path("example-org".into()),
        headers.clone(),
    )
    .await;
    assert_eq!(two_fa_setup.status(), StatusCode::OK);
    let two_fa_setup_html = body_string(two_fa_setup).await;
    assert!(two_fa_setup_html.contains(r#"action="/setup-2fa/_actions/verify""#));
    assert!(two_fa_setup_html.contains("AAAA •••• •••• AAAA"));
    assert_eq!(backend.two_factor_enable_calls.load(Ordering::SeqCst), 1);
    backend.two_factor_enabled.store(true, Ordering::SeqCst);

    // Step 2 POST action still skips straight to /{slug}/onboarding/code when 2FA is already enabled.
    let choose = choose_plan_action(
        State(state),
        Path("example-org".into()),
        headers,
        Form(ChoosePlanSubmission {
            csrf,
            plan: "payg".into(),
        }),
    )
    .await;
    assert_eq!(choose.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        choose.headers().get(header::LOCATION).unwrap(),
        "/example-org/onboarding/code"
    );
    server.abort();
}
