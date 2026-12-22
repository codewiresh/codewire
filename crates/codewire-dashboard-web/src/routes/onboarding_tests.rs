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
    v1::{
        Credential, CredentialAuthenticationKind, CredentialStatus, ListCredentialsResponse,
        ListOrganizationsResponse, OrgRole, Organization, OrganizationMembership,
    },
};

use super::*;
use crate::{
    routes::onboarding::credentials::OnboardingCredentialDialogView,
    security::new_csrf_token,
    templates::{OnboardingAiTemplate, OnboardingCodeTemplate},
};

fn empty_dialog_view() -> OnboardingCredentialDialogView {
    OnboardingCredentialDialogView {
        active_dialog: String::new(),
        error: String::new(),
        csrf_token: "csrf-token".into(),
        navigation_query: String::new(),
        retained_name: String::new(),
        github_install_url: String::new(),
        github_installation_required: false,
        github_connection: None,
        antigravity_sign_in_code: false,
        antigravity_sign_in_url: String::new(),
    }
}

#[derive(Default)]
struct MockBackend {
    two_factor_enabled: AtomicBool,
    onboarding_completed: AtomicBool,
    billing_enabled: AtomicBool,
    has_active_plan: AtomicBool,
    has_github: AtomicBool,
    github_installation_required: AtomicBool,
    has_ai: AtomicBool,
    has_org: AtomicBool,
    has_second_org: AtomicBool,
    fail_complete_onboarding: AtomicBool,
    verify_2fa_succeeds: AtomicBool,
    complete_onboarding_calls: AtomicUsize,
    two_factor_enable_calls: AtomicUsize,
    github_complete_calls: AtomicUsize,
}

async fn spawn_mock_with_github(
    backend: Arc<MockBackend>,
    github_app_slug: &str,
    github_app_client_id: &str,
) -> (AppState, String, tokio::task::JoinHandle<()>) {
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
            if path == "/api/auth/sign-in" {
                let body = serde_json::json!({
                    "user": {
                        "id": "user-1",
                        "email": "test@example.test",
                        "name": "Test User",
                        "two_factor_enabled": backend.two_factor_enabled.load(Ordering::SeqCst),
                        "onboarding_completed": backend.onboarding_completed.load(Ordering::SeqCst),
                    },
                    "session": {
                        "id": "sess-1",
                        "expires_at": "2099-01-01T00:00:00Z",
                    }
                });
                return (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (
                            header::SET_COOKIE,
                            "codewire.session_token=synthetic; Path=/; HttpOnly; SameSite=Lax",
                        ),
                    ],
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
                    "backupCodes": ["CODE-1", "CODE-2"],
                });
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response();
            }
            if path == "/api/auth/two-factor/verify" {
                if backend.verify_2fa_succeeds.load(Ordering::SeqCst) {
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"enabled":true}"#,
                    )
                        .into_response();
                }
                return (
                    StatusCode::BAD_REQUEST,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"error":"invalid code"}"#,
                )
                    .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                let mut organizations = Vec::new();
                if backend.has_org.load(Ordering::SeqCst) {
                    organizations.push(OrganizationMembership {
                        organization: Some(Organization {
                            id: "6bf8d155e84c4fc5b479b17022fe41dd".into(),
                            name: "Example Org".into(),
                            slug: "example-org".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Owner.into(),
                        ..Default::default()
                    });
                }
                if backend.has_second_org.load(Ordering::SeqCst) {
                    organizations.push(OrganizationMembership {
                        organization: Some(Organization {
                            id: "7bf8d155e84c4fc5b479b17022fe41de".into(),
                            name: "Second Org".into(),
                            slug: "second-org".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Owner.into(),
                        ..Default::default()
                    });
                }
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
            if path.ends_with("/ListCredentials") {
                let mut credentials = Vec::new();
                if backend.has_github.load(Ordering::SeqCst) {
                    credentials.push(Credential {
                        id: "cred-gh".into(),
                        provider: "github".into(),
                        authentication_kind: CredentialAuthenticationKind::Oauth.into(),
                        status: CredentialStatus::Active.into(),
                        ..Default::default()
                    });
                }
                if backend.has_ai.load(Ordering::SeqCst) {
                    credentials.push(Credential {
                        id: "cred-ai".into(),
                        provider: "claude".into(),
                        authentication_kind: CredentialAuthenticationKind::ClaudeSignIn.into(),
                        status: CredentialStatus::Active.into(),
                        ..Default::default()
                    });
                }
                let bytes = ListCredentialsResponse {
                    credentials,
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
            if path.ends_with("/CreateOrganization")
                || path.ends_with("/ListEnvironments")
                || path.ends_with("/ListCredentialProfiles")
                || path.ends_with("/ListSecretProjects")
                || path.ends_with("/ListPresets")
                || path.ends_with("/ListUserSecrets")
            {
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    Vec::<u8>::new(),
                )
                    .into_response();
            }
            if path.ends_with("/CompleteGithubAppAuthorization") {
                backend.github_complete_calls.fetch_add(1, Ordering::SeqCst);
                if backend.github_installation_required.load(Ordering::SeqCst) {
                    use base64::Engine as _;
                    let detail = codewire_proto::google::rpc::ErrorInfo {
                        domain: "codewire.sh".into(),
                        reason: "CREDENTIAL_GITHUB_INSTALLATION_REQUIRED".into(),
                        ..Default::default()
                    }
                    .encode_to_vec();
                    let body = serde_json::json!({
                        "code": "failed_precondition",
                        "message": "github app installation required",
                        "details": [{
                            "type": "google.rpc.ErrorInfo",
                            "value": base64::engine::general_purpose::STANDARD_NO_PAD.encode(detail),
                        }],
                    })
                    .to_string();
                    return (
                        StatusCode::PRECONDITION_FAILED,
                        [(header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                        .into_response();
                }
                let bytes = codewire_proto::codewire::v1::CompleteGithubAppAuthorizationResponse {
                    credential: Some(Credential {
                        id: "00000000-0000-4000-8000-000000000001".into(),
                        name: "octocat".into(),
                        provider: "github".into(),
                        authentication_kind: CredentialAuthenticationKind::Oauth.into(),
                        status: CredentialStatus::Active.into(),
                        account_hint: Some("octocat".into()),
                        revocation_generation: 1,
                        ..Default::default()
                    })
                    .into(),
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
                let has_plan = backend.has_active_plan.load(Ordering::SeqCst);
                let bytes = GetBillingOverviewResponse {
                    billing_enabled: backend.billing_enabled.load(Ordering::SeqCst),
                    plan: if has_plan { "pro".into() } else { String::new() },
                    status: if has_plan {
                        "active".into()
                    } else {
                        String::new()
                    },
                    active_subscriptions: i32::from(has_plan),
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
        browser_api_origin: "https://app.example.test".into(),
        billing_origin: origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: github_app_slug.into(),
        github_app_client_id: github_app_client_id.into(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    (state, origin, server)
}

async fn spawn_mock(backend: Arc<MockBackend>) -> (AppState, tokio::task::JoinHandle<()>) {
    let (state, _, server) = spawn_mock_with_github(backend, "", "").await;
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
        step_done: [true, true, true, false, false, false],
        org_only: false,
        i18n: Default::default(),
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
                credit_balance: None,
                signup_credit: None,
                waiting_activation: false,
                selected_plan: "",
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
                return_to: "/example-org/onboarding/code",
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
                page: &empty_dialog_view(),
                github_connected: false,
                ssh_connected: false,
                message: "",
            }
            .render()
            .unwrap(),
        ),
        (
            5,
            OnboardingAiTemplate {
                chrome: &c5,
                page: &empty_dialog_view(),
                claude_connected: false,
                codex_connected: false,
                antigravity_connected: false,
                api_key_connected: false,
                message: "",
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
            6,
            "step {step} expected 6 clickable step dot links"
        );
        for href in [
            r#"href="/onboarding/workspace""#,
            r#"href="/example-org/onboarding/plan""#,
            r#"href="/example-org/onboarding/2fa""#,
            r#"href="/example-org/onboarding/code""#,
            r#"href="/example-org/onboarding/ai""#,
            r#"href="/example-org/onboarding/cli""#,
        ] {
            assert!(html.contains(href), "step {step} missing {href}");
        }
        assert_eq!(
            html.matches(r#"aria-current="step""#).count(),
            1,
            "step {step} expected exactly one active step"
        );
    }

    // A brand-new user with no organization yet gets a clickable Step 1 dot and <span> fallbacks for Steps 2-6.
    let no_org = OnboardingChrome {
        step: 1,
        email: "new@example.test".into(),
        org_slug: String::new(),
        csrf_token: "csrf-token".into(),
        step_done: [false; 6],
        org_only: false,
        i18n: Default::default(),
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
        5
    );

    // Step 3 dot stays unfinished on Step 4/5 while two_factor_enabled is false.
    let skipped_2fa = OnboardingChrome {
        step: 4,
        email: "user@example.test".into(),
        org_slug: "example-org".into(),
        csrf_token: "csrf-token".into(),
        step_done: [true, true, false, false, false, false],
        org_only: false,
        i18n: Default::default(),
    };
    let step4_html = OnboardingCodeTemplate {
        chrome: &skipped_2fa,
        page: &empty_dialog_view(),
        github_connected: false,
        ssh_connected: false,
        message: "",
    }
    .render()
    .unwrap();
    assert!(step4_html.contains("Connect GitHub, Git, and SSH"));
    assert!(!step4_html.contains("Connect your code"));
    assert!(step4_html.contains(
        r#"href="/example-org/onboarding/2fa" aria-label="Step 3: Secure your account"></a>"#
    ));
    assert!(
        step4_html.contains(r#"action="/example-org/onboarding/code/_actions/github/authorize""#)
    );
}

#[tokio::test]
async fn workspace_page_routes_existing_org_users_to_first_incomplete_step() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(false),
        billing_enabled: AtomicBool::new(true),
        ..Default::default()
    });
    let (state, server) = spawn_mock(backend.clone()).await;
    let (headers, _) = browser_headers();

    // Without an organization, Step 1 renders normally.
    let response = workspace_page(State(state.clone()), headers.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert!(html.contains("Name your organization"));

    // Once an org exists without a plan, Step 1 routes directly to Step 2.
    backend.has_org.store(true, Ordering::SeqCst);
    let redirect_plan = workspace_page(State(state), headers).await;
    assert_eq!(redirect_plan.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        redirect_plan.headers().get(header::LOCATION).unwrap(),
        "/example-org/onboarding/plan"
    );
    server.abort();
}

#[tokio::test]
async fn dismiss_action_validates_csrf_preserves_2fa_gate_and_lands_on_real_org_route() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(false),
        onboarding_completed: AtomicBool::new(false),
        ..Default::default()
    });
    let (state, origin, server) = spawn_mock_with_github(backend.clone(), "", "").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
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
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (headers, csrf) = browser_headers();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");

    // Missing/wrong CSRF is rejected.
    let rejected = dismiss_action(
        State(state.clone()),
        headers.clone(),
        Form(DismissSubmission {
            csrf: "wrong".into(),
            org: String::new(),
        }),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(backend.complete_onboarding_calls.load(Ordering::SeqCst), 0);

    // Dismissing BEFORE 2FA does NOT mark onboarding complete; landing on /example-org/ enforces 2FA and re-opens 2FA onboarding.
    let pre_2fa = dismiss_action(
        State(state.clone()),
        headers.clone(),
        Form(DismissSubmission {
            csrf: csrf.clone(),
            org: "example-org".into(),
        }),
    )
    .await;
    assert_eq!(pre_2fa.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        pre_2fa.headers().get(header::LOCATION).unwrap(),
        "/example-org/"
    );
    assert_eq!(backend.complete_onboarding_calls.load(Ordering::SeqCst), 0);

    let gated = client
        .get(format!("{web_origin}/example-org/"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gated.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        gated.headers()[header::LOCATION],
        "/setup-2fa?return_to=%2Fexample-org%2F"
    );

    // Dismissing AFTER 2FA marks complete and lands on /example-org/, which is a real 200 OK route (never 404).
    backend.two_factor_enabled.store(true, Ordering::SeqCst);
    let post_2fa = dismiss_action(
        State(state.clone()),
        headers.clone(),
        Form(DismissSubmission {
            csrf: csrf.clone(),
            org: "example-org".into(),
        }),
    )
    .await;
    assert_eq!(post_2fa.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        post_2fa.headers().get(header::LOCATION).unwrap(),
        "/example-org/"
    );
    assert_eq!(backend.complete_onboarding_calls.load(Ordering::SeqCst), 1);

    let org_home = client
        .get(format!("{web_origin}/example-org/"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(org_home.status(), StatusCode::OK);

    // Even if complete-onboarding fails and the user has no org, dismiss still redirects cleanly to /.
    backend
        .fail_complete_onboarding
        .store(true, Ordering::SeqCst);
    backend.has_org.store(false, Ordering::SeqCst);
    let fallback = dismiss_action(
        State(state),
        headers,
        Form(DismissSubmission {
            csrf,
            org: String::new(),
        }),
    )
    .await;
    assert_eq!(fallback.status(), StatusCode::SEE_OTHER);
    assert_eq!(fallback.headers().get(header::LOCATION).unwrap(), "/");
    web.abort();
    server.abort();
}

#[tokio::test]
async fn plan_and_2fa_skip_completed_steps_and_render_incomplete_steps() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(false),
        billing_enabled: AtomicBool::new(true),
        has_active_plan: AtomicBool::new(false),
        ..Default::default()
    });
    let (state, server) = spawn_mock(backend.clone()).await;
    let (headers, csrf) = browser_headers();

    // GET /{slug}/onboarding/plan renders the plan cards when billing is enabled and no plan is chosen yet.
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

    // When 2FA is not yet enabled, GET /{slug}/onboarding/2fa initiates live TOTP setup.
    let two_fa_setup = two_factor_page(
        State(state.clone()),
        Path("example-org".into()),
        Query(TwoFactorQuery::default()),
        headers.clone(),
    )
    .await;
    assert_eq!(two_fa_setup.status(), StatusCode::OK);
    let two_fa_setup_html = body_string(two_fa_setup).await;
    assert!(two_fa_setup_html.contains(r#"action="/setup-2fa/_actions/verify""#));
    assert!(two_fa_setup_html.contains("AAAA •••• •••• AAAA"));
    assert_eq!(backend.two_factor_enable_calls.load(Ordering::SeqCst), 1);

    // Once plan + 2FA are already done, visiting /onboarding/plan or /onboarding/2fa skips straight to /onboarding/code without mutating 2FA.
    backend.has_active_plan.store(true, Ordering::SeqCst);
    backend.two_factor_enabled.store(true, Ordering::SeqCst);
    let plan_skip = plan_page(
        State(state.clone()),
        Path("example-org".into()),
        Query(PlanQuery::default()),
        headers.clone(),
    )
    .await;
    assert_eq!(plan_skip.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        plan_skip.headers().get(header::LOCATION).unwrap(),
        "/example-org/onboarding/code"
    );

    let two_fa_skip = two_factor_page(
        State(state.clone()),
        Path("example-org".into()),
        Query(TwoFactorQuery::default()),
        headers.clone(),
    )
    .await;
    assert_eq!(two_fa_skip.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        two_fa_skip.headers().get(header::LOCATION).unwrap(),
        "/example-org/onboarding/code"
    );
    assert_eq!(backend.two_factor_enable_calls.load(Ordering::SeqCst), 1);

    // Step 2 POST action skips straight to /{slug}/onboarding/code when 2FA is already enabled and billing is disabled.
    backend.billing_enabled.store(false, Ordering::SeqCst);
    let choose = choose_plan_action(
        State(state),
        Path("example-org".into()),
        headers,
        Form(ChoosePlanSubmission {
            csrf,
            plan: "payg".into(),
            flow: String::new(),
            return_to: String::new(),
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

#[tokio::test]
async fn first_run_sign_in_starts_at_workspace_and_2fa_enforced_routes_reopen_onboarding_2fa() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(false),
        two_factor_enabled: AtomicBool::new(false),
        onboarding_completed: AtomicBool::new(false),
        ..Default::default()
    });
    let (_, origin, mock) = spawn_mock_with_github(backend.clone(), "", "").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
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
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let csrf = new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");

    // 1. First-run sign-in (onboarding_completed=false, 2FA off) goes to /dashboard/ -> /onboarding/workspace, never /setup-2fa.
    let sign_in = client
        .post(format!("{web_origin}/login/_actions/sign-in"))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={csrf}&email=test%40example.test&password=pass"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(sign_in.status(), StatusCode::SEE_OTHER);
    assert_eq!(sign_in.headers()[header::LOCATION], "/dashboard/");

    let dash = client
        .get(format!("{web_origin}/dashboard/"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(dash.status(), StatusCode::SEE_OTHER);
    assert_eq!(dash.headers()[header::LOCATION], "/onboarding/workspace");

    // 2. Direct /setup-2fa?return_to=%2Fdashboard%2F for a first-run user with no org also routes to /onboarding/workspace.
    let pre_org = client
        .get(format!("{web_origin}/setup-2fa?return_to=%2Fdashboard%2F"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(pre_org.status(), StatusCode::SEE_OTHER);
    assert_eq!(pre_org.headers()[header::LOCATION], "/onboarding/workspace");

    // 3. Once the user has an org, hitting a 2FA-enforced route or /setup-2fa re-opens /{slug}/onboarding/2fa.
    backend.has_org.store(true, Ordering::SeqCst);
    let gated = client
        .get(format!("{web_origin}/setup-2fa?return_to=%2Fsettings%2F"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gated.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        gated.headers()[header::LOCATION],
        "/example-org/onboarding/2fa?return_to=%2Fsettings%2F"
    );

    // 4. Invalid 6-digit code re-renders the onboarding 2FA design (never legacy setup-two-factor.html).
    let bad_code = client
        .post(format!("{web_origin}/setup-2fa/_actions/verify"))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={csrf}&return_to=%2Fexample-org%2Fonboarding%2Fcode&code=000000"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_code.status(), StatusCode::BAD_REQUEST);
    let bad_html = bad_code.text().await.unwrap();
    assert!(bad_html.contains(r#"data-route="onboarding-2fa""#));
    assert!(bad_html.contains("data-totp-secret-display"));
    assert!(bad_html.contains(r#"class="cw-onboarding-notice" data-tone="error" role="alert""#));
    assert!(!bad_html.contains(r#"data-route="setup-two-factor""#));

    // 5. Already-onboarded user with no org hitting /setup-2fa renders the onboarding 2FA design directly.
    backend.has_org.store(false, Ordering::SeqCst);
    backend.onboarding_completed.store(true, Ordering::SeqCst);
    let no_org_setup = client
        .get(format!("{web_origin}/setup-2fa?return_to=%2Fdashboard%2F"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(no_org_setup.status(), StatusCode::OK);
    let no_org_html = no_org_setup.text().await.unwrap();
    assert!(no_org_html.contains(r#"data-route="onboarding-2fa""#));
    assert!(no_org_html.contains("data-totp-secret-display"));

    web.abort();
    mock.abort();
}

#[tokio::test]
async fn already_onboarded_new_org_routes_to_plan_only_and_finishes_on_org_home() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        has_second_org: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(true),
        onboarding_completed: AtomicBool::new(true),
        billing_enabled: AtomicBool::new(true),
        has_active_plan: AtomicBool::new(false),
        ..Default::default()
    });
    let (state, origin, mock) = spawn_mock_with_github(backend.clone(), "", "").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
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
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (headers, csrf) = browser_headers();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");

    // 1. POST /organizations/_actions/create routes to /{slug}/onboarding/plan?flow=org.
    let created = client
        .post(format!("{web_origin}/organizations/_actions/create"))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}&name=Second+Org&slug=second-org"))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        created.headers()[header::LOCATION],
        "/second-org/onboarding/plan?flow=org"
    );

    // 2. GET /second-org/onboarding/plan?flow=org shows 2-step stepper and Skip link to /second-org/.
    let plan = plan_page(
        State(state.clone()),
        Path("second-org".into()),
        Query(PlanQuery {
            flow: "org".into(),
            ..Default::default()
        }),
        headers.clone(),
    )
    .await;
    assert_eq!(plan.status(), StatusCode::OK);
    let plan_html = body_string(plan).await;
    assert!(plan_html.contains(r#"aria-label="Step 2 of 2""#));
    assert!(plan_html.contains(r#"href="/second-org/" data-umami-event="onboarding-plan-skip" data-umami-event-location="page">Skip for now</a>"#));
    assert!(plan_html.contains(r#"name="flow" value="org""#));
    assert!(!plan_html.contains("/onboarding/2fa"));
    assert!(!plan_html.contains("/onboarding/code"));
    assert!(!plan_html.contains("/onboarding/ai"));

    // 3. Choosing a plan in org-only flow lands directly on /second-org/.
    backend.billing_enabled.store(false, Ordering::SeqCst);
    let chosen = choose_plan_action(
        State(state.clone()),
        Path("second-org".into()),
        headers.clone(),
        Form(ChoosePlanSubmission {
            csrf: csrf.clone(),
            plan: "payg".into(),
            flow: "org".into(),
            return_to: String::new(),
        }),
    )
    .await;
    assert_eq!(chosen.status(), StatusCode::SEE_OTHER);
    assert_eq!(chosen.headers()[header::LOCATION], "/second-org/");

    // 4. Dismissing from /second-org/onboarding/plan?flow=org also lands on /second-org/ (not example-org).
    let dismissed = dismiss_action(
        State(state),
        headers,
        Form(DismissSubmission {
            csrf,
            org: "second-org".into(),
        }),
    )
    .await;
    assert_eq!(dismissed.status(), StatusCode::SEE_OTHER);
    assert_eq!(dismissed.headers()[header::LOCATION], "/second-org/");

    web.abort();
    mock.abort();
}

#[tokio::test]
async fn onboarding_code_step_starts_github_oauth_directly_and_callback_returns_to_step() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(true),
        onboarding_completed: AtomicBool::new(false),
        ..Default::default()
    });
    let (_, origin, mock) =
        spawn_mock_with_github(backend.clone(), "codewire-dev", "Iv1.testclient").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
        billing_origin: origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: "codewire-dev".into(),
        github_app_client_id: "Iv1.testclient".into(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let csrf = new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");

    // 1. Step 4 allows form-action to https://github.com and renders direct POST form + updated copy.
    let page = client
        .get(format!("{web_origin}/example-org/onboarding/code"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("form-action 'self' https://github.com"));
    let html = page.text().await.unwrap();
    assert!(html.contains("Connect GitHub, Git, and SSH"));
    assert!(!html.contains("Connect your code"));
    assert!(html.contains(r#"action="/example-org/onboarding/code/_actions/github/authorize""#));
    assert!(html.contains(r#"action="/example-org/onboarding/code/_actions/github/install""#));

    // 2. Posting Connect GitHub redirects straight to GitHub OAuth with the browser-bound callback cookie.
    let auth = client
        .post(format!(
            "{web_origin}/example-org/onboarding/code/_actions/github/authorize"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}"))
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::SEE_OTHER);
    let location = auth.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(location.starts_with("https://github.com/login/oauth/authorize?"));
    let parsed = url::Url::parse(&location).unwrap();
    let oauth_state = parsed
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let auth_cookie = auth
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("codewire_github_app_authorization="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let return_cookie = auth
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("codewire_onboarding_github_return="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // 3. GitHub callback advances directly to Step 5 (/example-org/onboarding/ai) with confirmation.
    let callback = client
        .get(format!(
            "{web_origin}/api/v1/github/oauth/callback?code=gh-code-123&state={oauth_state}"
        ))
        .header(
            header::COOKIE,
            format!("{cookie}; {auth_cookie}; {return_cookie}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        callback.headers()[header::LOCATION],
        "/example-org/onboarding/ai?message=github-app-connected"
    );
    assert!(
        callback
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.starts_with("codewire_onboarding_github_return=") && v.contains("Max-Age=0"))
    );
    assert_eq!(backend.github_complete_calls.load(Ordering::SeqCst), 1);

    // 4. GitHub App Setup URL return without an install cookie: `install` routes back to Step 4,
    // while `update` (returning from pending-permissions approval) advances to Step 5.
    let setup_return = client
        .get(format!(
            "{web_origin}/settings/credentials/?setup_action=install&installation_id=42"
        ))
        .header(header::COOKIE, format!("{cookie}; {return_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_return.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        setup_return.headers()[header::LOCATION],
        "/example-org/onboarding/code?message=github-app-installed"
    );
    let update_return = client
        .get(format!(
            "{web_origin}/settings/credentials/?setup_action=update&installation_id=42"
        ))
        .header(header::COOKIE, format!("{cookie}; {return_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(update_return.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        update_return.headers()[header::LOCATION],
        "/example-org/onboarding/ai?message=github-permissions-updated"
    );

    // 5. Missing/expired callback state returns to Step 4's inline #connect-github dialog instead of Settings.
    let expired = client
        .get(format!(
            "{web_origin}/api/v1/github/oauth/callback?code=gh-code-123&state=wrong-state"
        ))
        .header(header::COOKIE, format!("{cookie}; {return_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        expired.headers()[header::LOCATION],
        "/example-org/onboarding/code?error=github-app-failed&dialog=connect-github"
    );

    web.abort();
    mock.abort();
}

#[tokio::test]
async fn onboarding_github_missing_installation_chains_install_then_advances_to_step_5() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(true),
        onboarding_completed: AtomicBool::new(false),
        github_installation_required: AtomicBool::new(true),
        ..Default::default()
    });
    let (_, origin, mock) =
        spawn_mock_with_github(backend.clone(), "codewire-dev", "Iv1.testclient").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
        billing_origin: origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: "codewire-dev".into(),
        github_app_client_id: "Iv1.testclient".into(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let csrf = new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");
    let cookie_pair = |response: &reqwest::Response, prefix: &str| {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(prefix))
            .map(|v| v.split(';').next().unwrap().to_owned())
    };

    // 1. User clicks Continue to GitHub on Step 4 -> OAuth callback gets
    // CREDENTIAL_GITHUB_INSTALLATION_REQUIRED -> automatically redirects
    // straight to GitHub App installation with session-bound install cookie.
    let auth = client
        .post(format!(
            "{web_origin}/example-org/onboarding/code/_actions/github/authorize"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}"))
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::SEE_OTHER);
    let initial_state = url::Url::parse(auth.headers()[header::LOCATION].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let initial_auth_cookie = cookie_pair(&auth, "codewire_github_app_authorization=").unwrap();
    let return_cookie = cookie_pair(&auth, "codewire_onboarding_github_return=").unwrap();

    let first_callback = client
        .get(format!(
            "{web_origin}/api/v1/github/oauth/callback?code=gh-code-123&state={initial_state}"
        ))
        .header(
            header::COOKIE,
            format!("{cookie}; {initial_auth_cookie}; {return_cookie}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(first_callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        first_callback.headers()[header::LOCATION],
        "https://github.com/apps/codewire-dev/installations/new"
    );
    let install_cookie = cookie_pair(&first_callback, "codewire_github_app_install=").unwrap();

    // 2. GitHub redirects to Setup URL (?setup_action=install) -> Codewire
    // consumes install cookie and chains directly into post-install OAuth.
    let setup_return = client
        .get(format!(
            "{web_origin}/settings/credentials/?setup_action=install&installation_id=42"
        ))
        .header(
            header::COOKIE,
            format!("{cookie}; {install_cookie}; {return_cookie}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(setup_return.status(), StatusCode::SEE_OTHER);
    let chained_url =
        url::Url::parse(setup_return.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    assert_eq!(
        chained_url.origin().ascii_serialization(),
        "https://github.com"
    );
    assert_eq!(chained_url.path(), "/login/oauth/authorize");
    let chained_state = chained_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let chained_auth_cookie =
        cookie_pair(&setup_return, "codewire_github_app_authorization=").unwrap();

    // 3. One-hop anti-loop guard: if the post-install callback STILL sees no
    // installation, it stops on Step 4 with the error dialog instead of looping.
    let second_uninstalled = client
        .get(format!(
            "{web_origin}/api/v1/github/oauth/callback?code=gh-code-456&state={chained_state}"
        ))
        .header(
            header::COOKIE,
            format!("{cookie}; {chained_auth_cookie}; {return_cookie}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(second_uninstalled.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        second_uninstalled.headers()[header::LOCATION],
        "/example-org/onboarding/code?error=github-installation-required&dialog=connect-github"
    );

    // 4. The reopened Step 4 error dialog promotes Install GitHub App as primary.
    let error_step = client
        .get(format!(
            "{web_origin}/example-org/onboarding/code?error=github-installation-required&dialog=connect-github"
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(error_step.status(), StatusCode::OK);
    let error_html = error_step.text().await.unwrap();
    assert!(
        error_html.contains("Install the Codewire GitHub App for your account or organization")
    );
    assert!(error_html.contains("Install GitHub App"));
    assert!(error_html.contains(r#"form="install-github-app-form" autofocus"#));

    // 5. Once the user installs the App, the chained post-install callback
    // advances directly to Step 5 (/example-org/onboarding/ai).
    backend
        .github_installation_required
        .store(false, Ordering::SeqCst);
    let finished = client
        .get(format!(
            "{web_origin}/api/v1/github/oauth/callback?code=gh-code-789&state={chained_state}"
        ))
        .header(
            header::COOKIE,
            format!("{cookie}; {chained_auth_cookie}; {return_cookie}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(finished.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        finished.headers()[header::LOCATION],
        "/example-org/onboarding/ai?message=github-app-connected"
    );

    // 6. Explicit POST /{slug}/onboarding/code/_actions/github/install sets the
    // install cookie and redirects to GitHub App installation; returning with
    // setup_action=request (pending org admin approval) stops cleanly on Step 4.
    let explicit_install = client
        .post(format!(
            "{web_origin}/example-org/onboarding/code/_actions/github/install"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}"))
        .send()
        .await
        .unwrap();
    assert_eq!(explicit_install.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        explicit_install.headers()[header::LOCATION],
        "https://github.com/apps/codewire-dev/installations/new"
    );
    let explicit_cookie = cookie_pair(&explicit_install, "codewire_github_app_install=").unwrap();
    let requested = client
        .get(format!(
            "{web_origin}/settings/credentials/?setup_action=request"
        ))
        .header(header::COOKIE, format!("{cookie}; {explicit_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(requested.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        requested.headers()[header::LOCATION],
        "/example-org/onboarding/code?error=github-installation-required&dialog=connect-github"
    );

    web.abort();
    mock.abort();
}

#[tokio::test]
async fn onboarding_entry_and_dashboard_route_deterministically_from_live_state() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(false),
        billing_enabled: AtomicBool::new(true),
        has_active_plan: AtomicBool::new(false),
        two_factor_enabled: AtomicBool::new(false),
        has_github: AtomicBool::new(false),
        has_ai: AtomicBool::new(false),
        onboarding_completed: AtomicBool::new(false),
        ..Default::default()
    });
    let (_, origin, mock) = spawn_mock_with_github(backend.clone(), "", "").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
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
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let csrf = new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");

    // Helper: assert /onboarding, /onboarding/, and /dashboard/ all land on expected target.
    let assert_entry = |expected: &'static str| {
        let client = &client;
        let web_origin = &web_origin;
        let cookie = &cookie;
        async move {
            for path in ["/onboarding", "/onboarding/", "/dashboard/"] {
                let res = client
                    .get(format!("{web_origin}{path}"))
                    .header(header::COOKIE, cookie)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::SEE_OTHER, "path={path}");
                assert_eq!(res.headers()[header::LOCATION], expected, "path={path}");
            }
        }
    };

    // State 0: no org -> Step 1 (/onboarding/workspace).
    assert_entry("/onboarding/workspace").await;

    // State 1: org exists, no plan -> Step 2 (/{slug}/onboarding/plan).
    backend.has_org.store(true, Ordering::SeqCst);
    assert_entry("/example-org/onboarding/plan").await;

    // State 2: org + active plan, no 2FA -> Step 3 (/{slug}/onboarding/2fa).
    backend.has_active_plan.store(true, Ordering::SeqCst);
    assert_entry("/example-org/onboarding/2fa").await;

    // State 3: org + active plan + 2FA, no GitHub/SSH -> Step 4 (/{slug}/onboarding/code).
    backend.two_factor_enabled.store(true, Ordering::SeqCst);
    assert_entry("/example-org/onboarding/code").await;

    // State 4: org + active plan + 2FA + GitHub, no AI -> Step 5 (/{slug}/onboarding/ai).
    // Crucially, NEVER bounces back to /onboarding/plan, /onboarding/2fa, or /onboarding/code!
    backend.has_github.store(true, Ordering::SeqCst);
    assert_entry("/example-org/onboarding/ai").await;
    for completed_url in [
        "/onboarding/workspace",
        "/example-org/onboarding/plan",
        "/example-org/onboarding/2fa",
        "/example-org/onboarding/code",
    ] {
        let res = client
            .get(format!("{web_origin}{completed_url}"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "url={completed_url}");
        assert_eq!(
            res.headers()[header::LOCATION],
            "/example-org/onboarding/ai",
            "url={completed_url}"
        );
    }

    // Step 5 renders accurate live step_done dots (1..=4 done, 5 current).
    let ai_page_res = client
        .get(format!("{web_origin}/example-org/onboarding/ai"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(ai_page_res.status(), StatusCode::OK);
    let ai_html = ai_page_res.text().await.unwrap();
    assert_eq!(ai_html.matches(r#"data-state="done""#).count(), 4);
    assert_eq!(ai_html.matches(r#"data-state="current""#).count(), 1);
    assert!(ai_html.contains(r#"data-dialog-open="add-claude-subscription-token""#));
    assert!(ai_html.contains(r#"data-dialog-open="connect-codex""#));
    assert!(ai_html.contains(r#"data-dialog-open="add-antigravity-sign-in""#));
    assert!(ai_html.contains(r#"data-dialog-open="add-api-key""#));
    assert!(ai_html.contains(
        r#"action="/settings/credentials/_actions/credentials/claude-subscription-token/add?onboarding=ai&#38;org=example-org""#
    ));
    assert!(!ai_html.contains(r#"href="/settings/credentials/"#));
    assert!(!ai_html.contains("add-claude-sign-in"));

    // POST /{slug}/onboarding/_actions/complete lands on /example-org/ (real 200 OK route, NOT /sandboxes/).
    let completed = client
        .post(format!(
            "{web_origin}/example-org/onboarding/_actions/complete"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}"))
        .send()
        .await
        .unwrap();
    assert_eq!(completed.status(), StatusCode::SEE_OTHER);
    assert_eq!(completed.headers()[header::LOCATION], "/example-org/");

    // State 5: all 5 steps complete (including AI) -> /onboarding, /onboarding/, /dashboard/ land cleanly on /example-org/ (200 OK).
    backend.has_ai.store(true, Ordering::SeqCst);
    assert_entry("/example-org/").await;
    let org_home = client
        .get(format!("{web_origin}/example-org/"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(org_home.status(), StatusCode::OK);

    // Unauthenticated GET /onboarding redirects to /login?return_to=%2Fonboarding.
    let unauth = client
        .get(format!("{web_origin}/onboarding"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        unauth.headers()[header::LOCATION],
        "/login?return_to=%2Fonboarding"
    );

    web.abort();
    mock.abort();
}

#[test]
fn capacity_gated_onboarding_templates_match_approved_copy_and_skip_options() {
    use crate::templates::{
        OnboardingCliTemplate, OnboardingWaitingTemplate, OnboardingWelcomeTemplate,
    };
    let make_chrome = |step| OnboardingChrome {
        step,
        email: "founder@example.test".into(),
        org_slug: "acme".into(),
        csrf_token: "csrf-token".into(),
        step_done: [false; 6],
        org_only: false,
        i18n: Default::default(),
    };

    let c0 = make_chrome(0);
    let welcome = OnboardingWelcomeTemplate { chrome: &c0 }.render().unwrap();
    assert!(welcome.contains("Welcome to Codewire"));
    assert!(welcome.contains("scaling up our capacity"));
    assert!(welcome.contains("founder@example.test"));
    assert!(!welcome.contains("cw-badge"));

    let c2 = make_chrome(2);
    let plan = OnboardingPlanTemplate {
        chrome: &c2,
        billing_enabled: true,
        has_payment_method: false,
        credit_balance: None,
        signup_credit: Some("$20"),
        waiting_activation: true,
        selected_plan: "pro",
        stripe_publishable_key: "pk_test_synthetic",
        error: "",
    }
    .render()
    .unwrap();
    assert!(plan.contains("$0 charged today"));
    assert!(plan.contains("Add a card to unlock $20 free compute credit when activated"));
    assert!(plan.contains("Add a card to unlock $20 free credit"));
    assert!(
        plan.contains("Skip for now — browse or use local VMs (cloud sandboxes require a plan)")
    );
    assert!(plan.contains("Skip adding a card"));
    assert!(plan.contains("cw-onboarding-plan--selected"));
    assert!(plan.contains(r#"data-tone="info">Selected</span>"#));
    assert!(plan.contains(r#"data-umami-event="onboarding-plan-select""#));
    assert!(plan.contains(r#"data-umami-event="onboarding-plan-skip""#));
    assert!(plan.contains(r#"data-card-waiting="true""#));
    assert!(plan.contains(r#"data-card-plan="pro""#));
    assert!(plan.contains(r#"data-card-plan="max""#));
    assert!(plan.contains(r#"data-card-plan="payg""#));
    assert!(plan.contains(r#"/assets/codewire/routes/billing-admin-v1.css"#));
    assert!(!plan.contains("SetupIntent"));
    assert!(!plan.contains("setup intent"));

    // Active account eligible for $20 credit on first card (#7411):
    // Step 2 invites adding a card to unlock $20 free compute credit ($0 charged
    // today), PAYG opens the card modal, and both skip actions stay available
    // for browsing or local VMs.
    let active_offer = OnboardingPlanTemplate {
        chrome: &c2,
        billing_enabled: true,
        has_payment_method: false,
        credit_balance: None,
        signup_credit: Some("$20"),
        waiting_activation: false,
        selected_plan: "",
        stripe_publishable_key: "pk_test_synthetic",
        error: "",
    }
    .render()
    .unwrap();
    assert!(
        active_offer
            .contains("Add a card to unlock $20 free compute credit, or choose a monthly plan.")
    );
    assert!(active_offer.contains("Add a card to unlock $20 free credit"));
    assert!(active_offer.contains(r#"data-dialog-open="payg-card-dialog""#));
    assert!(active_offer.contains(r#"data-card-plan="payg""#));
    assert!(
        active_offer.contains("Add a card to unlock $20 free compute credit ($0 charged today).")
    );
    assert!(
        active_offer
            .contains("Skip for now — browse or use local VMs (cloud sandboxes require a plan)")
    );
    assert!(active_offer.contains("Skip adding a card"));

    let c6 = make_chrome(6);
    let cli_waiting = OnboardingCliTemplate {
        chrome: &c6,
        cli_signed_in: true,
        waiting_activation: true,
    }
    .render()
    .unwrap();
    assert!(cli_waiting.contains("Install the Codewire CLI"));
    assert!(cli_waiting.contains("CLI signed in"));
    assert!(cli_waiting.contains("curl -fsSL https://get.codewire.sh | sh"));
    assert!(cli_waiting.contains("cw login"));
    assert!(cli_waiting.contains("cw create --local --name app --path ."));
    assert!(cli_waiting.contains(r#"href="/acme/onboarding/waiting""#));

    let cli_active = OnboardingCliTemplate {
        chrome: &c6,
        cli_signed_in: false,
        waiting_activation: false,
    }
    .render()
    .unwrap();
    assert!(cli_active.contains("Finish setup"));
    assert!(!cli_active.contains("/onboarding/waiting"));

    let c7 = make_chrome(7);
    let waiting = OnboardingWaitingTemplate {
        chrome: &c7,
        org_name: "Acme Labs",
        billing_summary: "Pro reserved ($0 charged today)",
        billing_badge_label: "Saved",
        billing_badge_tone: "success",
    }
    .render()
    .unwrap();
    assert!(waiting.contains("Your account is waiting for activation"));
    assert!(waiting.contains("Email confirmed"));
    assert!(waiting.contains("Waiting for activation"));
    assert!(waiting.contains("Go to Dashboard"));
}

#[tokio::test]
async fn onboarding_inline_credential_actions_stay_inside_onboarding() {
    let backend = Arc::new(MockBackend {
        has_org: AtomicBool::new(true),
        billing_enabled: AtomicBool::new(true),
        has_active_plan: AtomicBool::new(true),
        two_factor_enabled: AtomicBool::new(true),
        has_github: AtomicBool::new(false),
        has_ai: AtomicBool::new(false),
        onboarding_completed: AtomicBool::new(false),
        ..Default::default()
    });
    let (_, origin, mock) = spawn_mock_with_github(backend.clone(), "", "").await;
    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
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
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let csrf = new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Submitting an invalid Claude token from Step 5 re-renders Step 5 in place
    // with the shared dialog reopened and the credential name retained.
    let res = client
        .post(format!(
            "{web_origin}/settings/credentials/_actions/credentials/claude-subscription-token/add?onboarding=ai&org=example-org"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}&name=work-claude&token=short"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = res.text().await.unwrap();
    assert!(body.contains(r#"data-route="onboarding-ai""#));
    assert!(body.contains(
        r#"id="add-claude-subscription-token" aria-labelledby="add-claude-subscription-token-title" data-dialog-auto-open"#
    ));
    assert!(body.contains(r#"value="work-claude""#));
    assert!(body.contains("claude setup-token"));

    // Submitting an invalid SSH import from Step 4 re-renders Step 4 in place.
    let ssh_res = client
        .post(format!(
            "{web_origin}/settings/credentials/_actions/credentials/ssh/import?onboarding=code&org=example-org"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}&name=laptop-key&private_key="))
        .send()
        .await
        .unwrap();
    assert_eq!(ssh_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let ssh_body = ssh_res.text().await.unwrap();
    assert!(ssh_body.contains(r#"data-route="onboarding-code""#));
    assert!(
        ssh_body.contains(
            r#"id="import-ssh" aria-labelledby="import-ssh-title" data-dialog-auto-open"#
        )
    );
    assert!(ssh_body.contains(r#"value="laptop-key""#));

    web.abort();
    mock.abort();
}

#[tokio::test]
async fn onboarding_pro_card_finish_reserves_while_waiting_and_never_activates_payg_if_enabled_mid_modal()
 {
    use codewire_proto::codewire::console::v1::{
        ActivatePaygPlanResponse, CardSetupSettlement, FinishCardSetupResponse, ReservePlanResponse,
    };

    let cloud_activated = Arc::new(AtomicBool::new(false));
    let finish_calls = Arc::new(AtomicUsize::new(0));
    let reserve_calls = Arc::new(AtomicUsize::new(0));
    let activate_payg_calls = Arc::new(AtomicUsize::new(0));

    let mock_activated = cloud_activated.clone();
    let mock_finish = finish_calls.clone();
    let mock_reserve = reserve_calls.clone();
    let mock_payg = activate_payg_calls.clone();

    let router = Router::new().fallback(any(move |uri: Uri| {
        let mock_activated = mock_activated.clone();
        let mock_finish = mock_finish.clone();
        let mock_reserve = mock_reserve.clone();
        let mock_payg = mock_payg.clone();
        async move {
            let path = uri.path();
            let activated = mock_activated.load(Ordering::SeqCst);
            if path == "/api/auth/get-session" {
                let body = serde_json::json!({
                    "user": {
                        "id": "user-1",
                        "email": "founder@example.test",
                        "name": "Founder",
                        "two_factor_enabled": false,
                        "onboarding_completed": false,
                        "cloud_activated": activated,
                    }
                });
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                let bytes = ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: "org-1".into(),
                            name: "Example Org".into(),
                            slug: "example-org".into(),
                            cloud_activation_pending: !activated,
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Owner.into(),
                        ..Default::default()
                    }],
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
            if path.ends_with("/FinishCardSetup") {
                mock_finish.fetch_add(1, Ordering::SeqCst);
                let bytes = FinishCardSetupResponse {
                    settlement: CardSetupSettlement::NotEnforced.into(),
                    auto_top_up_enabled: true,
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
            if path.ends_with("/ReservePlan") {
                mock_reserve.fetch_add(1, Ordering::SeqCst);
                let bytes = ReservePlanResponse {
                    pending_plan: "pro".into(),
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
            if path.ends_with("/ActivatePaygPlan") {
                mock_payg.fetch_add(1, Ordering::SeqCst);
                let bytes = ActivatePaygPlanResponse {
                    plan: "payg".into(),
                    status: "active".into(),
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
            StatusCode::NOT_FOUND.into_response()
        }
    }));

    let mock_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mock_origin = format!("http://{}", mock_listener.local_addr().unwrap());
    let mock = tokio::spawn(async move {
        axum::serve(mock_listener, router).await.unwrap();
    });

    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: mock_origin.parse().unwrap(),
        credential_origin: mock_origin.parse().unwrap(),
        identity_origin_string: mock_origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
        billing_origin: mock_origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    let web_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", web_listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(web_listener, app).await.unwrap();
    });

    let csrf = new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. While waiting for cloud activation, saving a card for Pro calls
    //    FinishCardSetup + ReservePlan and never ActivatePaygPlan.
    let res = client
        .post(format!(
            "{web_origin}/example-org/onboarding/plan/_actions/payg-card-finish"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={csrf}&setup_intent=seti_pro_wait_1&plan=pro"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let json: serde_json::Value = res.json().await.unwrap();
    assert_eq!(json["location"], "/example-org/onboarding/2fa");
    assert_eq!(finish_calls.load(Ordering::SeqCst), 1);
    assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(activate_payg_calls.load(Ordering::SeqCst), 0);

    // 2. If an admin activates the account while the waiting Pro card modal is
    //    open, FinishCardSetup still runs, ActivatePaygPlan is NEVER called,
    //    and the browser returns to the activated plan step with Pro selected.
    cloud_activated.store(true, Ordering::SeqCst);
    let res = client
        .post(format!(
            "{web_origin}/example-org/onboarding/plan/_actions/payg-card-finish"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={csrf}&setup_intent=seti_pro_race_2&plan=pro"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let json: serde_json::Value = res.json().await.unwrap();
    assert_eq!(json["location"], "/example-org/onboarding/plan?plan=pro");
    assert_eq!(finish_calls.load(Ordering::SeqCst), 2);
    assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(activate_payg_calls.load(Ordering::SeqCst), 0);

    // 3. When activated and the user chose PAYG, ActivatePaygPlan runs normally.
    let res = client
        .post(format!(
            "{web_origin}/example-org/onboarding/plan/_actions/payg-card-finish"
        ))
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={csrf}&setup_intent=seti_payg_active_3&plan=payg"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let json: serde_json::Value = res.json().await.unwrap();
    assert_eq!(json["location"], "/example-org/onboarding/2fa");
    assert_eq!(finish_calls.load(Ordering::SeqCst), 3);
    assert_eq!(activate_payg_calls.load(Ordering::SeqCst), 1);

    web.abort();
    mock.abort();
}

#[test]
fn safe_plan_return_to_enforces_closed_same_org_allowlist() {
    let valid_uuid = "123e4567-e89b-42d3-a456-426614174000";
    assert_eq!(
        safe_plan_return_to("acme", "/acme/new/").as_deref(),
        Some("/acme/new/")
    );
    assert_eq!(
        safe_plan_return_to("acme", "/acme/new/?snapshot=snap_123-abc").as_deref(),
        Some("/acme/new/?snapshot=snap_123-abc")
    );
    assert_eq!(
        safe_plan_return_to("acme", &format!("/acme/new/?creation_draft={valid_uuid}")).as_deref(),
        Some(format!("/acme/new/?creation_draft={valid_uuid}").as_str())
    );

    for rejected in [
        "",
        "/",
        "/acme/",
        "/other/new/",
        "//evil.example/acme/new/",
        "https://evil.example/acme/new/",
        "/acme/new/?snapshot=snap_1&extra=1",
        "/acme/new/?snapshot=../secret",
        "/acme/new/?creation_draft=not-a-uuid",
        "/acme/new/?creation_draft=00000000-0000-0000-0000-000000000000",
        "/acme/new/?creation_draft=123E4567-E89B-42D3-A456-426614174000",
        "/acme/new/?other=1",
        "/acme/new/#frag",
        "/acme/new/\\evil",
    ] {
        assert_eq!(
            safe_plan_return_to("acme", rejected),
            None,
            "expected rejection for {rejected:?}"
        );
    }
}

#[tokio::test]
async fn default_payg_without_card_prompts_plan_picker_and_skip_advances_without_loop() {
    let has_payment_method = Arc::new(AtomicBool::new(false));
    let plan_is_pro = Arc::new(AtomicBool::new(false));
    let two_factor_enabled = Arc::new(AtomicBool::new(false));
    let has_github = Arc::new(AtomicBool::new(false));
    let has_ai = Arc::new(AtomicBool::new(false));
    let onboarding_completed = Arc::new(AtomicBool::new(false));

    let mock_card = has_payment_method.clone();
    let mock_pro = plan_is_pro.clone();
    let mock_2fa = two_factor_enabled.clone();
    let mock_gh = has_github.clone();
    let mock_ai = has_ai.clone();
    let mock_done = onboarding_completed.clone();

    let router = Router::new().fallback(any(move |uri: Uri| {
        let mock_card = mock_card.clone();
        let mock_pro = mock_pro.clone();
        let mock_2fa = mock_2fa.clone();
        let mock_gh = mock_gh.clone();
        let mock_ai = mock_ai.clone();
        let mock_done = mock_done.clone();
        async move {
            let path = uri.path();
            if path == "/api/auth/get-session" {
                let body = serde_json::json!({
                    "user": {
                        "id": "user-1",
                        "email": "test@example.test",
                        "name": "Test User",
                        "two_factor_enabled": mock_2fa.load(Ordering::SeqCst),
                        "onboarding_completed": mock_done.load(Ordering::SeqCst),
                        "cloud_activated": true,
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
                mock_done.store(true, Ordering::SeqCst);
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"completed":true}"#,
                )
                    .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                let bytes = ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: "6bf8d155e84c4fc5b479b17022fe41dd".into(),
                            name: "Example Org".into(),
                            slug: "example-org".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Owner.into(),
                        ..Default::default()
                    }],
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
            if path.ends_with("/ListCredentials") {
                let mut credentials = Vec::new();
                if mock_gh.load(Ordering::SeqCst) {
                    credentials.push(Credential {
                        id: "cred-gh".into(),
                        provider: "github".into(),
                        authentication_kind: CredentialAuthenticationKind::Oauth.into(),
                        status: CredentialStatus::Active.into(),
                        ..Default::default()
                    });
                }
                if mock_ai.load(Ordering::SeqCst) {
                    credentials.push(Credential {
                        id: "cred-ai".into(),
                        provider: "claude".into(),
                        authentication_kind: CredentialAuthenticationKind::ClaudeSignIn.into(),
                        status: CredentialStatus::Active.into(),
                        ..Default::default()
                    });
                }
                let bytes = ListCredentialsResponse {
                    credentials,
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
                let is_pro = mock_pro.load(Ordering::SeqCst);
                // Match `codewire-billing/src/overview.rs`: any active plan status
                // (including default uncarded `payg`) returns `active_subscriptions = 1`.
                let bytes = GetBillingOverviewResponse {
                    billing_enabled: true,
                    unmetered: false,
                    plan: if is_pro { "pro".into() } else { "payg".into() },
                    status: "active".into(),
                    has_payment_method: mock_card.load(Ordering::SeqCst),
                    active_subscriptions: 1,
                    credit_balance_nano_eur: 3_000_000_000,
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
            if path.ends_with("/GetSignupCredit") {
                let bytes = codewire_proto::codewire::console::v1::GetSignupCreditResponse {
                    amount_nano_eur: 3_000_000_000,
                    card_added_credit_nano_eur: 20_000_000_000,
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
                let bytes = ListPaymentMethodsResponse {
                    publishable_key: "pk_test_default_payg".into(),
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
            StatusCode::NOT_FOUND.into_response()
        }
    }));

    let mock_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mock_origin = format!("http://{}", mock_listener.local_addr().unwrap());
    let mock = tokio::spawn(async move {
        axum::serve(mock_listener, router).await.unwrap();
    });

    let app = crate::app(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: mock_origin.parse().unwrap(),
        credential_origin: mock_origin.parse().unwrap(),
        identity_origin_string: mock_origin.clone(),
        browser_api_origin: "https://app.example.test".into(),
        billing_origin: mock_origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    let web_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let web_origin = format!("http://{}", web_listener.local_addr().unwrap());
    let web = tokio::spawn(async move {
        axum::serve(web_listener, app).await.unwrap();
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let csrf = new_csrf_token();
    let base_cookie = format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}");

    // 1. Default payg + $3 signup credit without a card routes to /onboarding/plan.
    for entry in [
        "/onboarding",
        "/onboarding/",
        "/dashboard/",
        "/setup-2fa?return_to=/dashboard/",
    ] {
        let res = client
            .get(format!("{web_origin}{entry}"))
            .header(header::COOKIE, &base_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "entry={entry}");
        assert_eq!(
            res.headers()[header::LOCATION],
            "/example-org/onboarding/plan",
            "entry={entry}"
        );
    }

    // 2. GET /{slug}/onboarding/plan renders the plan picker with $3 credit, $20 card bonus, and Skip.
    let plan_res = client
        .get(format!("{web_origin}/example-org/onboarding/plan"))
        .header(header::COOKIE, &base_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(plan_res.status(), StatusCode::OK);
    let plan_html = plan_res.text().await.unwrap();
    assert!(plan_html.contains("Choose a plan to unlock Cloud"));
    assert!(plan_html.contains("$3 free credit ready"));
    assert!(plan_html.contains("+$20 with card"));
    assert!(plan_html.contains(r#"action="/example-org/onboarding/plan/_actions/skip""#));
    assert!(plan_html.contains(r#"data-card-plan="payg""#));

    // 3. New org flow (?flow=org) ALSO renders the plan picker rather than redirecting away.
    let org_plan_res = client
        .get(format!("{web_origin}/example-org/onboarding/plan?flow=org"))
        .header(header::COOKIE, &base_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(org_plan_res.status(), StatusCode::OK);
    let org_plan_html = org_plan_res.text().await.unwrap();
    assert!(org_plan_html.contains("Choose a plan to unlock Cloud"));
    assert!(org_plan_html.contains(r#"href="/example-org/""#));

    // 4. Skipping /onboarding/plan advances to 2FA and sets the skip cookie so entry routes never loop back.
    let skip_res = client
        .post(format!(
            "{web_origin}/example-org/onboarding/plan/_actions/skip"
        ))
        .header(header::COOKIE, &base_cookie)
        .header(header::ORIGIN, "https://app.example.test")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("_csrf={csrf}"))
        .send()
        .await
        .unwrap();
    assert_eq!(skip_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        skip_res.headers()[header::LOCATION],
        "/example-org/onboarding/2fa"
    );
    let skipped_cookie_header = skip_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("codewire_onboarding_plan_skipped="))
        .expect("skip action must set codewire_onboarding_plan_skipped cookie");
    let skipped_pair = skipped_cookie_header.split(';').next().unwrap();
    assert_eq!(skipped_pair, "codewire_onboarding_plan_skipped=example-org");

    let cookie_after_skip = format!("{base_cookie}; {skipped_pair}");
    for entry in [
        "/onboarding",
        "/dashboard/",
        "/setup-2fa?return_to=/dashboard/",
    ] {
        let res = client
            .get(format!("{web_origin}{entry}"))
            .header(header::COOKIE, &cookie_after_skip)
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::SEE_OTHER,
            "after skip entry={entry}"
        );
        assert_eq!(
            res.headers()[header::LOCATION],
            "/example-org/onboarding/2fa",
            "after skip entry={entry}"
        );
    }

    // 5. Once 2FA, GitHub, and AI are completed after skipping plan, /dashboard/ finishes onboarding.
    two_factor_enabled.store(true, Ordering::SeqCst);
    has_github.store(true, Ordering::SeqCst);
    has_ai.store(true, Ordering::SeqCst);
    let finish_res = client
        .get(format!("{web_origin}/dashboard/"))
        .header(header::COOKIE, &cookie_after_skip)
        .send()
        .await
        .unwrap();
    assert_eq!(finish_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(finish_res.headers()[header::LOCATION], "/example-org/");

    // 5b. A user who already completed onboarding creating a new default-payg org
    // still sees the plan picker on GET /{slug}/onboarding/plan?flow=org (200, not 303).
    assert!(onboarding_completed.load(Ordering::SeqCst));
    let post_onboarding_org_plan = client
        .get(format!("{web_origin}/example-org/onboarding/plan?flow=org"))
        .header(header::COOKIE, &base_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(post_onboarding_org_plan.status(), StatusCode::OK);
    let post_onboarding_org_plan_html = post_onboarding_org_plan.text().await.unwrap();
    assert!(post_onboarding_org_plan_html.contains("Choose a plan to unlock Cloud"));
    assert!(post_onboarding_org_plan_html.contains(r#"href="/example-org/""#));

    // 6. PAYG WITH a saved card on file (or Pro) skips /onboarding/plan without needing the skip cookie.
    onboarding_completed.store(false, Ordering::SeqCst);
    two_factor_enabled.store(false, Ordering::SeqCst);
    has_payment_method.store(true, Ordering::SeqCst);
    let payg_card_res = client
        .get(format!("{web_origin}/example-org/onboarding/plan"))
        .header(header::COOKIE, &base_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(payg_card_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        payg_card_res.headers()[header::LOCATION],
        "/example-org/onboarding/2fa"
    );

    has_payment_method.store(false, Ordering::SeqCst);
    plan_is_pro.store(true, Ordering::SeqCst);
    let pro_res = client
        .get(format!("{web_origin}/example-org/onboarding/plan"))
        .header(header::COOKIE, &base_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(pro_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        pro_res.headers()[header::LOCATION],
        "/example-org/onboarding/2fa"
    );

    web.abort();
    mock.abort();
}
