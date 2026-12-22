//! Registered-route SSR proof for the Admin Billing Catalog Plans table
//! against a synthetic session and billing catalog service.

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::any,
};
use buffa::Message as _;
use codewire_admin_proto::codewire::admin::v1::{
    CatalogPlan, GetCatalogResponse, ListSubscriptionMigrationsResponse, PlanSpec,
};
use serde_json::json;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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
    ([(header::CONTENT_TYPE, "application/proto")], bytes).into_response()
}

fn catalog_plan(
    resource_type: &str,
    plan_key: &str,
    display_name: &str,
    price_cents: i32,
    limits: (i32, i32, i32),
    is_contact_us: bool,
) -> CatalogPlan {
    let (max_concurrent_ws, max_team_members, storage_gb) = limits;
    CatalogPlan {
        resource_type: resource_type.into(),
        plan_key: plan_key.into(),
        plan: Some(PlanSpec {
            display_name: display_name.into(),
            price_cents,
            max_concurrent_ws,
            max_team_members,
            storage_gb,
            is_contact_us,
            ..Default::default()
        })
        .into(),
        archived: false,
        ..Default::default()
    }
}

async fn upstream(plans: Vec<CatalogPlan>) -> TestServer {
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let plans = plans.clone();
        async move {
            let path = request.uri().path().to_owned();
            if path == "/api/auth/get-session" {
                return Json(json!({"user": {
                    "id": "synthetic-account",
                    "email": "synthetic@example.test",
                    "is_admin": true,
                    "two_factor_enabled": true
                }}))
                .into_response();
            }
            if path.ends_with("/ListOrganizations") {
                return proto(Vec::new());
            }
            if path.ends_with("/GetCatalog") {
                return proto(
                    GetCatalogResponse {
                        plans,
                        ..Default::default()
                    }
                    .encode_to_vec(),
                );
            }
            if path.ends_with("/ListSubscriptionMigrations") {
                return proto(ListSubscriptionMigrationsResponse::default().encode_to_vec());
            }
            (StatusCode::NOT_FOUND, "unexpected").into_response()
        }
    }));
    serve(router).await
}

#[tokio::test]
async fn billing_catalog_formats_usd_prices_and_unlimited_limits_while_keeping_raw_edit_values() {
    let services = upstream(vec![
        catalog_plan("org", "pro", "Pro", 19_900, (50, 15, 250), false),
        catalog_plan("org", "free", "Free", 0, (5, 1, 50), false),
        catalog_plan("sandbox", "unlimited", "Unlimited", 0, (-1, -1, 0), false),
        catalog_plan("org", "enterprise", "Enterprise", -1, (-1, -1, -1), true),
    ])
    .await;
    let dashboard = serve(crate::app(config(&services.origin))).await;

    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={CSRF}")
            .parse()
            .unwrap(),
    );

    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
        .get(format!("{}/admin/billing/", dashboard.origin))
        .headers(headers)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.unwrap();

    for expected in [
        "<td><strong>Pro</strong><br><code>pro</code></td><td>$199.00</td><td>50 concurrent · 15 members · 250 GB</td>",
        "<td><strong>Free</strong><br><code>free</code></td><td>$0.00</td><td>5 concurrent · 1 members · 50 GB</td>",
        "<td><strong>Unlimited</strong><br><code>unlimited</code></td><td>$0.00</td><td>Unlimited concurrent · Unlimited members · 0 GB</td>",
        "<td><strong>Enterprise</strong><br><code>enterprise</code></td><td>Contact us</td><td>Unlimited concurrent · Unlimited members · Unlimited storage</td>",
        // Edit forms keep taking the stored raw values.
        r#"name="price_cents" value="19900""#,
        r#"name="price_cents" value="0""#,
        r#"name="price_cents" value="-1""#,
        r#"name="max_concurrent_ws" value="50""#,
        r#"name="max_concurrent_ws" value="-1""#,
        r#"name="max_team_members" value="-1""#,
        r#"name="storage_gb" value="250""#,
        r#"name="storage_gb" value="-1""#,
    ] {
        assert!(body.contains(expected), "missing {expected}\n{body}");
    }

    for forbidden in [
        "19900¢",
        "0¢",
        "-1¢",
        "-1 concurrent",
        "-1 members",
        "-1 GB",
    ] {
        assert!(!body.contains(forbidden), "unexpected {forbidden}\n{body}");
    }
}

#[tokio::test]
async fn admin_organization_billing_plan_form_and_post_action() {
    use std::sync::{Arc, Mutex};

    use codewire_admin_proto::codewire::admin::v1::{
        GetOrganizationOverviewResponse, Organization, OrganizationBilling,
        SetOrganizationBillingPlanRequest, SetOrganizationBillingPlanResponse,
    };

    let recorded: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_in_handler = Arc::clone(&recorded);
    let fail_precondition: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let fail_precondition_in_handler = Arc::clone(&fail_precondition);
    let has_active_stripe: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let has_active_stripe_in_handler = Arc::clone(&has_active_stripe);

    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let recorded = Arc::clone(&recorded_in_handler);
        let fail_precondition = Arc::clone(&fail_precondition_in_handler);
        let has_active_stripe = Arc::clone(&has_active_stripe_in_handler);
        async move {
            let path = request.uri().path().to_owned();
            if path == "/api/auth/get-session" {
                return Json(json!({"user": {
                    "id": "synthetic-admin",
                    "email": "admin@example.test",
                    "is_admin": true,
                    "two_factor_enabled": true
                }}))
                .into_response();
            }
            if path.ends_with("/ListOrganizations")
                || path.ends_with("/ListConfidentialOrganizations")
            {
                return proto(Vec::new());
            }
            if path.ends_with("/GetOrganizationOverview") {
                let active_stripe = *has_active_stripe.lock().unwrap();
                return proto(
                    GetOrganizationOverviewResponse {
                        organization: Some(Organization {
                            id: "org-1".into(),
                            name: "Acme".into(),
                            slug: "acme".into(),
                            billing_plan: "none".into(),
                            billing_status: "none".into(),
                            ..Default::default()
                        })
                        .into(),
                        billing: Some(OrganizationBilling {
                            billing_plan: "none".into(),
                            billing_status: "none".into(),
                            effective_plan: String::new(),
                            rate_card: "regular".into(),
                            has_active_stripe_subscription: active_stripe,
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                );
            }
            if path.ends_with("/SetOrganizationBillingPlan") {
                if *fail_precondition.lock().unwrap() {
                    return (
                        StatusCode::BAD_REQUEST,
                        [(header::CONTENT_TYPE, "application/json")],
                        serde_json::to_vec(&json!({
                            "code": "failed_precondition",
                            "message": "organization has an active Stripe subscription"
                        }))
                        .unwrap(),
                    )
                        .into_response();
                }
                let bytes = axum::body::to_bytes(request.into_body(), 1024 * 64)
                    .await
                    .unwrap();
                let req = SetOrganizationBillingPlanRequest::decode_from_slice(&bytes).unwrap();
                recorded
                    .lock()
                    .unwrap()
                    .push((req.organization_id.clone(), req.plan.clone()));
                return proto(
                    SetOrganizationBillingPlanResponse {
                        organization_id: req.organization_id,
                        plan: req.plan,
                        previous_plan: "none".into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                );
            }
            (StatusCode::NOT_FOUND, "unexpected").into_response()
        }
    }));
    let services = serve(router).await;
    let dashboard = serve(crate::app(config(&services.origin))).await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={CSRF}")
            .parse()
            .unwrap(),
    );

    // 1. GET renders the billing plan form with all four options enabled.
    let get_resp = client
        .get(format!("{}/admin/organizations/org-1/", dashboard.origin))
        .headers(headers.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let body = get_resp.text().await.unwrap();
    assert!(body.contains(r#"action="/admin/organizations/_actions/billing-plan/set""#));
    assert!(body.contains(r#"<option value="payg" selected>Pay as you go</option>"#));
    assert!(body.contains(r#"<option value="pro">Pro</option>"#));
    assert!(body.contains(r#"<option value="max">Max</option>"#));
    assert!(body.contains(r#"<option value="ultra">Ultra</option>"#));
    assert!(!body.contains("data-active-stripe-subscription-note"));

    // 2. Valid POST calls SetOrganizationBillingPlan and redirects with success flash.
    let post_resp = client
        .post(format!(
            "{}/admin/organizations/_actions/billing-plan/set",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", CSRF),
            ("organization_id", "org-1"),
            ("plan", "pro"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        post_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/admin/organizations/org-1/?message=billing-plan-saved"
    );
    assert_eq!(
        *recorded.lock().unwrap(),
        vec![("org-1".to_owned(), "pro".to_owned())]
    );

    // 3. Invalid plan POST is rejected locally without calling the RPC.
    let invalid_resp = client
        .post(format!(
            "{}/admin/organizations/_actions/billing-plan/set",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", CSRF),
            ("organization_id", "org-1"),
            ("plan", "enterprise"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        invalid_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/admin/organizations/org-1/?error=invalid-billing-plan"
    );
    assert_eq!(recorded.lock().unwrap().len(), 1);

    // 4. FailedPrecondition from RPC redirects with active-stripe-subscription error.
    *fail_precondition.lock().unwrap() = true;
    let blocked_resp = client
        .post(format!(
            "{}/admin/organizations/_actions/billing-plan/set",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", CSRF),
            ("organization_id", "org-1"),
            ("plan", "max"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        blocked_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/admin/organizations/org-1/?error=active-stripe-subscription"
    );

    // 5. GET with active Stripe subscription shows warning note and disables controls.
    *has_active_stripe.lock().unwrap() = true;
    let active_stripe_resp = client
        .get(format!("{}/admin/organizations/org-1/", dashboard.origin))
        .headers(headers)
        .send()
        .await
        .unwrap();
    assert_eq!(active_stripe_resp.status(), StatusCode::OK);
    let active_body = active_stripe_resp.text().await.unwrap();
    assert!(active_body.contains("data-active-stripe-subscription-note"));
    assert!(active_body.contains(r#"<select class="cw-select" name="plan" disabled>"#));
    assert!(
        active_body
            .contains(r#"<button class="cw-button" type="submit" disabled>Save plan</button>"#)
    );
}
