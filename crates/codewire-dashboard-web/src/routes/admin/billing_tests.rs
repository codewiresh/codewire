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
