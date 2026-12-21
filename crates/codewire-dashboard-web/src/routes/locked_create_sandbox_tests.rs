//! Locked Create Sandbox screen (#6999; docs/journeys/onboarding.md):
//! while an account or organization is locked (e.g. waiting for cloud
//! activation), Create Sandbox renders only the lock icon and explanation
//! with zero form fields or create controls.

use std::sync::{Arc, Mutex};

use askama::Template as _;
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse as _,
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    ListEnvironmentsResponse, ListOrganizationsResponse, Organization, OrganizationMembership,
};

use crate::{
    templates::EnvironmentCreateFormTemplate,
    view::{OrganizationContext, OrganizationRow},
};

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ACTOR: &str = "11111111111140008000000000000001";
const ORG: &str = "6bf8d155e84c4fc5b479b17022fe41dd";
const DRAFT: &str = "00000000-0000-4000-8000-000000000003";
// 32 zero bytes in URL-safe base64 without padding (valid CSRF token shape).
const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

type Calls = Arc<Mutex<Vec<String>>>;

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

fn organization(cloud_activation_pending: bool) -> OrganizationContext {
    OrganizationContext::from_row(&OrganizationRow {
        id: ORG.into(),
        name: "Synthetic Org".into(),
        slug: "synthetic".into(),
        role: "Owner",
        can_admin: true,
        billing_plan: String::new(),
        url: "/synthetic/".into(),
        joined: String::new(),
        only_owner: false,
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
    })
}

fn assert_locked_create_card(card_html: &str) {
    assert!(
        card_html.contains("class=\"cw-create-locked\""),
        "{card_html}"
    );
    assert!(card_html.contains("icons-v2.svg"), "{card_html}");
    assert!(card_html.contains("#icon-lock"), "{card_html}");
    assert!(
        card_html.contains("Account locked while waiting for activation"),
        "{card_html}"
    );
    assert!(
        card_html.contains(
            "We’ll email you as soon as your account is activated so you can access the cloud."
        ),
        "{card_html}"
    );
    assert!(
        card_html.contains("While you wait, <a href=\"/docs/install\">install the CLI</a> and create free local sandboxes."),
        "{card_html}"
    );

    for forbidden in [
        "<form",
        "<input",
        "<select",
        "<textarea",
        "<fieldset",
        "data-environment-form",
        "type=\"submit\"",
        "data-repository-template",
        "data-app-port-template",
        "bash-editor-template",
    ] {
        assert!(
            !card_html.contains(forbidden),
            "locked Create Sandbox card must not contain {forbidden}: {card_html}"
        );
    }
}

fn extract_create_card(page_html: &str) -> &str {
    let start = page_html
        .find("<section id=\"environment-create-card\"")
        .expect("page should contain Create Sandbox card");
    let rest = &page_html[start..];
    // The card wraps an inner <section class="cw-create-locked">; find the
    // closing </section> of the outer card by nesting depth.
    let mut depth = 0usize;
    let mut cursor = 0usize;
    while cursor < rest.len() {
        let next_open = rest[cursor..].find("<section");
        let next_close = rest[cursor..].find("</section>");
        match (next_open, next_close) {
            (Some(open), Some(close)) if open < close => {
                depth += 1;
                cursor += open + "<section".len();
            }
            (_, Some(close)) => {
                depth -= 1;
                cursor += close + "</section>".len();
                if depth == 0 {
                    return &rest[..cursor];
                }
            }
            _ => break,
        }
    }
    panic!("unclosed Create Sandbox card section in: {rest}");
}

async fn mock_upstream(
    user_cloud_activated: bool,
    org_cloud_activation_pending: bool,
) -> (TestServer, Calls) {
    let calls = Calls::default();
    let captured = calls.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let calls = captured.clone();
        async move {
            let path = request.uri().path().to_owned();
            calls.lock().unwrap().push(path.clone());
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({
                    "user": {
                        "id": ACTOR,
                        "email": "locked@example.test",
                        "two_factor_enabled": true,
                        "cloud_activated": user_cloud_activated
                    }
                }))
                .into_response();
            }
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG.into(),
                            name: "Synthetic Org".into(),
                            slug: "synthetic".into(),
                            cloud_activation_pending: org_cloud_activation_pending,
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListEnvironments") {
                ListEnvironmentsResponse::default().encode_to_vec()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            ([(header::CONTENT_TYPE, "application/proto")], bytes).into_response()
        }
    }));
    (serve(router).await, calls)
}

fn session_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={CSRF}")
            .parse()
            .unwrap(),
    );
    headers
}

#[test]
fn locked_create_sandbox_template_renders_only_lock_icon_and_explanation_without_form_fields() {
    for (org_pending, form_locked) in [(true, false), (false, true), (true, true)] {
        let org = organization(org_pending);
        let mut form = super::default_create_form(CSRF.into(), true);
        form.account_locked = form_locked;
        let html = EnvironmentCreateFormTemplate {
            organization: &org,
            form: &form,
        }
        .render()
        .unwrap();
        assert_locked_create_card(&html);
    }

    // Control check: an unlocked account still receives the Create Sandbox form.
    let unlocked_org = organization(false);
    let unlocked_form = super::default_create_form(CSRF.into(), true);
    let unlocked_html = EnvironmentCreateFormTemplate {
        organization: &unlocked_org,
        form: &unlocked_form,
    }
    .render()
    .unwrap();
    assert!(
        unlocked_html.contains("data-environment-form"),
        "{unlocked_html}"
    );
    assert!(
        unlocked_html.contains("id=\"environment-name\""),
        "{unlocked_html}"
    );
    assert!(
        !unlocked_html.contains("cw-create-locked"),
        "{unlocked_html}"
    );
    assert!(!unlocked_html.contains("#icon-lock"), "{unlocked_html}");
}

#[tokio::test]
async fn new_page_renders_locked_create_screen_without_form_fields_when_org_or_user_is_locked() {
    for (user_cloud_activated, org_cloud_activation_pending) in [(true, true), (false, false)] {
        let (upstream, _calls) =
            mock_upstream(user_cloud_activated, org_cloud_activation_pending).await;
        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let response = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap()
            .get(format!("{}/synthetic/new/", dashboard.origin))
            .headers(session_headers())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response.text().await.unwrap();
        assert!(html.contains("data-open=\"true\""), "{html}");
        assert_locked_create_card(extract_create_card(&html));
        assert!(
            !html.contains("data-repository-template")
                && !html.contains("data-app-port-template")
                && !html.contains("bash-editor-template"),
            "locked Create Sandbox page must not emit hidden form templates"
        );
    }
}

#[tokio::test]
async fn create_options_fragment_and_create_post_fail_closed_with_locked_screen_when_locked() {
    let (upstream, calls) = mock_upstream(false, true).await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap();

    // Create options fragment returns the locked card directly without querying create options.
    let options_response = client
        .post(format!(
            "{}/synthetic/_fragments/create-options",
            dashboard.origin
        ))
        .headers(session_headers())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={CSRF}&actor={ACTOR}&organization={ORG}&draft_id={DRAFT}&draft_return="
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(options_response.status(), StatusCode::OK);
    let options_html = options_response.text().await.unwrap();
    assert_locked_create_card(&options_html);

    // Direct POST to create fails closed without calling orchestration and renders the locked card.
    let create_response = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/create",
            dashboard.origin
        ))
        .headers(session_headers())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "_csrf={CSRF}&name=blocked-box&cpu=2000&memory=8192&disk=120"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(create_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let create_html = create_response.text().await.unwrap();
    assert_locked_create_card(extract_create_card(&create_html));

    let recorded = calls.lock().unwrap().clone();
    assert!(
        !recorded
            .iter()
            .any(|path| path.ends_with("/GetEnvironmentCreateOptions")
                || path.ends_with("/CreateEnvironment")),
        "locked account must not invoke create-options or CreateEnvironment RPCs: {recorded:?}"
    );
}
