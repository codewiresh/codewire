//! Route and navigation tests for organization-gated Automations (#6750).

use std::sync::{Arc, Mutex};

use askama::Template as _;
use axum::{
    Json, Router,
    body::to_bytes,
    http::{StatusCode, header},
    response::IntoResponse as _,
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    Automation, AutomationActionKind, AutomationCadence, AutomationRun, AutomationRunStatus,
    AutomationRunTrigger, CreateAutomationRequest, CreateAutomationResponse, GetAutomationResponse,
    GetAutomationRunResponse, ListAutomationRunsResponse, ListAutomationsResponse,
    ListEnvironmentsResponse, ListOrganizationsResponse, ListPresetsResponse, OrgRole,
    Organization, OrganizationMembership, ProjectSpec, RunAutomationResponse,
    UpdateAutomationResponse,
};

use super::*;
use crate::{
    templates::OrganizationAutomationsTemplate,
    view::{DashboardView, OrganizationContext, OrganizationRow},
};

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const SESSION_COOKIE: &str =
    "codewire.session_token=synthetic-session; codewire_csrf=synthetic-csrf";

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

#[derive(Clone)]
struct UpstreamScenario {
    viewer_id: &'static str,
    automation_owner_id: &'static str,
    deny_mutations: bool,
}

async fn fake_upstream(scenario: UpstreamScenario) -> (TestServer, Calls) {
    let calls = Calls::default();
    let captured = calls.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let calls = captured.clone();
        let scenario = scenario.clone();
        async move {
            let path = request.uri().path().to_owned();
            calls.lock().unwrap().push(path.clone());
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({
                    "user": {
                        "id": scenario.viewer_id,
                        "email": "synthetic@example.test",
                        "two_factor_enabled": true,
                        "onboarding_completed": true
                    }
                }))
                .into_response();
            }
            let body = to_bytes(request.into_body(), 16 * 1024).await.unwrap();
            let proto_response = |bytes: Vec<u8>| {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response()
            };

            if path.ends_with("/ListOrganizations") {
                let bytes = ListOrganizationsResponse {
                    organizations: vec![
                        OrganizationMembership {
                            organization: Some(Organization {
                                id: "org-enabled".into(),
                                name: "Enabled Org".into(),
                                slug: "org-on".into(),
                                automations: true,
                                cloud_activation_pending: false,
                                assistant_channels: false,
                                artifacts: false,
                                mesh_inbox: false,
                                otel_export: false,
                                ..Default::default()
                            })
                            .into(),
                            role: OrgRole::Member.into(),
                            ..Default::default()
                        },
                        OrganizationMembership {
                            organization: Some(Organization {
                                id: "org-disabled".into(),
                                name: "Disabled Org".into(),
                                slug: "org-off".into(),
                                automations: false,
                                cloud_activation_pending: false,
                                assistant_channels: false,
                                artifacts: false,
                                mesh_inbox: false,
                                otel_export: false,
                                ..Default::default()
                            })
                            .into(),
                            role: OrgRole::Owner.into(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }
                .encode_to_vec();
                return proto_response(bytes);
            }
            if path.ends_with("/ListEnvironments") {
                return proto_response(ListEnvironmentsResponse::default().encode_to_vec());
            }
            if path.ends_with("/ListPresets") {
                return proto_response(ListPresetsResponse::default().encode_to_vec());
            }
            if path.ends_with("/ListAutomations") {
                return proto_response(ListAutomationsResponse::default().encode_to_vec());
            }
            if path.ends_with("/GetAutomation") {
                let bytes = GetAutomationResponse {
                    automation: Some(Automation {
                        id: "auto-1".into(),
                        org_id: "org-enabled".into(),
                        owner_user_id: scenario.automation_owner_id.into(),
                        name: "Nightly smoke".into(),
                        action_kind: AutomationActionKind::AUTOMATION_ACTION_KIND_COMMAND.into(),
                        action_input: "echo automation-smoke".into(),
                        project_spec: Some(ProjectSpec {
                            schema_version: 1,
                            image: "ghcr.io/org/custom-auto:1".into(),
                            ..Default::default()
                        })
                        .into(),
                        cadence: AutomationCadence::AUTOMATION_CADENCE_DAILY.into(),
                        local_time: "09:00".into(),
                        timezone: "UTC".into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec();
                return proto_response(bytes);
            }
            if path.ends_with("/ListAutomationRuns") {
                return proto_response(ListAutomationRunsResponse::default().encode_to_vec());
            }
            if path.ends_with("/GetAutomationRun") {
                let bytes = GetAutomationRunResponse {
                    run: Some(AutomationRun {
                        id: "run-1".into(),
                        org_id: "org-enabled".into(),
                        automation_id: "auto-1".into(),
                        owner_user_id: scenario.automation_owner_id.into(),
                        trigger: AutomationRunTrigger::AUTOMATION_RUN_TRIGGER_MANUAL.into(),
                        status: AutomationRunStatus::AUTOMATION_RUN_STATUS_SUCCEEDED.into(),
                        output: "automation-smoke\n".into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec();
                return proto_response(bytes);
            }
            if path.ends_with("/CreateAutomation") {
                let req = CreateAutomationRequest::decode_from_slice(&body).unwrap();
                let image = req
                    .project_spec
                    .as_option()
                    .map(|spec| spec.image.clone())
                    .unwrap_or_default();
                let bytes = CreateAutomationResponse {
                    automation: Some(Automation {
                        id: "auto-created".into(),
                        org_id: "org-enabled".into(),
                        owner_user_id: scenario.viewer_id.into(),
                        name: req.name,
                        action_kind: req.action_kind,
                        action_input: req.action_input,
                        project_spec: Some(ProjectSpec {
                            schema_version: 1,
                            image,
                            ..Default::default()
                        })
                        .into(),
                        cadence: req.cadence,
                        local_time: req.local_time,
                        timezone: req.timezone,
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec();
                return proto_response(bytes);
            }
            if path.ends_with("/UpdateAutomation") {
                if scenario.deny_mutations {
                    return (
                        StatusCode::FORBIDDEN,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"permission_denied","message":"only the automation owner can edit this automation"}"#,
                    )
                        .into_response();
                }
                let bytes = UpdateAutomationResponse {
                    automation: Some(Automation {
                        id: "auto-1".into(),
                        org_id: "org-enabled".into(),
                        owner_user_id: scenario.automation_owner_id.into(),
                        name: "Nightly smoke".into(),
                        action_kind: AutomationActionKind::AUTOMATION_ACTION_KIND_COMMAND.into(),
                        action_input: "echo automation-smoke".into(),
                        cadence: AutomationCadence::AUTOMATION_CADENCE_DAILY.into(),
                        local_time: "09:00".into(),
                        timezone: "UTC".into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec();
                return proto_response(bytes);
            }
            if path.ends_with("/RunAutomation") {
                if scenario.deny_mutations {
                    return (
                        StatusCode::FORBIDDEN,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"permission_denied","message":"only the automation owner can run this automation"}"#,
                    )
                        .into_response();
                }
                let bytes = RunAutomationResponse {
                    run: Some(AutomationRun {
                        id: "run-new".into(),
                        org_id: "org-enabled".into(),
                        automation_id: "auto-1".into(),
                        owner_user_id: scenario.automation_owner_id.into(),
                        trigger: AutomationRunTrigger::AUTOMATION_RUN_TRIGGER_MANUAL.into(),
                        status: AutomationRunStatus::AUTOMATION_RUN_STATUS_STARTING.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec();
                return proto_response(bytes);
            }

            StatusCode::NOT_FOUND.into_response()
        }
    }));
    (serve(router).await, calls)
}

#[test]
fn navigation_renders_automations_link_only_when_selected_organization_is_enabled() {
    let render_with_flag = |enabled: bool| {
        let row = OrganizationRow {
            id: "org-1".into(),
            name: "Acme".into(),
            slug: "acme".into(),
            role: "Owner",
            can_admin: true,
            billing_plan: "pro".into(),
            url: "/acme/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: enabled,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        };
        let org = OrganizationContext::from_row(&row);
        let mut view = DashboardView::default();
        view.select_organization(&org, Vec::new(), true);
        let page = AutomationsListPageView {
            automations: Vec::new(),
            presets: Vec::new(),
            timezones: COMMON_TIMEZONES,
            csrf_token: "csrf".into(),
            message: "",
            error: "",
            create: CreateAutomationForm::default(),
        };
        OrganizationAutomationsTemplate {
            view: &view,
            organization: &org,
            page: &page,
        }
        .render()
        .expect("render automations page")
    };

    let enabled_html = render_with_flag(true);
    assert!(enabled_html.contains(r#"href="/acme/automations/""#));
    assert!(enabled_html.contains("No automations yet"));

    let disabled_html = render_with_flag(false);
    assert!(!disabled_html.contains(r#"href="/acme/automations/""#));
}

#[tokio::test]
async fn direct_routes_and_actions_are_refused_for_disabled_organization_without_calling_service() {
    let (upstream, calls) = fake_upstream(UpstreamScenario {
        viewer_id: "user-owner",
        automation_owner_id: "user-owner",
        deny_mutations: false,
    })
    .await;
    let app = serve(crate::app(config(&upstream.origin))).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap();

    // Direct GET routes on disabled org must return 403 Forbidden.
    for path in [
        "/org-off/automations/",
        "/org-off/automations/auto-1/",
        "/org-off/automations/auto-1/runs/run-1/",
    ] {
        let response = client
            .get(format!("{}{}", app.origin, path))
            .header(header::COOKIE, SESSION_COOKIE)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for disabled org GET {path}"
        );
    }

    // Direct POST actions on disabled org must return 403 Forbidden.
    let csrf_form = [("_csrf", "synthetic-csrf")];
    for (path, body) in [
        (
            "/org-off/automations/_actions/create",
            vec![
                ("_csrf", "synthetic-csrf"),
                ("name", "Blocked"),
                ("action_kind", "command"),
                ("action_input", "echo nope"),
                ("cadence", "daily"),
                ("local_time", "09:00"),
                ("timezone", "UTC"),
            ],
        ),
        (
            "/org-off/automations/auto-1/_actions/update",
            vec![
                ("_csrf", "synthetic-csrf"),
                ("name", "Blocked"),
                ("action_kind", "command"),
                ("action_input", "echo nope"),
                ("cadence", "daily"),
                ("local_time", "09:00"),
                ("timezone", "UTC"),
            ],
        ),
        (
            "/org-off/automations/auto-1/_actions/delete",
            csrf_form.to_vec(),
        ),
        (
            "/org-off/automations/auto-1/_actions/run",
            csrf_form.to_vec(),
        ),
    ] {
        let response = client
            .post(format!("{}{}", app.origin, path))
            .header(header::COOKIE, SESSION_COOKIE)
            .header(header::ORIGIN, ORIGIN)
            .form(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for disabled org POST {path}"
        );
    }

    // No AutomationService RPC was ever called for the disabled organization.
    let recorded = calls.lock().unwrap();
    assert!(
        recorded
            .iter()
            .all(|path| !path.contains("AutomationService")),
        "AutomationService must not be called when org is disabled: {recorded:?}"
    );
}

#[tokio::test]
async fn enabled_org_shows_owner_only_controls_and_refuses_non_owner_mutations() {
    // 1. Owner view shows Run now & Edit; Run detail renders output.
    let (owner_upstream, _) = fake_upstream(UpstreamScenario {
        viewer_id: "user-owner",
        automation_owner_id: "user-owner",
        deny_mutations: false,
    })
    .await;
    let owner_app = serve(crate::app(config(&owner_upstream.origin))).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap();

    let list_res = client
        .get(format!("{}/org-on/automations/", owner_app.origin))
        .header(header::COOKIE, SESSION_COOKIE)
        .send()
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_html = list_res.text().await.unwrap();
    assert!(list_html.contains("No automations yet"));
    assert!(list_html.contains(r#"href="/org-on/automations/""#));

    let detail_res = client
        .get(format!("{}/org-on/automations/auto-1/", owner_app.origin))
        .header(header::COOKIE, SESSION_COOKIE)
        .send()
        .await
        .unwrap();
    assert_eq!(detail_res.status(), StatusCode::OK);
    let detail_html = detail_res.text().await.unwrap();
    assert!(detail_html.contains("Run now"));
    assert!(detail_html.contains("Edit automation"));
    assert_eq!(detail_html.matches("class=\"cw-back-link\"").count(), 1);
    assert!(detail_html.contains(
        r#"<a class="cw-back-link" href="/org-on/automations/"><svg class="cw-icon" aria-hidden="true"><use href="/assets/codewire/icons-v2.svg"#
    ));
    assert!(detail_html.contains(r#"#icon-chevron-left"/></svg><span>Back</span></a>"#));

    let run_res = client
        .get(format!(
            "{}/org-on/automations/auto-1/runs/run-1/",
            owner_app.origin
        ))
        .header(header::COOKIE, SESSION_COOKIE)
        .send()
        .await
        .unwrap();
    assert_eq!(run_res.status(), StatusCode::OK);
    let run_html = run_res.text().await.unwrap();
    assert!(run_html.contains("automation-smoke"));
    assert_eq!(run_html.matches("class=\"cw-back-link\"").count(), 1);
    assert!(run_html.contains(
        r#"<a class="cw-back-link" href="/org-on/automations/auto-1/"><svg class="cw-icon" aria-hidden="true"><use href="/assets/codewire/icons-v2.svg"#
    ));
    assert!(run_html.contains(r#"#icon-chevron-left"/></svg><span>Back</span></a>"#));

    // 2. Non-owner view hides Run now & Edit and refuses direct POST mutations.
    let (peer_upstream, _) = fake_upstream(UpstreamScenario {
        viewer_id: "user-peer",
        automation_owner_id: "user-owner",
        deny_mutations: true,
    })
    .await;
    let peer_app = serve(crate::app(config(&peer_upstream.origin))).await;

    let peer_detail = client
        .get(format!("{}/org-on/automations/auto-1/", peer_app.origin))
        .header(header::COOKIE, SESSION_COOKIE)
        .send()
        .await
        .unwrap();
    assert_eq!(peer_detail.status(), StatusCode::OK);
    let peer_html = peer_detail.text().await.unwrap();
    assert!(!peer_html.contains("/_actions/run"));
    assert!(!peer_html.contains("/_actions/update"));
    assert!(peer_html.contains("Only the automation owner can edit"));

    let peer_run = client
        .post(format!(
            "{}/org-on/automations/auto-1/_actions/run",
            peer_app.origin
        ))
        .header(header::COOKIE, SESSION_COOKIE)
        .header(header::ORIGIN, ORIGIN)
        .form(&[("_csrf", "synthetic-csrf")])
        .send()
        .await
        .unwrap();
    assert_eq!(peer_run.status(), StatusCode::FORBIDDEN);

    let peer_edit = client
        .post(format!(
            "{}/org-on/automations/auto-1/_actions/update",
            peer_app.origin
        ))
        .header(header::COOKIE, SESSION_COOKIE)
        .header(header::ORIGIN, ORIGIN)
        .form(&[
            ("_csrf", "synthetic-csrf"),
            ("name", "Hijack"),
            ("action_kind", "command"),
            ("action_input", "echo bad"),
            ("cadence", "daily"),
            ("local_time", "09:00"),
            ("timezone", "UTC"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(peer_edit.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn automations_allow_valid_custom_image_reject_invalid_inline_and_display_configured_image() {
    let (upstream, calls) = fake_upstream(UpstreamScenario {
        viewer_id: "user-owner",
        automation_owner_id: "user-owner",
        deny_mutations: false,
    })
    .await;
    let app = serve(crate::app(config(&upstream.origin))).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // Detail page displays configured custom image and edit input.
    let detail = client
        .get(format!("{}/org-on/automations/auto-1/", app.origin))
        .header(header::COOKIE, cookie.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(detail.status(), StatusCode::OK);
    let detail_html = detail.text().await.unwrap();
    assert!(detail_html.contains("<code>ghcr.io/org/custom-auto:1</code>"));
    assert!(detail_html.contains("id=\"edit-automation-image\""));
    assert!(detail_html.contains("value=\"ghcr.io/org/custom-auto:1\""));

    // Create with valid custom image succeeds and redirects.
    let created = client
        .post(format!("{}/org-on/automations/_actions/create", app.origin))
        .header(header::COOKIE, cookie.as_str())
        .header(header::ORIGIN, ORIGIN)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Python lint"),
            ("action_kind", "command"),
            ("action_input", "pytest"),
            ("image", "python:3.12-slim"),
            ("cadence", "daily"),
            ("local_time", "09:00"),
            ("timezone", "UTC"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .any(|path| path.ends_with("/CreateAutomation"))
    );

    // Create with private/internal SSRF image returns 422 with inline error.
    let bad_create = client
        .post(format!("{}/org-on/automations/_actions/create", app.origin))
        .header(header::COOKIE, cookie.as_str())
        .header(header::ORIGIN, ORIGIN)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Bad image"),
            ("action_kind", "command"),
            ("action_input", "echo hi"),
            ("image", "169.254.169.254/org/app:1"),
            ("cadence", "daily"),
            ("local_time", "09:00"),
            ("timezone", "UTC"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_create.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_create_html = bad_create.text().await.unwrap();
    assert!(bad_create_html.contains("id=\"automation-image-error\""));
    assert!(bad_create_html.contains("Private, loopback, IP-address, or internal registry hosts"));

    // Edit with invalid OCI image returns 422 with inline error and reopens edit dialog.
    let bad_edit = client
        .post(format!(
            "{}/org-on/automations/auto-1/_actions/update",
            app.origin
        ))
        .header(header::COOKIE, cookie.as_str())
        .header(header::ORIGIN, ORIGIN)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Nightly smoke"),
            ("action_kind", "command"),
            ("action_input", "echo automation-smoke"),
            ("image", "https://ghcr.io/org/app:1"),
            ("cadence", "daily"),
            ("local_time", "09:00"),
            ("timezone", "UTC"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_edit.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_edit_html = bad_edit.text().await.unwrap();
    assert!(bad_edit_html.contains("id=\"edit-automation-image-error\""));
    assert!(bad_edit_html.contains("id=\"edit-automation\""));
    assert!(bad_edit_html.contains("data-dialog-auto-open"));
}
