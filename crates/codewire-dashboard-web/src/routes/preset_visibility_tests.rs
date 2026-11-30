//! #6815: creating a Sandbox manually never auto-saves a preset, and user-facing
//! preset lists render only deliberately saved and system default presets.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::to_bytes,
    http::{StatusCode, header},
    response::IntoResponse as _,
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::{
    console::v1::GetEnvironmentCreateOptionsResponse,
    v1::{
        CreateEnvironmentRequest, CreateEnvironmentResponse, CreatePresetRequest,
        CreatePresetResponse, Environment, EnvironmentSourceSelection, EnvironmentState,
        ListEnvironmentsResponse, ListOrganizationsResponse, ListPresetsResponse, OrgRole,
        Organization, OrganizationMembership, Preset, ProjectSpec,
    },
};

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ORG: &str = "00000000-0000-4000-8000-000000000002";
const DRAFT: &str = "00000000-0000-4000-8000-000000000010";
const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Default)]
struct RecordedUpstream {
    paths: Vec<String>,
    create_env_requests: Vec<CreateEnvironmentRequest>,
    create_preset_requests: Vec<CreatePresetRequest>,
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

fn proto_ok(bytes: Vec<u8>) -> axum::response::Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/proto")],
        bytes,
    )
        .into_response()
}

fn sample_presets() -> Vec<Preset> {
    vec![
        Preset {
            id: "preset-official".into(),
            org_id: None,
            name: "System Workspace".into(),
            slug: Some("system-workspace".into()),
            official: true,
            build_status: "ready".into(),
            project_spec: buffa::MessageField::some(ProjectSpec {
                schema_version: 1,
                image: "ghcr.io/codewiresh/workspace@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
                working_directory: "/workspace".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
        Preset {
            id: "preset-saved".into(),
            org_id: Some(ORG.into()),
            name: "Saved Team Preset".into(),
            slug: Some("saved-team".into()),
            official: false,
            build_status: "ready".into(),
            project_spec: buffa::MessageField::some(ProjectSpec {
                schema_version: 1,
                image: "ghcr.io/example/team:1".into(),
                working_directory: "/workspace".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    ]
}

async fn start_dashboard(
    presets: Vec<Preset>,
) -> (TestServer, TestServer, Arc<Mutex<RecordedUpstream>>) {
    let recorded = Arc::new(Mutex::new(RecordedUpstream::default()));
    let captured = recorded.clone();
    let presets = Arc::new(presets);
    let upstream = serve(
        Router::new().fallback(any(move |request: axum::extract::Request| {
            let recorded = captured.clone();
            let presets = presets.clone();
            async move {
                let path = request.uri().path().to_owned();
                let body = to_bytes(request.into_body(), 1024 * 1024).await.unwrap();
                {
                    let mut log = recorded.lock().unwrap();
                    log.paths.push(path.clone());
                    if path.ends_with("/CreateEnvironment") {
                        if let Ok(req) = CreateEnvironmentRequest::decode_from_slice(&body) {
                            log.create_env_requests.push(req);
                        }
                    } else if path.ends_with("/CreatePreset")
                        && let Ok(req) = CreatePresetRequest::decode_from_slice(&body)
                    {
                        log.create_preset_requests.push(req);
                    }
                }
                if path == "/api/auth/get-session" {
                    return Json(serde_json::json!({
                        "user": {
                            "id": "synthetic-account",
                            "email": "synthetic@example.test",
                            "two_factor_enabled": true
                        }
                    }))
                    .into_response();
                }
                if path.ends_with("/ListOrganizations") {
                    return proto_ok(
                        ListOrganizationsResponse {
                            organizations: vec![OrganizationMembership {
                                organization: buffa::MessageField::some(Organization {
                                    id: ORG.into(),
                                    name: "Acme".into(),
                                    slug: "acme".into(),
                                    ..Default::default()
                                }),
                                role: OrgRole::ORG_ROLE_OWNER.into(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    );
                }
                if path.ends_with("/ListEnvironments") {
                    return proto_ok(ListEnvironmentsResponse::default().encode_to_vec());
                }
                if path.ends_with("/ListPresets") {
                    return proto_ok(
                        ListPresetsResponse {
                            presets: (*presets).clone(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    );
                }
                if path.ends_with("/GetEnvironmentCreateOptions") {
                    return proto_ok(
                        GetEnvironmentCreateOptionsResponse {
                            presets: (*presets).clone(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    );
                }
                if path.ends_with("/CreateEnvironment") {
                    return proto_ok(
                        CreateEnvironmentResponse {
                            environment: buffa::MessageField::some(Environment {
                                id: "00000000-0000-4000-8000-000000000099".into(),
                                org_id: ORG.into(),
                                name: "manual-sandbox".into(),
                                state: EnvironmentState::ENVIRONMENT_STATE_PENDING.into(),
                                source_selection: buffa::MessageField::some(
                                    EnvironmentSourceSelection::default(),
                                ),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    );
                }
                if path.ends_with("/CreatePreset") {
                    return proto_ok(
                        CreatePresetResponse {
                            preset: buffa::MessageField::some(Preset {
                                id: "preset-new".into(),
                                org_id: Some(ORG.into()),
                                name: "Deliberate Preset".into(),
                                official: false,
                                build_status: "ready".into(),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    );
                }
                proto_ok(Vec::new())
            }
        })),
    )
    .await;

    let app = crate::app(config(&upstream.origin));
    let dashboard = serve(app).await;
    (upstream, dashboard, recorded)
}

#[tokio::test]
async fn manual_sandbox_create_never_calls_create_preset_and_omits_preset_id() {
    let (_upstream, dashboard, recorded) = start_dashboard(sample_presets()).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let response = client
        .post(format!(
            "{}/acme/_actions/sandboxes/create",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(
            header::COOKIE,
            format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
        )
        .form(&[
            ("_csrf", CSRF),
            ("name", "manual-sandbox"),
            ("image", "ghcr.io/example/custom:1"),
            ("cpu", "2000"),
            ("memory", "8192"),
            ("disk", "120"),
            ("isolation_tier", "standard"),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "unexpected response body: {body}"
    );

    let log = recorded.lock().unwrap();
    assert!(
        log.create_preset_requests.is_empty(),
        "manual sandbox creation must never call CreatePreset"
    );
    assert_eq!(log.create_env_requests.len(), 1);
    assert_eq!(log.create_env_requests[0].preset_id, None);
    let spec = log.create_env_requests[0]
        .project_spec
        .as_option()
        .expect("project_spec");
    assert_eq!(spec.image, "ghcr.io/example/custom:1");
    assert!(spec.preset.is_empty());
}

#[tokio::test]
async fn create_sandbox_and_manage_presets_render_only_deliberate_and_official_presets() {
    let (_upstream, dashboard, _recorded) = start_dashboard(sample_presets()).await;
    let client = reqwest::Client::new();

    let create_options_resp = client
        .post(format!(
            "{}/acme/_fragments/create-options",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(
            header::COOKIE,
            format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
        )
        .form(&[
            ("_csrf", CSRF),
            ("actor", "synthetic-account"),
            ("organization", ORG),
            ("draft_id", DRAFT),
            ("draft_return", ""),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(create_options_resp.status(), StatusCode::OK);
    let create_options_html = create_options_resp.text().await.unwrap();
    assert!(create_options_html.contains("No preset"));
    assert!(create_options_html.contains("System Workspace"));
    assert!(create_options_html.contains("Saved Team Preset"));

    let presets_resp = client
        .get(format!("{}/acme/presets/", dashboard.origin))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, "codewire.session_token=synthetic")
        .send()
        .await
        .unwrap();
    assert_eq!(presets_resp.status(), StatusCode::OK);
    let presets_html = presets_resp.text().await.unwrap();
    assert!(presets_html.contains("System Workspace"));
    assert!(presets_html.contains("Saved Team Preset"));
}
