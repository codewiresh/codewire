use std::sync::{Arc, Mutex};

use askama::Template as _;
use axum::{
    Json, Router,
    body::to_bytes,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse as _,
    routing::any,
};
use buffa::Message as _;
use codewire_proto::{
    codewire::v1::{
        CreatePresetRequest, CreatePresetResponse, ListOrganizationsResponse, ListPresetsResponse,
        OrgRole, Organization, OrganizationMembership, Preset,
    },
    google::rpc::BadRequest,
};

use super::*;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ORG_ID: &str = "00000000-0000-4000-8000-000000000002";
const PRESET_ID: &str = "00000000-0000-4000-8000-000000000009";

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

#[derive(Clone, Default)]
struct PresetUpstreamState {
    role: OrgRole,
    conflict: bool,
    created: Arc<Mutex<Vec<CreatePresetRequest>>>,
}

async fn preset_upstream(state: PresetUpstreamState) -> TestServer {
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let state = state.clone();
        async move {
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({
                    "user": {
                        "id": "synthetic-account",
                        "email": "synthetic@example.test",
                        "two_factor_enabled": true,
                        "onboarding_completed": true
                    }
                }))
                .into_response();
            }
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG_ID.into(),
                            name: "Synthetic Org".into(),
                            slug: "synthetic".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: state.role.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListPresets") {
                ListPresetsResponse::default().encode_to_vec()
            } else if path.ends_with("/CreatePreset") {
                if state.conflict {
                    return (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({
                            "code": "already_exists",
                            "message": "preset with this slug already exists"
                        })),
                    )
                        .into_response();
                }
                let mut input = body.as_ref();
                let req = CreatePresetRequest::decode(&mut input).unwrap();
                let created_name = req.name.clone();
                state.created.lock().unwrap().push(req);
                CreatePresetResponse {
                    preset: Some(Preset {
                        id: PRESET_ID.into(),
                        org_id: Some(ORG_ID.into()),
                        name: created_name,
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            ([(header::CONTENT_TYPE, "application/proto")], bytes).into_response()
        }
    }));
    serve(router).await
}

#[test]
fn preset_bad_request_details_attach_to_exact_fields() {
    let detail = BadRequest {
        field_violations: vec![
            codewire_proto::google::rpc::bad_request::FieldViolation {
                field: "/project_spec.resources.memory_mib".into(),
                description: "Choose more memory".into(),
                ..Default::default()
            },
            codewire_proto::google::rpc::bad_request::FieldViolation {
                field: "/slug".into(),
                description: "Use lowercase letters and hyphens".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let error = ConnectError::invalid_argument("validation failed").with_detail(
        connectrpc::ErrorDetail::from_message("google.rpc.BadRequest", &detail),
    );
    let mut form = PresetFormView::default();
    apply_preset_error(&mut form, &error, true);
    assert_eq!(form.memory_error, "Choose more memory");
    assert_eq!(form.slug_error, "Use lowercase letters and hyphens");
    assert!(form.form_error.is_empty());
}

#[test]
fn preset_edits_preserve_unexposed_canonical_project_fields() {
    let mut project_spec = codewire_project::ProjectSpec {
        repositories: vec![codewire_project::RepositorySpec {
            source: "https://example.test/org/app.git".to_owned(),
            destination: "/workspace/app".to_owned(),
            ..Default::default()
        }],
        working_directory: "/workspace/app".to_owned(),
        environment: [("RUST_LOG".to_owned(), "info".to_owned())]
            .into_iter()
            .collect(),
        application_ports: vec![codewire_project::ApplicationPort {
            port: 3_000,
            label: "web".to_owned(),
            access: "creator".to_owned(),
        }],
        secrets: codewire_project::SecretBindings {
            project: "development".to_owned(),
            ..Default::default()
        },
        ..Default::default()
    };
    let repositories = project_spec.repositories.clone();
    let environment = project_spec.environment.clone();
    let application_ports = project_spec.application_ports.clone();
    let secrets = project_spec.secrets.clone();
    let form = PresetFormView {
        image: "example.test/workspace@sha256:def".to_owned(),
        install_command: "cargo build".to_owned(),
        startup_script: "cargo run".to_owned(),
        ..Default::default()
    };

    apply_preset_project_updates(&mut project_spec, &form, Some(2_000), Some(4_096), Some(40))
        .expect("valid preset edit");

    assert_eq!(project_spec.repositories, repositories);
    assert_eq!(project_spec.environment, environment);
    assert_eq!(project_spec.application_ports, application_ports);
    assert_eq!(project_spec.secrets, secrets);
    assert_eq!(project_spec.resources.cpu_millicores, Some(2_000));
    assert_eq!(project_spec.image, "example.test/workspace@sha256:def");
}

#[test]
fn preset_feedback_queries_and_template_escaping() {
    assert_eq!(presets_message("preset-created"), "Preset created.");
    assert_eq!(presets_error("raw-upstream-detail"), "");

    let organization = crate::view::OrganizationContext {
        id: "org-safe".into(),
        name: "Safe organization".into(),
        slug: "safe".into(),
        can_admin: true,
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending: false,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
        environments_url: "/environments".into(),
        presets_url: "/presets".into(),
        secrets_url: "/secrets".into(),
        api_keys_url: "/api-keys".into(),
        members_url: "/members".into(),
        billing_url: "/billing".into(),
        i18n: Default::default(),
    };
    let preset_page = PresetsPageView {
        presets: vec![crate::view::PresetRow {
            id: "preset-safe".into(),
            name: "<script>preset-name</script>".into(),
            slug: "safe".into(),
            description: "<b>unsafe-description</b>".into(),
            image: "rust:latest<unsafe>".into(),
            cpu: "1 vCPU".into(),
            memory: "1 GiB".into(),
            disk: "5 GB".into(),
            ttl: "1h TTL".into(),
            skills: Vec::new(),
            official: false,
            organization_owned: true,
            form: PresetFormView {
                name: "<script>preset-name</script>".into(),
                description: "<unsafe>".into(),
                ..Default::default()
            },
        }],
        create_form: default_preset_create_form(),
        csrf_token: "csrf-token".into(),
        message: String::new(),
        error: String::new(),
    };
    let preset_body = OrganizationPresetsContentTemplate {
        organization: &organization,
        page: &preset_page,
    }
    .render()
    .expect("render presets");
    assert!(!preset_body.contains("<script>preset-name</script>"));
    assert!(!preset_body.contains("<b>unsafe-description</b>"));
    assert!(!preset_body.contains("rust:latest<unsafe>"));
    assert!(preset_body.contains("<span>Add Preset</span>"));
    assert!(preset_body.contains("action=\"/safe/presets/_actions/create\""));
}

#[tokio::test]
async fn presets_page_renders_add_preset_drawer_only_for_admins_and_creates_via_connect() {
    let state = PresetUpstreamState {
        role: OrgRole::Owner,
        conflict: false,
        created: Arc::default(),
    };
    let upstream = preset_upstream(state.clone()).await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    let csrf = crate::security::new_csrf_token();

    // Admin sees Add Preset button and create drawer with defaults.
    let page = client()
        .get(format!("{}/synthetic/presets/", dashboard.origin))
        .headers(authority(&csrf))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = page.text().await.unwrap();
    assert!(html.contains("<span>Add Preset</span>"));
    assert!(html.contains("action=\"/synthetic/presets/_actions/create\""));
    assert!(html.contains("hx-post=\"/synthetic/presets/_actions/create\""));
    assert!(html.contains("id=\"create-preset-name\""));
    assert!(html.contains("id=\"create-preset-cpu\""));
    assert!(html.contains("value=\"2000\""));
    assert!(html.contains("value=\"8192\""));
    assert!(html.contains("value=\"120\""));

    // Valid HTMX submission dispatches CreatePreset and redirects to preset-created feedback.
    let mut headers = authority(&csrf);
    headers.insert(HTMX_REQUEST, "true".parse().unwrap());
    let response = client()
        .post(format!(
            "{}/synthetic/presets/_actions/create",
            dashboard.origin
        ))
        .headers(headers)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Backend Rust"),
            ("slug", "backend-rust"),
            ("description", "Rust + Postgres tooling"),
            ("image", "ghcr.io/codewire-sh/rust:latest"),
            ("cpu", "4000"),
            ("memory", "8192"),
            ("disk", "40"),
            ("ttl", "7200"),
            ("install_command", "cargo fetch"),
            ("startup_script", "cargo test"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["hx-redirect"],
        "/synthetic/presets/?message=preset-created"
    );
    let created = state.created.lock().unwrap().clone();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].org_id, ORG_ID);
    assert_eq!(created[0].name, "Backend Rust");
    assert_eq!(created[0].slug, "backend-rust");
    assert_eq!(
        created[0].description.as_deref(),
        Some("Rust + Postgres tooling")
    );
    assert_eq!(created[0].default_ttl_seconds, Some(7200));
    let spec =
        codewire_project_proto::from_proto(created[0].project_spec.clone().into_option().unwrap())
            .unwrap();
    assert_eq!(spec.image, "ghcr.io/codewire-sh/rust:latest");
    assert_eq!(spec.resources.cpu_millicores, Some(4000));
    assert_eq!(spec.resources.memory_mib, Some(8192));
    assert_eq!(spec.resources.disk_gib, Some(40));
    assert_eq!(spec.install_command, "cargo fetch");
    assert_eq!(spec.startup_script, "cargo test");
}

#[tokio::test]
async fn create_preset_validation_errors_and_conflict_reopen_drawer_for_htmx_and_native() {
    let state = PresetUpstreamState {
        role: OrgRole::Owner,
        conflict: true,
        created: Arc::default(),
    };
    let upstream = preset_upstream(state.clone()).await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    let csrf = crate::security::new_csrf_token();

    // Validation error (empty name, non-positive CPU) returns 422 without calling CreatePreset.
    for htmx in [false, true] {
        let mut headers = authority(&csrf);
        if htmx {
            headers.insert(HTMX_REQUEST, "true".parse().unwrap());
        }
        let response = client()
            .post(format!(
                "{}/synthetic/presets/_actions/create",
                dashboard.origin
            ))
            .headers(headers)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("name", "  "),
                ("slug", "bad"),
                ("cpu", "0"),
                ("memory", "4096"),
                ("disk", "20"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = response.text().await.unwrap();
        assert!(html.contains(
            "id=\"create-preset\" aria-labelledby=\"add-preset-title\" data-dialog-auto-open"
        ));
        assert!(html.contains("Name is required and must be at most 128 characters"));
        assert!(html.contains("CPU must be a positive whole number"));
        assert_eq!(
            html.contains("<!DOCTYPE") || html.contains("<!doctype"),
            !htmx
        );
    }
    assert!(state.created.lock().unwrap().is_empty());

    // Slug conflict from Connect RPC returns 422 and highlights the slug field.
    let mut headers = authority(&csrf);
    headers.insert(HTMX_REQUEST, "true".parse().unwrap());
    let conflict = client()
        .post(format!(
            "{}/synthetic/presets/_actions/create",
            dashboard.origin
        ))
        .headers(headers)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Taken"),
            ("slug", "taken-slug"),
            ("cpu", "2000"),
            ("memory", "4096"),
            ("disk", "20"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = conflict.text().await.unwrap();
    assert!(html.contains("A preset with this slug already exists."));
    assert!(html.contains(
        "id=\"create-preset\" aria-labelledby=\"add-preset-title\" data-dialog-auto-open"
    ));
}

#[tokio::test]
async fn non_admin_member_cannot_see_or_submit_add_preset() {
    let state = PresetUpstreamState {
        role: OrgRole::Member,
        conflict: false,
        created: Arc::default(),
    };
    let upstream = preset_upstream(state.clone()).await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    let csrf = crate::security::new_csrf_token();

    let page = client()
        .get(format!("{}/synthetic/presets/", dashboard.origin))
        .headers(authority(&csrf))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = page.text().await.unwrap();
    assert!(!html.contains("Add Preset"));
    assert!(!html.contains("/_actions/create"));

    let post = client()
        .post(format!(
            "{}/synthetic/presets/_actions/create",
            dashboard.origin
        ))
        .headers(authority(&csrf))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Unauthorized"),
            ("cpu", "2000"),
            ("memory", "4096"),
            ("disk", "20"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        post.headers()[header::LOCATION],
        "/synthetic/presets/?error=not-authorized"
    );
    assert!(state.created.lock().unwrap().is_empty());

    // Bad CSRF is rejected with 403.
    let bad_csrf = client()
        .post(format!(
            "{}/synthetic/presets/_actions/create",
            dashboard.origin
        ))
        .headers(authority(&csrf))
        .form(&[
            ("_csrf", "wrong-token"),
            ("name", "Bad CSRF"),
            ("cpu", "2000"),
            ("memory", "4096"),
            ("disk", "20"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
}

#[test]
fn presets_page_enables_custom_image_inputs_and_validates_refs() {
    let default_image = codewire_workspace_image::PUBLIC_IMAGE;
    let organization = crate::view::OrganizationContext {
        id: "org-safe".into(),
        name: "Safe organization".into(),
        slug: "safe".into(),
        can_admin: true,
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending: false,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
        environments_url: "/safe/".into(),
        presets_url: "/safe/presets/".into(),
        secrets_url: "/safe/secrets/".into(),
        api_keys_url: "/safe/api-keys/".into(),
        members_url: "/safe/members/".into(),
        billing_url: "/safe/billing/".into(),
        i18n: Default::default(),
    };
    let mut create_form = default_preset_create_form();
    create_form.image_error = "Enter a valid OCI image reference.".into();
    let page = PresetsPageView {
        presets: vec![crate::view::PresetRow {
            id: "preset-1".into(),
            name: "Python preset".into(),
            slug: "python".into(),
            description: "Python custom image".into(),
            image: "python:3.12-slim".into(),
            cpu: "2 vCPU".into(),
            memory: "8 GiB".into(),
            disk: "120 GB".into(),
            ttl: "No TTL".into(),
            skills: Vec::new(),
            official: false,
            organization_owned: true,
            form: PresetFormView {
                name: "Python preset".into(),
                image: "python:3.12-slim".into(),
                cpu: "2000".into(),
                memory: "8192".into(),
                disk: "120".into(),
                ..Default::default()
            },
        }],
        create_form,
        csrf_token: "csrf-token".into(),
        message: String::new(),
        error: String::new(),
    };

    let html = OrganizationPresetsContentTemplate {
        organization: &organization,
        page: &page,
    }
    .render()
    .expect("render presets");

    let edit_input = html
        .split("<input class=\"cw-input cw-mono\" id=\"preset-image-1\"")
        .nth(1)
        .and_then(|tail| tail.split('>').next())
        .expect("edit preset image input");
    assert!(!edit_input.contains(" disabled"));
    assert!(edit_input.contains("name=\"image\""));
    assert!(edit_input.contains("value=\"python:3.12-slim\""));

    let create_input = html
        .split("<input class=\"cw-input cw-mono\" id=\"create-preset-image\"")
        .nth(1)
        .and_then(|tail| tail.split('>').next())
        .expect("create preset image input");
    assert!(!create_input.contains(" disabled"));
    assert!(create_input.contains("name=\"image\""));
    assert!(create_input.contains(&format!("value=\"{default_image}\"")));
    assert!(create_input.contains("aria-invalid=\"true\""));
    assert!(html.contains("id=\"create-preset-image-error\""));
    assert!(html.contains("<code>python:3.12-slim</code>"));
    assert!(!html.contains("Custom workspace images are coming soon"));

    // Valid custom image passes form validation.
    let mut valid_form = PresetFormView {
        name: "Python".into(),
        image: "ghcr.io/org/python:3.12".into(),
        cpu: "2000".into(),
        memory: "8192".into(),
        disk: "120".into(),
        ..Default::default()
    };
    validate_preset_form(&mut valid_form);
    assert!(!preset_form_has_errors(&valid_form));

    // Malformed and private/internal registry refs are rejected inline.
    for invalid in [
        "https://ghcr.io/org/app:1",
        "localhost:5000/org/app:1",
        "127.0.0.1/org/app:1",
        "registry.local/org/app:1",
    ] {
        let mut bad_form = PresetFormView {
            name: "Bad".into(),
            image: invalid.into(),
            cpu: "2000".into(),
            memory: "8192".into(),
            disk: "120".into(),
            ..Default::default()
        };
        validate_preset_form(&mut bad_form);
        assert!(
            !bad_form.image_error.is_empty(),
            "expected image_error for {invalid}"
        );
        assert!(preset_form_has_errors(&bad_form));
    }
}

#[test]
fn apply_preset_project_updates_sets_custom_image_and_defaults_empty_image() {
    let default_image = codewire_workspace_image::PUBLIC_IMAGE;
    let empty_image_form = PresetFormView {
        install_command: "cargo build".to_owned(),
        ..Default::default()
    };

    let mut existing = codewire_project::ProjectSpec {
        image: "python:3.12-slim".to_owned(),
        ..Default::default()
    };
    apply_preset_project_updates(
        &mut existing,
        &empty_image_form,
        Some(2_000),
        Some(8_192),
        Some(120),
    )
    .expect("clearing image resets to default workspace image");
    assert_eq!(existing.image, default_image);

    let custom_image_form = PresetFormView {
        image: "ghcr.io/org/custom:2".to_owned(),
        ..Default::default()
    };
    let mut fresh = codewire_project::ProjectSpec::default();
    apply_preset_project_updates(
        &mut fresh,
        &custom_image_form,
        Some(2_000),
        Some(8_192),
        Some(120),
    )
    .expect("custom image stored on preset");
    assert_eq!(fresh.image, "ghcr.io/org/custom:2");
}

#[tokio::test]
async fn create_preset_without_image_defaults_to_canonical_workspace_image() {
    let state = PresetUpstreamState {
        role: OrgRole::Owner,
        conflict: false,
        created: Arc::default(),
    };
    let upstream = preset_upstream(state.clone()).await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    let csrf = crate::security::new_csrf_token();

    let response = client()
        .post(format!(
            "{}/synthetic/presets/_actions/create",
            dashboard.origin
        ))
        .headers(authority(&csrf))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "Default Workspace Preset"),
            ("cpu", "2000"),
            ("memory", "8192"),
            ("disk", "120"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let created = state.created.lock().unwrap().clone();
    assert_eq!(created.len(), 1);
    let spec =
        codewire_project_proto::from_proto(created[0].project_spec.clone().into_option().unwrap())
            .unwrap();
    assert_eq!(spec.image, codewire_workspace_image::PUBLIC_IMAGE);
}
