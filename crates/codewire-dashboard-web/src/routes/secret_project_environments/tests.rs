use std::sync::{Arc, Mutex};

use axum::{Json, Router, routing::any};
use buffa::Message as _;
use codewire_proto::codewire::{
    console::v1::GetEnvironmentCreateOptionsResponse,
    v1::{
        CreateEnvironmentRequest, CreateEnvironmentResponse, Environment,
        EnvironmentSourceSelection, EnvironmentState, ListAccessProfilesResponse,
        ListCredentialsResponse, ListNetworkPoliciesResponse, ListOrganizationsResponse,
        ListSecretProjectEnvironmentsRequest, ListSecretProjectEnvironmentsResponse,
        ListSecretProjectsResponse, Organization, OrganizationMembership, SecretProject,
        SecretProjectEnvironment,
    },
};

use super::*;

const ORIGIN: &str = "https://dashboard.example.test";
const ACTOR: &str = "11111111111140008000000000000001";
const ORG: &str = "6bf8d155e84c4fc5b479b17022fe41dd";
const DRAFT: &str = "00000000-0000-4000-8000-000000000003";
const PROJECT_WITH_ENVS: &str = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
const PROJECT_EMPTY: &str = "315dd4c2-6bf2-4c3b-9d8f-68fc97654a76";
const ENV_DEV: &str = "c2c4d70a-e0a4-4562-9756-7f24472c8353";
const ENV_PROD: &str = "a45a80bb-5e4e-4d58-a5a5-7f01a8a3e109";
const ENV_STALE: &str = "9f1d6c55-2c3a-4b11-9c77-112233445566";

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

#[derive(Default)]
struct Recorded {
    paths: Vec<String>,
    env_project_ids: Vec<String>,
    created_requests: Vec<CreateEnvironmentRequest>,
}

fn authority() -> (HeaderMap, String) {
    let csrf = crate::security::new_csrf_token();
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}")
            .parse()
            .unwrap(),
    );
    (headers, csrf)
}

fn fixture_config(upstream: &str) -> crate::Config {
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

async fn fixture(mode: &'static str) -> (TestServer, Arc<Mutex<Recorded>>) {
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let captured = recorded.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let captured = captured.clone();
        async move {
            let path = request.uri().path().to_owned();
            let body = axum::body::to_bytes(request.into_body(), 64 * 1024)
                .await
                .unwrap();
            {
                let mut log = captured.lock().unwrap();
                log.paths.push(path.clone());
                if path.ends_with("/ListSecretProjectEnvironments")
                    && let Ok(req) = ListSecretProjectEnvironmentsRequest::decode_from_slice(&body)
                {
                    log.env_project_ids.push(req.secret_project_id);
                } else if path.ends_with("/CreateEnvironment")
                    && let Ok(req) = CreateEnvironmentRequest::decode_from_slice(&body)
                {
                    log.created_requests.push(req);
                }
            }
            if path == "/api/auth/get-session" {
                if mode == "unauthenticated" {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                return Json(serde_json::json!({
                    "user": {
                        "id": ACTOR,
                        "email": "synthetic@example.test",
                        "two_factor_enabled": true,
                        "cloud_activated": mode != "locked"
                    }
                }))
                .into_response();
            }
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: if mode == "revoked" {
                        vec![]
                    } else {
                        vec![OrganizationMembership {
                            organization: Some(Organization {
                                id: ORG.into(),
                                name: "Synthetic Org".into(),
                                slug: "synthetic".into(),
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        }]
                    },
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/GetEnvironmentCreateOptions") {
                GetEnvironmentCreateOptionsResponse {
                    preview_base_domain: "cwpreview.sh".into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListSecretProjects") {
                ListSecretProjectsResponse {
                    secret_projects: vec![
                        SecretProject {
                            id: PROJECT_WITH_ENVS.into(),
                            org_id: ORG.into(),
                            name: "api-service".into(),
                            environment_count: 2,
                            ..Default::default()
                        },
                        SecretProject {
                            id: PROJECT_EMPTY.into(),
                            org_id: ORG.into(),
                            name: "plain-project".into(),
                            environment_count: 0,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListSecretProjectEnvironments") {
                if mode == "upstream_unavailable" {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                if mode == "not_found" {
                    return (
                        StatusCode::NOT_FOUND,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"not_found","message":"secret project not found"}"#,
                    )
                        .into_response();
                }
                let req = ListSecretProjectEnvironmentsRequest::decode_from_slice(&body).unwrap();
                let environments = if req.secret_project_id == PROJECT_WITH_ENVS {
                    vec![
                        SecretProjectEnvironment {
                            id: ENV_PROD.into(),
                            secret_project_id: PROJECT_WITH_ENVS.into(),
                            org_id: ORG.into(),
                            name: "production".into(),
                            ..Default::default()
                        },
                        SecretProjectEnvironment {
                            id: ENV_DEV.into(),
                            secret_project_id: PROJECT_WITH_ENVS.into(),
                            org_id: ORG.into(),
                            name: "development".into(),
                            ..Default::default()
                        },
                    ]
                } else {
                    vec![]
                };
                ListSecretProjectEnvironmentsResponse {
                    environments,
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListAccessProfiles") {
                ListAccessProfilesResponse::default().encode_to_vec()
            } else if path.ends_with("/ListCredentials") {
                ListCredentialsResponse::default().encode_to_vec()
            } else if path.ends_with("/ListNetworkPolicies") {
                ListNetworkPoliciesResponse::default().encode_to_vec()
            } else if path.ends_with("/CreateEnvironment") {
                let req = CreateEnvironmentRequest::decode_from_slice(&body).unwrap();
                let spec = req.project_spec.into_option().unwrap_or_default();
                let echoed_selection = EnvironmentSourceSelection {
                    secrets: spec.secrets,
                    credentials: spec.credentials,
                    profile_revision: req.expected_profile_revision,
                    ..Default::default()
                };
                CreateEnvironmentResponse {
                    environment: Some(Environment {
                        id: "00000000-0000-4000-8000-000000000099".into(),
                        org_id: ORG.into(),
                        name: "sandbox-with-env".into(),
                        state: EnvironmentState::Creating.into(),
                        operation_generation: 0,
                        source_selection: Some(echoed_selection).into(),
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
    (serve(router).await, recorded)
}

#[test]
fn submission_parser_enforces_closed_canonical_fields() {
    assert!(Submission::parse(b"_csrf=tok&secret_project=").is_ok());
    assert!(
        Submission::parse(
            format!(
                "_csrf=tok&secret_project={PROJECT_WITH_ENVS}&selected_environment={ENV_DEV}&source_fields_id=environment-create"
            )
            .as_bytes()
        )
        .is_ok()
    );
    for invalid in [
        format!("_csrf=tok&secret_project=&selected_environment={ENV_DEV}"),
        "_csrf=tok&secret_project=not-a-uuid".into(),
        format!("_csrf=tok&secret_project={PROJECT_WITH_ENVS}&selected_environment=prod"),
        format!("_csrf=tok&secret_project={PROJECT_WITH_ENVS}&source_fields_id=injected"),
        format!("_csrf=tok&secret_project={PROJECT_WITH_ENVS}&extra=canary"),
        format!("_csrf=tok&secret_project={PROJECT_WITH_ENVS}&secret_project={PROJECT_EMPTY}"),
    ] {
        assert!(Submission::parse(invalid.as_bytes()).is_err(), "{invalid}");
    }
}

#[tokio::test]
async fn fragment_enforces_scoped_access_and_returns_metadata_only_select() {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap();

    for (mode, expected) in [
        ("unauthenticated", StatusCode::UNAUTHORIZED),
        ("revoked", StatusCode::NOT_FOUND),
        ("locked", StatusCode::FORBIDDEN),
        ("not_found", StatusCode::NOT_FOUND),
        ("upstream_unavailable", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let (upstream, recorded) = fixture(mode).await;
        let dashboard = serve(crate::app(fixture_config(&upstream.origin))).await;
        let (headers, csrf) = authority();
        let resp = client
            .post(format!(
                "{}/synthetic/_fragments/secret-project-environments",
                dashboard.origin
            ))
            .headers(headers)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("secret_project", PROJECT_WITH_ENVS),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "mode {mode}");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(resp.headers()[header::VARY], "Cookie");
        if matches!(mode, "unauthenticated" | "revoked" | "locked") {
            assert!(
                recorded.lock().unwrap().env_project_ids.is_empty(),
                "mode {mode} must not call ListSecretProjectEnvironments"
            );
        }
    }

    let (upstream, recorded) = fixture("normal").await;
    let dashboard = serve(crate::app(fixture_config(&upstream.origin))).await;
    let (headers, csrf) = authority();

    // Foreign origin fails closed with zero upstream calls.
    let mut foreign = headers.clone();
    foreign.insert(header::ORIGIN, "https://foreign.invalid".parse().unwrap());
    let foreign_resp = client
        .post(format!(
            "{}/synthetic/_fragments/secret-project-environments",
            dashboard.origin
        ))
        .headers(foreign)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("secret_project", PROJECT_WITH_ENVS),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_resp.status(), StatusCode::FORBIDDEN);
    assert!(recorded.lock().unwrap().paths.is_empty());

    // Empty project returns empty HTML without calling ListSecretProjectEnvironments.
    let cleared = client
        .post(format!(
            "{}/synthetic/_fragments/secret-project-environments",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[("_csrf", csrf.as_str()), ("secret_project", "")])
        .send()
        .await
        .unwrap();
    assert_eq!(cleared.status(), StatusCode::OK);
    assert!(cleared.text().await.unwrap().trim().is_empty());
    assert!(recorded.lock().unwrap().env_project_ids.is_empty());

    // Project with environments returns sorted metadata-only select.
    let with_envs = client
        .post(format!(
            "{}/synthetic/_fragments/secret-project-environments",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", csrf.as_str()),
            ("secret_project", PROJECT_WITH_ENVS),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(with_envs.status(), StatusCode::OK);
    assert_eq!(
        with_envs.headers()[header::CACHE_CONTROL],
        "private, no-store"
    );
    let html = with_envs.text().await.unwrap();
    assert!(html.contains("id=\"environment-create-secret-project-environment\""));
    assert!(html.contains("name=\"secret_project_environment\""));
    let dev_pos = html
        .find(&format!("value=\"{ENV_DEV}\">development</option>"))
        .expect("development option");
    let prod_pos = html
        .find(&format!("value=\"{ENV_PROD}\">production</option>"))
        .expect("production option");
    assert!(
        dev_pos < prod_pos,
        "environments must sort deterministically"
    );
    assert_eq!(
        recorded.lock().unwrap().env_project_ids,
        vec![PROJECT_WITH_ENVS.to_owned()]
    );

    // Project without environments returns empty HTML (no control rendered).
    let empty = client
        .post(format!(
            "{}/synthetic/_fragments/secret-project-environments",
            dashboard.origin
        ))
        .headers(headers)
        .form(&[("_csrf", csrf.as_str()), ("secret_project", PROJECT_EMPTY)])
        .send()
        .await
        .unwrap();
    assert_eq!(empty.status(), StatusCode::OK);
    let empty_html = empty.text().await.unwrap();
    assert!(!empty_html.contains("name=\"secret_project_environment\""));
}

#[tokio::test]
async fn create_options_avoids_fan_out_while_draft_restore_and_create_validate_selected_env() {
    let (upstream, recorded) = fixture("normal").await;
    let dashboard = serve(crate::app(fixture_config(&upstream.origin))).await;
    let (headers, csrf) = authority();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap();

    // 1. create-options emits data-environment-count with ZERO ListSecretProjectEnvironments calls.
    let options_resp = client
        .post(format!(
            "{}/synthetic/_fragments/create-options",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", csrf.as_str()),
            ("actor", ACTOR),
            ("organization", ORG),
            ("draft_id", DRAFT),
            ("draft_return", ""),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(options_resp.status(), StatusCode::OK);
    let options_html = options_resp.text().await.unwrap();
    assert!(options_html.contains("data-environment-count=\"2\""));
    assert!(options_html.contains("data-environment-count=\"0\""));
    assert!(!options_html.contains("name=\"secret_project_environment\""));
    assert!(
        recorded.lock().unwrap().env_project_ids.is_empty(),
        "create-options must not fan out ListSecretProjectEnvironments"
    );

    // 2. create-draft restores the single selected project's environment cleanly.
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let draft_json = serde_json::json!({
        "version": 1,
        "actor": ACTOR,
        "organization": ORG,
        "draft": DRAFT,
        "saved_at": now,
        "selections": {
            "preset_id": "",
            "cpu": "2000",
            "memory": "4096",
            "disk": "20",
            "ttl": "",
            "isolation_tier": "standard",
            "ports": [],
            "secret_project": PROJECT_WITH_ENVS,
            "secret_project_environment": ENV_PROD,
            "credential_profile": "",
            "include_org_secrets": false,
            "include_user_secrets": false
        }
    });
    let restore_resp = client
        .post(format!(
            "{}/synthetic/_fragments/create-draft",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", csrf.as_str()),
            ("creation_draft", DRAFT),
            ("metadata", &draft_json.to_string()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(restore_resp.status(), StatusCode::OK);
    let restore_html = restore_resp.text().await.unwrap();
    assert!(restore_html.contains("name=\"secret_project_environment\""));
    assert!(restore_html.contains(&format!(
        "value=\"{ENV_PROD}\" selected>production</option>"
    )));
    assert_eq!(
        recorded.lock().unwrap().env_project_ids,
        vec![PROJECT_WITH_ENVS.to_owned()]
    );

    // 3. Create rejects a stale secret_project_environment before calling CreateEnvironment.
    let stale_resp = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/create",
            dashboard.origin
        ))
        .headers(headers.clone())
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "stale-env-sandbox"),
            ("image", "example.test/workspace"),
            ("cpu", "2000"),
            ("memory", "4096"),
            ("disk", "20"),
            ("isolation_tier", "standard"),
            ("secret_project", PROJECT_WITH_ENVS),
            ("secret_project_environment", ENV_STALE),
            ("application_previews_explicit", "true"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(recorded.lock().unwrap().created_requests.is_empty());

    // 4. Create with a valid project + environment submits platform:id:<env> end to end.
    let ok_resp = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/create",
            dashboard.origin
        ))
        .headers(headers)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "valid-env-sandbox"),
            ("image", "example.test/workspace"),
            ("cpu", "2000"),
            ("memory", "4096"),
            ("disk", "20"),
            ("isolation_tier", "standard"),
            ("secret_project", PROJECT_WITH_ENVS),
            ("secret_project_environment", ENV_PROD),
            ("application_previews_explicit", "true"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::SEE_OTHER);
    let created = recorded.lock().unwrap().created_requests.clone();
    assert_eq!(created.len(), 1);
    let secrets = created[0]
        .project_spec
        .as_option()
        .unwrap()
        .secrets
        .as_option()
        .unwrap();
    assert_eq!(secrets.project, format!("platform:id:{PROJECT_WITH_ENVS}"));
    assert_eq!(secrets.environment, format!("platform:id:{ENV_PROD}"));
}
