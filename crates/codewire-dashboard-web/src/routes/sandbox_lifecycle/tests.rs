//! Unit, SSR, and registered-route proof for the Sandbox `...` overflow menu:
//! Suspend, Resume, Hibernate, Snapshot, and Fork (#6818).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::to_bytes,
    http::{StatusCode, header},
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    CreateEnvironmentRequest, CreateEnvironmentResponse, CreateSnapshotRequest,
    CreateSnapshotResponse, DeleteSnapshotRequest, DeleteSnapshotResponse, DesiredState,
    Environment, EnvironmentSourceSelection, EnvironmentState, GetEnvironmentResponse,
    HibernateEnvironmentRequest, HibernateEnvironmentResponse, IsolationTier,
    ListEnvironmentsRequest, ListEnvironmentsResponse, ListOrganizationsResponse,
    ListSnapshotsResponse, Organization, OrganizationMembership, RenameSnapshotRequest,
    RenameSnapshotResponse, ResumeEnvironmentRequest, ResumeEnvironmentResponse, Snapshot,
    SnapshotState, StartEnvironmentRequest, StartEnvironmentResponse, StopEnvironmentRequest,
    StopEnvironmentResponse, SuspendEnvironmentRequest, SuspendEnvironmentResponse,
};

use super::*;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ORG: &str = "00000000-0000-4000-8000-000000000002";
const SANDBOX: &str = "00000000-0000-4000-8000-000000000005";
const FORKED: &str = "00000000-0000-4000-8000-000000000009";
const SNAPSHOT: &str = "00000000-0000-4000-8000-000000000010";

type RecordedCalls = Arc<Mutex<Vec<String>>>;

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

fn test_config(upstream: &str) -> crate::Config {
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

fn sandbox_for_mode(mode: &str) -> Environment {
    let mut env = Environment {
        id: SANDBOX.into(),
        org_id: ORG.into(),
        name: "quiet-mesa".into(),
        state: match mode {
            "stopped" | "hibernated" => EnvironmentState::Stopped.into(),
            _ => EnvironmentState::Running.into(),
        },
        desired_state: match mode {
            "stopped" | "hibernated" => DesiredState::Stopped.into(),
            _ => DesiredState::Started.into(),
        },
        isolation_tier: if mode == "confidential" {
            IsolationTier::Confidential.into()
        } else {
            IsolationTier::Standard.into()
        },
        setup_complete: true,
        cpu_millicores: 2000,
        memory_mb: 4096,
        disk_gb: 20,
        ..Default::default()
    };
    if mode == "suspended" {
        let mut ts = env.suspended_at.into_option().unwrap_or_default();
        ts.seconds = time::OffsetDateTime::now_utc().unix_timestamp() - 120;
        env.suspended_at = Some(ts).into();
    }
    if mode == "hibernated" {
        let mut ts = env.hibernated_at.into_option().unwrap_or_default();
        ts.seconds = time::OffsetDateTime::now_utc().unix_timestamp() - 300;
        env.hibernated_at = Some(ts).into();
        env.hibernate_reason = "user".into();
    }
    env
}

async fn mock_upstream(mode: &'static str) -> (TestServer, RecordedCalls) {
    let calls = RecordedCalls::default();
    let captured = calls.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let calls = captured.clone();
        async move {
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
            calls.lock().unwrap().push(path.clone());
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
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG.into(),
                            name: "Synthetic org".into(),
                            slug: "synthetic".into(),
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListEnvironments") {
                let req = ListEnvironmentsRequest::decode(&mut body.as_ref()).unwrap();
                let deleting = req.state == EnvironmentState::Destroying;
                ListEnvironmentsResponse {
                    environments: if deleting {
                        vec![]
                    } else {
                        vec![sandbox_for_mode(mode)]
                    },
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/GetEnvironment") {
                GetEnvironmentResponse {
                    environment: Some(sandbox_for_mode(mode)).into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/StopEnvironment") {
                let req = StopEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                if mode == "stopped" {
                    return (
                        StatusCode::BAD_REQUEST,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"invalid_argument","message":"environment must be running to stop"}"#,
                    )
                        .into_response();
                }
                StopEnvironmentResponse {
                    status: "stop requested".into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/StartEnvironment") {
                let req = StartEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                StartEnvironmentResponse {
                    status: "start requested".into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/SuspendEnvironment") {
                let req = SuspendEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                SuspendEnvironmentResponse {
                    status: "suspended".into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ResumeEnvironment") {
                let req = ResumeEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                ResumeEnvironmentResponse {
                    status: if mode == "resuming" {
                        "resuming".into()
                    } else {
                        "running".into()
                    },
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/HibernateEnvironment") {
                let req = HibernateEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                HibernateEnvironmentResponse {
                    status: "hibernating".into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/CreateSnapshot") {
                let req = CreateSnapshotRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                assert_eq!(req.name, "before-upgrade");
                CreateSnapshotResponse {
                    snapshot: Some(Snapshot {
                        id: SNAPSHOT.into(),
                        org_id: ORG.into(),
                        name: req.name,
                        source_environment_id: SANDBOX.into(),
                        state: SnapshotState::Capturing.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListSnapshots") {
                ListSnapshotsResponse {
                    snapshots: vec![Snapshot {
                        id: SNAPSHOT.into(),
                        org_id: ORG.into(),
                        name: "before-upgrade".into(),
                        source_environment_id: SANDBOX.into(),
                        state: SnapshotState::Ready.into(),
                        size_bytes: Some(20 * (1 << 30)),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/RenameSnapshot") {
                let req = RenameSnapshotRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.snapshot_id, SNAPSHOT);
                RenameSnapshotResponse {
                    snapshot: Some(Snapshot {
                        id: SNAPSHOT.into(),
                        org_id: ORG.into(),
                        name: req.name,
                        source_environment_id: SANDBOX.into(),
                        state: SnapshotState::Ready.into(),
                        size_bytes: Some(20 * (1 << 30)),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/DeleteSnapshot") {
                let req = DeleteSnapshotRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.snapshot_id, SNAPSHOT);
                DeleteSnapshotResponse {
                    snapshot: Some(Snapshot {
                        id: SNAPSHOT.into(),
                        org_id: ORG.into(),
                        name: "before-upgrade".into(),
                        source_environment_id: SANDBOX.into(),
                        state: SnapshotState::Deleting.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/CreateEnvironment") {
                let req = CreateEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.source_snapshot_id, SNAPSHOT);
                assert_eq!(req.name.as_deref(), Some("quiet-mesa-fork"));
                CreateEnvironmentResponse {
                    environment: Some(Environment {
                        id: FORKED.into(),
                        org_id: ORG.into(),
                        name: "quiet-mesa-fork".into(),
                        state: EnvironmentState::Creating.into(),
                        operation_generation: 0,
                        source_selection: Some(EnvironmentSourceSelection::default()).into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"code": "not_found", "message": path})),
                )
                    .into_response();
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/proto")],
                bytes,
            )
                .into_response()
        }
    }));
    (serve(router).await, calls)
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
}

fn snapshot_row_fixture(id: &str, env_id: &str, is_ready: bool) -> SnapshotRow {
    SnapshotRow {
        id: id.into(),
        name: id.into(),
        region: "eu".into(),
        source_environment_id: env_id.into(),
        state: if is_ready { "ready" } else { "capturing" },
        state_tone: if is_ready { "success" } else { "warning" },
        size_gib: 10,
        size_label: "10 GiB".into(),
        created: "just now".into(),
        created_iso: String::new(),
        last_used: String::new(),
        has_been_used: false,
        failure_reason: "",
        is_ready,
        is_capturing: !is_ready,
        is_deleting: false,
        can_rename: true,
        can_delete: is_ready,
    }
}

#[test]
fn partition_snapshots_keeps_all_source_snapshots_and_only_ready_org_snapshots() {
    let (own, others) = partition_snapshots(
        vec![
            snapshot_row_fixture("s1", "env-a", true),
            snapshot_row_fixture("s2", "env-a", false),
            snapshot_row_fixture("s3", "env-b", true),
            snapshot_row_fixture("s4", "env-b", false),
        ],
        "env-a",
    );
    assert_eq!(own.len(), 2);
    assert_eq!(others.len(), 1);
    assert_eq!(others[0].id, "s3");
}

#[test]
fn error_mappers_cover_connect_codes_and_fallbacks() {
    let with_reason = |code: ErrorCode, reason: &str| {
        let info = codewire_proto::google::rpc::ErrorInfo {
            reason: reason.to_owned(),
            domain: "codewire.dev".to_owned(),
            ..Default::default()
        };
        ConnectError::new(code, "upstream detail").with_detail(
            connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &info),
        )
    };

    assert_eq!(
        suspend_error(&ConnectError::new(ErrorCode::Aborted, "busy")),
        "suspend-refused"
    );
    assert_eq!(
        suspend_error(&ConnectError::new(ErrorCode::PermissionDenied, "denied")),
        "not-authorized"
    );
    assert_eq!(
        snapshot_error(&ConnectError::new(ErrorCode::PermissionDenied, "creator")),
        "snapshot-not-authorized"
    );
    assert_eq!(
        snapshot_error(&ConnectError::new(ErrorCode::AlreadyExists, "taken")),
        "snapshot-name-taken"
    );
    assert_eq!(
        fork_error(&ConnectError::new(ErrorCode::NotFound, "missing")),
        "snapshot-not-found"
    );
    assert_eq!(
        fork_error(&with_reason(
            ErrorCode::AlreadyExists,
            "ENVIRONMENT_NAME_TAKEN"
        )),
        "name-taken"
    );
    assert_eq!(
        fork_error(&ConnectError::new(
            ErrorCode::AlreadyExists,
            "duplicate name"
        )),
        "name-taken"
    );
    assert_eq!(
        fork_error(&with_reason(ErrorCode::AlreadyExists, "SNAPSHOT_NOT_READY")),
        "snapshot-not-ready"
    );
    assert_eq!(
        fork_error(&ConnectError::new(ErrorCode::Aborted, "capturing")),
        "snapshot-not-ready"
    );
    assert_eq!(
        super::super::environments::page_error("name-taken"),
        "A Sandbox with that name already exists."
    );
    assert_eq!(
        lifecycle_feedback_path("/org/sandbox/", "", "name-taken"),
        "/org/sandbox/?error=name-taken"
    );
}

#[tokio::test]
async fn overflow_menu_routes_enforce_csrf_and_dispatch_all_hosted_rpcs() {
    let (upstream, calls) = mock_upstream("stopped").await;
    let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // 1. CSRF rejection blocks POST without matching token.
    let rejected = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/suspend",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[("_csrf", "wrong"), ("environment_id", SANDBOX)])
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    // 2. Suspend, Resume, Hibernate redirect back with exact feedback codes.
    for (action, expected_msg) in [
        ("suspend", "environment-suspended"),
        ("resume", "environment-resumed"),
        ("hibernate", "environment-hibernating"),
    ] {
        let resp = client
            .post(format!(
                "{}/synthetic/_actions/sandboxes/{action}",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("environment_id", SANDBOX),
                ("return_to", "detail"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{action}");
        let loc = resp.headers()[header::LOCATION].to_str().unwrap();
        assert_eq!(
            loc,
            format!("/synthetic/{SANDBOX}/?message={expected_msg}"),
            "{action}"
        );
    }

    // 3. Invalid snapshot name is refused before calling SnapshotService.
    let bad_name = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/snapshot",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("name", "-bad name"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_name.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        bad_name.headers()[header::LOCATION].to_str().unwrap(),
        format!("/synthetic/{SANDBOX}/?error=snapshot-name-invalid")
    );

    // 4. Valid snapshot creation dispatches CreateSnapshot.
    let snap = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/snapshot",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("name", "before-upgrade"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(snap.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        snap.headers()[header::LOCATION].to_str().unwrap(),
        format!("/synthetic/{SANDBOX}/?message=snapshot-capturing")
    );

    // 5. Snapshots fragment renders ready snapshot + fork form + delete button.
    let frag = client
        .get(format!(
            "{}/synthetic/{SANDBOX}/_fragments/sandbox-snapshots?return_to=detail",
            dashboard.origin
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(frag.status(), StatusCode::OK);
    let html = frag.text().await.unwrap();
    assert!(html.contains("before-upgrade"));
    assert!(html.contains("20 GiB"));
    assert!(html.contains(&format!("/synthetic/new/?snapshot={SNAPSHOT}")));
    assert!(html.contains("Rename"));
    assert!(html.contains("Delete"));

    // 5b. HTMX snapshot rename calls RenameSnapshot and re-renders the dialog fragment.
    let renamed = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/snapshot/rename",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("hx-request", "true")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("snapshot_id", SNAPSHOT),
            ("name", "after-upgrade"),
            ("dialog", "true"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(renamed.status(), StatusCode::OK);
    assert!(renamed.text().await.unwrap().contains("Snapshot renamed."));

    // 5c. Org-wide Snapshots page lists snapshots with Create Sandbox, Rename, and Delete.
    let snapshots_page = client
        .get(format!("{}/synthetic/snapshots/", dashboard.origin))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(snapshots_page.status(), StatusCode::OK);
    let page_html = snapshots_page.text().await.unwrap();
    assert!(page_html.contains("before-upgrade"));
    assert!(page_html.contains(&format!("/synthetic/new/?snapshot={SNAPSHOT}")));
    assert!(page_html.contains("Create snapshot"));

    // 6. Fork dispatches CreateEnvironment with source_snapshot_id and lands on the new Sandbox.
    let fork = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/fork",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("snapshot_id", SNAPSHOT),
            ("name", "quiet-mesa-fork"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(fork.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        fork.headers()[header::LOCATION].to_str().unwrap(),
        format!("/synthetic/{FORKED}/?message=environment-forked")
    );

    // 7. HTMX snapshot delete calls DeleteSnapshot and re-renders the dialog fragment.
    let deleted = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/snapshot/delete",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("hx-request", "true")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("snapshot_id", SNAPSHOT),
            ("dialog", "true"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    assert!(
        deleted
            .text()
            .await
            .unwrap()
            .contains("Snapshot deletion requested.")
    );

    let seen = calls.lock().unwrap();
    for rpc in [
        "/SuspendEnvironment",
        "/ResumeEnvironment",
        "/HibernateEnvironment",
        "/CreateSnapshot",
        "/ListSnapshots",
        "/RenameSnapshot",
        "/CreateEnvironment",
        "/DeleteSnapshot",
    ] {
        assert!(
            seen.iter().any(|path| path.ends_with(rpc)),
            "expected RPC {rpc} in {seen:?}"
        );
    }
}

#[tokio::test]
async fn ssr_inventory_and_workspace_gate_overflow_actions_by_sandbox_state() {
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // Suspended standard Sandbox: pill reads suspended, Resume shown, Suspend hidden.
    {
        let (upstream, _) = mock_upstream("suspended").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let list_html = client
            .get(format!(
                "{}/synthetic/_fragments/sandboxes",
                dashboard.origin
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(list_html.contains("suspended</span>"));
        assert!(list_html.contains(">Resume</button>"));
        assert!(!list_html.contains(">Suspend</button>"));
        assert!(list_html.contains(">Hibernate</button>"));
        assert!(!list_html.contains(">Create snapshot</button>"));
        assert!(list_html.contains(">Snapshots</button>"));

        let detail_html = client
            .get(format!("{}/synthetic/{SANDBOX}/", dashboard.origin))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(detail_html.contains("data-sandbox-state data-tone=\"neutral\">suspended</span>"));
        assert!(detail_html.contains("data-terminal-suspended=\"true\""));
        assert!(detail_html.contains("data-suspend-overlay data-visible=\"true\""));
        assert!(detail_html.contains("data-suspend-resume"));
        assert!(detail_html.contains("#icon-play"));
        assert!(detail_html.contains(">Resume Sandbox</span>"));
        assert!(detail_html.contains("data-suspend-meta>Paused "));
    }

    // Hibernated standard Sandbox: pill reads hibernated, restore-on-Start shown, Snapshot & Fork offered.
    {
        let (upstream, _) = mock_upstream("hibernated").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let list_html = client
            .get(format!(
                "{}/synthetic/_fragments/sandboxes",
                dashboard.origin
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(list_html.contains("hibernated</span>"));
        assert!(list_html.contains("Restores on Start"));
        assert!(list_html.contains(">Start</button>"));
        assert!(!list_html.contains(">Create snapshot</button>"));
        assert!(list_html.contains(">Snapshots</button>"));
        assert!(!list_html.contains(">Suspend</button>"));
        assert!(!list_html.contains(">Hibernate</button>"));

        let detail_html = client
            .get(format!("{}/synthetic/{SANDBOX}/", dashboard.origin))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            detail_html.contains(
                "data-sleep-mode=\"hibernated\" data-suspend-overlay data-visible=\"true\""
            )
        );
        assert!(detail_html.contains(">Wake Sandbox</span>"));
        assert!(detail_html.contains("Processes and files saved"));
    }

    // Confidential Sandbox: none of Suspend, Resume, Hibernate, Snapshot, or Fork appear.
    {
        let (upstream, _) = mock_upstream("confidential").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let list_html = client
            .get(format!(
                "{}/synthetic/_fragments/sandboxes",
                dashboard.origin
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for forbidden in [
            ">Suspend</button>",
            ">Resume</button>",
            ">Hibernate</button>",
            ">Create snapshot</button>",
            ">Snapshots</button>",
        ] {
            assert!(!list_html.contains(forbidden), "unexpected {forbidden}");
        }
    }
}

#[tokio::test]
async fn suspend_and_resume_return_no_store_json_when_requested_and_preserve_csrf() {
    let (upstream, calls) = mock_upstream("running").await;
    let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // Bad CSRF still returns 403 JSON without touching upstream.
    let bad_csrf = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/suspend",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header(header::ACCEPT, "application/json")
        .form(&[("_csrf", "wrong"), ("environment_id", SANDBOX)])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bad_csrf.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    // Valid JSON suspend, resume & hibernate return 200 OK JSON without a 303 redirect.
    for (action, expected_status) in [
        ("suspend", "suspended"),
        ("resume", "resumed"),
        ("hibernate", "hibernating"),
    ] {
        let resp = client
            .post(format!(
                "{}/synthetic/_actions/sandboxes/{action}",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("_csrf", csrf.as_str()),
                ("environment_id", SANDBOX),
                ("return_to", "detail"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{action}");
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], expected_status);
    }

    let seen = calls.lock().unwrap().clone();
    assert!(seen.iter().any(|p| p.ends_with("/SuspendEnvironment")));
    assert!(seen.iter().any(|p| p.ends_with("/ResumeEnvironment")));
    assert!(seen.iter().any(|p| p.ends_with("/HibernateEnvironment")));
}

#[tokio::test]
async fn resume_json_reports_resuming_when_wake_confirmation_is_still_pending() {
    let (upstream, calls) = mock_upstream("resuming").await;
    let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    let resp = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/resume",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header(header::ACCEPT, "application/json")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "resuming");
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.ends_with("/ResumeEnvironment"))
    );
}

#[tokio::test]
async fn restart_action_stops_running_sandbox_starts_stopped_sandbox_and_enforces_csrf() {
    let (upstream, calls) = mock_upstream("running").await;
    let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // Bad CSRF fails closed with 403 JSON and no upstream RPC.
    let bad_csrf = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/restart",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header(header::ACCEPT, "application/json")
        .form(&[("_csrf", "wrong"), ("environment_id", SANDBOX)])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bad_csrf.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    // Running Sandbox: calls StopEnvironment and returns restarting/stopping JSON.
    let running_json = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/restart",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header(header::ACCEPT, "application/json")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(running_json.status(), StatusCode::OK);
    assert_eq!(
        running_json.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let body: serde_json::Value = running_json.json().await.unwrap();
    assert_eq!(body["status"], "restarting");
    assert_eq!(body["phase"], "stopping");
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.ends_with("/StopEnvironment"))
    );

    // Non-JS form submission redirects with environment-restarting feedback.
    let html_redirect = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/restart",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(html_redirect.status(), StatusCode::SEE_OTHER);
    let location = html_redirect
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        location.contains("message=environment-restarting"),
        "{location}"
    );

    // Already stopped Sandbox: StopEnvironment refuses -> falls through to StartEnvironment.
    let (stopped_upstream, stopped_calls) = mock_upstream("stopped").await;
    let stopped_dashboard = serve(crate::app(test_config(&stopped_upstream.origin))).await;
    let stopped_json = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/restart",
            stopped_dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header(header::ACCEPT, "application/json")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(stopped_json.status(), StatusCode::OK);
    let stopped_body: serde_json::Value = stopped_json.json().await.unwrap();
    assert_eq!(stopped_body["status"], "starting");
    assert_eq!(stopped_body["phase"], "starting");
    let seen_stopped = stopped_calls.lock().unwrap().clone();
    assert!(seen_stopped.iter().any(|p| p.ends_with("/StopEnvironment")));
    assert!(
        seen_stopped
            .iter()
            .any(|p| p.ends_with("/StartEnvironment"))
    );
}
