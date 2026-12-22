//! Unit, SSR, and registered-route proof for hosted Sandbox VM checkpoints and
//! direct live fork (#6819).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::to_bytes,
    http::{StatusCode, header},
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    Checkpoint, CheckpointRestoreOperation, CheckpointRestoreState, CheckpointState,
    CreateCheckpointRequest, CreateCheckpointResponse, DeleteCheckpointRequest,
    DeleteCheckpointResponse, DesiredState, Environment, EnvironmentState, ForkEnvironmentRequest,
    ForkEnvironmentResponse, GetEnvironmentResponse, IsolationTier, ListCheckpointsRequest,
    ListCheckpointsResponse, ListEnvironmentsRequest, ListEnvironmentsResponse,
    ListOrganizationsResponse, Organization, OrganizationMembership, RestoreCheckpointRequest,
    RestoreCheckpointResponse, SnapshotLiveCheckpoint,
};

use super::*;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ORG: &str = "00000000-0000-4000-8000-000000000002";
const SANDBOX: &str = "00000000-0000-4000-8000-000000000005";
const FORKED: &str = "00000000-0000-4000-8000-000000000009";
const CHECKPOINT_LIVE: &str = "00000000-0000-4000-8000-000000000021";
const CHECKPOINT_COLD: &str = "00000000-0000-4000-8000-000000000022";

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
            "restoring" => EnvironmentState::Restoring.into(),
            _ => EnvironmentState::Running.into(),
        },
        desired_state: match mode {
            "stopped" | "hibernated" => DesiredState::Stopped.into(),
            _ => DesiredState::Started.into(),
        },
        isolation_tier: match mode {
            "confidential" => IsolationTier::Confidential.into(),
            "gvisor" => IsolationTier::Gvisor.into(),
            _ => IsolationTier::Standard.into(),
        },
        setup_complete: true,
        cpu_millicores: 2000,
        memory_mb: 8192,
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

fn sample_checkpoint(id: &str, name: &str, restorable_live: bool) -> Checkpoint {
    let mut ts = Checkpoint::default()
        .created_at
        .into_option()
        .unwrap_or_default();
    ts.seconds = time::OffsetDateTime::now_utc().unix_timestamp() - 300;
    Checkpoint {
        id: id.into(),
        org_id: ORG.into(),
        environment_id: SANDBOX.into(),
        name: name.into(),
        state: CheckpointState::Ready.into(),
        size_bytes: Some(20 * (1 << 30)),
        live_checkpoint: Some(SnapshotLiveCheckpoint {
            memory_bytes: 8 * (1 << 30),
            vcpu_count: 2,
            memory_mib: 8192,
            disk_gib: 20,
            restorable_live,
            live_restore_unavailable_reason: if restorable_live {
                String::new()
            } else {
                "runtime_image_digest_mismatch".into()
            },
            ..Default::default()
        })
        .into(),
        created_at: Some(ts).into(),
        ..Default::default()
    }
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
            } else if path.ends_with("/ListCheckpoints") {
                let req = ListCheckpointsRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                if mode == "forbidden-checkpoints" {
                    return (
                        StatusCode::FORBIDDEN,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"permission_denied","message":"only creator"}"#,
                    )
                        .into_response();
                }
                let checkpoints = if mode == "at-limit" {
                    (0..10)
                        .map(|i| {
                            sample_checkpoint(
                                &format!("00000000-0000-4000-8000-0000000001{i:02}"),
                                &format!("ckpt-{i}"),
                                true,
                            )
                        })
                        .collect()
                } else {
                    vec![
                        sample_checkpoint(CHECKPOINT_LIVE, "before-refactor", true),
                        sample_checkpoint(CHECKPOINT_COLD, "older-runtime", false),
                    ]
                };
                ListCheckpointsResponse {
                    checkpoints,
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/CreateCheckpoint") {
                let req = CreateCheckpointRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                CreateCheckpointResponse {
                    checkpoint: Some(Checkpoint {
                        id: CHECKPOINT_LIVE.into(),
                        org_id: ORG.into(),
                        environment_id: SANDBOX.into(),
                        name: req.name,
                        state: CheckpointState::Capturing.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/RestoreCheckpoint") {
                let req = RestoreCheckpointRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                assert!(req.confirm_discard_state);
                if mode == "restore-cold-refused" && !req.allow_cold_fallback {
                    return (
                        StatusCode::BAD_REQUEST,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"failed_precondition","message":"runtime digest mismatch","details":[{"type":"google.rpc.ErrorInfo","value":"Ch5DSEVDS1BPSU5UX05PVF9MSVZFX1JFU1RPUkFCTEU="}]}"#,
                    )
                        .into_response();
                }
                RestoreCheckpointResponse {
                    operation: Some(CheckpointRestoreOperation {
                        id: "00000000-0000-4000-8000-000000000099".into(),
                        org_id: ORG.into(),
                        environment_id: SANDBOX.into(),
                        checkpoint_id: req.checkpoint_id,
                        state: CheckpointRestoreState::Pending.into(),
                        allow_cold_fallback: req.allow_cold_fallback,
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/DeleteCheckpoint") {
                let req = DeleteCheckpointRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.environment_id, SANDBOX);
                assert_eq!(req.checkpoint_id, CHECKPOINT_LIVE);
                DeleteCheckpointResponse {
                    checkpoint: Some(Checkpoint {
                        id: req.checkpoint_id,
                        org_id: ORG.into(),
                        environment_id: SANDBOX.into(),
                        name: "before-refactor".into(),
                        state: CheckpointState::Deleting.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ForkEnvironment") {
                let req = ForkEnvironmentRequest::decode(&mut body.as_ref()).unwrap();
                assert_eq!(req.org_id, ORG);
                assert_eq!(req.source_environment_id, SANDBOX);
                assert!(!req.request_id.is_empty());
                if mode == "fork-refused" {
                    return (
                        StatusCode::CONFLICT,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"already_exists","message":"name taken"}"#,
                    )
                        .into_response();
                }
                ForkEnvironmentResponse {
                    environment: Some(Environment {
                        id: FORKED.into(),
                        org_id: ORG.into(),
                        name: req.name.unwrap_or_else(|| "quiet-mesa-fork".into()),
                        state: EnvironmentState::Creating.into(),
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

#[test]
fn checkpoint_and_live_fork_error_mappers_cover_all_reasons() {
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

    for (reason, expected) in [
        ("CHECKPOINT_NAME_TAKEN", "checkpoint-name-taken"),
        ("CHECKPOINT_LIMIT_REACHED", "checkpoint-limit"),
        ("TOO_MANY_CAPTURES", "rate-limited"),
        ("CHECKPOINTS_UNAVAILABLE", "checkpoint-unavailable"),
        ("INVALID_CHECKPOINT_NAME", "checkpoint-name-invalid"),
        ("CHECKPOINT_NOT_FOUND", "checkpoint-not-found"),
        ("CHECKPOINT_NOT_READY", "checkpoint-not-ready"),
        ("CHECKPOINT_IN_USE", "checkpoint-in-use"),
        ("RESTORE_IN_PROGRESS", "checkpoint-busy"),
        ("CHECKPOINT_IN_PROGRESS", "checkpoint-busy"),
        ("CONFIRMATION_REQUIRED", "checkpoint-confirmation-required"),
        (
            "CHECKPOINT_NOT_LIVE_RESTORABLE",
            "checkpoint-not-live-restorable",
        ),
        ("CHECKPOINT_DISK_TOO_SMALL", "checkpoint-disk-too-small"),
        ("CREDIT_EXHAUSTED", "credit"),
        ("ORG_NOT_ACTIVATED", "activation-pending"),
    ] {
        let mapped = checkpoint_error(&with_reason(ErrorCode::FailedPrecondition, reason));
        assert_eq!(mapped, expected, "{reason}");
        assert!(
            !super::super::environments::page_error(mapped).is_empty(),
            "missing page_error copy for {mapped}"
        );
    }

    assert_eq!(
        checkpoint_error(&ConnectError::new(ErrorCode::PermissionDenied, "owner")),
        "checkpoint-not-authorized"
    );
    assert_eq!(
        live_fork_error(&with_reason(
            ErrorCode::AlreadyExists,
            "ENVIRONMENT_NAME_TAKEN"
        )),
        "name-taken"
    );
    assert_eq!(
        live_fork_error(&with_reason(
            ErrorCode::InvalidArgument,
            "FORKS_UNAVAILABLE"
        )),
        "fork-unavailable"
    );
    assert_eq!(
        live_fork_error(&ConnectError::new(ErrorCode::PermissionDenied, "owner")),
        "fork-not-authorized"
    );
    for msg in [
        "checkpoint-capturing",
        "checkpoint-restoring",
        "checkpoint-deleting",
    ] {
        assert!(
            !super::super::environments::page_message(msg).is_empty(),
            "missing page_message copy for {msg}"
        );
    }
}

#[tokio::test]
async fn checkpoint_and_live_fork_routes_enforce_csrf_confirmation_and_dispatch_rpcs() {
    let (upstream, calls) = mock_upstream("running").await;
    let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // 1. CSRF rejection blocks all checkpoint & live-fork POSTs before upstream.
    for path in [
        "checkpoint",
        "checkpoint/restore",
        "checkpoint/delete",
        "live-fork",
    ] {
        let rejected = client
            .post(format!(
                "{}/synthetic/_actions/sandboxes/{path}",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .form(&[
                ("_csrf", "wrong"),
                ("environment_id", SANDBOX),
                ("checkpoint_id", CHECKPOINT_LIVE),
                ("name", "before-refactor"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN, "{path}");
    }

    // 2. Invalid checkpoint name is refused before calling CheckpointService.
    let bad_name = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/checkpoint",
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
        format!("/synthetic/{SANDBOX}/?error=checkpoint-name-invalid")
    );

    // 3. Valid checkpoint creation dispatches CreateCheckpoint (both full POST and HTMX dialog).
    let created = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/checkpoint",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("name", "before-refactor"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        created.headers()[header::LOCATION].to_str().unwrap(),
        format!("/synthetic/{SANDBOX}/?message=checkpoint-capturing")
    );

    let created_htmx = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/checkpoint",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("hx-request", "true")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("name", "inline-ckpt"),
            ("dialog", "true"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(created_htmx.status(), StatusCode::OK);
    assert!(
        created_htmx
            .text()
            .await
            .unwrap()
            .contains("Checkpoint capture started.")
    );

    // 4. Checkpoints fragment lists checkpoints with size, state, cold-fallback note, and dialogs.
    let frag = client
        .get(format!(
            "{}/synthetic/{SANDBOX}/_fragments/sandbox-checkpoints?return_to=detail",
            dashboard.origin
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(frag.status(), StatusCode::OK);
    let html = frag.text().await.unwrap();
    assert!(html.contains("Checkpoints of quiet-mesa (2/10)"));
    assert!(html.contains("before-refactor"));
    assert!(html.contains("8 GiB RAM"));
    assert!(html.contains("20 GiB disk"));
    assert!(html.contains("older-runtime"));
    assert!(html.contains("Runtime upgraded since capture"));
    assert!(html.contains("allow_cold_fallback"));
    assert!(html.contains("confirm_discard_state"));
    assert!(html.contains(r#"pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,127}""#));

    // 5. Restore without explicit confirmation checkbox is refused before calling RPC.
    let calls_before_unconfirmed = calls.lock().unwrap().len();
    let unconfirmed = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/checkpoint/restore",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("hx-request", "true")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("checkpoint_id", CHECKPOINT_LIVE),
            ("dialog", "true"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(unconfirmed.status(), StatusCode::OK);
    let unconfirmed_html = unconfirmed.text().await.unwrap();
    assert!(unconfirmed_html.contains("Confirm that you want to discard"));
    assert!(
        !calls.lock().unwrap()[calls_before_unconfirmed..]
            .iter()
            .any(|p| p.ends_with("/RestoreCheckpoint"))
    );

    // 6. Confirmed restore dispatches RestoreCheckpoint and sets HX-Redirect with checkpoint-restoring.
    let restored = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/checkpoint/restore",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("hx-request", "true")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("checkpoint_id", CHECKPOINT_COLD),
            ("confirm_discard_state", "true"),
            ("allow_cold_fallback", "true"),
            ("dialog", "true"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(restored.status(), StatusCode::OK);
    assert_eq!(
        restored.headers()["hx-redirect"].to_str().unwrap(),
        format!("/synthetic/{SANDBOX}/?message=checkpoint-restoring")
    );

    // 7. HTMX checkpoint delete dispatches DeleteCheckpoint and re-renders fragment.
    let deleted = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/checkpoint/delete",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("hx-request", "true")
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("checkpoint_id", CHECKPOINT_LIVE),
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
            .contains("Checkpoint deletion requested.")
    );

    // 8. Live fork dispatches ForkEnvironment and redirects to the new forked Sandbox.
    let forked = client
        .post(format!(
            "{}/synthetic/_actions/sandboxes/live-fork",
            dashboard.origin
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .form(&[
            ("_csrf", csrf.as_str()),
            ("environment_id", SANDBOX),
            ("name", "quiet-mesa-fork"),
            ("return_to", "detail"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(forked.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        forked.headers()[header::LOCATION].to_str().unwrap(),
        format!("/synthetic/{FORKED}/?message=environment-forked")
    );

    let seen = calls.lock().unwrap();
    for rpc in [
        "/CreateCheckpoint",
        "/ListCheckpoints",
        "/RestoreCheckpoint",
        "/DeleteCheckpoint",
        "/ForkEnvironment",
    ] {
        assert!(
            seen.iter().any(|path| path.ends_with(rpc)),
            "expected RPC {rpc} in {seen:?}"
        );
    }
}

#[tokio::test]
async fn checkpoints_fragment_handles_limit_and_permission_denied_gracefully() {
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // At 10/10 checkpoint limit: inline Save checkpoint button is disabled with explanation.
    {
        let (upstream, _) = mock_upstream("at-limit").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let html = client
            .get(format!(
                "{}/synthetic/{SANDBOX}/_fragments/sandbox-checkpoints?return_to=detail",
                dashboard.origin
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("Checkpoints of quiet-mesa (10/10)"));
        assert!(html.contains("already holds 10 of 10 checkpoints"));
        assert!(html.contains(r#"type="submit" disabled>Save checkpoint</button>"#));
    }

    // Non-creator PermissionDenied renders an inline alert inside the dialog.
    {
        let (upstream, _) = mock_upstream("forbidden-checkpoints").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let resp = client
            .get(format!(
                "{}/synthetic/{SANDBOX}/_fragments/sandbox-checkpoints?return_to=detail",
                dashboard.origin
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = resp.text().await.unwrap();
        assert!(html.contains("Only the Sandbox"));
        assert!(html.contains("creator can manage its checkpoints."));
    }

    // Upstream live fork conflict redirects back with name-taken error.
    {
        let (upstream, _) = mock_upstream("fork-refused").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let resp = client
            .post(format!(
                "{}/synthetic/_actions/sandboxes/live-fork",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("environment_id", SANDBOX),
                ("name", "taken-name"),
                ("return_to", "detail"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION].to_str().unwrap(),
            format!("/synthetic/{SANDBOX}/?error=name-taken")
        );
    }
}

#[tokio::test]
async fn ssr_overflow_menus_gate_checkpoint_and_fork_actions_by_state_and_tier() {
    let client = http_client();
    let csrf = crate::security::new_csrf_token();
    let cookie = format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}");

    // Running or suspended standard Sandbox: offers Save checkpoint…, Restore checkpoint…, and Fork.
    for mode in ["running", "suspended"] {
        let (upstream, _) = mock_upstream(mode).await;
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
        assert!(list_html.contains(">Save checkpoint…</button>"), "{mode}");
        assert!(
            list_html.contains(">Restore checkpoint…</button>"),
            "{mode}"
        );
        assert!(list_html.contains(">Fork</button>"), "{mode}");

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
            detail_html.contains("data-terminal-standard=\"true\""),
            "{mode}"
        );
        assert!(
            detail_html.contains("data-sandbox-action=\"checkpoint\">Save checkpoint…</button>"),
            "{mode}"
        );
        assert!(
            detail_html
                .contains("data-sandbox-action=\"checkpoints\">Restore checkpoint…</button>"),
            "{mode}"
        );
        assert!(
            detail_html.contains("data-sandbox-action=\"live-fork\">Fork</button>"),
            "{mode}"
        );
    }

    // Stopped / hibernated standard Sandbox: offers Restore checkpoint… only (no Save checkpoint… or Fork).
    for mode in ["stopped", "hibernated"] {
        let (upstream, _) = mock_upstream(mode).await;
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
        assert!(!list_html.contains(">Save checkpoint…</button>"), "{mode}");
        assert!(
            list_html.contains(">Restore checkpoint…</button>"),
            "{mode}"
        );
        assert!(!list_html.contains(">Fork</button>"), "{mode}");
    }

    // Confidential and gVisor Sandboxes: hide all three checkpoint/fork actions.
    for mode in ["confidential", "gvisor"] {
        let (upstream, _) = mock_upstream(mode).await;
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
            ">Save checkpoint…</button>",
            ">Restore checkpoint…</button>",
            ">Fork</button>",
        ] {
            assert!(
                !list_html.contains(forbidden),
                "unexpected {forbidden} in {mode}"
            );
        }
    }

    // Restoring Sandbox shows the checkpoint restore status notice.
    {
        let (upstream, _) = mock_upstream("restoring").await;
        let dashboard = serve(crate::app(test_config(&upstream.origin))).await;
        let detail_html = client
            .get(format!("{}/synthetic/{SANDBOX}/", dashboard.origin))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(detail_html.contains("This Sandbox is restoring from a checkpoint."));
    }
}
