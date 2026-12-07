use buffa::Message as _;
use buffa_types::Timestamp;
use codewire_client::{ClientConfig, ErrorCode, StaticTokenProvider};
use codewire_proto::codewire::v1::{
    Checkpoint, CheckpointRestoreOperation, CheckpointRestoreState, CheckpointState,
    CreateCheckpointResponse, DeleteCheckpointResponse, Environment, EnvironmentState,
    GetCheckpointResponse, GetCheckpointRestoreOperationResponse, ListCheckpointsResponse,
    ListEnvironmentsResponse, RestoreCheckpointRequest, RestoreCheckpointResponse,
    SnapshotLiveCheckpoint,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::*;
use crate::reworded::{TRACE_FOR_TESTS, answered_for_tests};

fn ts(seconds: i64) -> Timestamp {
    Timestamp::from_unix(seconds, 0)
}

fn live_meta(restorable_live: bool, reason: &str) -> SnapshotLiveCheckpoint {
    SnapshotLiveCheckpoint {
        memory_bytes: 4 * 1024 * 1024 * 1024,
        vcpu_count: 2,
        memory_mib: 4096,
        disk_gib: 40,
        restorable_live,
        live_restore_unavailable_reason: reason.to_owned(),
        ..Default::default()
    }
}

fn sample_checkpoint(state: CheckpointState) -> Checkpoint {
    Checkpoint {
        id: "550e8400-e29b-41d4-a716-446655440000".into(),
        org_id: "org-1".into(),
        environment_id: "env-1".into(),
        name: "before-refactor".into(),
        state: state.into(),
        size_bytes: Some(40 * 1024 * 1024 * 1024),
        live_checkpoint: Some(live_meta(true, "")).into(),
        created_at: Some(ts(1_765_000_000)).into(),
        updated_at: Some(ts(1_765_000_010)).into(),
        ..Default::default()
    }
}

fn sample_restore_op(state: CheckpointRestoreState) -> CheckpointRestoreOperation {
    CheckpointRestoreOperation {
        id: "op-1".into(),
        org_id: "org-1".into(),
        environment_id: "env-1".into(),
        checkpoint_id: "550e8400-e29b-41d4-a716-446655440000".into(),
        state: state.into(),
        previous_state: "running".into(),
        allow_cold_fallback: false,
        restored_live: (state == CheckpointRestoreState::Succeeded).then_some(true),
        created_at: Some(ts(1_765_000_100)).into(),
        updated_at: Some(ts(1_765_000_110)).into(),
        completed_at: matches!(
            state,
            CheckpointRestoreState::Succeeded | CheckpointRestoreState::Failed
        )
        .then(|| ts(1_765_000_112))
        .into(),
        ..Default::default()
    }
}

async fn test_client(server: &MockServer) -> EnvironmentClient {
    let config = ClientConfig::new(server.uri())
        .expect("server URL")
        .with_user_agent("codewire-cli-test/1")
        .expect("user-agent");
    let inner = codewire_client::CodewireClient::with_http(
        config,
        StaticTokenProvider::new("test-token").expect("token"),
        reqwest::Client::new(),
    )
    .expect("client");
    EnvironmentClient::for_test(inner)
}

fn scripted<T>(
    script: Vec<anyhow::Result<T>>,
) -> impl FnMut() -> std::future::Ready<anyhow::Result<T>> {
    let mut script = script.into_iter();
    move || std::future::ready(script.next().expect("polled past the script"))
}

fn failure(code: ErrorCode) -> anyhow::Error {
    ClientError::new(code, "HTTP error").into()
}

fn server_error(code: ErrorCode, message: &str, reason: &str) -> anyhow::Error {
    answered_for_tests(connectrpc::ConnectError::new(code, message), reason).into()
}

#[test]
fn default_checkpoint_name_is_valid_token_and_bounded() {
    let now = DateTime::<Utc>::from_timestamp(1_792_897_200, 0).expect("timestamp");
    assert_eq!(default_checkpoint_name("app", now), "app-20261025T030000Z");
    assert_eq!(
        default_checkpoint_name("my app/1", now),
        "my-app-1-20261025T030000Z"
    );
    assert_eq!(
        default_checkpoint_name("---", now),
        "checkpoint-20261025T030000Z"
    );
    let long = "a".repeat(200);
    let generated = default_checkpoint_name(&long, now);
    assert!(
        generated.len() <= MAX_CHECKPOINT_NAME_CHARS,
        "{}",
        generated.len()
    );
    assert!(generated.ends_with("-20261025T030000Z"), "{generated}");
}

#[tokio::test(start_paused = true)]
async fn capture_wait_survives_api_restart_and_bounds_outage() {
    let ready = poll_capture(
        "ckpt-1",
        "app",
        scripted(vec![
            Ok(sample_checkpoint(CheckpointState::Capturing)),
            Err(failure(ErrorCode::Unavailable)),
            Err(failure(ErrorCode::Unavailable)),
            Ok(sample_checkpoint(CheckpointState::Ready)),
        ]),
    )
    .await
    .expect("retryable transport error should not fail capture");
    assert_eq!(ready.state.as_known(), Some(CheckpointState::Ready));

    let auth_err = poll_capture(
        "ckpt-1",
        "app",
        scripted(vec![
            Ok(sample_checkpoint(CheckpointState::Capturing)),
            Err(failure(ErrorCode::PermissionDenied)),
        ]),
    )
    .await
    .expect_err("non-retryable error stops waiting");
    assert!(!poll_interrupted(&auth_err));

    let timed_out = poll_capture("ckpt-1", "app", || {
        std::future::ready(Err(failure(ErrorCode::Unavailable)))
    })
    .await
    .expect_err("wait is bounded");
    assert!(
        timed_out
            .root_cause()
            .to_string()
            .contains("still being captured")
    );
    let step = timed_out
        .downcast_ref::<crate::error_report::NextStep>()
        .expect("timeout next step");
    assert_eq!(
        step.to_string(),
        "cw --cloud checkpoint inspect ckpt-1 --env app"
    );
}

#[tokio::test(start_paused = true)]
async fn restore_wait_reports_plain_word_stages_and_survives_api_restart() {
    let mut seen = Vec::new();
    let done = poll_restore(
        "op-1",
        "app",
        |stage| seen.push(stage),
        scripted(vec![
            Ok(sample_restore_op(CheckpointRestoreState::Pending)),
            Ok(sample_restore_op(CheckpointRestoreState::Stopping)),
            Err(failure(ErrorCode::Unavailable)),
            Ok(sample_restore_op(CheckpointRestoreState::Staging)),
            Ok(sample_restore_op(CheckpointRestoreState::Restoring)),
            Ok(sample_restore_op(CheckpointRestoreState::Restoring)),
            Ok(sample_restore_op(CheckpointRestoreState::Succeeded)),
        ]),
    )
    .await
    .expect("restore succeeds");
    assert_eq!(
        done.state.as_known(),
        Some(CheckpointRestoreState::Succeeded)
    );
    assert_eq!(
        seen,
        vec![
            "Queued restore",
            "Stopping the sandbox",
            "Preparing restored disk",
            "Restoring the sandbox",
        ]
    );
}

#[test]
fn create_delete_and_restore_refusals_reword_and_preserve_trace_id() {
    let stopped = create_refused(
        server_error(
            ErrorCode::InvalidArgument,
            "stopped sandboxes do not support checkpoints; create a snapshot instead",
            "invalid_state",
        ),
        "app",
        "before",
    );
    assert!(stopped.root_cause().to_string().contains("is stopped"));
    assert_eq!(
        stopped
            .downcast_ref::<crate::error_report::NextStep>()
            .unwrap()
            .to_string(),
        "cw --cloud snapshot create app"
    );
    assert_eq!(
        crate::error_report::trace_id(&stopped),
        Some(TRACE_FOR_TESTS)
    );

    let dup = create_refused(
        server_error(
            ErrorCode::AlreadyExists,
            "this environment already has a checkpoint with this name",
            "checkpoint_name_taken",
        ),
        "app",
        "before",
    );
    assert!(
        dup.root_cause()
            .to_string()
            .contains("already has a VM checkpoint named before")
    );
    assert_eq!(
        dup.downcast_ref::<crate::error_report::NextStep>()
            .unwrap()
            .to_string(),
        "cw --cloud checkpoint rm before --env app"
    );
    assert_eq!(crate::error_report::trace_id(&dup), Some(TRACE_FOR_TESTS));

    let limit = create_refused(
        server_error(
            ErrorCode::AlreadyExists,
            "this environment holds the most checkpoints it can",
            "checkpoint_limit_reached",
        ),
        "app",
        "c11",
    );
    assert!(
        limit
            .root_cause()
            .to_string()
            .contains("maximum 10 VM checkpoints")
    );
    assert_eq!(crate::error_report::trace_id(&limit), Some(TRACE_FOR_TESTS));

    let in_use = delete_refused(
        server_error(
            ErrorCode::AlreadyExists,
            "a restore is using this checkpoint",
            "checkpoint_in_use",
        ),
        "before",
    );
    assert!(in_use.to_string().contains("currently being restored"));
    assert_eq!(
        crate::error_report::trace_id(&in_use),
        Some(TRACE_FOR_TESTS)
    );

    let cold = restore_refused(
        server_error(
            ErrorCode::FailedPrecondition,
            "checkpoint cannot be restored live",
            "checkpoint_not_live_restorable",
        ),
        "app",
        "before",
    );
    assert!(
        cold.root_cause()
            .to_string()
            .contains("--allow-cold-fallback")
    );
    assert_eq!(
        cold.downcast_ref::<crate::error_report::NextStep>()
            .unwrap()
            .to_string(),
        "cw --cloud checkpoint restore before --env app --allow-cold-fallback"
    );
    assert_eq!(crate::error_report::trace_id(&cold), Some(TRACE_FOR_TESTS));
}

#[test]
fn restore_confirmation_enforces_yes_when_noninteractive_or_json() {
    assert!(
        confirm_platform_restore_with("app", "before", true, OutputFormat::Json, false, || {
            panic!("should not prompt when --yes")
        })
        .unwrap()
    );
    let json_err =
        confirm_platform_restore_with("app", "before", false, OutputFormat::Json, true, || {
            panic!("should never prompt under --output json")
        })
        .unwrap_err();
    assert!(json_err.root_cause().to_string().contains("--yes"));
    assert_eq!(
        json_err
            .downcast_ref::<crate::error_report::NextStep>()
            .unwrap()
            .to_string(),
        "cw --cloud checkpoint restore before --env app --yes"
    );

    let non_tty =
        confirm_platform_restore_with("app", "before", false, OutputFormat::Text, false, || {
            panic!("should not prompt without a terminal")
        })
        .unwrap_err();
    assert!(non_tty.root_cause().to_string().contains("--yes"));

    assert!(
        !confirm_platform_restore_with("app", "before", false, OutputFormat::Text, true, || {
            Ok(false)
        })
        .unwrap()
    );
}

#[test]
fn target_selection_handles_ambiguity_and_deleting_filter() {
    let mut second = sample_checkpoint(CheckpointState::Ready);
    second.id = "ckpt-2".into();
    second.environment_id = "env-2".into();
    let entries = vec![
        CheckpointEntry {
            environment_name: "app".into(),
            checkpoint: sample_checkpoint(CheckpointState::Ready),
        },
        CheckpointEntry {
            environment_name: "worker".into(),
            checkpoint: second,
        },
    ];
    let ambig = select_target(entries.clone(), "before-refactor", None, false).unwrap_err();
    let msg = ambig.root_cause().to_string();
    assert!(
        msg.contains("app") && msg.contains("worker") && msg.contains("--env ENV"),
        "{msg}"
    );

    let by_id = select_target(entries, "ckpt-2", None, false).unwrap();
    assert_eq!(by_id.environment_name, "worker");

    let deleting = vec![CheckpointEntry {
        environment_name: "app".into(),
        checkpoint: sample_checkpoint(CheckpointState::Deleting),
    }];
    assert!(select_target(deleting.clone(), "before-refactor", Some("app"), false).is_ok());
    let hidden = select_target(deleting, "before-refactor", Some("app"), true).unwrap_err();
    assert!(
        hidden
            .root_cause()
            .to_string()
            .contains("has no cloud VM checkpoint named before-refactor")
    );
}

#[test]
fn text_and_json_renderers_cover_ready_cold_only_and_failed_states() {
    let now = DateTime::<Utc>::from_timestamp(1_765_000_120, 0).expect("now");
    let plain = Style::new(false, crate::output::Charset::Unicode);

    assert!(list_text(&[], None, now).contains("cw --cloud checkpoint save ENV"));
    assert!(list_text(&[], Some("app"), now).contains("cw --cloud checkpoint save app"));

    let ready = CheckpointEntry {
        environment_name: "app".into(),
        checkpoint: sample_checkpoint(CheckpointState::Ready),
    };
    let ready_table = list_text(std::slice::from_ref(&ready), None, now);
    assert!(ready_table.starts_with("NAME"), "{ready_table}");
    assert!(ready_table.contains("before-refactor"), "{ready_table}");
    assert!(ready_table.contains("ready"), "{ready_table}");
    assert!(ready_table.contains("2m ago"), "{ready_table}");
    assert!(
        !ready_table.contains("--allow-cold-fallback"),
        "{ready_table}"
    );
    assert!(!ready_table.contains('\x1b'), "{ready_table}");

    let mut cold_ckpt = sample_checkpoint(CheckpointState::Ready);
    cold_ckpt.live_checkpoint = Some(live_meta(false, "runtime_image_digest_mismatch")).into();
    let cold_table = list_text(
        &[CheckpointEntry {
            environment_name: "app".into(),
            checkpoint: cold_ckpt.clone(),
        }],
        None,
        now,
    );
    assert!(cold_table.contains("cold-only"), "{cold_table}");
    assert!(cold_table.contains("--allow-cold-fallback"), "{cold_table}");

    let inspected_cold = inspect_text(&cold_ckpt, "app", now, plain);
    assert!(
        inspected_cold.contains("2 vCPU · 4 GiB RAM · 40 GiB disk"),
        "{inspected_cold}"
    );
    assert!(
        inspected_cold.contains("Sandbox runtime was upgraded since capture"),
        "{inspected_cold}"
    );
    assert!(
        inspected_cold.contains("--allow-cold-fallback"),
        "{inspected_cold}"
    );

    let mut failed = sample_checkpoint(CheckpointState::Failed);
    failed.failure_code = Some("live_checkpoint_unavailable".into());
    failed.live_checkpoint = None.into();
    let inspected_failed = inspect_text(&failed, "app", now, plain);
    assert!(
        inspected_failed.contains("State:         failed"),
        "{inspected_failed}"
    );
    assert!(
        inspected_failed.contains("could not capture a live memory checkpoint"),
        "{inspected_failed}"
    );

    let created = created_text(&ready.checkpoint, "app", plain);
    assert!(
        created.contains(
            "Created VM checkpoint before-refactor of app (2 vCPU · 4 GiB RAM · 40 GiB disk)."
        ),
        "{created}"
    );
    assert!(
        created.contains("cw --cloud checkpoint restore before-refactor --env app"),
        "{created}"
    );
    assert!(!created.contains('\x1b'), "{created}");

    let live_op = sample_restore_op(CheckpointRestoreState::Succeeded);
    let live_line = restored_text(
        "app",
        "before-refactor",
        &live_op,
        Duration::from_millis(3_400),
    );
    assert_eq!(
        live_line,
        "Restored app to VM checkpoint before-refactor (live memory + disk) in 3.4 s."
    );

    let mut cold_op = live_op;
    cold_op.restored_live = Some(false);
    cold_op.fallback_reason = Some("runtime_image_digest_mismatch".into());
    let cold_line = restored_text(
        "app",
        "before-refactor",
        &cold_op,
        Duration::from_millis(5_200),
    );
    assert!(
        cold_line.contains("cold boot from checkpoint disk"),
        "{cold_line}"
    );
    assert!(cold_line.contains("runtime was upgraded"), "{cold_line}");

    let view = PlatformCheckpointView::from_entry(&ready.checkpoint, "app");
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["state"], "ready");
    assert_eq!(json["location"], "platform");
    assert_eq!(json["environment_name"], "app");
    assert_eq!(json["live_checkpoint"]["restorable_live"], true);
    assert!(json["created_at"].as_str().unwrap().ends_with('Z'));
}

async fn mount_single_env(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/codewire.v1.EnvironmentService/ListEnvironments"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    ListEnvironmentsResponse {
                        environments: vec![Environment {
                            id: "env-1".into(),
                            org_id: "org-1".into(),
                            name: "app".into(),
                            state: EnvironmentState::Running.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn end_to_end_platform_create_list_inspect_restore_and_rm() {
    let server = MockServer::start().await;
    mount_single_env(&server).await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/CreateCheckpoint"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    CreateCheckpointResponse {
                        checkpoint: Some(sample_checkpoint(CheckpointState::Capturing)).into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/GetCheckpoint"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    GetCheckpointResponse {
                        checkpoint: Some(sample_checkpoint(CheckpointState::Ready)).into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/ListCheckpoints"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    ListCheckpointsResponse {
                        checkpoints: vec![sample_checkpoint(CheckpointState::Ready)],
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/RestoreCheckpoint"))
        .respond_with(|req: &Request| {
            let decoded =
                RestoreCheckpointRequest::decode_from_slice(&req.body).expect("decode restore");
            assert!(decoded.confirm_discard_state);
            assert!(!decoded.allow_cold_fallback);
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    RestoreCheckpointResponse {
                        operation: Some(sample_restore_op(CheckpointRestoreState::Pending)).into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/codewire.v1.CheckpointService/GetCheckpointRestoreOperation",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    GetCheckpointRestoreOperationResponse {
                        operation: Some(sample_restore_op(CheckpointRestoreState::Succeeded))
                            .into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/DeleteCheckpoint"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    DeleteCheckpointResponse {
                        checkpoint: Some(sample_checkpoint(CheckpointState::Deleting)).into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = test_client(&server).await;

    run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Create(CheckpointCreateArgs {
            environment: "app".into(),
            name: Some("before-refactor".into()),
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect("create");

    run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Ls(CheckpointListArgs {
            env: None,
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect("ls");

    run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Inspect(CheckpointTargetArgs {
            checkpoint: "before-refactor".into(),
            env: Some("app".into()),
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect("inspect");

    // Local-only flag is refused before any RPC.
    let err = run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Restore(CheckpointRestoreArgs {
            checkpoint: "before-refactor".into(),
            env: Some("app".into()),
            yes: true,
            allow_cold_fallback: false,
            start_with_uncleared_disk: true,
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect_err("local-only flag refused");
    assert!(err.to_string().contains("--start-with-uncleared-disk"));

    // Restore without --yes in JSON mode is refused before calling RestoreCheckpoint.
    let err = run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Restore(CheckpointRestoreArgs {
            checkpoint: "before-refactor".into(),
            env: Some("app".into()),
            yes: false,
            allow_cold_fallback: false,
            start_with_uncleared_disk: false,
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect_err("confirmation required");
    assert!(err.root_cause().to_string().contains("--yes"));

    run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Restore(CheckpointRestoreArgs {
            checkpoint: "before-refactor".into(),
            env: Some("app".into()),
            yes: true,
            allow_cold_fallback: false,
            start_with_uncleared_disk: false,
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect("restore");

    run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Rm(CheckpointTargetArgs {
            checkpoint: "before-refactor".into(),
            env: Some("app".into()),
            output: OutputFormat::Json,
        }),
    )
    .await
    .expect("rm");
}

#[tokio::test]
async fn restore_fast_fails_cold_only_checkpoint_without_allow_cold_fallback() {
    let server = MockServer::start().await;
    mount_single_env(&server).await;

    let mut cold = sample_checkpoint(CheckpointState::Ready);
    cold.live_checkpoint = Some(live_meta(false, "runtime_image_digest_mismatch")).into();

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/ListCheckpoints"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    ListCheckpointsResponse {
                        checkpoints: vec![cold.clone()],
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.CheckpointService/GetCheckpoint"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    GetCheckpointResponse {
                        checkpoint: Some(cold).into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .mount(&server)
        .await;

    let client = test_client(&server).await;
    let err = run_platform_checkpoint_command(
        &client,
        "org-1",
        CheckpointCommand::Restore(CheckpointRestoreArgs {
            checkpoint: "before-refactor".into(),
            env: Some("app".into()),
            yes: false,
            allow_cold_fallback: false,
            start_with_uncleared_disk: false,
            output: OutputFormat::Text,
        }),
    )
    .await
    .expect_err("cold-only refused without --allow-cold-fallback");
    assert!(
        err.root_cause()
            .to_string()
            .contains("--allow-cold-fallback")
    );
    assert_eq!(
        err.downcast_ref::<crate::error_report::NextStep>()
            .unwrap()
            .to_string(),
        "cw --cloud checkpoint restore before-refactor --env app --allow-cold-fallback"
    );
}

#[tokio::test]
async fn cloud_create_from_checkpoint_is_refused_pointing_to_fork_and_snapshot() {
    use clap::Parser as _;
    let cli =
        crate::Cli::try_parse_from(["cw", "--cloud", "create", "--checkpoint", "before-refactor"])
            .expect("parse");
    let placement = cli.placement().expect("placement");
    let crate::Command::Create(args) = cli.command else {
        panic!("expected create command");
    };
    let globals = crate::Globals {
        server: None,
        member: None,
        placement,
        org: None,
    };
    let err = crate::commands::handle_env_command(&globals, placement, EnvCommand::Create(args))
        .await
        .expect_err("cloud create --checkpoint must be refused");
    let msg = err.root_cause().to_string();
    assert!(msg.contains("cw --cloud fork ENV"), "{msg}");
    assert!(msg.contains("cw --cloud create --snapshot NAME"), "{msg}");
    assert_eq!(
        err.downcast_ref::<crate::error_report::NextStep>()
            .unwrap()
            .to_string(),
        "cw --cloud fork ENV"
    );
}
