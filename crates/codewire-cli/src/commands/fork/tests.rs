use codewire_client::{ClientError, ErrorCode};

use super::*;
use crate::environment_client::proto_fork_environment_request;
use crate::output::Charset;
use crate::reworded::{TRACE_FOR_TESTS, answered_for_tests};
use crate::{Cli, Command, EnvironmentPlacement};

fn parse(argv: &[&str]) -> anyhow::Result<Cli> {
    let matches = crate::cli_command().try_get_matches_from(argv)?;
    Ok(Cli::from_arg_matches(&matches)?)
}

fn parse_fork(argv: &[&str]) -> (Cli, ForkArgs) {
    let cli = parse(argv).unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
    let Command::Fork(ref args) = cli.command else {
        panic!("expected Command::Fork for {argv:?}, got {:?}", cli.command);
    };
    let args = args.clone();
    (cli, args)
}

fn sample_env(id: &str, name: &str, state: &str, setup_complete: bool) -> Environment {
    Environment {
        id: id.into(),
        org_id: "org-1".into(),
        name: Some(name.into()),
        environment_type: "sandbox".into(),
        isolation_tier: "standard".into(),
        state: state.into(),
        desired_state: "started".into(),
        cpu_millicores: 2000,
        memory_mb: 8192,
        disk_gb: 120,
        setup_complete,
        ..Default::default()
    }
}

fn client_reason_error(code: connectrpc::ErrorCode, reason: &str, message: &str) -> anyhow::Error {
    answered_for_tests(connectrpc::ConnectError::new(code, message), reason).into()
}

fn plain_style() -> Style {
    Style::new(false, Charset::Ascii)
}

#[test]
fn parses_fork_command_with_all_flags_and_placement() {
    for argv in [
        &["cw", "fork", "app"][..],
        &["cw", "--cloud", "fork", "app"][..],
        &["cw", "fork", "--cloud", "app"][..],
        &["cw", "--local", "fork", "app"][..],
    ] {
        let (cli, args) = parse_fork(argv);
        assert_eq!(args.environment, "app");
        assert_eq!(args.count, 1);
        assert!(!args.no_wait);
        assert_eq!(args.output, OutputFormat::Text);
        crate::validate_placement_scope(&cli.command, "fork", cli.placement().unwrap())
            .unwrap_or_else(|err| panic!("placement rejected for {argv:?}: {err}"));
    }

    let (cli, args) = parse_fork(&[
        "cw",
        "--cloud",
        "fork",
        "my-sandbox",
        "--name",
        "my-fork",
        "--ttl",
        "2h",
        "--idle-stop",
        "30m",
        "--idle-suspend",
        "15m",
        "--idle-hibernate",
        "off",
        "--label",
        "team=search",
        "--label",
        "role=worker",
        "--profile",
        "platform:work",
        "--secrets",
        "backend/prod",
        "--user-secrets",
        "platform",
        "--org-secrets",
        "--network",
        "cloud:mesh-1",
        "--policy",
        "web",
        "--no-wait",
        "--yes",
        "-o",
        "json",
    ]);
    assert_eq!(
        cli.placement().unwrap(),
        Some(EnvironmentPlacement::Platform)
    );
    assert_eq!(args.environment, "my-sandbox");
    assert_eq!(args.name.as_deref(), Some("my-fork"));
    assert_eq!(args.count, 1);
    assert!(args.no_wait);
    assert!(args.yes);
    assert_eq!(args.output, OutputFormat::Json);

    let plan = prepare_fork_plan(&args).expect("valid plan");
    assert_eq!(plan.ttl_seconds, Some(7200));
    assert_eq!(plan.idle_stop_seconds, Some(1800));
    assert_eq!(plan.idle_suspend_seconds, Some(900));
    assert_eq!(plan.idle_hibernate_seconds, Some(0));
    assert_eq!(plan.labels.get("team").map(String::as_str), Some("search"));
    assert_eq!(plan.labels.get("role").map(String::as_str), Some("worker"));
    assert_eq!(plan.sources.secrets.project, "backend");
    assert_eq!(plan.sources.secrets.environment, "prod");
    assert_eq!(
        plan.sources.secrets.user,
        Some(codewire_project::StoragePlacement::Platform)
    );
    assert!(plan.sources.secrets.organization);
    assert_eq!(
        plan.sources
            .credentials
            .as_ref()
            .map(|c| c.profile.as_str()),
        Some("platform:work")
    );
    assert_eq!(plan.network.as_deref(), Some("cloud:mesh-1"));
    assert_eq!(plan.network_policy.as_deref(), Some("web"));
}

#[test]
fn parses_multi_fork_flags_and_rejects_invalid_combinations() {
    let (_, args) = parse_fork(&[
        "cw",
        "--cloud",
        "fork",
        "app",
        "--count",
        "3",
        "--name-prefix",
        "worker",
        "--output",
        "json",
    ]);
    let plan = prepare_fork_plan(&args).expect("valid multi-fork plan");
    assert_eq!(plan.count, 3);
    assert_eq!(plan.name_prefix.as_deref(), Some("worker"));
    assert!(plan.sources.secrets.is_empty());
    assert!(plan.sources.credentials.is_none());

    // Clap rejects --name with --name-prefix, --count 0, and --count 17.
    assert!(parse(&["cw", "fork", "app", "--name", "a", "--name-prefix", "b"]).is_err());
    assert!(parse(&["cw", "fork", "app", "--count", "0"]).is_err());
    assert!(parse(&["cw", "fork", "app", "--count", "17"]).is_err());

    // Plan validation rejects --name with --count > 1.
    let (_, args) = parse_fork(&["cw", "fork", "app", "--name", "a", "--count", "2"]);
    let err = prepare_fork_plan(&args).expect_err("--name with --count > 1");
    assert!(err.to_string().contains("--name-prefix"), "{err:#}");

    // Rejects local network, --network + --no-network, local profile, and local user-secrets.
    let (_, args) = parse_fork(&["cw", "fork", "app", "--network", "local:dev"]);
    let err = prepare_fork_plan(&args).expect_err("local mesh refused");
    assert!(err.to_string().contains("local Mesh"), "{err:#}");

    let (_, args) = parse_fork(&[
        "cw",
        "fork",
        "app",
        "--network",
        "cloud:dev",
        "--no-network",
    ]);
    let err = prepare_fork_plan(&args).expect_err("network conflict refused");
    assert!(err.to_string().contains("--no-network"), "{err:#}");

    let (_, args) = parse_fork(&["cw", "fork", "app", "--user-secrets", "local"]);
    let err = prepare_fork_plan(&args).expect_err("local user secrets refused");
    assert!(
        err.to_string().contains("--user-secrets platform"),
        "{err:#}"
    );

    let (_, args) = parse_fork(&["cw", "fork", "app", "--profile", "local:work"]);
    let err = prepare_fork_plan(&args).expect_err("local profile refused");
    assert!(
        err.to_string().contains("local credential profiles"),
        "{err:#}"
    );

    let (_, args) = parse_fork(&["cw", "fork", "app", "--ttl", "not-a-duration"]);
    assert!(prepare_fork_plan(&args).is_err());

    let (_, args) = parse_fork(&["cw", "fork", "app", "--name", "   "]);
    assert!(prepare_fork_plan(&args).is_err());
}

#[test]
fn fork_target_names_cover_single_and_batch_modes() {
    assert_eq!(fork_target_names("app", None, None, 1).unwrap(), vec![None]);
    assert_eq!(
        fork_target_names("app", Some("custom"), None, 1).unwrap(),
        vec![Some("custom".to_owned())]
    );
    assert_eq!(
        fork_target_names("app", None, Some("worker"), 1).unwrap(),
        vec![Some("worker-1".to_owned())]
    );
    assert_eq!(
        fork_target_names("app", None, None, 3).unwrap(),
        vec![
            Some("app-fork-1".to_owned()),
            Some("app-fork-2".to_owned()),
            Some("app-fork-3".to_owned()),
        ]
    );
    assert_eq!(
        fork_target_names("app", None, Some("worker"), 3).unwrap(),
        vec![
            Some("worker-1".to_owned()),
            Some("worker-2".to_owned()),
            Some("worker-3".to_owned()),
        ]
    );
    assert!(fork_target_names("app", Some("only-one"), None, 2).is_err());
}

#[test]
fn proto_request_leaves_sources_empty_unless_explicitly_requested() {
    let (_, args) = parse_fork(&["cw", "--cloud", "fork", "app", "--name", "app-2"]);
    let plan = prepare_fork_plan(&args).unwrap();
    assert!(plan.sources.secrets.is_empty());
    assert!(plan.sources.credentials.is_none());

    let req = proto_fork_environment_request(
        "org-1",
        &ForkEnvironmentInput {
            source_environment_id: "env-src".into(),
            name: plan.name,
            ttl_seconds: plan.ttl_seconds,
            project_spec: None,
            ..Default::default()
        },
    );
    assert_eq!(req.org_id, "org-1");
    assert_eq!(req.source_environment_id, "env-src");
    assert_eq!(req.name.as_deref(), Some("app-2"));
    assert!(req.project_spec.as_option().is_none());
    assert!(!req.confirm_personal_credentials);
    assert!(!req.confirm_personal_secrets);
    assert!(req.organization.is_none());
}

#[tokio::test]
async fn local_placement_refuses_before_any_network_call() {
    let (_, args) = parse_fork(&["cw", "--local", "fork", "local-app"]);
    let globals = Globals {
        server: None,
        placement: Some(EnvironmentPlacement::Local),
        org: None,
    };
    let err = handle_fork_command(&globals, args)
        .await
        .expect_err("--local fork must refuse");
    let text = format!("{err:#}");
    assert!(text.contains("local-app"), "{text}");
    assert!(text.contains("hosted standard cloud Sandboxes"), "{text}");
    assert!(text.contains("cw create --local --checkpoint"), "{text}");
}

#[test]
fn fork_refused_maps_non_standard_stopped_and_permission_errors() {
    let stopped = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::InvalidArgument,
            "invalid_state",
            "environment must be running to fork it; use a snapshot for a stopped environment",
        ),
        "app",
        None,
    );
    assert!(
        format!("{stopped:#}").contains("must be running or suspended"),
        "{stopped:#}"
    );
    assert_eq!(
        crate::error_report::next_step(&stopped).as_deref(),
        Some("cw --cloud snapshot create app")
    );
    assert_eq!(
        crate::error_report::trace_id(&stopped),
        Some(TRACE_FOR_TESTS)
    );

    let deleting = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::FailedPrecondition,
            "invalid_state",
            "source environment is being deleted",
        ),
        "app",
        None,
    );
    assert!(
        deleting.to_string().contains("being deleted"),
        "{deleting:#}"
    );

    let non_standard = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::InvalidArgument,
            "forks_unavailable",
            "only standard environments support live forks",
        ),
        "gvisor-box",
        None,
    );
    assert!(
        non_standard
            .to_string()
            .contains("not on the standard runtime"),
        "{non_standard:#}"
    );

    let confidential = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::InvalidArgument,
            "forks_unavailable",
            "confidential environments do not support live forks",
        ),
        "conf-box",
        None,
    );
    assert!(
        confidential.to_string().contains("confidential"),
        "{confidential:#}"
    );

    let denied = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::PermissionDenied,
            "access_denied",
            "only the environment's creator can fork it",
        ),
        "app",
        None,
    );
    assert!(
        denied.to_string().contains("creator can fork it"),
        "{denied:#}"
    );

    let restoring = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::FailedPrecondition,
            "restore_in_progress",
            "a checkpoint restore is already in progress",
        ),
        "app",
        None,
    );
    assert!(
        restoring.to_string().contains("restoring a checkpoint"),
        "{restoring:#}"
    );

    let taken = fork_refused(
        client_reason_error(
            connectrpc::ErrorCode::AlreadyExists,
            "environment_name_taken",
            "name taken",
        ),
        "app",
        Some("app-fork"),
    );
    assert!(taken.to_string().contains("app-fork"), "{taken:#}");
}

#[tokio::test(start_paused = true)]
async fn poll_fork_ready_tracks_stages_and_survives_api_restart() {
    let mut script = vec![
        Ok(sample_env("env-2", "app-fork", "pending", false)),
        Err(ClientError::new(ErrorCode::Unavailable, "restarting").into()),
        Ok(sample_env("env-2", "app-fork", "creating", false)),
        Ok(sample_env("env-2", "app-fork", "starting", false)),
        Ok(sample_env("env-2", "app-fork", "running", false)),
        Ok(sample_env("env-2", "app-fork", "running", true)),
    ]
    .into_iter();
    let mut stages = Vec::new();
    let ready = poll_fork_ready(
        "app-fork",
        |stage| stages.push(stage),
        || std::future::ready(script.next().expect("polled past script")),
    )
    .await
    .expect("fork should complete");
    assert_eq!(ready.id, "env-2");
    assert_eq!(ready.state, "running");
    assert!(ready.setup_complete);
    assert_eq!(
        stages,
        vec![
            "Capturing live state",
            "Preparing forked sandbox",
            "Starting forked sandbox",
            "Finishing sandbox setup",
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn poll_fork_ready_fails_on_error_state_setup_error_and_non_retryable_rpc_error() {
    let mut failed_env = sample_env("env-2", "app-fork", "error", false);
    failed_env.error_reason = Some("live capture failed".into());
    let err = poll_fork_ready(
        "app-fork",
        |_| {},
        || std::future::ready(Ok(failed_env.clone())),
    )
    .await
    .expect_err("error state fails");
    assert!(
        format!("{err:#}").contains("live capture failed"),
        "{err:#}"
    );
    assert_eq!(
        crate::error_report::next_step(&err).as_deref(),
        Some("cw --cloud info app-fork")
    );

    let mut setup_err_env = sample_env("env-2", "app-fork", "running", false);
    setup_err_env.setup_error = Some("vm restore timed out".into());
    let err = poll_fork_ready(
        "app-fork",
        |_| {},
        || std::future::ready(Ok(setup_err_env.clone())),
    )
    .await
    .expect_err("setup_error fails");
    assert!(
        format!("{err:#}").contains("vm restore timed out"),
        "{err:#}"
    );

    let err = poll_fork_ready(
        "app-fork",
        |_| {},
        || {
            std::future::ready(Err(
                ClientError::new(ErrorCode::PermissionDenied, "denied").into()
            ))
        },
    )
    .await
    .expect_err("non-retryable error stops wait");
    assert!(err.to_string().contains("denied"), "{err:#}");
}

#[tokio::test(start_paused = true)]
async fn poll_fork_ready_times_out_with_next_step() {
    let pending = sample_env("env-2", "app-fork", "pending", false);
    let err = poll_fork_ready(
        "app-fork",
        |_| {},
        || std::future::ready(Ok(pending.clone())),
    )
    .await
    .expect_err("must time out");
    assert!(format!("{err:#}").contains("still starting"), "{err:#}");
    assert_eq!(
        crate::error_report::next_step(&err).as_deref(),
        Some("cw --cloud info app-fork")
    );
}

#[test]
fn formats_single_multi_and_json_outputs() {
    let env1 = sample_env("env-f1", "app-fork-1", "running", true);
    let env2 = sample_env("env-f2", "app-fork-2", "running", true);
    let view1 = PlatformForkView::new(env1.clone(), "env-src", "app", Some(14_200), None);
    let view2 = PlatformForkView::new(env2, "env-src", "app", Some(12_800), None);

    let waited_text = format_single_fork_text(&view1, true, plain_style());
    assert!(
        waited_text.contains("Forked app-fork-1 from app"),
        "{waited_text}"
    );
    assert!(waited_text.contains("2 vCPU"), "{waited_text}");
    assert!(waited_text.contains("cw shell app-fork-1"), "{waited_text}");

    let nowait_view = PlatformForkView::new(
        sample_env("env-f1", "app-fork-1", "pending", false),
        "env-src",
        "app",
        None,
        Some("op_test1234".to_owned()),
    );
    let nowait_text = format_single_fork_text(&nowait_view, false, plain_style());
    assert!(
        nowait_text.contains("Started fork app-fork-1 from app"),
        "{nowait_text}"
    );
    assert!(
        nowait_text.contains("cw --cloud info app-fork-1"),
        "{nowait_text}"
    );

    let table = format_multi_fork_text(&[view1, view2], "app", true, plain_style());
    assert!(table.contains("Forked 2 sandboxes from app:"), "{table}");
    assert!(
        table.contains("NAME") && table.contains("ID") && table.contains("TIME"),
        "{table}"
    );
    assert!(
        table.contains("app-fork-1") && table.contains("env-f1"),
        "{table}"
    );
    assert!(
        table.contains("app-fork-2") && table.contains("env-f2"),
        "{table}"
    );

    let single_json: serde_json::Value = serde_json::to_value(PlatformForkView::new(
        env1,
        "env-src",
        "app",
        Some(5000),
        None,
    ))
    .unwrap();
    assert_eq!(single_json["id"], "env-f1");
    assert_eq!(single_json["name"], "app-fork-1");
    assert_eq!(single_json["state"], "running");
    assert_eq!(single_json["source_environment_id"], "env-src");
    assert_eq!(single_json["source_name"], "app");
    assert_eq!(single_json["total_ms"], 5000);
    assert_eq!(single_json["location"], "platform");

    let nowait_json: serde_json::Value = serde_json::to_value(&nowait_view).unwrap();
    assert!(nowait_json.get("total_ms").is_none());
    assert_eq!(nowait_json["state"], "pending");
}

#[test]
fn help_lists_fork_in_environments_section() {
    let everyday = crate::cli_command().render_help().to_string();
    assert!(everyday.contains("fork "), "{everyday}");
    let mut root = crate::cli_command();
    let fork_cmd = root.find_subcommand_mut("fork").expect("fork subcommand");
    let fork_help = fork_cmd.render_long_help().to_string();
    assert!(
        fork_help.contains("ForkEnvironment") || fork_help.contains("live fork"),
        "{fork_help}"
    );
    assert!(fork_help.contains("--count"), "{fork_help}");
    assert!(fork_help.contains("--no-wait"), "{fork_help}");
}
