#[test]
fn short_env_id_does_not_panic_on_non_ascii_refs() {
    assert_eq!(short_env_id("env😀abcdef"), "env😀a");
}

#[cfg(target_os = "linux")]
#[test]
fn removing_the_selected_local_vm_clears_the_selection_and_selects_nothing_else() {
    use config::selection::{EnvironmentSelection, SelectionLocation};
    let data = private_mesh_data_fixture();
    let selected = EnvironmentSelection {
        location: SelectionLocation::Local,
        id: "8f0c2b3e-4d5a-4b6c-9d7e-0f1a2b3c4d5e".into(),
        name: "deleted-vm".into(),
        organization_id: None,
        server_url: None,
    };
    config::selection::save(data.path(), &selected).unwrap();
    assert!(!super::environment::clear_removed_local_selection(data.path(), "other-vm").unwrap());
    assert_eq!(
        config::selection::load(data.path()).unwrap(),
        Some(selected)
    );
    assert!(super::environment::clear_removed_local_selection(data.path(), "deleted-vm").unwrap());
    assert_eq!(config::selection::load(data.path()).unwrap(), None);
    assert_eq!(
        config::current_target(data.path()).unwrap(),
        config::default_current_target()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn private_environment_launcher_preserves_argument_boundary_and_requires_a_command() {
    let cli = Cli::try_parse_from([
        "cw",
        "__environment-launch",
        "--projection-socket",
        "/run/synthetic/launch.sock",
        "--",
        "/usr/bin/printf",
        "--server",
        "%s",
    ])
    .unwrap();
    let Command::EnvironmentLaunch(args) = cli.command else {
        panic!("wrong command")
    };
    assert_eq!(
        args.projection_socket,
        PathBuf::from("/run/synthetic/launch.sock")
    );
    assert_eq!(
        args.command,
        ["/usr/bin/printf", "--server", "%s"].map(std::ffi::OsString::from)
    );
    assert!(
        Cli::try_parse_from([
            "cw",
            "__environment-launch",
            "--projection-socket",
            "/run/synthetic/launch.sock",
            "--"
        ])
        .is_err()
    );
    assert!(Cli::try_parse_from(["cw", "__environment-launch", "--", "/bin/true"]).is_err());
    let help = crate::cli_command().render_help().to_string();
    assert!(!help.contains("__environment-launch"));
}

#[cfg(target_os = "linux")]
#[test]
fn private_launcher_failure_is_value_blind_and_does_not_dispatch_normal_cli() {
    let error = crate::run_environment_launcher_from(["cw", "config", "inspect"]).unwrap_err();
    assert_eq!(error.to_string(), "environment launch failed");
    let error = crate::run_environment_launcher_from([
        "cw",
        "__environment-launch",
        "--unknown=synthetic-canary",
    ])
    .unwrap_err();
    assert_eq!(error.to_string(), "environment launch failed");
}

#[test]
fn env_placement_parser_accepts_explicit_local_and_platform_lifecycle_forms() {
    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "--local",
        "--name",
        "workspace",
        "--cpu",
        "2",
        "--memory",
        "8GB",
        "--docker-disk",
        "12Gi",
        "--path",
        ".",
        "--path-mode",
        "copy",
        "--output",
        "json",
    ])
    .unwrap();
    let (local, platform, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected local env create command");
    };
    assert!(local);
    assert!(!platform);
    assert_eq!(args.backend, None);
    assert_eq!(args.name.as_deref(), Some("workspace"));
    assert_eq!(args.cpu.as_deref(), Some("2"));
    assert_eq!(args.memory.as_deref(), Some("8GB"));
    assert_eq!(args.docker_disk.as_deref(), Some("12Gi"));
    assert!(!args.no_docker);
    assert!(!args.nested_kvm);
    assert_eq!(args.path.as_deref(), Some(std::path::Path::new(".")));
    assert_eq!(args.path_mode, Some(PathModeArg::Copy));
    assert_eq!(args.output, OutputFormat::Json);

    let nested_cli = Cli::try_parse_from([
        "cw",
        "--local",
        "create",
        "--name",
        "nested-dev",
        "--nested-kvm",
    ])
    .unwrap();
    let (local, _, EnvCommand::Create(nested_args)) = env_operation(nested_cli) else {
        panic!("expected local env create command");
    };
    assert!(local);
    assert!(nested_args.nested_kvm);
    // Cloud creates now accept --nested-kvm (gated server-side per organization).
    assert!(reject_local_create_options(&nested_args).is_ok());

    let cloud_nested_cli = Cli::try_parse_from([
        "cw",
        "--cloud",
        "create",
        "--name",
        "nested-cloud",
        "--nested-kvm",
    ])
    .unwrap();
    let (cloud_local, cloud_platform, EnvCommand::Create(cloud_nested_args)) =
        env_operation(cloud_nested_cli)
    else {
        panic!("expected cloud env create command");
    };
    assert!(!cloud_local);
    assert!(cloud_platform);
    assert!(cloud_nested_args.nested_kvm);
    assert!(reject_local_create_options(&cloud_nested_args).is_ok());

    let request_cli = Cli::try_parse_from([
        "cw",
        "org",
        "request-access",
        "nested-kvm",
        "--reason",
        "Run nested microVM CI tests",
        "-o",
        "json",
    ])
    .unwrap();
    assert!(matches!(
        request_cli.command,
        Command::Org {
            command: Some(OrgCommand::RequestAccess(_))
        }
    ));

    let caps_cli = Cli::try_parse_from(["cw", "runtime", "capabilities", "-o", "json"]).unwrap();
    assert!(matches!(caps_cli.command, Command::Runtime(_)));

    for backend in ["docker", "lima"] {
        assert!(
            Cli::try_parse_from([
                "cw",
                "--local",
                "create",
                "--backend",
                backend,
                "--name",
                "legacy",
            ])
            .is_err()
        );
    }
    for backend in ["native", "cloud-hypervisor"] {
        assert!(
            Cli::try_parse_from([
                "cw",
                "--local",
                "create",
                "--backend",
                backend,
                "--name",
                "workspace",
            ])
            .is_ok()
        );
    }

    // The one global placement pair, before or after the command.
    for argv in [["cw", "--cloud", "ls"], ["cw", "ls", "--cloud"]] {
        let cli = Cli::try_parse_from(argv).unwrap();
        assert_eq!(
            cli.placement().unwrap(),
            Some(EnvironmentPlacement::Platform)
        );
        assert!(matches!(cli.command, Command::Ls(_)));
    }
    for argv in [
        vec!["cw", "--local", "--cloud", "ls"],
        vec!["cw", "--local", "ls", "--cloud"],
        vec!["cw", "ls", "--cloud", "--local"],
    ] {
        let cli = Cli::try_parse_from(argv.clone()).unwrap();
        assert_eq!(
            cli.placement().unwrap_err().to_string(),
            "--local and --cloud select different placements; pass only one",
            "{argv:?}"
        );
    }
    assert!(Cli::try_parse_from(["cw", "environment", "list"]).is_err());
    assert!(
        Cli::try_parse_from([
            "cw",
            "create",
            "--local",
            "--docker-disk",
            "8Gi",
            "--no-docker",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "cw",
        "--local",
        "resize",
        "workspace",
        "--cpu",
        "0.5",
        "--memory",
        "512MB",
        "--disk",
        "40GB",
        "--yes",
    ])
    .unwrap();
    let (local, platform, EnvCommand::Resize(args)) = env_operation(cli) else {
        panic!("expected local env resize command");
    };
    assert!(local);
    assert!(!platform);
    assert_eq!(args.environment, "workspace");
    assert_eq!(args.cpu.as_deref(), Some("0.5"));
    assert_eq!(args.memory.as_deref(), Some("512MB"));
    assert_eq!(args.disk.as_deref(), Some("40GB"));
    assert!(args.yes);
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_local_parser_keeps_orphan_inventory_explicit() {
    let cli = Cli::try_parse_from(["cw", "doctor", "local", "--output", "json"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Doctor(DoctorArgs {
            command: Some(DoctorCommand::Local(DoctorLocalArgs {
                output: OutputFormat::Json,
            })),
            ..
        })
    ));
}

#[test]
fn resize_quantity_and_automation_validation_is_human_safe() {
    assert_eq!(parse_resize_cpu("500m").unwrap(), 500);
    assert_eq!(parse_resize_cpu("0.5").unwrap(), 500);
    assert_eq!(parse_resize_cpu("4").unwrap(), 4000);
    assert!(parse_resize_cpu("0").is_err());
    assert!(parse_resize_cpu("1.2345").is_err());
    assert_eq!(parse_resize_cpu("256").unwrap(), 256_000);
    let error = parse_resize_cpu("2000").unwrap_err().to_string();
    assert!(
        error.contains("CPU is in cores") && error.contains("use 2,"),
        "{error}"
    );
    let error = parse_resize_cpu("1500").unwrap_err().to_string();
    assert!(error.contains("use 1500m"), "{error}");
    assert_eq!(parse_resize_memory("512Mi").unwrap(), 512);
    assert_eq!(parse_resize_memory("4Gi").unwrap(), 4096);
    assert_eq!(parse_resize_memory("16gi").unwrap(), 16 * 1024);
    assert_eq!(parse_resize_memory("16gb").unwrap(), 16 * 1024);
    assert_eq!(parse_resize_memory("1024mb").unwrap(), 1024);
    assert_eq!(parse_resize_memory("2048mb").unwrap(), 2048);
    assert_eq!(parse_resize_memory("8GB").unwrap(), 8192);
    assert_eq!(parse_resize_memory("8GiB").unwrap(), 8192);
    assert_eq!(parse_resize_disk("20Gi").unwrap(), 20);
    assert_eq!(parse_resize_disk("1024mb").unwrap(), 1);
    assert_eq!(parse_resize_disk("2048mb").unwrap(), 2);
    assert!(parse_resize_disk("1536mb").is_err());
    assert_eq!(parse_resize_disk("40gb").unwrap(), 40);
    assert_eq!(parse_resize_disk("40GB").unwrap(), 40);
    assert_eq!(parse_resize_disk("40GiB").unwrap(), 40);
    assert!(parse_resize_disk("0Gi").is_err());

    let args = EnvResizeArgs {
        environment: "workspace".to_string(),
        cpu: None,
        memory: None,
        disk: None,
        force: false,
        allow_restart: false,
        yes: false,
        output: OutputFormat::Text,
    };
    assert!(resize_requires_interactive_wizard(&args, true).unwrap());
    assert!(resize_requires_interactive_wizard(&args, false).is_err());

    let explicit = EnvResizeArgs {
        cpu: Some("4".to_string()),
        ..args
    };
    assert!(!resize_requires_interactive_wizard(&explicit, true).unwrap());
    assert!(resize_requires_interactive_wizard(&explicit, false).is_err());
    assert!(
        resize_requires_interactive_wizard(
            &EnvResizeArgs {
                yes: true,
                output: OutputFormat::Json,
                ..explicit
            },
            false
        )
        .is_ok()
    );
}

#[test]
fn platform_resize_plan_preserves_millicores_and_requires_force_for_automation() {
    let args = EnvResizeArgs {
        environment: "workspace".to_string(),
        cpu: Some("500m".to_string()),
        memory: Some("6Gi".to_string()),
        disk: Some("30Gi".to_string()),
        force: false,
        allow_restart: false,
        yes: true,
        output: OutputFormat::Json,
    };
    let mut plan = resolve_platform_resize_plan(
        &args,
        EnvironmentResizeResources {
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 20,
        },
    )
    .unwrap();
    plan.active_session_count = 1;
    plan.execution_mode = "restart".to_string();
    plan.reason = "runtime requires replacement".to_string();
    plan.warnings = vec![
        "The required restart will terminate active sessions".to_string(),
        "Disk growth cannot be reversed".to_string(),
    ];

    assert_eq!(plan.desired.cpu_millicores, 500);
    assert_eq!(plan.desired.memory_mb, 6144);
    assert_eq!(plan.desired.disk_gb, 30);
    let rendered = format_platform_resize_plan("workspace", &plan);
    assert!(rendered.contains("Current   Requested"));
    assert!(rendered.contains("restart will terminate active sessions"));
    assert!(rendered.contains("Disk growth cannot be reversed"));
    assert!(validate_platform_resize_force(1, "restart", false, false).is_err());
    assert!(validate_platform_resize_force(1, "restart", true, false).is_ok());
    assert!(validate_platform_resize_force(1, "restart", false, true).is_ok());
    assert!(validate_platform_resize_force(1, "in_place", false, false).is_ok());
}

#[test]
fn platform_resize_restart_consent_error_names_the_runtime_reason() {
    let message = platform_resize_restart_consent_error(
        "runtime class commodity sizes the workspace VM when the Pod starts; memory growth needs a replacement Pod to reach the guest",
    );
    assert!(
        message.contains("sizes the workspace VM when the Pod starts"),
        "{message}"
    );
    assert!(
        message.ends_with("non-interactive use requires --allow-restart"),
        "{message}"
    );
    assert_eq!(
        platform_resize_restart_consent_error("  "),
        "this resize requires workspace Pod replacement; non-interactive use requires --allow-restart"
    );
}

#[test]
fn native_resize_rounds_cpu_up_to_whole_cores_and_never_shrinks_disk() {
    let current = NativeResizeResources {
        vcpus: 2,
        memory_mib: 16 * 1024,
        disk_bytes: 20 * 1024 * 1024 * 1024,
    };
    let args = EnvResizeArgs {
        environment: "workspace".to_string(),
        cpu: Some("3".to_string()),
        memory: Some("12Gi".to_string()),
        disk: Some("21Gi".to_string()),
        force: true,
        allow_restart: false,
        yes: true,
        output: OutputFormat::Json,
    };
    let plan =
        resolve_native_resize_plan(&args, current.clone(), vec!["session-1".into()]).unwrap();
    assert_eq!(plan.desired.vcpus, 3);
    assert_eq!(plan.desired.memory_mib, 12 * 1024);
    assert_eq!(plan.desired.disk_bytes, 21 * 1024 * 1024 * 1024);
    assert!(format_native_resize_plan("workspace", &plan).contains(NATIVE_VMM_NAME));

    let mut fractional = args;
    fractional.cpu = Some("1500m".to_string());
    let plan = resolve_native_resize_plan(&fractional, current.clone(), Vec::new()).unwrap();
    assert_eq!(plan.desired.vcpus, 2);
    fractional.cpu = None;
    fractional.disk = Some("19Gi".to_string());
    assert!(resolve_native_resize_plan(&fractional, current, Vec::new()).is_err());
}

#[tokio::test]
async fn platform_environment_list_asks_daemon_status_only_for_running_environments() {
    use buffa::Message as _;
    const STATUS_PATH: &str = "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus";
    let environments = || {
        vec![
            test_environment("env-creating", Some("creating"), "creating"),
            test_environment("env-running", Some("running"), "running"),
            test_environment("env-stopped", Some("stopped"), "stopped"),
            test_environment("env-error", Some("error"), "error"),
            test_environment("env-destroying", Some("destroying"), "destroying"),
            test_environment("env-destroyed", Some("destroyed"), "destroyed"),
            test_environment("env-running-2", Some("running-2"), "running"),
        ]
    };
    let client = |server: &wiremock::MockServer| {
        EnvironmentClient::new(&config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-daemon-status-token",
            true,
            None,
        ))
        .unwrap()
    };

    let server = wiremock::MockServer::start().await;
    let ready = codewire_client::GetEnvironmentDaemonStatusResponse {
        status: Some(codewire_client::EnvironmentDaemonStatus {
            state: codewire_client::EnvironmentDaemonState::Ready.into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(STATUS_PATH))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(ready.encode_to_vec()),
        )
        .mount(&server)
        .await;
    let health =
        platform_environment_daemon_health(&client(&server), "org_test", environments()).await;
    let health = health
        .iter()
        .map(|(environment, health)| (environment.id.as_str(), health.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        health,
        [
            ("env-creating", "unavailable"),
            ("env-running", "ready"),
            ("env-stopped", "unavailable"),
            ("env-error", "unavailable"),
            ("env-destroying", "unavailable"),
            ("env-destroyed", "unavailable"),
            ("env-running-2", "ready"),
        ]
    );
    let asked = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            let mut body = request.body.as_slice();
            codewire_client::GetEnvironmentDaemonStatusRequest::decode(&mut body)
                .unwrap()
                .environment_id
        })
        .collect::<Vec<_>>();
    assert_eq!(asked, ["env-running", "env-running-2"]);

    // A running environment whose status call fails is still listed, as before.
    let failing = wiremock::MockServer::start().await;
    let health =
        platform_environment_daemon_health(&client(&failing), "org_test", environments()).await;
    assert!(health.iter().all(|(_, health)| health == "unavailable"));
    assert_eq!(failing.received_requests().await.unwrap().len(), 2);
}

#[test]
fn platform_daemon_readiness_requires_a_ready_daemon() {
    let mut status = EnvironmentDaemonStatus {
        state: "starting".to_string(),
        ..EnvironmentDaemonStatus::default()
    };
    assert!(!environment_daemon_readiness(&status).unwrap());

    status.state = "ready".to_string();
    assert!(environment_daemon_readiness(&status).unwrap());

    status.state = "upgrade_required".to_string();
    assert_eq!(
        environment_daemon_readiness(&status)
            .unwrap_err()
            .to_string(),
        "environment daemon requires an upgrade; run `cw daemon repair`"
    );

    status.state = "unhealthy".to_string();
    status.message = "session store unavailable".to_string();
    assert_eq!(
        environment_daemon_readiness(&status)
            .unwrap_err()
            .to_string(),
        "environment daemon is unhealthy (session store unavailable); run `cw daemon status` or `cw daemon repair`"
    );
}

#[test]
fn a_cloud_create_accepts_a_network_policy() {
    let cli = Cli::try_parse_from(["cw", "--cloud", "create", "--policy", "platform:web"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected platform environment create");
    };
    assert_eq!(args.policy.as_deref(), Some("platform:web"));
    reject_local_create_options(&args).unwrap();
}

#[test]
fn a_selected_policy_says_what_its_enforcement_means() {
    let policy = |enforcement: &str| crate::presentation::EnvironmentNetworkPolicy {
        reference: "platform:id:6f1c".into(),
        name: "web".into(),
        revision: 2,
        enforcement: enforcement.into(),
        ..Default::default()
    };
    // Not enforced only where hosted egress is off; with it on and no fresh
    // report, unconfirmed (#3997). An unknown status claims neither.
    assert_eq!(
        policy_selection_notice("web", "app", Some(&policy("not_enforced"))).as_deref(),
        Some(
            "Network policy web isn't enforced on this deployment: outbound connections are not restricted."
        )
    );
    for enforcement in ["unconfirmed", "unknown"] {
        assert_eq!(
            policy_selection_notice("web", "app", Some(&policy(enforcement))).as_deref(),
            Some("We can't confirm network policy web is applied to this environment right now."),
            "{enforcement}"
        );
    }
    assert_eq!(
        policy_selection_notice("platform:web", "app", Some(&policy("enforcing"))).as_deref(),
        Some(
            "Network policy web is being applied: until it is, the environment's previous policy applies."
        )
    );
    assert_eq!(
        policy_selection_notice("platform:id:6f1c", "app", Some(&policy("failed_closed")))
            .as_deref(),
        Some(
            "Network policy web couldn't be confirmed as enforced: this environment's outbound connections are refused until it is."
        )
    );
    assert_eq!(
        policy_selection_notice("web", "app", Some(&policy("enforced"))),
        None
    );
}

#[test]
fn a_fresh_create_keeps_initial_policy_confirmation_non_alarming_and_real_failures_loud() {
    let policy = |enforcement: &str| crate::presentation::EnvironmentNetworkPolicy {
        reference: "platform:id:6f1c".into(),
        name: "web".into(),
        revision: 2,
        enforcement: enforcement.into(),
        ..Default::default()
    };
    for enforcement in ["enforced", "enforcing", "unconfirmed"] {
        assert_eq!(
            create_policy_selection_notice("web", "app", Some(&policy(enforcement))),
            None,
            "{enforcement}"
        );
    }
    assert_eq!(
        create_policy_selection_notice("platform:id:6f1c", "app", Some(&policy("failed_closed")))
            .as_deref(),
        Some(
            "Network policy web couldn't be confirmed as enforced: this environment's outbound connections are refused until it is."
        )
    );
    assert_eq!(
        create_policy_selection_notice("web", "app", Some(&policy("not_enforced"))).as_deref(),
        Some(
            "Network policy web isn't enforced on this deployment: outbound connections are not restricted."
        )
    );
    assert_eq!(
        create_policy_selection_notice("web", "app", Some(&policy("unknown"))).as_deref(),
        Some("We can't confirm network policy web is applied to this environment right now.")
    );
    assert_eq!(
        create_policy_selection_notice("web", "app", None).as_deref(),
        Some(
            "The server didn't record network policy web for app: it may not support network policies, so the environment has its default."
        )
    );
}

#[test]
fn a_policy_the_server_did_not_record_is_said_plainly() {
    let not_recorded = Some(
        "The server didn't record network policy web for app: it may not support network policies, so the environment has its default."
            .to_owned(),
    );
    // A server older than #4211 returns no selection.
    assert_eq!(policy_selection_notice("web", "app", None), not_recorded);
    // Or one other than the policy asked for.
    let other = crate::presentation::EnvironmentNetworkPolicy {
        reference: String::new(),
        name: "open".into(),
        enforcement: "not_enforced".into(),
        ..Default::default()
    };
    assert_eq!(
        policy_selection_notice("web", "app", Some(&other)),
        not_recorded
    );
}

#[test]
fn platform_create_rejects_native_only_options() {
    let cli = Cli::try_parse_from(["cw", "--cloud", "create", "--backend", "native"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected platform environment create");
    };
    assert_eq!(
        reject_local_create_options(&args).unwrap_err().to_string(),
        "flag --backend applies only to local VMs (cw create --local)"
    );

    let cli = Cli::try_parse_from([
        "cw",
        "--cloud",
        "create",
        "--name",
        "ux-walk",
        "--path-mode",
        "empty",
        "--yes",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected platform environment create");
    };
    assert_eq!(
        reject_local_create_options(&args).unwrap_err().to_string(),
        "flag --path-mode applies only to local VMs (cw create --local)"
    );

    let cli = Cli::try_parse_from([
        "cw",
        "--cloud",
        "create",
        "--path-mode",
        "empty",
        "--no-docker",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected platform environment create");
    };
    assert_eq!(
        reject_local_create_options(&args).unwrap_err().to_string(),
        "flags --path-mode and --no-docker apply only to local VMs (cw create --local)"
    );

    let cli = Cli::try_parse_from([
        "cw",
        "--local",
        "create",
        "--name",
        "dev",
        "--profile",
        "user/work",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected native local environment create");
    };
    assert_eq!(args.profile.as_deref(), Some("user/work"));
    #[cfg(target_os = "linux")]
    assert!(native_create_selected(&args).unwrap());

    let cli = Cli::try_parse_from(["cw", "--cloud", "create", "--profile", "user/work"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected platform environment create");
    };
    reject_local_create_options(&args).unwrap();
    assert_eq!(
        prepare_platform_env_create_request(&args)
            .unwrap()
            .project_spec
            .credentials
            .unwrap()
            .profile,
        "user/work"
    );
    assert!(Cli::try_parse_from(["cw", "create", "--access-profile", "work"]).is_err());

    assert!(Cli::try_parse_from(["cw", "create", "--local", "--path-mode", "direct",]).is_err());
}

/// #2537: an empty `--policy` is refused at parsing, so the create review
/// never shows "(--policy)" for a choice that would have selected `open`.
#[test]
fn an_empty_policy_flag_is_refused() {
    for args in [
        ["cw", "create", "--local", "--policy", ""],
        ["cw", "update", "work", "--policy", ""],
    ] {
        let error = Cli::try_parse_from(args).unwrap_err();
        assert!(error.to_string().contains("--policy"), "{error}");
    }
    assert!(Cli::try_parse_from(["cw", "create", "--local", "--policy", "work"]).is_ok());
}

#[test]
fn ambiguous_placement_error_gives_both_exact_commands() {
    assert_eq!(
        ambiguous_environment_placement_error("start", "workspace").to_string(),
        "environment \"workspace\" exists in both placements; use `cw --local start workspace` or `cw --cloud start workspace`"
    );
}

#[test]
fn use_parser_accepts_explicit_environment_placement() {
    for argv in [
        ["cw", "use", "--local", "workbench"],
        ["cw", "--local", "use", "workbench"],
    ] {
        let cli = Cli::try_parse_from(argv).unwrap();
        assert_eq!(cli.placement().unwrap(), Some(EnvironmentPlacement::Local));
        let Command::Use(UseTargetArgs { target }) = cli.command else {
            panic!("expected use command");
        };
        assert_eq!(target.as_deref(), Some("workbench"));
    }
    let cli = Cli::try_parse_from(["cw", "--cloud", "use", "--local", "workbench"]).unwrap();
    assert!(cli.placement().is_err());
    // Without ENV, `cw use` opens the picker; placement filters it.
    for argv in [
        vec!["cw", "use"],
        vec!["cw", "--cloud", "use"],
        vec!["cw", "use", "--local"],
    ] {
        let cli = Cli::try_parse_from(argv).unwrap();
        let Command::Use(UseTargetArgs { target }) = cli.command else {
            panic!("expected use command");
        };
        assert_eq!(target, None);
    }
}

#[test]
fn env_command_parser_accepts_filters_without_a_legacy_alias() {
    let cli = Cli::try_parse_from([
        "cw", "ls", "--type", "sandbox", "--state", "running", "--all", "--output", "json",
    ])
    .unwrap();

    let Command::Ls(args) = cli.command else {
        panic!("expected ls command");
    };
    assert_eq!(args.environment, None);
    assert_eq!(args.environment_type.as_deref(), Some("sandbox"));
    assert_eq!(args.state.as_deref(), Some("running"));
    assert!(args.all);
    assert!(matches!(args.output, OutputFormat::Json));
}

#[test]
fn list_command_parser_rejects_legacy_platform_flags() {
    let error = Cli::try_parse_from([
        "cw",
        "list",
        "--runs",
        "--network",
        "project-alpha",
        "--org",
        "noel-labs",
        "--output",
        "json",
        "--status",
        "all",
    ])
    .unwrap_err();
    assert!(error.to_string().contains("unexpected argument"));
}

#[test]
fn env_create_parser_accepts_direct_create_flags() {
    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "https://github.com/codewiresh/codewire@main",
        "--repo",
        "git@github.com:codewiresh/sdk",
        "--preset",
        "go",
        "--name",
        "builder",
        "--ttl",
        "1h",
        "--cpu",
        "2",
        "--memory",
        "8gb",
        "--disk",
        "40gb",
        "--image",
        "workspace",
        "--install",
        "go mod download",
        "--startup",
        "go test ./...",
        "--env",
        "FOO=bar",
        "--no-wait",
        "--yes",
    ])
    .unwrap();

    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };

    assert_eq!(
        args.repo_urls,
        vec!["https://github.com/codewiresh/codewire@main"]
    );
    assert_eq!(args.repo_flags, vec!["git@github.com:codewiresh/sdk"]);
    assert_eq!(args.preset_slug.as_deref(), Some("go"));
    assert_eq!(args.name.as_deref(), Some("builder"));
    assert_eq!(args.ttl.as_deref(), Some("1h"));
    assert_eq!(args.cpu.as_deref(), Some("2"));
    assert_eq!(args.memory.as_deref(), Some("8gb"));
    assert_eq!(args.disk.as_deref(), Some("40gb"));
    assert_eq!(args.image.as_deref(), Some("workspace"));
    assert!(args.no_wait);
    assert!(args.yes);

    for unsupported in [
        "--no-org-secrets",
        "--no-user-secrets",
        "--organization-secrets",
        "--user-secrets",
    ] {
        assert!(
            Cli::try_parse_from(["cw", "create", unsupported]).is_err(),
            "unsupported secret-scope flag {unsupported:?} must fail closed"
        );
        assert!(
            Cli::try_parse_from(["cw", "init", unsupported]).is_err(),
            "unsupported init secret-scope flag {unsupported:?} must fail closed"
        );
    }
}

#[test]
fn creation_commands_reject_retired_secret_project_flags_without_echoing_the_value() {
    const MARKER: &str = "synthetic-retired-secret-project-canary";
    for args in [
        vec!["cw", "init", "--secrets-project", MARKER],
        vec!["cw", "create", "--secrets-project", MARKER],
        vec![
            "cw",
            "preset",
            "create",
            "example",
            "--image",
            "workspace",
            "--secrets-project",
            MARKER,
        ],
    ] {
        let error = Cli::try_parse_from(args).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        assert!(error.to_string().contains("--secrets-project"));
        assert!(!error.to_string().contains(MARKER));
    }
}

#[test]
fn env_create_request_builds_one_canonical_project_spec() {
    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "https://github.com/codewiresh/codewire@main",
        "--preset",
        "go",
        "--name",
        "builder",
        "--ttl",
        "1h30m",
        "--cpu",
        "2",
        "--memory",
        "8gb",
        "--disk",
        "40gb",
        "--image",
        "workspace",
        "--install",
        "go mod download",
        "--startup",
        "go test ./...",
        "--env",
        "FOO=bar",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };

    let request = prepare_platform_env_create_request(&args).unwrap();
    let spec = &request.project_spec;

    assert!(request.preset_id.is_none());
    assert_eq!(request.name.as_deref(), Some("builder"));
    assert_eq!(spec.resources.cpu_millicores, Some(2000));
    assert_eq!(spec.resources.memory_mib, Some(8 * 1024));
    assert_eq!(spec.resources.disk_gib, Some(40));
    assert_eq!(request.ttl_seconds, Some(5400));
    assert_eq!(spec.preset, "go");
    assert_eq!(
        spec.repositories[0].source,
        "https://github.com/codewiresh/codewire"
    );
    assert_eq!(spec.repositories[0].branch, "main");
    assert_eq!(spec.image, CANONICAL_WORKSPACE_IMAGE);
    assert_eq!(spec.install_command, "go mod download");
    assert_eq!(spec.startup_script, "go test ./...");
    assert_eq!(spec.environment["FOO"], "bar");
    assert!(spec.secrets.project.is_empty());
    let secrets = &spec.secrets;
    assert!(!secrets.organization);
    assert!(secrets.user.is_none());
}

#[test]
fn environment_commands_reject_two_preset_selectors() {
    for command in [["create"].as_slice(), ["init"].as_slice()] {
        let mut args = vec!["cw"];
        args.extend_from_slice(command);
        args.extend_from_slice(&["--preset", "go", "--preset-id", "preset_123"]);
        assert!(Cli::try_parse_from(args).is_err());
    }
}

#[test]
fn platform_create_explicit_yaml_and_flags_preserve_portable_setup_and_source_intent() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("selected.yaml");
    fs::write(
        &file,
        r#"
image: ghcr.io/example/workspace:1
install_command: npm ci
startup_script: npm run dev
environment: {LOG_LEVEL: info, KEEP: present}
agents: {install: false, tools: [codex]}
ports: [{port: 8080, label: web, access: private}]
cpu: "2"
memory: "8Gi"
disk: "40Gi"
secrets: {project: platform:original, user: platform}
credentials: {profile: platform:user/work}
"#,
    )
    .unwrap();
    let cli = Cli::try_parse_from([
        "cw",
        "--cloud",
        "create",
        "--file",
        file.to_str().unwrap(),
        "--name",
        "builder",
        "--secrets=platform:replacement",
        "--org-secrets",
        "--env=LOG_LEVEL=debug",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("create");
    };
    reject_local_create_options(&args).unwrap();
    let request = prepare_platform_env_create_request(&args).unwrap();
    assert_eq!(request.project_spec.install_command, "npm ci");
    assert_eq!(request.project_spec.startup_script, "npm run dev");
    assert_eq!(request.project_spec.environment["LOG_LEVEL"], "debug");
    assert_eq!(request.project_spec.environment["KEEP"], "present");
    assert_eq!(request.project_spec.application_ports[0].port, 8080);
    assert_eq!(request.project_spec.resources.cpu_millicores, Some(2000));
    assert_eq!(request.project_spec.resources.memory_mib, Some(8192));
    assert_eq!(request.project_spec.secrets.project, "platform:replacement");
    assert_eq!(
        request.project_spec.secrets.user,
        Some(codewire_project::StoragePlacement::Platform)
    );
    assert!(request.project_spec.secrets.organization);
    assert_eq!(
        request.project_spec.credentials.unwrap().profile,
        "platform:user/work"
    );
    assert_eq!(
        request.expected_profile_revision, None,
        "metadata resolution happens before confirmation"
    );
    assert!(!request.confirm_personal_credentials);
    assert!(!request.confirm_personal_secrets);
}

#[test]
fn platform_create_rejects_local_origins_and_local_yaml_intent() {
    for selection in [
        "--profile=local:work",
        "--secrets=local:development",
        "--user-secrets=local",
    ] {
        let cli = Cli::try_parse_from(["cw", "create", selection]).unwrap();
        let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
            panic!("create");
        };
        assert!(
            prepare_platform_env_create_request(&args).is_err(),
            "{selection}"
        );
    }
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("selected.yaml");
    for yaml in [
        "mounts: [{source: ., destination: /workspace, mode: copy}]\n",
        "ports: [{port: 8080, host_port: 8080}]\n",
        "secrets: {user: local}\n",
        "credentials: {profile: local:work}\n",
    ] {
        fs::write(&file, yaml).unwrap();
        let cli = Cli::try_parse_from(["cw", "create", "--file", file.to_str().unwrap()]).unwrap();
        let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
            panic!("create");
        };
        assert!(
            prepare_platform_env_create_request(&args).is_err(),
            "{yaml}"
        );
    }
    fs::write(
        &file,
        " ".repeat(codewire_project::MAX_PROJECT_DOCUMENT_BYTES + 1),
    )
    .unwrap();
    let cli = Cli::try_parse_from(["cw", "create", "--file", file.to_str().unwrap()]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("create");
    };
    assert!(
        format!(
            "{:#}",
            prepare_platform_env_create_request(&args).unwrap_err()
        )
        .contains("maximum")
    );
}

#[test]
fn env_create_preset_authoring_flags_do_not_block_request_resolution() {
    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "--image",
        "workspace",
        "--write-preset",
        "--save-preset",
        "Fullstack Dev",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };

    let request = prepare_platform_env_create_request(&args).unwrap();

    assert!(args.write_preset);
    assert_eq!(args.save_preset.as_deref(), Some("Fullstack Dev"));
    assert_eq!(request.project_spec.image, CANONICAL_WORKSPACE_IMAGE);
}

#[test]
fn env_create_bare_defaults_to_workspace_image() {
    let cli = Cli::try_parse_from(["cw", "create"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };

    let request = prepare_platform_env_create_request(&args).unwrap();

    assert_eq!(request.project_spec.image, CANONICAL_WORKSPACE_IMAGE);
    assert!(request.preset_id.is_none());
    assert!(request.project_spec.preset.is_empty());
    assert!(request.project_spec.repositories.is_empty());
    let secrets = &request.project_spec.secrets;
    assert!(!secrets.organization);
    assert!(secrets.user.is_none());
}

#[test]
fn direct_cli_and_codewire_yaml_produce_identical_portable_intent() {
    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "https://example.test/org/app.git@main::/workspace/app",
        "--image",
        "ghcr.io/example/workspace:1",
        "--install",
        "cargo fetch",
        "--startup",
        "cargo test",
        "--env",
        "RUST_LOG=info",
        "--cpu",
        "2",
        "--memory",
        "4096",
        "--disk",
        "40",
    ])
    .unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    let from_cli = env_create_request_from_args(&args).unwrap().project_spec;
    let from_yaml = codewire_project::parse_project_yaml(
        r#"
    version: 1
    image: ghcr.io/example/workspace:1
    repositories:
      - source: https://example.test/org/app.git
        branch: main
        destination: /workspace/app
    install_command: cargo fetch
    startup_script: cargo test
    environment: {RUST_LOG: info}
    agents: {tools: [claude-code]}
    cpu: "2000m"
    memory: "4096"
    disk: "40"
    "#,
    )
    .unwrap()
    .spec;

    assert_eq!(from_cli, from_yaml);
    assert_eq!(
        from_cli.canonical_json().unwrap(),
        from_yaml.canonical_json().unwrap()
    );
}

#[test]
fn env_create_explicit_sources_do_not_add_the_default_image() {
    let cli = Cli::try_parse_from(["cw", "create", "--preset", "rust"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    let request = prepare_platform_env_create_request(&args).unwrap();
    assert_eq!(request.project_spec.preset, "rust");
    assert!(request.project_spec.image.is_empty());

    let cli = Cli::try_parse_from(["cw", "create", "--preset-id", "preset_123"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    let request = prepare_platform_env_create_request(&args).unwrap();
    assert_eq!(request.preset_id.as_deref(), Some("preset_123"));
    assert!(request.project_spec.image.is_empty());

    let cli =
        Cli::try_parse_from(["cw", "create", "https://github.com/codewiresh/codewire"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    let request = prepare_platform_env_create_request(&args).unwrap();
    assert_eq!(
        request.project_spec.repositories[0].source,
        "https://github.com/codewiresh/codewire"
    );
    assert!(request.project_spec.image.is_empty());
}

#[test]
fn init_command_parser_accepts_direct_flags() {
    let cli = Cli::try_parse_from([
        "cw",
        "init",
        "--image",
        "workspace",
        "--install",
        "pnpm install",
        "--startup",
        "pnpm dev",
        "--env",
        "FOO=bar",
        "--file",
        "project/codewire.yaml",
        "--force",
        "--yes",
    ])
    .unwrap();

    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    assert_eq!(args.image.as_deref(), Some("workspace"));
    assert_eq!(args.install.as_deref(), Some("pnpm install"));
    assert_eq!(args.startup.as_deref(), Some("pnpm dev"));
    assert_eq!(args.env, vec!["FOO=bar"]);
    assert_eq!(args.file, PathBuf::from("project/codewire.yaml"));
    assert!(args.force);
    assert!(args.yes);
}

#[tokio::test]
async fn init_command_writes_codewire_yaml_from_direct_flags() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/codewire.yaml");
    let cli = Cli::try_parse_from(vec![
        "cw".to_string(),
        "init".to_string(),
        "--image".to_string(),
        "workspace".to_string(),
        "--install".to_string(),
        "pnpm install".to_string(),
        "--startup".to_string(),
        "pnpm dev".to_string(),
        "--env".to_string(),
        "FOO=bar".to_string(),
        "--cpu".to_string(),
        "2".to_string(),
        "--memory".to_string(),
        "4096".to_string(),
        "--disk".to_string(),
        "40".to_string(),
        "--file".to_string(),
        path.display().to_string(),
    ])
    .unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    let globals = Globals {
        server: None,
        placement: None,
        org: None,
    };
    handle_init_command(&globals, args).await.unwrap();

    let yaml = fs::read_to_string(&path).unwrap();
    let parsed = codewire_project::parse_project_yaml(&yaml).unwrap();
    let spec = parsed.spec;
    assert_eq!(spec.image, CANONICAL_WORKSPACE_IMAGE);
    assert_eq!(spec.install_command, "pnpm install");
    assert_eq!(spec.startup_script, "pnpm dev");
    assert_eq!(spec.environment["FOO"], "bar");
    assert_eq!(spec.resources.cpu_millicores, Some(2000));
    assert_eq!(spec.resources.memory_mib, Some(4096));
    assert_eq!(spec.resources.disk_gib, Some(40));
    assert!(spec.secrets.project.is_empty());
    assert!(!spec.secrets.organization);
    assert!(spec.secrets.user.is_none());
}

#[tokio::test]
async fn init_command_refuses_existing_file_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("codewire.yaml");
    fs::write(&path, "image: old\n").unwrap();
    let cli = Cli::try_parse_from(vec![
        "cw".to_string(),
        "init".to_string(),
        "--image".to_string(),
        "workspace".to_string(),
        "--file".to_string(),
        path.display().to_string(),
    ])
    .unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    let globals = Globals {
        server: None,
        placement: None,
        org: None,
    };
    let err = handle_init_command(&globals, args).await.unwrap_err();

    assert!(err.to_string().contains("already exists"));
    assert_eq!(fs::read_to_string(path).unwrap(), "image: old\n");
}

#[test]
fn init_command_builds_prepare_request_for_server_side_modes() {
    let cli = Cli::try_parse_from([
        "cw",
        "init",
        "https://github.com/codewiresh/codewire@main",
        "--repo",
        "https://github.com/codewiresh/sdk",
        "--preset-id",
        "preset_123",
        "--name",
        "builder",
        "--ttl",
        "1h",
        "--cpu",
        "2",
        "--memory",
        "4096",
        "--disk",
        "40",
        "--env",
        "FOO=bar",
    ])
    .unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    assert!(init_needs_platform_resolution(&args));
    let request = init_prepare_request_from_args_with_repo_detector(&args, || {
        panic!("explicit repo inputs should not call local repo detection")
    })
    .unwrap();

    assert_eq!(request.draft.preset_id.as_deref(), Some("preset_123"));
    assert!(request.draft.project_spec.preset.is_empty());
    assert_eq!(request.draft.name.as_deref(), Some("builder"));
    assert_eq!(request.draft.ttl_seconds, Some(3600));
    assert_eq!(
        request.draft.project_spec.repositories[0].source,
        "https://github.com/codewiresh/codewire"
    );
    assert_eq!(request.draft.project_spec.repositories.len(), 2);
    assert_eq!(request.draft.project_spec.repositories[0].branch, "main");
    assert_eq!(
        request.draft.project_spec.repositories[1].source,
        "https://github.com/codewiresh/sdk"
    );
    assert_eq!(
        request.draft.project_spec.resources.cpu_millicores,
        Some(2000)
    );
    assert_eq!(request.draft.project_spec.resources.memory_mib, Some(4096));
    assert_eq!(request.draft.project_spec.resources.disk_gib, Some(40));
    assert_eq!(request.draft.project_spec.environment["FOO"], "bar");
    assert!(request.draft.project_spec.secrets.project.is_empty());
}

#[test]
fn init_repository_flags_cannot_silently_import_ssh_host_trust() {
    let cli = Cli::try_parse_from(["cw", "init", "git@example.com:team/app.git"]).unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command")
    };
    let error = init_prepare_request_from_args_with_repo_detector(&args, || {
        panic!("explicit SSH intent must not consult ambient repository configuration")
    })
    .unwrap_err();
    assert!(error.to_string().contains("repositories.known_hosts"));
}

#[test]
fn init_command_detects_local_repo_when_no_direct_inputs() {
    let cli = Cli::try_parse_from(["cw", "init", "--branch", "dev"]).unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    let request = init_prepare_request_from_args_with_repo_detector(&args, || {
        Ok((
            "https://github.com/codewiresh/codewire".to_string(),
            "main".to_string(),
        ))
    })
    .unwrap();

    assert!(init_needs_platform_resolution(&args));
    assert_eq!(
        request.draft.project_spec.repositories[0].source,
        "https://github.com/codewiresh/codewire"
    );
    assert_eq!(request.draft.project_spec.repositories[0].branch, "dev");
}

#[test]
fn init_command_rejects_ambient_https_credentials_without_echoing_them() {
    let cli = Cli::try_parse_from(["cw", "init"]).unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };
    let synthetic_secret = "synthetic-ambient-token-do-not-print";

    let error = init_prepare_request_from_args_with_repo_detector(&args, || {
        Ok((
            format!("https://user:{synthetic_secret}@example.test/org/repo.git"),
            "main".to_owned(),
        ))
    })
    .expect_err("an ambient credential-bearing remote must be rejected");
    let rendered = error.to_string();

    assert!(rendered.contains("must not embed URL credentials"));
    assert!(!rendered.contains(synthetic_secret));
}

#[test]
fn init_command_rejects_branch_without_repo_for_direct_modes() {
    let cli =
        Cli::try_parse_from(["cw", "init", "--image", "workspace", "--branch", "main"]).unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    let err = init_prepare_request_from_args_with_repo_detector(&args, || {
        panic!("direct branch validation should not call local repo detection")
    })
    .unwrap_err();

    assert!(err.to_string().contains("--branch requires a repo URL"));
}

#[test]
fn init_direct_request_keeps_ttl_for_save_preset_but_yaml_omits_it() {
    let cli = Cli::try_parse_from([
        "cw",
        "init",
        "--image",
        "workspace",
        "--name",
        "builder",
        "--ttl",
        "2h",
        "--save-preset",
        "Builder",
    ])
    .unwrap();
    let Command::Init(args) = cli.command else {
        panic!("expected init command");
    };

    assert!(!init_needs_platform_resolution(&args));
    let request = init_request_from_args(&args).unwrap();
    let yaml = codewire_yaml_from_request(&request).unwrap();

    assert_eq!(request.name.as_deref(), Some("builder"));
    assert_eq!(request.ttl_seconds, Some(7200));
    assert!(!yaml.contains("name:"));
    assert!(!yaml.contains("ttl"));
}

#[test]
fn normalize_git_url_matches_go_helper() {
    assert_eq!(
        normalize_git_url("git@github.com:codewiresh/codewire.git"),
        "https://github.com/codewiresh/codewire"
    );
    assert_eq!(
        normalize_git_url("ssh://git@github.com/codewiresh/codewire.git"),
        "https://github.com/codewiresh/codewire"
    );
    assert_eq!(
        normalize_git_url("https://github.com/codewiresh/codewire.git"),
        "https://github.com/codewiresh/codewire"
    );
}

#[test]
fn codewire_yaml_from_request_round_trips_the_canonical_project_spec() {
    let project_spec = codewire_project::parse_project_yaml(
        &r#"
    version: 1
    image: CANONICAL_WORKSPACE_IMAGE
    repositories:
      - source: https://example.test/org/api.git
        revision: deadbeef
        destination: /workspace/api
      - source: https://example.test/org/web.git
        branch: main
        destination: /workspace/web
    working_directory: /workspace/api
    install_command: bun install
    startup_script: bun dev
    environment: {FOO: bar}
    agents: {install: false, tools: [claude-code, codex]}
    skills:
      - {source: repository, path: .agents/skills/rust, agents: [codex]}
      - {source: user, name: personal}
    ports: [{port: 8080, label: web, access: private}]
    cpu: "2000m"
    memory: "4096Mi"
    disk: "40Gi"
    secrets: {project: prod, organization: true, user: platform}
    credentials: {profile: platform:user/work}
    "#
        .replace("CANONICAL_WORKSPACE_IMAGE", CANONICAL_WORKSPACE_IMAGE),
    )
    .unwrap()
    .spec;
    let request = CreateEnvironmentRequest {
        name: Some("must-not-enter-codewire-yaml".to_string()),
        ttl_seconds: Some(7_200),
        project_spec: project_spec.clone(),
        ..CreateEnvironmentRequest::default()
    };
    let yaml = codewire_yaml_from_request(&request).unwrap();
    let parsed = codewire_project::parse_project_yaml(&yaml).unwrap();

    assert_eq!(parsed.spec, project_spec);
    assert_eq!(
        parsed.spec.canonical_json().unwrap(),
        project_spec.canonical_json().unwrap()
    );
    assert!(!yaml.contains("must-not-enter-codewire-yaml"));
    assert!(!yaml.contains("7200"));
    assert!(yaml.contains("ports:"));
    assert!(!yaml.contains("app_ports:"));
}

#[test]
fn write_resolved_codewire_yaml_creates_parent_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/codewire.yaml");
    let request = CreateEnvironmentRequest {
        project_spec: codewire_project::ProjectSpec {
            image: CANONICAL_WORKSPACE_IMAGE.to_string(),
            install_command: "go mod download".to_string(),
            ..Default::default()
        },
        ..CreateEnvironmentRequest::default()
    };

    write_resolved_codewire_yaml(&path, &request).unwrap();

    let parsed = config::load_project_document(&path).unwrap();
    assert_eq!(parsed.spec.image, CANONICAL_WORKSPACE_IMAGE);
    assert_eq!(parsed.spec.install_command, "go mod download");
    assert!(!parsed.spec.secrets.organization);
    assert!(parsed.spec.secrets.user.is_none());
}

#[test]
fn create_preset_request_from_environment_copies_one_canonical_spec() {
    let request = CreateEnvironmentRequest {
        ttl_seconds: Some(3600),
        project_spec: codewire_project::ProjectSpec {
            preset: "base".to_string(),
            image: CANONICAL_WORKSPACE_IMAGE.to_string(),
            install_command: "bun install".to_string(),
            startup_script: "bun dev".to_string(),
            environment: BTreeMap::from([("FOO".to_string(), "bar".to_string())]),
            application_ports: vec![codewire_project::ApplicationPort {
                port: 8080,
                label: "web".to_string(),
                access: "public".to_string(),
            }],
            resources: codewire_project::ResourceSpec {
                cpu_millicores: Some(2000),
                memory_mib: Some(4096),
                disk_gib: Some(40),
            },
            secrets: codewire_project::SecretBindings {
                project: "prod".to_string(),
                user: Some(codewire_project::StoragePlacement::Platform),
                ..Default::default()
            },
            ..Default::default()
        },
        ..CreateEnvironmentRequest::default()
    };

    let preset = create_preset_request_from_environment("Fullstack Dev!", &request).unwrap();

    assert_eq!(preset.name, "Fullstack Dev!");
    assert_eq!(preset.slug, "fullstack-dev");
    assert_eq!(preset.default_ttl_seconds, Some(3600));
    assert!(preset.project_spec.preset.is_empty());
    assert_eq!(preset.project_spec.resources.cpu_millicores, Some(2000));
    assert_eq!(preset.project_spec.image, CANONICAL_WORKSPACE_IMAGE);
    assert_eq!(preset.project_spec.environment["FOO"], "bar");
    assert_eq!(preset.project_spec.application_ports[0].port, 8080);
    assert!(!preset.project_spec.secrets.organization);
    assert_eq!(preset.project_spec.secrets.project, "prod");
}

#[test]
fn env_create_repo_specs_match_go_branch_parsing() {
    assert_eq!(
        parse_env_create_repo_spec("https://github.com/codewiresh/codewire@main").unwrap(),
        (
            "https://github.com/codewiresh/codewire".to_string(),
            "main".to_string(),
            String::new()
        )
    );
    assert_eq!(
        parse_env_create_repo_spec("git@github.com:codewiresh/codewire").unwrap(),
        (
            "git@github.com:codewiresh/codewire".to_string(),
            String::new(),
            String::new()
        )
    );
    assert_eq!(
        parse_env_create_repo_spec("git@github.com:codewiresh/codewire@dev").unwrap(),
        (
            "git@github.com:codewiresh/codewire".to_string(),
            "dev".to_string(),
            String::new()
        )
    );
    // The SSH user of an `ssh://` URL is not a branch.
    for (spec, url, branch) in [
        (
            "ssh://git@github.com/codewiresh/codewire",
            "ssh://git@github.com/codewiresh/codewire",
            "",
        ),
        (
            "ssh://git@github.com/codewiresh/codewire@dev",
            "ssh://git@github.com/codewiresh/codewire",
            "dev",
        ),
        (
            "git://github.com/codewiresh/codewire@dev",
            "git://github.com/codewiresh/codewire",
            "dev",
        ),
    ] {
        assert_eq!(
            parse_env_create_repo_spec(spec).unwrap(),
            (url.to_string(), branch.to_string(), String::new()),
            "{spec}"
        );
    }
    assert_eq!(
        parse_env_create_repo_spec(
            "https://github.com/codewiresh/codewire@dev::/workspace/platform"
        )
        .unwrap(),
        (
            "https://github.com/codewiresh/codewire".to_string(),
            "dev".to_string(),
            "/workspace/platform".to_string()
        )
    );

    let repos = collect_env_create_repos(
        &[
            "https://github.com/codewiresh/codewire@main".to_string(),
            "https://github.com/codewiresh/sdk@v1".to_string(),
        ],
        &[],
        None,
    )
    .unwrap();
    assert_eq!(repos[0].source, "https://github.com/codewiresh/codewire");
    assert_eq!(repos[0].branch, "main");
    assert_eq!(repos[1].branch, "v1");
    assert_eq!(repos[0].destination, "/workspace/codewire");
    assert_eq!(repos[1].destination, "/workspace/sdk");
}

/// A github.com repository in either SSH form needs no pasted host key: it
/// gets GitHub's published keys and is a valid project. Any other SSH host
/// still has no trust, and validation names the missing pins.
#[test]
fn env_create_github_ssh_repositories_carry_githubs_published_host_keys() {
    for source in [
        "git@github.com:noeljackson/md.git",
        "ssh://git@github.com/noeljackson/md.git",
    ] {
        let repos = collect_env_create_repos(&[source.to_string()], &[], None).unwrap();
        assert_eq!(repos[0].source, source);
        assert_eq!(
            repos[0].known_hosts,
            codewire_project::GITHUB_SSH_KNOWN_HOSTS.map(str::to_owned)
        );
        let spec = codewire_project::ProjectSpec {
            repositories: repos,
            working_directory: "/workspace/md".into(),
            ..Default::default()
        };
        spec.validate().unwrap();
    }
    for source in [
        "https://github.com/noeljackson/md.git",
        "git://github.com/noeljackson/md.git",
    ] {
        let repos = collect_env_create_repos(&[source.to_string()], &[], None).unwrap();
        assert!(repos[0].known_hosts.is_empty(), "{source}");
    }
    let repos =
        collect_env_create_repos(&["git@example.com:team/app.git".to_string()], &[], None).unwrap();
    assert!(repos[0].known_hosts.is_empty());
    let spec = codewire_project::ProjectSpec {
        repositories: repos,
        working_directory: "/workspace/app".into(),
        ..Default::default()
    };
    assert!(
        spec.validate()
            .unwrap_err()
            .to_string()
            .contains("must pin at least one SSH host key")
    );
}

#[test]
fn env_create_accepts_mesh_bootstrap_flags() {
    let cli = Cli::try_parse_from(["cw", "create", "--network", "project-alpha"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    let request = env_create_request_from_args(&args).unwrap();
    assert_eq!(
        request
            .project_spec
            .environment
            .get(config::CODEWIRE_MESH_NETWORK_ENV),
        None,
        "network invite bootstrap is injected only after Mesh resolution"
    );

    let cli = Cli::try_parse_from(["cw", "create", "--no-network"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    assert!(args.no_network);
    env_create_request_from_args(&args).unwrap();
}

/// `idle_stop` in codewire.yaml is sent beside the spec, and `--idle-stop`
/// wins over it (#3384).
#[test]
fn env_create_sends_the_idle_stop_from_the_file_or_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("codewire.yaml");
    std::fs::write(&file, "image: workspace\nidle_stop: 2h\n").unwrap();
    let file = file.to_str().unwrap();
    let request = |extra: &[&str]| {
        let mut argv = vec!["cw", "create", "--cloud", "--file", file];
        argv.extend_from_slice(extra);
        let (_, _, EnvCommand::Create(args)) = env_operation(Cli::try_parse_from(argv).unwrap())
        else {
            panic!("expected env create command");
        };
        env_create_request_from_args(&args)
    };
    let from_file = request(&[]).unwrap();
    assert_eq!(from_file.idle_stop_seconds, Some(7200));
    assert_eq!(from_file.project_spec.image, "workspace");
    assert_eq!(
        request(&["--idle-stop", "30m"]).unwrap().idle_stop_seconds,
        Some(1800)
    );
    assert_eq!(
        request(&["--idle-stop", "off"]).unwrap().idle_stop_seconds,
        Some(0)
    );
    assert_eq!(
        request(&["--idle-stop", "on"]).unwrap().idle_stop_seconds,
        Some(6 * 3600)
    );
    let error = format!("{:#}", request(&["--idle-stop", "1m"]).unwrap_err());
    assert!(
        error.contains("invalid --idle-stop") && error.contains("from 5m to 7d"),
        "{error}"
    );

    let cli = Cli::try_parse_from(["cw", "create", "--image", "workspace"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    assert_eq!(
        env_create_request_from_args(&args)
            .unwrap()
            .idle_stop_seconds,
        None
    );
}

/// `idle_suspend` in codewire.yaml is sent beside the spec as `idle_stop`
/// is, and `--idle-suspend` wins over it; on is 15 minutes (#5529).
#[test]
fn env_create_sends_the_idle_suspend_from_the_file_or_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("codewire.yaml");
    std::fs::write(&file, "image: workspace\nidle_suspend: 30m\n").unwrap();
    let file = file.to_str().unwrap();
    let request = |extra: &[&str]| {
        let mut argv = vec!["cw", "create", "--cloud", "--file", file];
        argv.extend_from_slice(extra);
        let (_, _, EnvCommand::Create(args)) = env_operation(Cli::try_parse_from(argv).unwrap())
        else {
            panic!("expected env create command");
        };
        env_create_request_from_args(&args)
    };
    let from_file = request(&[]).unwrap();
    assert_eq!(from_file.idle_suspend_seconds, Some(1800));
    assert_eq!(from_file.idle_stop_seconds, None);
    for (flag, seconds) in [("15m", 900), ("off", 0), ("on", 900)] {
        assert_eq!(
            request(&["--idle-suspend", flag]).unwrap().idle_suspend_seconds,
            Some(seconds),
            "{flag}"
        );
    }
    let error = format!("{:#}", request(&["--idle-suspend", "1m"]).unwrap_err());
    assert!(
        error.contains("invalid --idle-suspend") && error.contains("from 5m to 7d"),
        "{error}"
    );

    let cli = Cli::try_parse_from(["cw", "create", "--image", "workspace"]).unwrap();
    let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
        panic!("expected env create command");
    };
    assert_eq!(
        env_create_request_from_args(&args)
            .unwrap()
            .idle_suspend_seconds,
        None
    );
}

#[test]
fn env_create_and_init_reject_removed_coding_agent_flag() {
    for argv in [
        ["cw", "create", "--coding-agent", "codex"].as_slice(),
        ["cw", "init", "--coding-agent", "codex"].as_slice(),
    ] {
        let error = Cli::try_parse_from(argv).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        assert!(error.to_string().contains("--coding-agent"));
    }
}

#[test]
fn platform_project_boundary_rejects_all_reserved_runtime_environment_keys() {
    for key in codewire_project::RESERVED_RUNTIME_ENVIRONMENT_KEYS {
        let expected =
            format!("invalid environment: {key} is reserved for Codewire runtime control");
        let spec = codewire_project::ProjectSpec {
            environment: BTreeMap::from([(key.to_string(), "synthetic".to_string())]),
            ..Default::default()
        };
        assert_eq!(spec.validate().unwrap_err().to_string(), expected);

        let value = format!("{key}=synthetic");
        let cli = Cli::try_parse_from(["cw", "create", "--no-network", "--env", &value]).unwrap();
        let (_, _, EnvCommand::Create(args)) = env_operation(cli) else {
            panic!("expected env create command");
        };
        assert_eq!(
            prepare_platform_env_create_request(&args)
                .unwrap_err()
                .to_string(),
            expected
        );
    }
}

#[test]
fn platform_env_mesh_bootstrap_pins_explicit_network_to_hosted_origin() {
    let home = tempfile::tempdir().unwrap();
    let env = config::MapEnv::default();
    let paths = ResolvePaths::from_home_and_env(home.path().to_path_buf(), &env).unwrap();
    for (server_url, expected_mesh_url) in [
        ("https://codewire.sh", "https://mesh.codewire.sh"),
        ("https://codewire-dev.sh", "https://mesh.codewire-dev.sh"),
        ("http://localhost:8090", "http://localhost:8090"),
    ] {
        let platform =
            config::ResolvedPlatformConfig::static_token(server_url, "platform-token", true, None);
        for requested in ["local-dev", "cloud:local-dev"] {
            let request = resolve_env_create_mesh_bootstrap(
                &paths,
                &env,
                &platform,
                "org-alpha",
                true,
                Some(requested),
                false,
            )
            .unwrap()
            .unwrap();
            assert_eq!(request.mesh_url, expected_mesh_url);
            assert_eq!(request.organization_id.as_deref(), Some("org-alpha"));
            assert_eq!(request.network_id, "local-dev");
        }
    }
}

#[test]
fn a_cloud_create_refuses_a_local_network_and_conflicting_flags() {
    let home = tempfile::tempdir().unwrap();
    let env = config::MapEnv::default();
    let paths = ResolvePaths::from_home_and_env(home.path().to_path_buf(), &env).unwrap();
    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire-dev.sh",
        "platform-token",
        true,
        Some("org-alpha".into()),
    );
    let local = resolve_env_create_mesh_bootstrap(
        &paths,
        &env,
        &platform,
        "org-alpha",
        true,
        Some("local:dev"),
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(
        local.contains("cannot join the local Mesh service"),
        "{local}"
    );
    assert!(
        resolve_env_create_mesh_bootstrap(
            &paths,
            &env,
            &platform,
            "org-alpha",
            true,
            Some("dev"),
            true,
        )
        .is_err()
    );
    // The local refusal holds before any request is made; a hosted network
    // goes on to its membership check.
    let early = refuse_requested_cloud_mesh(Some("local:dev"), false)
        .unwrap_err()
        .to_string();
    assert!(
        early.contains("cannot join the local Mesh service"),
        "{early}"
    );
    assert!(refuse_requested_cloud_mesh(Some("cloud:work"), false).is_ok());
    assert!(refuse_requested_cloud_mesh(Some("work"), false).is_ok());
    assert!(refuse_requested_cloud_mesh(Some("cloud:work"), true).is_err());
    assert!(refuse_requested_cloud_mesh(None, false).is_ok());
    assert!(refuse_requested_cloud_mesh(None, true).is_ok());
}

#[test]
fn platform_env_mesh_bootstrap_honors_only_the_matching_hosted_selection() {
    let home = tempfile::tempdir().unwrap();
    let env = config::MapEnv::default();
    let paths = ResolvePaths::from_home_and_env(home.path().to_path_buf(), &env).unwrap();
    std::fs::create_dir_all(&paths.mesh_data_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&paths.mesh_data_dir, std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    save_network_selection(
        &paths.mesh_data_dir,
        &NetworkSelection::new(
            MeshKind::Cloud,
            "https://mesh.codewire-dev.sh",
            "org-alpha",
            "shared-dev",
            true,
        ),
    )
    .unwrap();
    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire-dev.sh",
        "platform-token",
        true,
        None,
    );

    let automatic =
        resolve_env_create_mesh_bootstrap(&paths, &env, &platform, "org-alpha", false, None, false)
            .unwrap()
            .unwrap();
    assert_eq!(automatic.network_id, "shared-dev");
    assert_eq!(automatic.mesh_url, "https://mesh.codewire-dev.sh");
    assert!(
        resolve_env_create_mesh_bootstrap(&paths, &env, &platform, "org-beta", false, None, false)
            .unwrap()
            .is_none(),
        "a selection for another organization must not attach"
    );
    let other = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "platform-token",
        true,
        None,
    );
    assert!(
        resolve_env_create_mesh_bootstrap(&paths, &env, &other, "org-alpha", true, None, false)
            .unwrap()
            .is_none(),
        "a selection on another platform's Mesh must not attach"
    );

    // A local selection never attaches a cloud environment.
    save_network_selection(
        &paths.mesh_data_dir,
        &NetworkSelection::new(
            MeshKind::Local,
            "http://127.0.0.1:18090",
            "local-org-alpha",
            "local-dev",
            true,
        ),
    )
    .unwrap();
    assert!(
        resolve_env_create_mesh_bootstrap(&paths, &env, &platform, "org-alpha", true, None, false)
            .unwrap()
            .is_none()
    );
}

#[test]
fn platform_env_mesh_bootstrap_ignores_the_local_mesh_connection() {
    let home = tempfile::tempdir().unwrap();
    let env = config::MapEnv::default();
    let paths = ResolvePaths::from_home_and_env(home.path().to_path_buf(), &env).unwrap();
    config::save_mesh_connection(
        &paths.mesh_data_dir,
        "http://127.0.0.1:18090",
        "local-token",
    )
    .unwrap();
    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire-dev.sh",
        "platform-token",
        true,
        None,
    );
    assert!(
        resolve_env_create_mesh_bootstrap(&paths, &env, &platform, "org-alpha", true, None, false)
            .unwrap()
            .is_none(),
        "a saved local endpoint must not become a platform attachment"
    );
}

#[test]
fn platform_env_mesh_prompt_names_hosted_origin_organization_and_network() {
    assert_eq!(
        env_create_mesh_prompt("https://mesh.codewire-dev.sh", "org-alpha", "local-dev"),
        "Join Codewire Cloud Mesh network cloud:local-dev at https://mesh.codewire-dev.sh (organization org-alpha) for this cloud environment. Continue"
    );
}

#[test]
fn env_create_text_is_the_lifecycle_summary() {
    let mut environment = test_environment("env_123", Some("builder"), "creating");
    environment.environment_type = "sandbox".to_string();
    environment.isolation_tier = "confidential".to_string();
    environment.cpu_millicores = 2000;
    environment.memory_mb = 4096;
    environment.disk_gb = 40;
    let plain = crate::output::Style::new(false, crate::output::Charset::Unicode);
    use super::environment::lifecycle;
    let names = lifecycle::SourceNames::default();

    assert_eq!(
        lifecycle::cloud_summary(&environment, crate::output::Outcome::Created, &names)
            .render(plain),
        concat!(
            "✓ Environment builder created · cloud VM\n",
            "  2 vCPU · 4 GiB RAM · 40 GiB disk\n",
            "\n",
            "  Credentials: none\n",
            "  Secrets:     none\n",
            "  Network:     not attached\n",
            "\n",
            "→ cw --cloud shell builder\n",
        )
    );
    // Without --wait, readiness is not observed: the result is pending.
    let pending = lifecycle::cloud_summary(&environment, crate::output::Outcome::Creating, &names)
        .render(plain);
    assert!(pending.starts_with("! Environment builder is being created · cloud VM\n"));
    assert!(pending.ends_with("→ cw --cloud info builder\n"));
}

#[test]
fn env_lifecycle_parsers_accept_targets_and_output() {
    let cli = Cli::try_parse_from(["cw", "start", "builder", "--output", "json"]).unwrap();
    let (_, _, EnvCommand::Start(args)) = env_operation(cli) else {
        panic!("expected env start command");
    };
    assert_eq!(args.environment, "builder");
    assert!(matches!(args.output, OutputFormat::Json));
    assert!(!args.start_with_uncleared_disk);
    let cli = Cli::try_parse_from(["cw", "start", "builder", "--start-with-uncleared-disk"]).unwrap();
    let (_, _, EnvCommand::Start(args)) = env_operation(cli) else {
        panic!("expected env start command");
    };
    assert!(args.start_with_uncleared_disk);
    // A fork's override needs a checkpoint to fork.
    assert!(
        Cli::try_parse_from(["cw", "create", "--local", "--start-with-uncleared-disk"]).is_err()
    );

    // Without --session, stop and restart name a whole environment.
    for (argv, expected) in [
        (
            vec!["cw", "restart", "--local", "builder", "--output", "json"],
            "restart",
        ),
        (
            vec!["cw", "--local", "stop", "--in", "builder", "-o", "json"],
            "stop",
        ),
    ] {
        let cli = Cli::try_parse_from(argv).unwrap();
        assert!(cli.local);
        let scope = match cli.command {
            Command::Restart(scope) if expected == "restart" => scope,
            Command::Stop(stop) if expected == "stop" => {
                assert!(!stop.all);
                stop.scope
            }
            other => panic!("expected {expected}, got {other:?}"),
        };
        assert_eq!(
            scope
                .environment
                .as_deref()
                .or(scope.in_environment.as_deref()),
            Some("builder")
        );
        assert_eq!(scope.session, None);
        assert!(scope.retired_session.is_empty());
        assert!(matches!(scope.output, OutputFormat::Json));
    }
    let Command::Stop(stop) = Cli::try_parse_from(["cw", "stop", "--session", "coding"])
        .unwrap()
        .command
    else {
        panic!("expected stop");
    };
    assert_eq!(stop.scope.environment, None);
    assert_eq!(stop.scope.session.as_deref(), Some("coding"));

    let cli = Cli::try_parse_from([
        "cw",
        "refresh-skills",
        "--local",
        "builder",
        "--output",
        "json",
    ])
    .unwrap();
    let (local, _, EnvCommand::RefreshSkills(args)) = env_operation(cli) else {
        panic!("expected env refresh-skills command");
    };
    assert!(local);
    assert_eq!(args.environment, "builder");
    assert!(matches!(args.output, OutputFormat::Json));

    let cli = Cli::try_parse_from(["cw", "rm", "builder", "--yes"]).unwrap();
    let (_, _, EnvCommand::Rm(args)) = env_operation(cli) else {
        panic!("expected env delete command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert!(!args.all);
    assert!(!args.if_exists);
    assert!(args.yes);

    let cli = Cli::try_parse_from(["cw", "rm", "builder", "--if-exists"]).unwrap();
    let (_, _, EnvCommand::Rm(args)) = env_operation(cli) else {
        panic!("expected env delete command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert!(!args.all);
    assert!(args.if_exists);
    assert!(!args.yes);

    // --if-exists conflicts with --all.
    assert!(Cli::try_parse_from(["cw", "rm", "--cloud", "--all", "--if-exists"]).is_err());

    // #2900: `cw rm --local|--cloud --all --except NAME`
    let cli = Cli::try_parse_from([
        "cw",
        "rm",
        "--local",
        "--all",
        "--except",
        "my-vm",
        "--except",
        "work",
        "--include-hosts",
        "--yes",
    ])
    .unwrap();
    let (local, cloud, EnvCommand::Rm(args)) = env_operation(cli) else {
        panic!("expected env delete command");
    };
    assert!(local && !cloud);
    assert_eq!(args.environment, None);
    assert!(args.all);
    assert_eq!(args.except, vec!["my-vm", "work"]);
    assert!(args.include_hosts);
    assert!(args.yes);

    let cli =
        Cli::try_parse_from(["cw", "rm", "--cloud", "--all", "--except", "prod-box"]).unwrap();
    let (local, cloud, EnvCommand::Rm(args)) = env_operation(cli) else {
        panic!("expected env delete command");
    };
    assert!(!local && cloud);
    assert!(args.all);
    assert_eq!(args.except, vec!["prod-box"]);
    assert!(!args.include_hosts);

    // Positional name and --all conflict; --except and --include-hosts require --all.
    assert!(Cli::try_parse_from(["cw", "rm", "builder", "--all"]).is_err());
    assert!(Cli::try_parse_from(["cw", "rm", "builder", "--except", "other"]).is_err());
    assert!(Cli::try_parse_from(["cw", "rm", "--except", "other"]).is_err());
    assert!(Cli::try_parse_from(["cw", "rm", "builder", "--include-hosts"]).is_err());
    assert!(Cli::try_parse_from(["cw", "rm", "--include-hosts"]).is_err());
    assert!(Cli::try_parse_from(["cw", "rm"]).is_err());

    assert!(Cli::try_parse_from(["cw", "delete", "builder"]).is_err());
    assert!(Cli::try_parse_from(["cw", "ls"]).is_ok());
}

#[test]
fn env_daemon_parsers_accept_status_logs_and_repair() {
    assert!(Cli::try_parse_from(["cw", "daemon"]).is_err());
    assert!(Cli::try_parse_from(["cw", "codewire-daemon"]).is_err());
    let cli = Cli::try_parse_from(["cw", "__hosted-daemon"]).unwrap();
    assert!(
        matches!(cli.command, Command::HostedDaemon),
        "the self-contained binary must retain only its private hosted daemon entrypoint"
    );

    let cli =
        Cli::try_parse_from(["cw", "daemon", "status", "builder", "--output", "json"]).unwrap();
    let (_, _, EnvCommand::Daemon(args)) = env_operation(cli) else {
        panic!("expected env daemon command");
    };
    let EnvDaemonCommand::Status(args) = args.command else {
        panic!("expected daemon status");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert!(matches!(args.output, OutputFormat::Json));

    let cli = Cli::try_parse_from(["cw", "daemon", "logs", "builder"]).unwrap();
    let (_, _, EnvCommand::Daemon(args)) = env_operation(cli) else {
        panic!("expected env daemon command");
    };
    let EnvDaemonCommand::Logs(args) = args.command else {
        panic!("expected daemon logs");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));

    let cli = Cli::try_parse_from(["cw", "daemon", "repair", "builder"]).unwrap();
    let (_, _, EnvCommand::Daemon(args)) = env_operation(cli) else {
        panic!("expected env daemon command");
    };
    assert!(matches!(args.command, EnvDaemonCommand::Repair(_)));

    let cli = Cli::try_parse_from(["cw", "--local", "daemon", "status"]).unwrap();
    let (local, _, EnvCommand::Daemon(args)) = env_operation(cli) else {
        panic!("expected selected local daemon command");
    };
    assert!(local);
    let EnvDaemonCommand::Status(args) = args.command else {
        panic!("expected selected daemon status");
    };
    assert!(args.environment.is_none());
}

#[test]
fn env_daemon_status_renders_actionable_upgrade_state_without_credentials() {
    let status = EnvironmentDaemonStatus {
        state: "upgrade_required".into(),
        protocol_version: 1,
        minimum_protocol_version: 1,
        daemon_version: "0.1.0".into(),
        capabilities: vec!["health.v1".into(), "sessions.v1".into()],
        message: "upgrade the environment daemon".into(),
        diagnostics: vec![crate::presentation::EnvironmentDaemonDiagnostic {
            name: "protocol".into(),
            healthy: false,
            message: "client protocol is newer".into(),
        }],
        pod_name: "workspace-pod".into(),
    };

    let rendered = format_environment_daemon_status(&status);
    assert!(rendered.contains("Environment daemon: upgrade_required"));
    assert!(rendered.contains("upgrade the environment daemon"));
    assert!(rendered.contains("protocol: unhealthy (client protocol is newer)"));
    assert!(!rendered.to_ascii_lowercase().contains("token"));
}

#[test]
fn env_cp_parser_accepts_source_and_destination() {
    let cli = Cli::try_parse_from([
        "cw",
        "cp",
        "--local",
        "local.txt",
        "builder:/workspace/local.txt",
    ])
    .unwrap();
    let (local, platform, EnvCommand::Cp(args)) = env_operation(cli) else {
        panic!("expected environment command");
    };
    assert!(local);
    assert!(!platform);
    assert!(!args.recursive);
    assert_eq!(args.src, "local.txt");
    assert_eq!(args.dst, "builder:/workspace/local.txt");

    let cli = Cli::try_parse_from(["cw", "cp", "-r", "./dir", "builder:/workspace/dir"]).unwrap();
    let (_, _, EnvCommand::Cp(args)) = env_operation(cli) else {
        panic!("expected environment command");
    };
    assert!(args.recursive);
    assert_eq!(args.src, "./dir");
    assert_eq!(args.dst, "builder:/workspace/dir");

    let cli =
        Cli::try_parse_from(["cw", "cp", "--recursive", "builder:/workspace/dir", "./dir"])
            .unwrap();
    let (_, _, EnvCommand::Cp(args)) = env_operation(cli) else {
        panic!("expected environment command");
    };
    assert!(args.recursive);
    assert_eq!(args.src, "builder:/workspace/dir");
    assert_eq!(args.dst, "./dir");
}

#[test]
fn env_cp_remote_path_parsing_matches_go() {
    assert_eq!(
        parse_env_remote_path("builder:/workspace/file.txt"),
        Some(("builder", "/workspace/file.txt"))
    );
    assert_eq!(parse_env_remote_path("relative.txt"), None);
    assert_eq!(parse_env_remote_path(":missing-env"), None);
    assert_eq!(parse_env_remote_path("C:\\Users\\Noel\\file.txt"), None);

    let (src, dst) = env_cp_remote_paths("local.txt", "builder:/workspace/local.txt").unwrap();
    assert_eq!(src, None);
    assert_eq!(dst, Some(("builder", "/workspace/local.txt")));

    let (src, dst) = env_cp_remote_paths("builder:/workspace/file.txt", "./file.txt").unwrap();
    assert_eq!(src, Some(("builder", "/workspace/file.txt")));
    assert_eq!(dst, None);

    assert_eq!(
        env_cp_remote_paths("one:/a", "two:/b")
            .unwrap_err()
            .to_string(),
        "cannot copy between two remote environments"
    );
    assert_eq!(
        env_cp_remote_paths("one.txt", "two.txt")
            .unwrap_err()
            .to_string(),
        "at least one path must be remote (<env_id>:<path>)"
    );
}

#[test]
fn env_cp_text_matches_go_messages() {
    assert_eq!(
        format_env_cp_upload_text("local.txt", "env_123", "/workspace/local.txt"),
        "Uploaded local.txt -> env_123:/workspace/local.txt\n"
    );
    assert_eq!(
        format_env_cp_download_text("env_123", "/workspace/file.txt", "./file.txt", 42),
        "Downloaded env_123:/workspace/file.txt -> ./file.txt (42 bytes)\n"
    );
    assert_eq!(
        format_env_cp_upload_dir_text("./dir", "env_123", "/workspace/dir", 1, 12),
        "Uploaded ./dir -> env_123:/workspace/dir (1 file, 12 bytes)\n"
    );
    assert_eq!(
        format_env_cp_upload_dir_text("./dir", "env_123", "/workspace/dir", 3, 99),
        "Uploaded ./dir -> env_123:/workspace/dir (3 files, 99 bytes)\n"
    );
    assert_eq!(
        format_env_cp_download_dir_text("env_123", "/workspace/dir", "./dir", 1, 7),
        "Downloaded env_123:/workspace/dir -> ./dir (1 file, 7 bytes)\n"
    );
    assert_eq!(
        format_env_cp_download_dir_text("env_123", "/workspace/dir", "./dir", 2, 50),
        "Downloaded env_123:/workspace/dir -> ./dir (2 files, 50 bytes)\n"
    );
}

#[test]
fn env_protection_parsers_accept_targets_and_hours() {
    let cli = Cli::try_parse_from(["cw", "protect", "builder"]).unwrap();
    let (_, _, EnvCommand::Protect(args)) = env_operation(cli) else {
        panic!("expected env protect command");
    };
    assert_eq!(args.environment, "builder");

    let cli = Cli::try_parse_from(["cw", "extend", "builder", "--hours", "3"]).unwrap();
    let (_, _, EnvCommand::Extend(args)) = env_operation(cli) else {
        panic!("expected env extend command");
    };
    assert_eq!(args.environment, "builder");
    assert_eq!(args.hours, 3);
}

#[test]
fn env_access_and_share_parsers_keep_profiles_and_collaborators_separate() {
    let cli =
        Cli::try_parse_from(["cw", "--local", "access", "builder", "--output", "json"]).unwrap();
    let (_, _, EnvCommand::Access(args)) = env_operation(cli) else {
        panic!("expected env access command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert!(matches!(args.output, OutputFormat::Json));

    assert!(
        Cli::try_parse_from([
            "cw",
            "--local",
            "access",
            "apply",
            "builder",
            "--profile",
            "user/work",
            "--output",
            "json",
        ])
        .is_err()
    );

    assert!(
        Cli::try_parse_from([
            "cw",
            "--local",
            "access",
            "apply",
            "builder",
            "--profile",
            "user/work",
            "--clear",
        ])
        .is_err()
    );

    for retired in ["list", "grant", "revoke"] {
        assert!(
            Cli::try_parse_from(["cw", "access", retired, "builder"]).is_err(),
            "retired environment-access collaborator command {retired:?} must fail closed"
        );
    }

    let cli = Cli::try_parse_from([
        "cw", "--cloud", "share", "list", "builder", "--output", "json",
    ])
    .unwrap();
    let (local, platform, EnvCommand::Share(args)) = env_operation(cli) else {
        panic!("expected environment command");
    };
    assert!(!local);
    assert!(platform);
    let EnvShareCommand::List(args) = args.command else {
        panic!("expected env share list command");
    };
    assert_eq!(args.environment, "builder");
    assert!(matches!(args.output, OutputFormat::Json));

    let cli = Cli::try_parse_from([
        "cw",
        "share",
        "grant",
        "builder",
        "--user",
        "user-2",
        "--permission",
        "operator",
    ])
    .unwrap();
    let (_, _, EnvCommand::Share(args)) = env_operation(cli) else {
        panic!("expected env share command");
    };
    let EnvShareCommand::Grant(args) = args.command else {
        panic!("expected env share grant command");
    };
    assert_eq!(args.environment, "builder");
    assert_eq!(args.user, "user-2");
    assert_eq!(args.permission, "operator");

    let cli =
        Cli::try_parse_from(["cw", "share", "revoke", "builder", "--user", "user-2"]).unwrap();
    let (_, _, EnvCommand::Share(args)) = env_operation(cli) else {
        panic!("expected env share command");
    };
    let EnvShareCommand::Revoke(args) = args.command else {
        panic!("expected env share revoke command");
    };
    assert_eq!(args.environment, "builder");
    assert_eq!(args.user, "user-2");

    assert!(Cli::try_parse_from(["cw", "share", "ls", "builder"]).is_ok());
}

#[tokio::test]
async fn env_share_rejects_local_before_platform_resolution() {
    let cli = Cli::try_parse_from(["cw", "--local", "share", "list", "builder"]).unwrap();
    let placement = cli.placement().unwrap();
    let (_, _, operation) = env_operation(cli);
    let globals = Globals {
        server: None,
        placement,
        org: None,
    };

    let error = handle_env_command(&globals, placement, operation)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "environment sharing is available only with --cloud"
    );
}

#[test]
fn ports_parser_lists_publishes_and_unpublishes_one_port() {
    let cli = Cli::try_parse_from([
        "cw",
        "ports",
        "builder",
        "--publish",
        "3000",
        "--label",
        "web",
        "--access",
        "public",
        "--output",
        "json",
    ])
    .unwrap();
    let Command::Ports(args) = cli.command else {
        panic!("expected ports command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert_eq!(args.publish, Some(3000));
    assert_eq!(args.label.as_deref(), Some("web"));
    assert_eq!(args.access.as_deref(), Some("public"));
    assert_eq!(args.host_port, None);
    assert!(matches!(args.output, OutputFormat::Json));

    for argv in [
        vec![
            "cw",
            "--local",
            "ports",
            "web",
            "--publish",
            "47321",
            "--host-port",
            "18080",
        ],
        vec![
            "cw",
            "ports",
            "--in",
            "web",
            "--publish",
            "47321",
            "--host-port",
            "18080",
            "--local",
        ],
    ] {
        let cli = Cli::try_parse_from(argv).unwrap();
        assert_eq!(cli.placement().unwrap(), Some(EnvironmentPlacement::Local));
        let Command::Ports(args) = cli.command else {
            panic!("expected ports command");
        };
        assert_eq!(
            args.environment
                .as_deref()
                .or(args.in_environment.as_deref()),
            Some("web")
        );
        assert_eq!(args.publish, Some(47_321));
        assert_eq!(args.host_port, Some(18_080));
    }
    for invalid in [
        vec![
            "cw",
            "ports",
            "web",
            "--publish",
            "47321",
            "--host-port",
            "0",
        ],
        vec!["cw", "ports", "web", "--publish", "0"],
        vec![
            "cw",
            "ports",
            "web",
            "--publish",
            "3000",
            "--unpublish",
            "3000",
        ],
        vec!["cw", "ports", "web", "--publish", "web"],
        vec!["cw", "ports", "web", "--env", "web"],
        vec![
            "cw",
            "ports",
            "web",
            "--unpublish",
            "3000",
            "--unpublish",
            "3001",
        ],
    ] {
        assert!(Cli::try_parse_from(invalid.clone()).is_err(), "{invalid:?}");
    }

    let cli = Cli::try_parse_from(["cw", "ports", "builder"]).unwrap();
    let Command::Ports(args) = cli.command else {
        panic!("expected ports command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert_eq!((args.publish, args.unpublish), (None, None));
}

#[tokio::test]
async fn ports_refuses_combinations_and_ignored_options_before_any_lookup() {
    let globals = Globals {
        server: None,
        placement: None,
        org: None,
    };
    for (argv, message) in [
        (
            vec!["cw", "ports", "web", "--host-port", "3001"],
            "--host-port, --label and --access apply to --publish PORT or --unpublish PORT",
        ),
        (
            vec!["cw", "ports", "web", "--label", "site"],
            "--host-port, --label and --access apply to --publish PORT or --unpublish PORT",
        ),
        (
            vec![
                "cw",
                "ports",
                "web",
                "--unpublish",
                "3000",
                "--access",
                "public",
            ],
            "--access applies to --publish; an unpublished port has no access level",
        ),
        (
            vec!["cw", "ports", "web", "--in", "web"],
            "name the environment once: `cw ports ENV` or `cw ports --in ENV`, not both",
        ),
    ] {
        let Command::Ports(args) = Cli::try_parse_from(argv.clone()).unwrap().command else {
            panic!("expected ports command");
        };
        let error = crate::commands::flat::handle_ports(&globals, args)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), message, "{argv:?}");
    }
}

#[test]
fn setup_logs_and_session_logs_are_explicit_sources() {
    let cli = Cli::try_parse_from(["cw", "logs", "builder", "--setup"]).unwrap();
    let Command::Logs(args) = cli.command else {
        panic!("expected logs command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert!(args.setup && !args.follow);

    let cli = Cli::try_parse_from(["cw", "logs", "builder", "--setup", "--follow"]).unwrap();
    let Command::Logs(args) = cli.command else {
        panic!("expected logs command");
    };
    assert!(args.setup && args.follow);

    let cli = Cli::try_parse_from(["cw", "logs", "--in", "builder", "--session", "coding", "-f"])
        .unwrap();
    let Command::Logs(args) = cli.command else {
        panic!("expected logs command");
    };
    assert_eq!(args.in_environment.as_deref(), Some("builder"));
    assert_eq!(args.session.as_deref(), Some("coding"));
    assert!(args.follow && !args.setup);

    assert!(
        Cli::try_parse_from(["cw", "logs", "builder", "--setup", "--session", "coding"]).is_err()
    );
    assert!(Cli::try_parse_from(["cw", "logs", "builder", "--follow=false"]).is_err());
}

#[test]
fn env_prune_nuke_parsers_accept_safety_flags() {
    let cli = Cli::try_parse_from([
        "cw",
        "prune",
        "--state",
        "error,failed",
        "--dry-run",
        "--yes",
    ])
    .unwrap();
    let (_, _, EnvCommand::Prune(args)) = env_operation(cli) else {
        panic!("expected env prune command");
    };
    assert_eq!(args.state, "error,failed");
    assert!(args.dry_run);
    assert!(args.yes);

    let cli = Cli::try_parse_from(["cw", "nuke", "--yes"]).unwrap();
    let (_, _, EnvCommand::Nuke(args)) = env_operation(cli) else {
        panic!("expected env nuke command");
    };
    assert!(args.yes);
}

#[test]
fn env_bulk_selection_skips_protected_targets() {
    let error = test_environment(
        "11111111-abcd-4000-9000-000000000001",
        Some("errored"),
        "error",
    );
    let mut creating = test_environment(
        "22222222-abcd-4000-9000-000000000002",
        Some("creating"),
        "creating",
    );
    creating.protected = true;
    let running = test_environment(
        "33333333-abcd-4000-9000-000000000003",
        Some("running"),
        "running",
    );
    let environments = vec![error.clone(), creating.clone(), running.clone()];
    let states = parse_prune_states("error, creating");

    let prune = select_prune_environments(&environments, &states);
    assert_eq!(prune.targets, vec![error.clone()]);
    assert_eq!(prune.skipped_protected, 1);

    let nuke = select_nuke_environments(&environments);
    assert_eq!(nuke.targets, vec![error, running]);
    assert_eq!(nuke.skipped_protected, 1);
}

#[test]
fn env_bulk_target_text_matches_go_table_shape() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "error",
    );
    environment.created_at = "age".to_string();

    assert_eq!(
        format_env_prune_targets_text(std::slice::from_ref(&environment)),
        "ID\tNAME\tSTATE\tAGE\n12345678\tbuilder\terror\tage\n"
    );
    assert_eq!(
        format_env_nuke_targets_text(&[environment]),
        "ID\tNAME\tSTATE\n12345678\tbuilder\terror\n"
    );
}

#[test]
fn env_status_and_delete_text_match_go_messages() {
    assert_eq!(
        format_env_status_text(
            "builder",
            &StatusResponse {
                status: "stopped".to_string(),
            },
        ),
        "Environment builder: stopped.\n"
    );
    assert_eq!(
        format_env_extend_status_text(
            "builder",
            &StatusResponse {
                status: "running".to_string(),
            },
            3,
        ),
        "Environment builder: running (3 hours added).\n"
    );
}

#[test]
fn env_share_text_preserves_platform_access_grant_messages() {
    assert_eq!(
        format_env_access_list_text(&[]),
        "No explicit access grants (creator has implicit owner access).\n"
    );

    let grants = vec![EnvironmentAccessGrant {
        id: "grant-1".to_string(),
        environment_id: "env-1".to_string(),
        user_id: "user-2".to_string(),
        permission: "viewer".to_string(),
        granted_by: "user-1".to_string(),
        created_at: "2026-07-05 03:00:00+00".to_string(),
    }];
    assert_eq!(
        format_env_access_list_text(&grants),
        "USER ID\tPERMISSION\tGRANTED BY\tCREATED AT\nuser-2\tviewer\tuser-1\t2026-07-05 03:00:00+00\n"
    );
    assert_eq!(
        format_env_access_grant_text("builder", "user-2", "operator"),
        "Granted operator access to builder for user user-2.\n"
    );
    assert_eq!(
        format_env_access_revoke_text("builder", "user-2"),
        "Revoked access for user user-2 on builder.\n"
    );
}

#[test]
fn env_port_text_matches_go_messages() {
    let port = EnvironmentPort {
        id: "port-1".to_string(),
        environment_id: "env-1".to_string(),
        port: 3000,
        label: "web".to_string(),
        access: "creator".to_string(),
        preview_url: "https://web.example".to_string(),
        created_at: "2026-07-05T03:00:00Z".to_string(),
    };

    assert_eq!(
        format_env_port_add_text(&port),
        "  * Port 3000 registered as web\n  URL: https://web.example\n  Access: creator\n"
    );
    assert_eq!(
        format_env_port_list_text(std::slice::from_ref(&port)),
        "PORT\tLABEL\tACCESS\tPREVIEW URL\n3000\tweb\tcreator\thttps://web.example\n"
    );
    assert_eq!(
        format_env_port_rm_text(&port),
        "  * Port 3000 (web) removed\n"
    );
    assert_eq!(format_env_port_list_text(&[]), "No ports registered.\n");
}

#[test]
fn env_port_preview_urls_emit_osc8_on_capable_tty_and_stay_plain_otherwise() {
    let url = "https://web-my-sandbox.preview.codewire.sh";
    let port = EnvironmentPort {
        id: "port-1".to_string(),
        environment_id: "env-1".to_string(),
        port: 3000,
        label: "web".to_string(),
        access: "creator".to_string(),
        preview_url: url.to_string(),
        created_at: "2026-07-05T03:00:00Z".to_string(),
    };
    let all_tty = crate::output::TerminalFacts {
        stdin_tty: true,
        stdout_tty: true,
        stderr_tty: true,
        columns: Some(80),
        rows: Some(24),
    };
    let id = crate::output::hyperlink_id(url);
    let linked = format!("\x1b]8;id={id};{url}\x1b\\\x1b[36;4m{url}\x1b[0m\x1b]8;;\x1b\\");

    for vars in [
        &[("TERM", "xterm-ghostty")][..],
        &[("TERM", "tmux-256color"), ("TMUX", "/tmp/tmux-1000/default,1,0")],
    ] {
        let caps = crate::output::Capabilities::detect(
            crate::output::OutputMode::Text,
            &all_tty,
            &crate::config::MapEnv::new(vars.iter().copied()),
        );
        let style = caps.stdout_style();
        assert_eq!(
            format_env_port_add_text_with_style(&port, style),
            format!("  * Port 3000 registered as web\n  URL: {linked}\n  Access: creator\n"),
            "{vars:?}"
        );
        assert_eq!(
            format_env_port_list_text_with_style(std::slice::from_ref(&port), style),
            format!("PORT\tLABEL\tACCESS\tPREVIEW URL\n3000\tweb\tcreator\t{linked}\n"),
            "{vars:?}"
        );
    }

    for (case, facts, vars) in [
        (
            "piped stdout",
            crate::output::TerminalFacts {
                stdout_tty: false,
                ..all_tty
            },
            &[("TERM", "xterm-ghostty")][..],
        ),
        (
            "NO_COLOR=1",
            all_tty,
            &[("TERM", "xterm-ghostty"), ("NO_COLOR", "1")],
        ),
        ("TERM=dumb", all_tty, &[("TERM", "dumb")]),
    ] {
        let caps = crate::output::Capabilities::detect(
            crate::output::OutputMode::Text,
            &facts,
            &crate::config::MapEnv::new(vars.iter().copied()),
        );
        let style = caps.stdout_style();
        let added = format_env_port_add_text_with_style(&port, style);
        let listed = format_env_port_list_text_with_style(std::slice::from_ref(&port), style);
        assert_eq!(
            added,
            format!("  * Port 3000 registered as web\n  URL: {url}\n  Access: creator\n"),
            "{case}"
        );
        assert_eq!(
            listed,
            format!("PORT\tLABEL\tACCESS\tPREVIEW URL\n3000\tweb\tcreator\t{url}\n"),
            "{case}"
        );
        assert!(!added.contains('\x1b') && !listed.contains('\x1b'), "{case}");
    }
}

#[test]
fn cloud_unpublish_selects_one_preview_by_guest_port_and_label() {
    let preview = |id: &str, port, label: &str| EnvironmentPort {
        id: id.to_string(),
        environment_id: "env-1".to_string(),
        port,
        label: label.to_string(),
        access: "creator".to_string(),
        preview_url: String::new(),
        created_at: String::new(),
    };
    let ports = vec![
        preview("port-1", 3000, "web"),
        preview("port-2", 8080, "api"),
        preview("port-3", 8080, "admin"),
    ];
    assert_eq!(
        select_unpublished_preview(&ports, 3000, None).unwrap().id,
        "port-1"
    );
    assert_eq!(
        select_unpublished_preview(&ports, 8080, Some("admin"))
            .unwrap()
            .id,
        "port-3"
    );
    assert_eq!(
        select_unpublished_preview(&ports, 8080, None)
            .unwrap_err()
            .to_string(),
        "port 8080 is published as api, admin; choose one with --label"
    );
    assert_eq!(
        select_unpublished_preview(&ports, 22, None)
            .unwrap_err()
            .to_string(),
        "no preview publishes port 22"
    );
    // A label never stands in for the guest port.
    assert!(select_unpublished_preview(&ports, 3000, Some("api")).is_err());
    assert_eq!(default_port_label(3000), "port-3000");
}

#[test]
fn map_env_delete_error_keeps_an_actionable_repair() {
    let protected = map_env_delete_error(
        "builder",
        anyhow::anyhow!("HTTP 400: environment_protected"),
    );
    assert_eq!(
        protected.to_string(),
        "environment builder is protected, so nothing was removed; remove the protection first with `cw --cloud unprotect builder`"
    );

    let denied = map_env_delete_error("builder", anyhow::anyhow!("access_denied"));
    assert_eq!(
        denied.to_string(),
        "access denied: only the environment owner can delete it"
    );
}

#[test]
fn filter_environments_honors_type_state_and_destroyed_default() {
    let mut running = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    running.environment_type = "sandbox".to_string();
    let mut stopped = test_environment(
        "87654321-abcd-4000-9000-000000000002",
        Some("tester"),
        "stopped",
    );
    stopped.environment_type = "sandbox".to_string();
    let mut destroyed = test_environment(
        "99999999-abcd-4000-9000-000000000003",
        Some("old"),
        "destroyed",
    );
    destroyed.environment_type = "sandbox".to_string();
    let environments = vec![running.clone(), stopped, destroyed.clone()];

    assert_eq!(
        filter_environments(
            &environments,
            Some("sandbox"),
            Some("running"),
            false,
            false
        ),
        vec![running]
    );
    assert_eq!(
        filter_environments(
            &environments,
            Some("sandbox"),
            Some("destroyed"),
            false,
            false
        ),
        Vec::<Environment>::new()
    );
    assert_eq!(
        filter_environments(
            &environments,
            Some("sandbox"),
            Some("destroyed"),
            true,
            false
        ),
        vec![destroyed]
    );
}

/// A create the platform ended is destroyed, so only a caller that asks for
/// failed creates keeps it, and one its user removed is never a failed create
/// (#4482).
#[test]
fn a_failed_create_is_kept_only_for_a_caller_that_asks() {
    let running = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    let removed = test_environment(
        "99999999-abcd-4000-9000-000000000003",
        Some("old"),
        "destroyed",
    );
    let mut failed = test_environment(
        "77777777-abcd-4000-9000-000000000004",
        Some("builder"),
        "destroyed",
    );
    failed.error_code = Some("container_start_failed".into());
    failed.error_reason = Some("The sandbox could not start: ErrImagePull".into());
    failed.started_at = None;
    let now = time::OffsetDateTime::now_utc();
    failed.destroyed_at = Some(crate::time_util::format_rfc3339_secs(
        now - time::Duration::minutes(10),
    ));
    assert!(failed.failed_create());
    assert!(!removed.failed_create() && !running.failed_create());
    assert_eq!(env_state_label(&failed), "failed");
    assert_eq!(env_state_label(&removed), "destroyed");
    // `cw info` offers no recovery for something already removed (#4483).
    let info = format_env_info_text(&failed);
    assert!(info.contains("ErrorReason:   The sandbox could not start: ErrImagePull\n"));
    assert!(!info.contains("Recoverable:"), "{info}");
    assert!(format_env_info_text(&running).contains("Recoverable:"));

    let mut ran = failed.clone();
    ran.started_at = Some("2026-11-13T10:00:00Z".into());
    assert!(!ran.failed_create(), "one that ran was not a failed create");
    // The server lists a failed create for a day, and only one that never
    // ran. An older one is an ordinary destroyed environment, whatever
    // `--all` or a state filter returns.
    let mut stopped = failed.clone();
    stopped.stopped_at = Some("2026-11-13T10:00:00Z".into());
    assert!(!stopped.failed_create(), "one that stopped had run");
    let mut old = failed.clone();
    old.destroyed_at = Some(crate::time_util::format_rfc3339_secs(
        now - time::Duration::days(5),
    ));
    assert!(!old.failed_create());
    assert_eq!(env_state_label(&old), "destroyed");
    assert_eq!(FailedCreate::of(&old), None);
    assert!(old.failed_create_at(now - time::Duration::days(5)));
    let mut erroring = failed.clone();
    erroring.state = "error".into();
    assert!(
        !erroring.failed_create(),
        "not until the platform removed it"
    );

    let environments = vec![running.clone(), removed, failed.clone()];
    assert_eq!(
        filter_environments(&environments, None, None, false, false),
        vec![running.clone()]
    );
    assert_eq!(
        filter_environments(&environments, None, None, false, true),
        vec![running, failed]
    );
}

#[test]
fn format_env_info_text_names_the_host_an_environment_runs_on() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    assert!(!format_env_info_text(&environment).contains("Host:"));
    environment.host = Some(crate::presentation::EnvironmentHost {
        id: "00000000-0000-4000-8000-000000000002".into(),
        name: "build-box".into(),
    });
    assert!(
        format_env_info_text(&environment)
            .contains("Host:          build-box (00000000-0000-4000-8000-000000000002)\n")
    );
}

#[test]
fn format_env_info_text_uses_go_style_labels() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    environment.environment_type = "sandbox".to_string();
    environment.desired_state = "running".to_string();
    environment.preset_id = "preset_123".to_string();
    environment.network = Some("mesh-dev".to_string());
    environment.cpu_millicores = 2000;
    environment.memory_mb = 4096;
    environment.disk_gb = 30;
    environment.created_by = "user_123".to_string();
    environment.created_at = "2026-07-05T00:00:00Z".to_string();
    environment.ttl_seconds = Some(3600);
    environment.recoverable = true;
    environment.total_running_seconds = 120;
    environment.protected = true;

    let text = format_env_info_text(&environment);
    assert!(text.contains("ID:            12345678-abcd-4000-9000-000000000001\n"));
    assert!(text.contains("Name:          builder\n"));
    assert!(text.contains("Type:          sandbox\n"));
    assert!(text.contains("State:         running\n"));
    assert!(text.contains("Network:       mesh-dev\n"));
    assert!(text.contains("TTL:           3600s\n"));
    assert!(text.contains("Protected:     yes\n"));
    assert!(text.contains("IdleStop:      off\n"));
    assert!(text.contains("Labels:        none\n"));
    environment.labels = BTreeMap::from([
        ("team".to_owned(), "search".to_owned()),
        ("job".to_owned(), "nightly".to_owned()),
    ]);
    assert!(format_env_info_text(&environment).contains("Labels:        job=nightly, team=search\n"));
    environment.idle_stop_seconds = 5400;
    environment.idle_stop_enforced = Some(true);
    assert!(format_env_info_text(&environment).contains("IdleStop:      1h30m\n"));
    // A server that doesn't stop idle Sandboxes says so (#3384).
    environment.idle_stop_enforced = Some(false);
    assert!(
        format_env_info_text(&environment)
            .contains("IdleStop:      1h30m (not enforced on this server)\n")
    );
    environment.idle_stop_seconds = 0;
    assert!(format_env_info_text(&environment).contains("IdleStop:      off\n"));
    environment.idle_stop_seconds = 5400;
    environment.idle_stop_enforced = Some(true);
    // A local VM is never stopped for being idle, so says nothing of it.
    environment.environment_type = "vm".to_string();
    assert!(!format_env_info_text(&environment).contains("IdleStop"));
}

/// A cloud sandbox's info names its idle suspend, and a suspended one reads
/// `suspended` though its state stays running (#5529).
#[test]
fn format_env_info_text_shows_the_idle_suspend_and_a_suspended_state() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    environment.environment_type = "sandbox".to_string();
    let text = format_env_info_text(&environment);
    assert!(text.contains("IdleSuspend:   off\n"), "{text}");
    assert!(text.contains("State:         running\n"), "{text}");
    environment.idle_suspend_seconds = 900;
    environment.suspended_at = Some("2026-11-25T10:00:00Z".to_string());
    let text = format_env_info_text(&environment);
    assert!(text.contains("IdleSuspend:   15m\n"), "{text}");
    assert!(text.contains("State:         suspended\n"), "{text}");
    let json = serde_json::to_value(&environment).unwrap();
    assert_eq!(json["state"], "running");
    assert_eq!(json["idle_suspend_seconds"], 900);
    assert_eq!(json["suspended_at"], "2026-11-25T10:00:00Z");
    // A mark left on a sandbox that moved to error isn't a suspend.
    environment.state = "error".to_string();
    assert!(
        format_env_info_text(&environment).contains("State:         error\n"),
        "{}",
        format_env_info_text(&environment)
    );
    environment.state = "running".to_string();
    environment.environment_type = "vm".to_string();
    assert!(!format_env_info_text(&environment).contains("IdleSuspend"));
}

#[test]
fn the_idle_suspend_confirmation_says_what_happens() {
    assert_eq!(
        format_env_idle_suspend_text("app", 900),
        "Environment app: pauses after 15m with no activity; any use wakes it.\n"
    );
    assert_eq!(
        format_env_idle_suspend_text("app", 0),
        "Environment app: idle suspend off; it never pauses for being idle.\n"
    );
}

#[test]
fn the_idle_stop_confirmation_says_what_happens() {
    assert_eq!(
        format_env_idle_stop_text("app", 1800),
        "Environment app: stops, keeping its disk, after 30m with no activity.\n"
    );
    assert_eq!(
        format_env_idle_stop_text("app", 0),
        "Environment app: idle stop off; it runs until stopped.\n"
    );
}

#[test]
fn format_env_info_text_says_why_hosted_egress_is_blocked_and_json_keeps_the_codes() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    assert!(!format_env_info_text(&environment).contains("Egress:"));
    for (enforcement, failure, line) in [
        ("not_enforced", None, "Egress:        not enforced\n"),
        (
            "unconfirmed",
            None,
            "Egress:        unavailable (enforcement unconfirmed)\n",
        ),
        ("enforced", None, "Egress:        enforced\n"),
        (
            "failed_closed",
            Some("lockdown_not_applied"),
            "Egress:        blocked: the platform's egress lockdown is not in place\n",
        ),
        (
            "failed_closed",
            Some("policy_digest_mismatch"),
            "Egress:        blocked: its policy could not be confirmed\n",
        ),
        (
            "failed_closed",
            Some("self_check_failed"),
            "Egress:        blocked: its egress self-check failed\n",
        ),
    ] {
        environment.egress_enforcement = Some(enforcement.to_string());
        environment.egress_failure = failure.map(str::to_string);
        let text = format_env_info_text(&environment);
        assert!(text.contains(line), "{enforcement}: {text}");
        assert!(!text.contains("lockdown_not_applied"), "{text}");
    }
    let json = serde_json::to_value(&environment).unwrap();
    assert_eq!(json["egress_enforcement"], "failed_closed");
    assert_eq!(json["egress_failure"], "self_check_failed");

    let mut stopped = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "stopped",
    );
    stopped.egress_enforcement = Some("unconfirmed".to_string());
    assert!(
        format_env_info_text(&stopped).contains("Egress:        unconfirmed\n"),
        "stopped unconfirmed should stay unconfirmed"
    );
}

/// `cw info` says in a sentence that a policy isn't enforced, or that
/// nothing confirms it, and nothing once it is enforced (#3997).
#[test]
fn format_env_info_text_says_whether_the_policy_is_enforced_in_a_sentence() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    let policy = |enforcement: &str| crate::presentation::EnvironmentNetworkPolicy {
        reference: String::new(),
        name: "open".into(),
        enforcement: enforcement.into(),
        ..Default::default()
    };
    for (enforcement, notice) in [
        (
            "not_enforced",
            Some(
                "Notice:        Network policy open isn't enforced on this deployment: outbound connections are not restricted.\n",
            ),
        ),
        (
            "unconfirmed",
            Some(
                "Notice:        We can't confirm network policy open is applied to this environment right now.\n",
            ),
        ),
        (
            "failed_closed",
            Some(
                "Notice:        Network policy open couldn't be confirmed as enforced: this environment's outbound connections are refused until it is.\n",
            ),
        ),
        ("enforced", None),
    ] {
        environment.network_policy = Some(policy(enforcement));
        let text = format_env_info_text(&environment);
        assert!(
            text.contains("NetworkPolicy: open (default) · "),
            "{enforcement}: {text}"
        );
        match notice {
            Some(notice) => assert!(text.contains(notice), "{enforcement}: {text}"),
            None => assert!(!text.contains("Notice:"), "{enforcement}: {text}"),
        }
    }
}

/// #3997: a Sandbox that selected `open` is told, beside its policy line,
/// that `open` now allows every TCP port and how to keep the three; one on
/// `open` by default, or on another policy, is not, and JSON never is.
#[test]
fn format_env_info_text_says_an_explicit_open_widened() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "running",
    );
    let policy = |reference: &str, name: &str| crate::presentation::EnvironmentNetworkPolicy {
        reference: reference.into(),
        name: name.into(),
        enforcement: "enforced".into(),
        ..Default::default()
    };
    let widened = "Notice:        open now allows every public TCP port; select web to keep 22, 80 and 443.\n";
    environment.network_policy = Some(policy("open", "open"));
    let text = format_env_info_text(&environment);
    assert!(
        text.contains(&format!("NetworkPolicy: open · enforced\n{widened}")),
        "{text}"
    );
    let json = serde_json::to_string(&environment).unwrap();
    assert!(!json.contains("allows every public TCP port"), "{json}");
    for (reference, name) in [("", "open"), ("web", "web"), ("locked", "locked")] {
        environment.network_policy = Some(policy(reference, name));
        let text = format_env_info_text(&environment);
        assert!(
            !text.contains("allows every public TCP port"),
            "{name}: {text}"
        );
    }
}

#[test]
fn format_env_info_text_shows_a_replacement_or_restart_as_a_notice() {
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("builder"),
        "starting",
    );
    environment.error_reason = Some("why".to_string());
    for (code, label) in [
        ("sandbox_replacing", "Notice:        why\n"),
        ("sandbox_restarted", "Notice:        why\n"),
        ("sandbox_stopped", "ErrorReason:   why\n"),
    ] {
        environment.error_code = Some(code.to_string());
        let text = format_env_info_text(&environment);
        assert!(text.contains(label), "{code}: {text}");
    }
}

/// A restart nobody asked for is one line after `StartedAt`: when, in local
/// time and as an age, and why (#5997). The JSON keeps the time and the
/// cause's code.
#[test]
fn format_env_info_text_says_when_and_why_a_sandbox_restarted_on_its_own() {
    use crate::commands::environment::info::format_env_info_text_at;
    let now = crate::time_util::parse_rfc3339_utc("2026-11-22T14:00:00Z").unwrap();
    let mut environment = test_environment(
        "12345678-abcd-4000-9000-000000000001",
        Some("app"),
        "running",
    );
    environment.started_at = Some("2026-11-22T09:00:00Z".to_string());
    let quiet = format_env_info_text_at(&environment, now, time::UtcOffset::UTC);
    assert!(!quiet.contains("Restarted:"), "{quiet}");
    let json = serde_json::to_value(&environment).unwrap();
    assert!(json.get("restarted_at").is_none(), "{json}");
    assert!(json.get("restart_cause").is_none(), "{json}");

    environment.error_code = Some("sandbox_restarted".to_string());
    environment.error_reason = Some(
        "Restarted at 12:00 UTC after its runtime was replaced. Running processes were lost."
            .to_string(),
    );
    environment.restarted_at = Some("2026-11-22T12:00:00Z".to_string());
    environment.restart_cause = Some("runtime_replaced".to_string());
    let text = format_env_info_text_at(&environment, now, time::UtcOffset::UTC);
    assert!(
        text.contains(concat!(
            "StartedAt:     2026-11-22T09:00:00Z\n",
            "Restarted:     22 Nov 12:00 (2 h ago) on its own: its runtime was replaced. ",
            "Files are safe; programs that were running stopped.\n",
        )),
        "{text}"
    );
    // #3772's notice stays, as `reboot-restart-notice` reads it.
    assert!(
        text.contains("Notice:        Restarted at 12:00 UTC"),
        "{text}"
    );
    // The time is local: here two hours east of UTC.
    let east = time::UtcOffset::from_whole_seconds(2 * 3600).unwrap();
    assert!(
        format_env_info_text_at(&environment, now, east)
            .contains("Restarted:     22 Nov 14:00 (2 h ago) on its own")
    );

    for (cause, at, value, loss) in [
        (
            "pod_failed",
            "2026-11-22T13:55:00Z",
            "22 Nov 13:55 (5 min ago) on its own: it stopped unexpectedly.",
            "Files are safe; programs that were running stopped.",
        ),
        (
            "node_lost",
            "2026-11-19T14:00:00Z",
            "19 Nov 14:00 (3 d ago) on its own: the machine it ran on stopped responding, so it moved to another.",
            "Its workspace disk and running programs were lost.",
        ),
        (
            "configuration_changed",
            "2026-11-22T13:59:30Z",
            "22 Nov 13:59 (just now) on its own: its credentials or settings changed.",
            "Files are safe; programs that were running stopped.",
        ),
        (
            "platform_release",
            "2026-11-22T13:55:00Z",
            "22 Nov 13:55 (5 min ago) on its own: a platform release updated its runtime.",
            "Files are safe; programs that were running stopped.",
        ),
        (
            "platform_restart",
            "2026-11-22T13:55:00Z",
            "22 Nov 13:55 (5 min ago) on its own: the platform restarted it.",
            "Files are safe; programs that were running stopped.",
        ),
        (
            "connection_changed",
            "2026-11-22T13:55:00Z",
            "22 Nov 13:55 (5 min ago) on its own: a connection changed.",
            "Files are safe; programs that were running stopped.",
        ),
        (
            "daemon_restarted",
            "2026-11-22T13:55:00Z",
            "22 Nov 13:55 (5 min ago) on its own: the environment daemon restarted.",
            "Files are safe; programs that were running stopped.",
        ),
        // A cause this `cw` does not know is left out.
        (
            "something_new",
            "2026-11-22T12:00:00Z",
            "22 Nov 12:00 (2 h ago) on its own.",
            "Files are safe; programs that were running stopped.",
        ),
    ] {
        environment.restarted_at = Some(at.to_string());
        environment.restart_cause = Some(cause.to_string());
        let text = format_env_info_text_at(&environment, now, time::UtcOffset::UTC);
        assert!(
            text.contains(&format!("Restarted:     {value} {loss}\n")),
            "{cause}: {text}"
        );
        if cause == "node_lost" {
            assert!(
                !text.contains("Files are safe"),
                "node_lost must not claim files are safe: {text}"
            );
        }
    }

    let json = serde_json::to_value(&environment).unwrap();
    assert_eq!(json["restarted_at"], "2026-11-22T12:00:00Z");
    assert_eq!(json["restart_cause"], "something_new");
    assert_eq!(json["error_code"], "sandbox_restarted");
}

/// The cloud request for `args` with only the file `--file` names, as before
/// creates searched for one.
fn prepare_platform_env_create_request(
    args: &EnvCreateArgs,
) -> anyhow::Result<CreateEnvironmentRequest> {
    let source = if args.file.is_empty() {
        project_file::ConfigSource::Flags
    } else {
        project_file::ConfigSource::Files(args.file.clone())
    };
    prepare_platform_env_create(args, &source).map(|(request, _)| request)
}

fn cloud_create_args(argv: &[&str]) -> Box<EnvCreateArgs> {
    let mut full = vec!["cw", "--cloud", "create"];
    full.extend_from_slice(argv);
    let (_, _, EnvCommand::Create(args)) = env_operation(Cli::try_parse_from(full).unwrap()) else {
        panic!("expected env create command");
    };
    args
}

/// A Git checkout with a root codewire.yaml and a subdirectory, canonical.
fn checkout_with_file(yaml: &str) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap().join("app");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join("web/src")).unwrap();
    fs::write(root.join("codewire.yaml"), yaml).unwrap();
    (temp, root)
}

#[test]
fn cloud_create_never_reads_the_local_file_and_merges_repeated_files() {
    let (_temp, root) =
        checkout_with_file("version: 1\nimage: workspace\ninstall_command: npm ci\ncpu: \"2\"\n");
    fs::write(
        root.join("codewire.local.yaml"),
        "install_command: make local\ncredentials: {profile: \"local:work\"}\n",
    )
    .unwrap();
    let args = cloud_create_args(&["--name", "app-cloud"]);
    let source = project_file::select_from(&root.join("web"), &args.file, args.no_file).unwrap();
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(request.project_spec.install_command, "npm ci");
    assert_eq!(
        provenance.skipped_local_file,
        Some(root.join("codewire.local.yaml"))
    );
    assert!(
        provenance
            .text()
            .ends_with("; codewire.local.yaml applies to local VMs only"),
        "{}",
        provenance.text()
    );
    let args = cloud_create_args(&["--no-local-file"]);
    let (_, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(provenance.skipped_local_file, None);

    fs::write(
        root.join("codewire.ci.yaml"),
        "install_command: make ci\ncpu: null\n",
    )
    .unwrap();
    let args = cloud_create_args(&["--file", "codewire.yaml", "--file", "codewire.ci.yaml"]);
    let source = project_file::select_from(&root, &args.file, args.no_file).unwrap();
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(request.project_spec.install_command, "make ci");
    assert_eq!(request.project_spec.resources.cpu_millicores, None);
    assert_eq!(request.project_spec.image, "workspace");
    assert_eq!(
        provenance.json()["files"],
        serde_json::json!([
            root.join("codewire.yaml").to_string_lossy(),
            root.join("codewire.ci.yaml").to_string_lossy(),
        ])
    );
    assert!(
        Cli::try_parse_from([
            "cw",
            "--cloud",
            "create",
            "--file",
            "a.yaml",
            "--no-local-file"
        ])
        .is_err()
    );
}

#[test]
fn cloud_create_ignores_and_names_the_local_path_mode() {
    let (_temp, root) =
        checkout_with_file("version: 1\nimage: workspace\nworkspace:\n  path_mode: mount\n");
    let args = cloud_create_args(&["--name", "app-cloud"]);
    let source = project_file::select_from(&root, &args.file, args.no_file).unwrap();
    let (_, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(provenance.unused_fields, ["workspace.path_mode"]);
    assert!(
        provenance
            .text()
            .ends_with("; workspace.path_mode applies to local VMs only"),
        "{}",
        provenance.text()
    );
}

#[test]
fn cloud_create_uses_the_file_found_from_a_subdirectory_without_file() {
    let (_temp, root) = checkout_with_file(
        "version: 1\nimage: ghcr.io/example/workspace:1\ninstall_command: npm ci\nrepositories:\n  - source: https://example.test/org/web.git\n    destination: /workspace/web\n  - source: https://example.test/org/api.git\n    destination: /workspace/api\nworking_directory: /workspace/web\n",
    );
    let args = cloud_create_args(&["--name", "app-cloud"]);
    let source =
        project_file::select_from(&root.join("web/src"), &args.file, args.no_file).unwrap();
    assert_eq!(
        source,
        project_file::ConfigSource::Discovered(root.join("codewire.yaml"))
    );
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(request.project_spec.install_command, "npm ci");
    assert_eq!(request.project_spec.image, "ghcr.io/example/workspace:1");
    assert_eq!(request.project_spec.working_directory, "/workspace/web");
    assert_eq!(
        request
            .project_spec
            .repositories
            .iter()
            .map(|repository| repository.destination.as_str())
            .collect::<Vec<_>>(),
        ["/workspace/web", "/workspace/api"]
    );
    assert!(!provenance.default_image);
    assert!(provenance.repository_defaults.is_none());
    assert_eq!(provenance.json()["source"], "discovered");

    // --file overrides the search; a missing explicit file is an error.
    fs::write(
        root.join("ci.yaml"),
        "version: 1\ninstall_command: make ci\n",
    )
    .unwrap();
    let args = cloud_create_args(&["--file", "ci.yaml"]);
    let source = project_file::select_from(&root, &args.file, args.no_file).unwrap();
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(request.project_spec.install_command, "make ci");
    assert_eq!(provenance.json()["source"], "file");
    let args = cloud_create_args(&["--file", "missing.yaml"]);
    let source = project_file::select_from(&root, &args.file, args.no_file).unwrap();
    assert!(prepare_platform_env_create(&args, &source).is_err());
}

#[test]
fn cloud_create_no_file_uses_only_the_flags() {
    let (_temp, root) = checkout_with_file("version: 1\ncpu: \"8\"\nagents: {tools: [codex]}\n");
    let args = cloud_create_args(&["--no-file", "--preset", "rust"]);
    let source = project_file::select_from(&root.join("web"), &args.file, args.no_file).unwrap();
    assert_eq!(source, project_file::ConfigSource::NoFile);
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    // No size flag sends no size, so the platform default applies: 2 vCPU,
    // 8 GiB and a 120 GiB disk, the same as the dashboard's default.
    assert_eq!(
        request.project_spec.resources,
        codewire_project::ResourceSpec::default()
    );
    assert_eq!(provenance.text(), "flags only (--no-file)");
    assert!(
        Cli::try_parse_from(["cw", "--cloud", "create", "--no-file", "--file", "x.yaml"]).is_err()
    );
}

#[test]
fn cloud_create_repo_flags_replace_the_file_repositories() {
    let (_temp, root) = checkout_with_file(
        "version: 1\nimage: workspace\nrepositories:\n  - source: https://example.test/org/file.git\n    destination: /workspace/file\n",
    );
    let args = cloud_create_args(&[
        "--repo",
        "https://example.test/org/web.git::/workspace/web",
        "--repo",
        "https://example.test/org/api.git::/workspace/api",
    ]);
    let source = project_file::select_from(&root, &[], false).unwrap();
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(
        request
            .project_spec
            .repositories
            .iter()
            .map(|repository| repository.source.as_str())
            .collect::<Vec<_>>(),
        [
            "https://example.test/org/web.git",
            "https://example.test/org/api.git"
        ]
    );
    assert!(provenance.repositories_from_flags);
    assert!(provenance.text().contains("repositories from --repo"));
}

#[test]
fn cloud_create_first_repository_defaults_never_fill_a_selected_file() {
    // A file with a repository and no image gets the default workspace image,
    // so the platform's defaults for that repository are never consulted.
    let (_temp, root) = checkout_with_file(
        "version: 1\nrepositories:\n  - source: https://example.test/org/app.git\n",
    );
    let args = cloud_create_args(&[]);
    let source = project_file::select_from(&root, &[], false).unwrap();
    let (request, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(request.project_spec.image, CANONICAL_WORKSPACE_IMAGE);
    assert!(provenance.default_image);
    assert!(provenance.repository_defaults.is_none());
    assert!(provenance.text().contains("default workspace image"));

    // Flags only with a repository keeps today's platform defaults, labelled.
    let args = cloud_create_args(&["https://example.test/org/app.git"]);
    let (request, provenance) =
        prepare_platform_env_create(&args, &project_file::ConfigSource::Flags).unwrap();
    assert!(request.project_spec.image.is_empty());
    assert!(!provenance.default_image);
    assert_eq!(
        provenance.repository_defaults.as_deref(),
        Some("https://example.test/org/app.git")
    );
    assert_eq!(
        provenance.json()["platform_defaults"],
        serde_json::json!({
            "origin": "saved_repository_configuration",
            "repository": "https://example.test/org/app.git",
        })
    );

    // A named image or preset is never replaced.
    let args = cloud_create_args(&["--preset", "rust"]);
    let (request, provenance) = prepare_platform_env_create(
        &args,
        &project_file::ConfigSource::Discovered(root.join("codewire.yaml")),
    )
    .unwrap();
    assert!(request.project_spec.image.is_empty());
    assert!(!provenance.default_image);
}

#[test]
fn cloud_create_accepts_vm_only_and_refuses_other_local_settings_naming_the_file() {
    let (_temp, root) =
        checkout_with_file("version: 1\nimage: workspace\nworkspace:\n  vm_only:\n    - target\n");
    let args = cloud_create_args(&[]);
    let source = project_file::select_from(&root.join("web"), &[], false).unwrap();
    let (_, provenance) = prepare_platform_env_create(&args, &source).unwrap();
    assert_eq!(provenance.unused_fields, ["workspace.vm_only"]);
    assert!(!provenance.file_chose_sources);
    assert!(
        provenance
            .notices()
            .iter()
            .any(|line| line.starts_with("Not used for a cloud VM: workspace.vm_only (in "))
    );
    assert!(
        provenance
            .text()
            .contains("workspace.vm_only applies to local VMs only")
    );

    fs::write(
        root.join("codewire.yaml"),
        "version: 1\nmounts: [{source: ., destination: /workspace/app, mode: copy}]\n",
    )
    .unwrap();
    let error = prepare_platform_env_create(&args, &source).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&root.join("codewire.yaml").display().to_string()),
        "{text}"
    );
    assert!(text.contains("--file"), "{text}");
}

#[test]
fn this_repository_codewire_yaml_configures_a_cloud_create() {
    let crate_directory = fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap();
    let repository = crate_directory.parent().unwrap().parent().unwrap();
    let source = project_file::ConfigSource::Files(vec![repository.join("codewire.yaml")]);
    let (request, provenance) = prepare_platform_env_create(&cloud_create_args(&[]), &source)
        .expect("the repository codewire.yaml configures a cloud environment");
    // The file names its image.
    assert_eq!(request.project_spec.image, "workspace");
    assert!(!provenance.default_image);
    assert_eq!(provenance.unused_fields, ["workspace.vm_only"]);
}

const CREATE_ENVIRONMENT_PATH: &str = "/codewire.v1.EnvironmentService/CreateEnvironment";
const LIST_ORGANIZATIONS_PATH: &str = "/codewire.v1.OrganizationService/ListOrganizations";
const CREATED_ENVIRONMENT_ID: &str = "11111111-1111-4111-8111-111111111111";

fn create_org_platform(
    server: &wiremock::MockServer,
    used_config_token: bool,
    default_org: Option<&str>,
) -> config::ResolvedPlatformConfig {
    config::ResolvedPlatformConfig::static_token(
        server.uri(),
        "synthetic-create-token",
        used_config_token,
        default_org.map(str::to_owned),
    )
}

fn created_environment() -> wiremock::ResponseTemplate {
    use buffa::Message as _;
    wiremock::ResponseTemplate::new(200)
        .insert_header("content-type", "application/proto")
        .set_body_bytes(
            codewire_client::CreateEnvironmentResponse {
                environment: Some(codewire_client::Environment {
                    id: CREATED_ENVIRONMENT_ID.into(),
                    org_id: "org_test".into(),
                    source_selection: Some(codewire_client::EnvironmentSourceSelection::default())
                        .into(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }
            .encode_to_vec(),
        )
}

fn create_refused(status: u16, code: &str, reason: &str) -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(status)
        .insert_header("content-type", "application/json")
        .set_body_json(serde_json::json!({
            "code": code,
            "message": "synthetic refusal",
            "details": [connectrpc::ErrorDetail::from_message(
                "google.rpc.ErrorInfo",
                &codewire_proto::google::rpc::ErrorInfo {
                    reason: reason.into(),
                    domain: "codewire.sh".into(),
                    ..Default::default()
                },
            )],
        }))
}

async fn mock_create(server: &wiremock::MockServer, response: wiremock::ResponseTemplate) {
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(CREATE_ENVIRONMENT_PATH))
        .respond_with(response)
        .mount(server)
        .await;
}

/// The create calls the server received, as `(org_id, organization)`, and how
/// many organization listings came with them.
async fn create_calls(server: &wiremock::MockServer) -> (Vec<(String, Option<String>)>, usize) {
    use buffa::Message as _;
    let received = server.received_requests().await.unwrap();
    let creates = received
        .iter()
        .filter(|request| request.url.path() == CREATE_ENVIRONMENT_PATH)
        .map(|request| {
            let mut body = request.body.as_slice();
            let sent = codewire_client::CreateEnvironmentRequest::decode(&mut body).unwrap();
            (sent.org_id, sent.organization)
        })
        .collect();
    let lists = received
        .iter()
        .filter(|request| request.url.path() == LIST_ORGANIZATIONS_PATH)
        .count();
    (creates, lists)
}

async fn run_create(platform: &config::ResolvedPlatformConfig) -> anyhow::Result<Environment> {
    run_create_in(platform, None).await
}

async fn run_create_in(
    platform: &config::ResolvedPlatformConfig,
    requested: Option<&str>,
) -> anyhow::Result<Environment> {
    let environments = EnvironmentClient::new(platform).unwrap();
    let organizations = organization_client(platform).unwrap();
    let org = CreateOrganization::new(platform, &organizations, requested);
    create_in_organization(&environments, &org, &CreateEnvironmentRequest::default()).await
}

/// #3747: a plain create makes no listing and asks the server to choose. A
/// login token's saved default travels as the selector, an API key's doesn't.
#[tokio::test]
async fn a_cloud_create_leaves_its_organization_to_the_server() {
    for (used_config_token, default_org, selector) in [
        (false, None, ""),
        (false, Some("ignored-for-an-api-key"), ""),
        (true, None, ""),
        (true, Some("saved-org"), "saved-org"),
    ] {
        let server = wiremock::MockServer::start().await;
        mock_create(&server, created_environment()).await;
        let platform = create_org_platform(&server, used_config_token, default_org);
        let environment = run_create(&platform).await.unwrap();
        assert_eq!(environment.org_id, "org_test");
        assert_eq!(
            create_calls(&server).await,
            (vec![(String::new(), Some(selector.to_owned()))], 0)
        );
    }
}

/// #3747: `--org` wins over the saved default, as in every other command. An
/// ID goes as given and a slug is the server's to resolve; neither lists.
#[tokio::test]
async fn a_cloud_create_sends_the_requested_organization() {
    for (requested, sent) in [
        (" org_test ", ("org_test", None)),
        ("requested-slug", ("", Some("requested-slug"))),
    ] {
        let server = wiremock::MockServer::start().await;
        mock_create(&server, created_environment()).await;
        let platform = create_org_platform(&server, true, Some("saved-org"));
        run_create_in(&platform, Some(requested)).await.unwrap();
        assert_eq!(
            create_calls(&server).await,
            (vec![(sent.0.to_owned(), sent.1.map(str::to_owned))], 0)
        );
    }

    let server = wiremock::MockServer::start().await;
    mock_create(
        &server,
        create_refused(409, "failed_precondition", "ORGANIZATION_NOT_AVAILABLE"),
    )
    .await;
    let platform = create_org_platform(&server, true, Some("saved-org"));
    let error = run_create_in(&platform, Some("absent")).await.unwrap_err();
    assert_eq!(format!("{error:#}"), "organization \"absent\" not found");
}

/// #3747: the three refusals the listing gave, word for word.
#[tokio::test]
async fn a_cloud_create_keeps_the_organization_refusals() {
    for (default_org, reason, message) in [
        (
            None,
            "NO_ORGANIZATIONS",
            "you're not in an organization yet; create one with `cw org create NAME`, or accept \
             an invitation with `cw org invitations`"
                .to_owned(),
        ),
        (
            None,
            "ORGANIZATION_NOT_SELECTED",
            "no org selected (run 'cw org set <id-or-slug>')".to_owned(),
        ),
        (
            Some("saved-org"),
            "ORGANIZATION_NOT_AVAILABLE",
            "configured organization \"saved-org\" is not available to the authenticated user \
             (run 'cw org set <id-or-slug>')"
                .to_owned(),
        ),
    ] {
        let server = wiremock::MockServer::start().await;
        mock_create(&server, create_refused(409, "failed_precondition", reason)).await;
        let platform = create_org_platform(&server, true, default_org);
        let error = run_create(&platform).await.unwrap_err();
        assert_eq!(format!("{error:#}"), message);
    }
}

/// #3747: an older server refuses the empty `org_id` before anything exists,
/// so the CLI lists and asks again by ID, once. Any other refusal is final.
#[tokio::test]
async fn a_cloud_create_lists_only_when_an_older_server_refuses_the_empty_organization() {
    use buffa::Message as _;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(CREATE_ENVIRONMENT_PATH))
        .respond_with(create_refused(404, "not_found", "ORG_NOT_FOUND"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mock_create(&server, created_environment()).await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(LIST_ORGANIZATIONS_PATH))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    codewire_client::ListOrganizationsResponse {
                        organizations: vec![codewire_client::OrganizationMembership {
                            organization: Some(codewire_client::Organization {
                                id: "org_test".into(),
                                slug: "test".into(),
                                ..Default::default()
                            })
                            .into(),
                            role: codewire_client::OrgRole::Owner.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .mount(&server)
        .await;
    let platform = create_org_platform(&server, false, None);
    run_create(&platform).await.unwrap();
    assert_eq!(
        create_calls(&server).await,
        (
            vec![
                (String::new(), Some(String::new())),
                ("org_test".to_owned(), None)
            ],
            1
        )
    );

    let server = wiremock::MockServer::start().await;
    mock_create(
        &server,
        create_refused(429, "resource_exhausted", "RATE_LIMITED"),
    )
    .await;
    let platform = create_org_platform(&server, false, None);
    let error = run_create(&platform).await.unwrap_err();
    assert!(
        format!("{error:#}").starts_with("create environment"),
        "{error:#}"
    );
    assert_eq!(create_calls(&server).await.1, 0);
}

/// #3747: only a network that's named needs the organization first.
#[test]
fn a_cloud_create_lists_first_only_for_a_network() {
    let home = tempfile::tempdir().unwrap();
    let env = config::MapEnv::default();
    let paths = ResolvePaths::from_home_and_env(home.path().to_path_buf(), &env).unwrap();
    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "platform-token",
        true,
        None,
    );
    let needs = |network, disabled| {
        create_mesh_needs_organization(&paths, &env, &platform, network, disabled).unwrap()
    };
    assert!(!needs(None, false));
    assert!(!needs(None, true));
    assert!(!needs(Some("work"), true));
    assert!(needs(Some("work"), false));
}

#[tokio::test]
async fn cloud_create_sends_the_discovered_spec_to_the_platform() {
    use buffa::Message as _;
    const CREATE_PATH: &str = "/codewire.v1.EnvironmentService/CreateEnvironment";
    let (_temp, root) = checkout_with_file(
        "version: 1\nimage: ghcr.io/example/workspace:1\ninstall_command: npm ci\nstartup_script: npm run dev\nrepositories:\n  - source: https://example.test/org/web.git\n    destination: /workspace/web\n  - source: https://example.test/org/api.git\n    destination: /workspace/api\nworking_directory: /workspace/web\n",
    );
    let args = cloud_create_args(&["--name", "app-cloud", "--yes"]);
    let source = project_file::select_from(&root.join("web/src"), &[], false).unwrap();
    let (request, _) = prepare_platform_env_create(&args, &source).unwrap();

    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(CREATE_PATH))
        .respond_with(wiremock::ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let client = EnvironmentClient::new(&config::ResolvedPlatformConfig::static_token(
        server.uri(),
        "synthetic-create-token",
        true,
        None,
    ))
    .unwrap();
    // The faked platform refuses; only the request it received matters.
    assert!(
        client
            .create_environment("org_test", &request)
            .await
            .is_err()
    );
    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    let mut body = received[0].body.as_slice();
    let sent = codewire_client::CreateEnvironmentRequest::decode(&mut body).unwrap();
    assert_eq!(sent.name.as_deref(), Some("app-cloud"));
    let spec =
        codewire_project_proto::from_proto(sent.project_spec.into_option().unwrap()).unwrap();
    let expected = codewire_project::parse_project_yaml(
        &fs::read_to_string(root.join("codewire.yaml")).unwrap(),
    )
    .unwrap()
    .spec;
    assert_eq!(spec, expected);
}

#[test]
fn cloud_create_profile_precedence_is_flag_then_no_profile_then_file() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("selected.yaml");
    fs::write(
        &file,
        "image: ghcr.io/example/workspace:1\ncredentials: {profile: platform:user/work}\n",
    )
    .unwrap();
    let file = file.to_str().unwrap();
    let request_and_provenance = |flags: &[&str]| {
        let mut argv = vec!["cw", "--cloud", "create", "--file", file];
        argv.extend_from_slice(flags);
        let (_, _, EnvCommand::Create(args)) = env_operation(Cli::try_parse_from(argv).unwrap())
        else {
            panic!("create");
        };
        let source = project_file::ConfigSource::Files(args.file.clone());
        prepare_platform_env_create(&args, &source).unwrap()
    };
    // The file's profile counts as file-chosen; overriding it with --profile or --no-profile does not.
    let (from_file, from_file_prov) = request_and_provenance(&[]);
    assert_eq!(
        from_file.project_spec.credentials.unwrap().profile,
        "platform:user/work"
    );
    assert!(from_file_prov.file_chose_sources);

    let (from_flag, from_flag_prov) = request_and_provenance(&["--profile", "platform:user/other"]);
    assert_eq!(
        from_flag.project_spec.credentials.unwrap().profile,
        "platform:user/other"
    );
    assert!(!from_flag_prov.file_chose_sources);

    // --no-profile (and its --no-credentials alias) overrides the file, and so also the default.
    for flag in ["--no-profile", "--no-credentials"] {
        let (none, none_prov) = request_and_provenance(&[flag]);
        assert!(none.project_spec.credentials.is_none() && !none.confirm_personal_credentials);
        assert!(!none_prov.file_chose_sources);
        assert!(Cli::try_parse_from(["cw", "create", "--profile", "platform:work", flag]).is_err());
        let local = Cli::try_parse_from(["cw", "--local", "create", flag]).unwrap();
        let (_, _, EnvCommand::Create(local_args)) = env_operation(local) else {
            panic!("local create");
        };
        assert!(local_args.no_profile);
        let init = Cli::try_parse_from(["cw", "init", flag]).unwrap();
        assert!(matches!(init.command, Command::Init(args) if args.no_profile));
    }
}

#[test]
fn cw_info_shows_suspended_stop_reason_and_notice() {
    let mut env = test_environment(
        "12345678-abcd-4000-9000-000000000099",
        Some("dev-box"),
        "stopped",
    );
    env.stop_reason = Some("suspended".into());
    let text = format_env_info_text(&env);
    assert!(text.contains("StopReason:    suspended\n"), "{text}");
    assert!(
        text.contains(
            "Notice:        Stopped because the organization or creator account was suspended. Files are kept.\n"
        ),
        "{text}"
    );
}
