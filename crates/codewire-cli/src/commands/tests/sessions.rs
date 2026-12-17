#[test]
fn attach_navigation_uses_only_ctrl_right_bracket_prefix_and_preserves_literal_input() {
    let mut decoder = AttachNavigationDecoder::default();

    assert_eq!(decoder.feed(b"echo"), (None, b"echo".to_vec()));
    assert_eq!(decoder.feed(b"\x1d"), (None, Vec::new()));
    assert_eq!(decoder.feed(b"]"), (None, vec![0x1d]));
    assert_eq!(
        decoder.feed(b"\x1dl"),
        (Some(AttachExit::NextSession), Vec::new())
    );
    assert_eq!(
        decoder.feed(b"\x1dk"),
        (Some(AttachExit::PreviousEnvironment), Vec::new())
    );
    assert_eq!(decoder.feed(b"\x1dx"), (None, vec![0x1d, b'x']));
    assert_eq!(decoder.feed(b"\x1d"), (None, Vec::new()));
    assert_eq!(decoder.finish(), vec![0x1d]);
}

#[test]
fn attach_navigation_recognizes_every_session_action() {
    let cases = [
        (b"\x1dh".as_slice(), AttachExit::PreviousSession),
        (b"\x1dl".as_slice(), AttachExit::NextSession),
        (b"\x1dk".as_slice(), AttachExit::PreviousEnvironment),
        (b"\x1dj".as_slice(), AttachExit::NextEnvironment),
        (b"\x1dw".as_slice(), AttachExit::OpenWorkspaces),
        (b"\x1da".as_slice(), AttachExit::AttentionJump),
        (b"\x1dc".as_slice(), AttachExit::NewSession),
        (b"\x1dn".as_slice(), AttachExit::NewEnvironment),
        (b"\x1dr".as_slice(), AttachExit::Restart),
        (b"\x1dd".as_slice(), AttachExit::Detached),
    ];
    for (input, expected) in cases {
        let mut decoder = AttachNavigationDecoder::default();
        assert_eq!(decoder.feed(input), (Some(expected), Vec::new()));
    }
}

/// #3185/#8026: the hint says "Ctrl-], then d" (`SessionPlace::detach_hint`),
/// and that is the key that detaches: a lowercase d, like every prefix key. An
/// uppercase D reaches the program, as any other unbound key does.
#[test]
fn ctrl_right_bracket_then_lowercase_d_detaches_and_uppercase_d_reaches_program() {
    let mut decoder = AttachNavigationDecoder::default();
    assert_eq!(
        decoder.feed(b"\x1dd"),
        (Some(AttachExit::Detached), Vec::new())
    );
    let mut decoder = AttachNavigationDecoder::default();
    assert_eq!(decoder.feed(b"\x1dD"), (None, vec![0x1d, b'D']));
}

#[test]
fn bare_cw_rewrites_to_ui_only_on_interactive_tty_without_subcommand() {
    let to_os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
    assert_eq!(
        crate::rewrite_bare_cli_args(to_os(&["cw"]), true),
        to_os(&["cw", "ui"])
    );
    assert_eq!(
        crate::rewrite_bare_cli_args(to_os(&["cw", "--local"]), true),
        to_os(&["cw", "--local", "ui"])
    );
    assert_eq!(
        crate::rewrite_bare_cli_args(to_os(&["cw", "-s", "dev"]), true),
        to_os(&["cw", "-s", "dev", "ui"])
    );
    // Non-TTY / piped preserves bare cw for clap help.
    assert_eq!(
        crate::rewrite_bare_cli_args(to_os(&["cw"]), false),
        to_os(&["cw"])
    );
    // Explicit help, version, or subcommands are untouched.
    for argv in [
        &["cw", "--help"][..],
        &["cw", "-h"][..],
        &["cw", "--version"][..],
        &["cw", "ls"][..],
    ] {
        assert_eq!(
            crate::rewrite_bare_cli_args(to_os(argv), true),
            to_os(argv)
        );
    }
}

#[test]
fn saved_message_location_selects_its_own_placement() {
    let globals = Globals {
        server: Some("https://codewire.test".to_owned()),
        placement: None,
        org: None,
    };
    let cloud = globals_for_message_placement(&globals, EnvironmentPlacement::Platform);
    assert_eq!(cloud.server, globals.server);
    assert_eq!(cloud.placement, Some(EnvironmentPlacement::Platform));

    let local = globals_for_message_placement(&cloud, EnvironmentPlacement::Local);
    assert_eq!(local.server, globals.server);
    assert_eq!(local.placement, Some(EnvironmentPlacement::Local));
}

#[test]
fn attachment_reconnect_budget_is_bounded_and_resets_on_output_progress() {
    let mut budget = AttachmentReconnectBudget::default();
    assert_eq!(budget.retry_delay(0).unwrap(), ATTACH_RECONNECT_BASE_DELAY);
    assert_eq!(
        budget.retry_delay(0).unwrap(),
        ATTACH_RECONNECT_BASE_DELAY * 2
    );
    assert_eq!(
        budget.retry_delay(0).unwrap(),
        ATTACH_RECONNECT_BASE_DELAY * 3
    );
    assert!(budget.retry_delay(0).is_err());

    assert_eq!(budget.retry_delay(1).unwrap(), ATTACH_RECONNECT_BASE_DELAY);
}

#[cfg(target_os = "linux")]
#[test]
fn native_session_default_working_dir_uses_the_recorded_project_intent() {
    use super::sessions::target::native_environment_session_working_dir;
    let environment = codewire_local_vmm::control::v1::Environment {
        name: "native".to_owned(),
        working_directory: "/workspace/github".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        native_environment_session_working_dir(&environment),
        "/workspace/github"
    );

    let fallback = codewire_local_vmm::control::v1::Environment {
        name: "native".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        native_environment_session_working_dir(&fallback),
        LOCAL_WORKSPACE_PATH
    );
}

#[cfg(target_os = "linux")]
#[test]
fn selected_native_session_target_accepts_only_its_name_or_exact_id() {
    use super::sessions::target::native_session_request_matches;
    let environment = codewire_local_vmm::control::v1::Environment {
        id: "8fc6e44a-047a-4e65-8e56-26df709fee44".to_owned(),
        name: "native".to_owned(),
        ..Default::default()
    };
    assert!(native_session_request_matches(&environment, "native"));
    assert!(native_session_request_matches(
        &environment,
        "8fc6e44a-047a-4e65-8e56-26df709fee44"
    ));
    assert!(!native_session_request_matches(&environment, "nat"));
    assert!(!native_session_request_matches(&environment, "platform"));
}

#[cfg(target_os = "linux")]
#[test]
fn selected_native_session_target_refuses_a_replacement_named_as_the_deleted_uuid() {
    use super::sessions::target::native_session_request_matches;
    let old = "8fc6e44a-047a-4e65-8e56-26df709fee44";
    let replacement = codewire_local_vmm::control::v1::Environment {
        id: "d52a6f57-0f19-4b8c-b89b-b941abfc90b3".to_owned(),
        name: old.to_owned(),
        ..Default::default()
    };
    assert!(!native_session_request_matches(&replacement, old));
    assert!(native_session_request_matches(
        &replacement,
        &replacement.id
    ));
    let named = codewire_local_vmm::control::v1::Environment {
        name: "team-vm".to_owned(),
        ..replacement
    };
    assert!(native_session_request_matches(&named, "team-vm"));
}

#[test]
fn environment_run_tty_selection_preserves_interactive_and_machine_modes() {
    let Command::Run(interactive) = Cli::try_parse_from(["cw", "run", "--in", "builder", "--", "codex"])
        .unwrap()
        .command
    else {
        panic!("expected run command");
    };
    assert!(environment_run_allocates_tty_for_streams(
        &interactive,
        true,
        true
    ));
    assert!(!environment_run_allocates_tty_for_streams(
        &interactive,
        true,
        false
    ));

    let Command::Run(no_tty) =
        Cli::try_parse_from(["cw", "run", "--no-tty", "--in", "builder", "--", "codex"])
            .unwrap()
            .command
    else {
        panic!("expected run command");
    };
    assert!(!environment_run_allocates_tty_for_streams(
        &no_tty, true, true
    ));

    let Command::Run(json) =
        Cli::try_parse_from(["cw", "run", "--output", "json", "--in", "builder", "--", "codex"])
            .unwrap()
            .command
    else {
        panic!("expected run command");
    };
    assert!(!environment_run_allocates_tty_for_streams(
        &json, true, true
    ));
}

#[test]
fn platform_session_states_match_local_presentation_names() {
    use codewire_client::EnvironmentSessionState;

    let cases = [
        (EnvironmentSessionState::Unspecified, "Unspecified"),
        (EnvironmentSessionState::Starting, "Starting"),
        (EnvironmentSessionState::Running, "Running"),
        (EnvironmentSessionState::Stopping, "Stopping"),
        (EnvironmentSessionState::Stopped, "Stopped"),
        (EnvironmentSessionState::Exited, "Exited"),
        (EnvironmentSessionState::Failed, "Failed"),
        (EnvironmentSessionState::Interrupted, "Interrupted"),
    ];
    for (state, expected) in cases {
        assert_eq!(
            platform_environment_session_state_name(Some(state)),
            expected
        );
    }
    assert_eq!(platform_environment_session_state_name(None), "Unknown");
}

#[test]
fn session_output_tail_is_line_based() {
    assert_eq!(
        tail_session_output(b"one\ntwo\nthree\n", Some(2)),
        b"two\nthree\n"
    );
    assert_eq!(tail_session_output(b"one\ntwo\n", Some(0)), b"");
    assert_eq!(tail_session_output(b"one\ntwo\n", None), b"one\ntwo\n");
}

#[test]
fn adjacent_session_wraps_without_mutating_selected_environment() {
    let sessions = vec![
        EnvironmentSessionView {
            name: String::new(),
            parent_session_id: String::new(),
            started_at: String::new(),
            cleanup_unknown: false,
            launch_generation: 1,
            session_id: "a".to_string(),
            state: "Running".to_string(),
            command: vec!["first".to_string()],
            working_dir: String::new(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: None,
        },
        EnvironmentSessionView {
            name: String::new(),
            parent_session_id: String::new(),
            started_at: String::new(),
            cleanup_unknown: false,
            launch_generation: 1,
            session_id: "b".to_string(),
            state: "Running".to_string(),
            command: vec!["second".to_string()],
            working_dir: String::new(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: None,
        },
    ];

    assert_eq!(
        adjacent_session(&sessions, "a", true).unwrap().session_id,
        "b"
    );
    assert_eq!(
        adjacent_session(&sessions, "a", false).unwrap().session_id,
        "b"
    );
}

#[test]
fn session_table_aligns_columns_and_names_the_parent() {
    let session = |id: &str, name: &str, parent: &str, command: &str| EnvironmentSessionView {
        name: name.to_string(),
        parent_session_id: parent.to_string(),
        started_at: String::new(),
        cleanup_unknown: false,
        launch_generation: 1,
        session_id: id.to_string(),
        state: "Running".to_string(),
        command: vec![command.to_string()],
        working_dir: String::new(),
        pty: false,
        exit_code: None,
        output_end_offset: 0,
        output_start_offset: 0,
        status_message: String::new(),
        program_status: None,
    };
    let sessions = [
        session("session-1", "lead", "", "bash"),
        session("session-2", "", "session-1", "cargo test"),
        session("session-3", "orphan", "session-9", "sleep 5"),
    ];
    let mut owners = std::collections::BTreeSet::from(["session-1".to_string()]);
    let children: Vec<String> = running_children(&sessions, &owners)
        .into_iter()
        .map(|child| child.session_id)
        .collect();
    assert_eq!(children, ["session-2"]);
    owners.insert("session-2".to_string());
    assert!(running_children(&sessions, &owners).is_empty());
    assert_eq!(
        running_children_hints(&sessions[1..2], &sessions[0], Some("team")),
        [
            // A child with no name is named by its short ID.
            "cw: child session 2 is still running",
            "cw: stop them with `cw stop team --session lead --all`",
        ]
    );
    assert_eq!(
        running_children_hints(&sessions[1..2], &sessions[0], None)[1],
        "cw: stop them with `cw stop --session lead --all`"
    );
    let Command::Stop(stop) = Cli::try_parse_from(["cw", "stop", "--all", "team", "--session", "lead"])
        .unwrap()
        .command
    else {
        panic!("stop expected");
    };
    assert!(stop.all);
    assert_eq!(stop.scope.environment.as_deref(), Some("team"));
    assert_eq!(stop.scope.session.as_deref(), Some("lead"));
    assert!(Cli::try_parse_from(["cw", "restart", "--all", "--session", "lead"]).is_err());
    let mut stopped = sessions[1].clone();
    stopped.state = "Stopped".to_string();
    assert!(running_children(&[stopped], &std::collections::BTreeSet::from(["session-1".to_string()])).is_empty());
    assert_eq!(
        format_environment_sessions(&sessions, "  ", None),
        concat!(
            "  SESSION  STATE    PARENT  COMMAND\n",
            "  lead     Running  -       bash\n",
            "  2        Running  lead    cargo test\n",
            "  orphan   Running  9       sleep 5\n",
        )
    );
}

#[test]
fn session_grammar_uses_environment_as_first_positional() {
    let Command::Ls(args) = Cli::try_parse_from(["cw", "ls", "builder"]).unwrap().command else {
        panic!("expected ls command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    for argv in [vec!["cw", "ls"], vec!["cw", "ls", "--all"], vec!["cw", "--local", "ls"]] {
        let Command::Ls(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("expected ls command");
        };
        assert_eq!(args.environment, None, "no ENV lists every environment");
    }

    let logs = Cli::try_parse_from(["cw", "logs", "builder", "--session", "session-1"]).unwrap();
    let Command::Logs(args) = logs.command else {
        panic!("expected logs command");
    };
    assert_eq!(args.environment.as_deref(), Some("builder"));
    assert_eq!(args.session.as_deref(), Some("session-1"));

    // A lone positional is always the environment, whatever it is called.
    let attach = Cli::try_parse_from(["cw", "attach", "session-1"]).unwrap();
    let Command::Attach(args) = attach.command else {
        panic!("expected attach command");
    };
    assert_eq!(args.environment.as_deref(), Some("session-1"));
    assert_eq!(args.session, None);
    let attach = Cli::try_parse_from(["cw", "attach", "--in", "app", "--session", "coding"]).unwrap();
    let Command::Attach(args) = attach.command else {
        panic!("expected attach command");
    };
    assert_eq!(args.in_environment.as_deref(), Some("app"));
    assert_eq!(args.session.as_deref(), Some("coding"));
}

fn no_placement() -> Globals {
    Globals {
        server: None,
        placement: None,
        org: None,
    }
}

/// The error a session command gives for its argv. Each case fails on its
/// selectors alone: no environment or session is looked up.
async fn selector_error(argv: &[&str]) -> String {
    let cli = Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    let globals = Globals {
        server: None,
        placement: cli.placement().unwrap(),
        org: None,
    };
    let result = match cli.command {
        Command::Attach(args) => handle_attach_command(&globals, args).await,
        Command::Send(args) => send_request(&args).map(|_| ()),
        Command::Wait(args) => handle_wait_command(&globals, args).await,
        #[cfg(unix)]
        Command::Interrupt(args) => selector_target("interrupt", args).map(|_| ()),
        Command::Shell(args) => handle_environment_shell_command(&globals, args).await,
        Command::Vscode(args) => handle_vscode_command(&globals, args).await,
        Command::Desktop(args) => crate::commands::handle_desktop_command(&globals, args).await,
        // Without a terminal to ask on, as for any script.
        Command::Run(args) => check_run_request(&args, false).map(|_| ()),
        other => panic!("unexpected {other:?}"),
    };
    result.unwrap_err().to_string()
}

#[tokio::test]
async fn session_commands_refuse_missing_contradictory_or_retired_selectors_before_effects() {
    for (argv, message) in [
        (
            vec!["cw", "attach"],
            "missing environment: `cw attach ENV` attaches to its session; `cw attach --session SESSION` attaches in the selected environment",
        ),
        (
            vec!["cw", "attach", "app", "coding"],
            "`cw attach ENV SESSION` no longer selects a session; use `cw attach app --session coding`",
        ),
        (
            vec!["cw", "attach", "app", "--in", "app"],
            "name the environment once: `cw attach ENV` or `cw attach --in ENV`, not both",
        ),
        (
            vec!["cw", "send", "app", "coding", "text"],
            "`cw send ENV SESSION TEXT` no longer selects a session; use `cw send app --session coding TEXT`",
        ),
        (
            vec!["cw", "send", "coding", "text"],
            "missing session: `cw send coding --session SESSION` (`cw ls coding` lists its sessions)",
        ),
        (
            vec!["cw", "send", "--session", "coding"],
            "missing TEXT: `cw send ENV --session SESSION TEXT`, or `--key KEY` for one key",
        ),
        (
            vec!["cw", "send", "app", "--in", "app", "--session", "coding", "text"],
            "name the environment once: `cw send ENV` or `cw send --in ENV`, not both",
        ),
        (
            vec!["cw", "send", "app", "text", "--session", "coding", "--key", "enter"],
            "--key sends one key and no TEXT: `cw send ENV --session SESSION --key KEY`",
        ),
        (
            vec!["cw", "wait", "app", "coding"],
            "`cw wait ENV SESSION` no longer selects a session; use `cw wait app --session coding`",
        ),
        (
            vec!["cw", "wait", "coding"],
            "missing session: `cw wait coding --session SESSION` (`cw ls coding` lists its sessions)",
        ),
        (
            vec!["cw", "wait", "--in", "app", "--session", "coding", "--message", "task-id"],
            "a message ID already names its session; run `cw wait --message task-id` without --session",
        ),
        (
            vec!["cw", "wait", "app", "--in", "app", "--message", "task-id"],
            "name the environment once: `cw wait ENV` or `cw wait --in ENV`, not both",
        ),
        (
            vec!["cw", "shell", "app", "--in", "app"],
            "name the environment once: `cw shell ENV` or `cw shell --in ENV`, not both",
        ),
        (
            vec!["cw", "vscode", "app", "--in", "app"],
            "name the environment once: `cw vscode ENV` or `cw vscode --in ENV`, not both",
        ),
        (
            vec!["cw", "vscode", "--local", "cw-cloud-app"],
            "`cw-cloud-app` names a cloud environment, which --local does not reach",
        ),
        (
            vec!["cw", "vscode", "--cloud", "cw-local-app"],
            "`cw-local-app` names a local VM, which --cloud does not reach",
        ),
        (
            vec!["cw", "desktop", "app", "--in", "app"],
            "name the environment once: `cw desktop ENV` or `cw desktop --in ENV`, not both",
        ),
        (
            vec!["cw", "run"],
            "`cw run` needs a command or an agent: `cw run --in ENV COMMAND`, `cw run claude --in ENV` or `cw run codex --in ENV`",
        ),
        (
            vec!["cw", "run", "claude", "--in", "app", "--name", "a/b"],
            "--name \"a/b\" is not a session name: 1 to 64 letters, digits, dots, underscores or hyphens, starting with a letter or digit",
        ),
    ] {
        assert_eq!(selector_error(&argv).await, message, "{argv:?}");
    }
    #[cfg(unix)]
    for (argv, message) in [
        (
            vec!["cw", "interrupt", "app", "review"],
            "`cw interrupt ENV SESSION` no longer selects a session; use `cw interrupt app --session review`",
        ),
        (
            vec!["cw", "interrupt"],
            "missing session: `cw interrupt ENV --session SESSION`, or `cw interrupt --session SESSION` in the selected environment",
        ),
    ] {
        assert_eq!(selector_error(&argv).await, message, "{argv:?}");
    }
}

#[test]
fn session_selectors_build_the_handler_target_from_flags() {
    let parse = |argv: &[&str]| Cli::try_parse_from(argv).unwrap().command;
    let Command::Send(args) = parse(&["cw", "send", "--session", "coding", "hello"]) else {
        panic!("send expected");
    };
    let request = send_request(&args).unwrap();
    assert_eq!(request.selection.values(), ["coding"]);
    assert_eq!(request.data, b"hello\n");
    let Command::Send(args) =
        parse(&["cw", "send", "app", "--session", "coding", "partial", "--no-newline"])
    else {
        panic!("send expected");
    };
    let request = send_request(&args).unwrap();
    assert_eq!(request.selection.values(), ["app", "coding"]);
    assert_eq!(request.data, b"partial");
    let Command::Send(args) = parse(&["cw", "send", "--in", "app", "--session", "coding", "--key", "ctrl-c"])
    else {
        panic!("send expected");
    };
    let request = send_request(&args).unwrap();
    assert_eq!(request.selection.values(), ["app", "coding"]);
    assert_eq!(request.data, [3]);
    let Command::Send(args) = parse(&["cw", "send", "app", "--session", "coding", "--key", "enter"]) else {
        panic!("send expected");
    };
    assert_eq!(send_request(&args).unwrap().selection.values(), ["app", "coding"]);

    let Command::Wait(args) = parse(&["cw", "wait", "--in", "app", "--session", "build"]) else {
        panic!("wait expected");
    };
    assert_eq!(wait_selection(&args).unwrap().unwrap().values(), ["app", "build"]);
    let Command::Wait(args) = parse(&["cw", "wait", "--message", "task-id"]) else {
        panic!("wait expected");
    };
    assert_eq!(wait_selection(&args).unwrap(), None);

    #[cfg(unix)]
    {
        let Command::Interrupt(args) =
            parse(&["cw", "interrupt", "--session", "review", "-o", "json"])
        else {
            panic!("interrupt expected");
        };
        let target = selector_target("interrupt", args).unwrap();
        assert_eq!(target.target, ["review"]);
        assert!(matches!(target.output, OutputFormat::Json));
        let Command::Interrupt(args) = parse(&["cw", "interrupt", "app", "--session", "review"])
        else {
            panic!("interrupt expected");
        };
        assert_eq!(selector_target("interrupt", args).unwrap().target, ["app", "review"]);
    }
}

/// The scope errors `stop`, `restart` and `logs` give before any lookup.
async fn scope_error(argv: &[&str]) -> String {
    let cli = Cli::try_parse_from(argv).unwrap();
    let globals = Globals {
        server: None,
        placement: cli.placement().unwrap(),
        org: None,
    };
    let error = match cli.command {
        Command::Stop(args) => crate::commands::flat::handle_stop(&globals, args).await,
        Command::Restart(args) => crate::commands::flat::handle_restart(&globals, args).await,
        Command::Logs(args) => crate::commands::flat::handle_logs(&globals, args).await,
        Command::Update(args) => crate::commands::flat::handle_update(&globals, args).await,
        other => panic!("unexpected {other:?}"),
    }
    .unwrap_err();
    error.to_string()
}

#[tokio::test]
async fn stop_restart_and_logs_refuse_unscoped_or_retired_selectors_before_effects() {
    for (argv, message) in [
        (
            vec!["cw", "stop"],
            "missing environment: `cw stop ENV` acts on a whole environment; `cw stop --session SESSION` acts on one session in the selected environment",
        ),
        (
            vec!["cw", "restart"],
            "missing environment: `cw restart ENV` acts on a whole environment; `cw restart --session SESSION` acts on one session in the selected environment",
        ),
        (
            vec!["cw", "stop", "app", "coding"],
            "`cw stop ENV SESSION` no longer selects a session; use `cw stop app --session coding`",
        ),
        (
            vec!["cw", "restart", "app", "coding"],
            "`cw restart ENV SESSION` no longer selects a session; use `cw restart app --session coding`",
        ),
        (
            vec!["cw", "logs", "app", "coding"],
            "`cw logs ENV SESSION` no longer selects a session; use `cw logs app --session coding`",
        ),
        (
            vec!["cw", "stop", "--all", "app"],
            "--all stops a session's running descendants; add --session SESSION",
        ),
        (
            vec!["cw", "stop", "app", "--in", "app", "--session", "coding"],
            "name the environment once: `cw stop ENV` or `cw stop --in ENV`, not both",
        ),
        (
            vec!["cw", "logs", "app", "--in", "app", "--session", "coding"],
            "name the environment once: `cw logs ENV` or `cw logs --in ENV`, not both",
        ),
        (
            vec!["cw", "stop", "app", "--cleanup-request-id", "11111111-1111-4111-8111-111111111111"],
            "--request-id, --expected-launch-generation and --cleanup-request-id apply to one --session",
        ),
        (
            vec!["cw", "logs", "app", "--setup", "--tail", "5"],
            "--tail and --raw apply to session output, not to --setup logs",
        ),
        (
            vec!["cw", "update"],
            "missing environment: `cw update ENV` changes an environment's secrets and credential profile; `cw upgrade` upgrades the CLI",
        ),
        (
            vec!["cw", "update", "--restart-vms", "app"],
            "`cw update ENV` changes an environment and takes no --restart-vms; `cw upgrade` upgrades the CLI and restarts local VMs (see `cw upgrade --help`)",
        ),
        (
            vec!["cw", "update", "rollback", "--to", "v0.3.391"],
            "`cw update ENV` changes an environment and takes no --to; `cw upgrade` upgrades the CLI and restarts local VMs (see `cw upgrade --help`)",
        ),
    ] {
        assert_eq!(scope_error(&argv).await, message, "{argv:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn update_takes_environment_names_that_once_were_updater_subcommands() {
    for name in ["status", "rollback"] {
        let cli = Cli::try_parse_from(["cw", "update", name, "--clear-profile"]).unwrap();
        let (_, _, EnvCommand::Update(args)) = env_operation(cli) else {
            panic!("expected update");
        };
        assert_eq!(args.environment, name);
        assert!(args.clear_profile);
    }
    let cli = Cli::try_parse_from(["cw", "update", "--in", "app", "--profile", "local:work"]).unwrap();
    let (_, _, EnvCommand::Update(args)) = env_operation(cli) else {
        panic!("expected update");
    };
    assert_eq!(args.environment, "app");
    assert_eq!(args.profile.as_deref(), Some("local:work"));
}

#[test]
fn placement_is_refused_by_commands_that_do_not_read_it() {
    for (argv, name) in [
        (vec!["cw", "--local", "login"], "login"),
        (vec!["cw", "--cloud", "whoami"], "whoami"),
        (vec!["cw", "--local", "upgrade", "status"], "upgrade"),
        (vec!["cw", "--cloud", "help"], "help"),
    ] {
        let matches = crate::cli_command().try_get_matches_from(argv.clone()).unwrap();
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        let error = crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            cli.placement().unwrap()
        )
        .unwrap_err();
        let flag = if argv.contains(&"--local") { "--local" } else { "--cloud" };
        assert_eq!(error.to_string(), format!("the {flag} flag does not apply to `cw {name}`"));
    }
    for argv in [
        vec!["cw", "run", "--cloud", "claude", "--in", "app"],
        vec!["cw", "--local", "run", "--in", "app", "--", "true"],
        vec!["cw", "--local", "attach", "app"],
        vec!["cw", "attach", "--session", "coding", "--cloud"],
        vec!["cw", "--cloud", "shell", "app"],
        vec!["cw", "--local", "send", "--session", "coding", "text"],
        vec!["cw", "--local", "wait", "--session", "coding"],
        vec!["cw", "--cloud", "vscode", "app"],
        vec!["cw", "--local", "desktop", "app"],
        vec!["cw", "desktop", "app", "--cloud", "--status"],
        vec!["cw", "--local", "stop", "app"],
        vec!["cw", "stop", "app", "--cloud"],
        vec!["cw", "--cloud", "credentials", "list"],
        vec!["cw", "secrets", "--local", "--user", "list"],
        vec!["cw", "--local", "use", "app"],
        vec!["cw", "--cloud", "prune"],
        vec!["cw", "--cloud", "audit", "app"],
        vec!["cw", "audit", "--cloud", "app"],
        vec!["cw", "--local", "audit", "app"],
        vec!["cw", "--local", "feedback", "works", "--yes"],
    ] {
        let matches = crate::cli_command().try_get_matches_from(argv.clone()).unwrap();
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            cli.placement().unwrap()
        )
        .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    }
    // The managed session controls, which exist only on Unix, read it too.
    #[cfg(unix)]
    for argv in [
        vec!["cw", "--cloud", "interrupt", "--session", "review"],
        vec!["cw", "--local", "steer", "app", "review", "text"],
    ] {
        let matches = crate::cli_command().try_get_matches_from(argv.clone()).unwrap();
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            cli.placement().unwrap()
        )
        .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    }
}

#[test]
fn retired_env_routes_keep_only_the_exact_updater_handoff() {
    use crate::commands::flat::{RetiredEnvRoute, retired_env_route};
    fn route(argv: &[&str]) -> RetiredEnvRoute {
        let cli = Cli::try_parse_from(argv).unwrap();
        let placement = cli.placement().unwrap();
        let Command::Env(args) = cli.command else {
            panic!("expected the hidden env route for {argv:?}");
        };
        let raw: Vec<std::ffi::OsString> = argv.iter().map(Into::into).collect();
        retired_env_route(&raw, placement, &args.arguments)
    }
    // Exactly the argv every updater since #2870 runs, in both directions.
    assert_eq!(
        route(&["cw", "env", "--local", "upgrade", "--help"]),
        RetiredEnvRoute::HandoffProbe
    );
    assert_eq!(
        route(&["cw", "env", "--local", "upgrade", "--after-update"]),
        RetiredEnvRoute::Handoff { yes: false }
    );
    assert_eq!(
        route(&["cw", "env", "--local", "upgrade", "--after-update", "--yes"]),
        RetiredEnvRoute::Handoff { yes: true }
    );
    for (argv, replacement) in [
        (vec!["cw", "env", "stop", "app"], "`cw stop app`"),
        (vec!["cw", "env", "list"], "`cw ls`"),
        (vec!["cw", "env", "--cloud", "list", "--output", "json"], "`cw --cloud ls --output json`"),
        (vec!["cw", "env", "--local", "upgrade"], "`cw upgrade --vms`"),
        (vec!["cw", "env", "upgrade", "--after-update"], "`cw upgrade --vms`"),
        (vec!["cw", "env", "--local", "upgrade", "--yes", "--after-update"], "`cw upgrade --vms`"),
        (vec!["cw", "--local", "env", "upgrade", "--help"], "`cw upgrade --vms`"),
        (vec!["cw", "env", "logs", "app"], "`cw logs app --setup`"),
        (vec!["cw", "env", "port", "add", "3000", "--env", "app"], "`cw ports app --publish 3000`"),
        (vec!["cw", "env", "port", "rm", "3000", "-e", "app"], "`cw ports app --unpublish 3000`"),
        (vec!["cw", "env", "--local", "port", "ls"], "`cw --local ports ENV`"),
        (vec!["cw", "env", "create", "--local", "--name", "my app"], "`cw create --local --name \"my app\"`"),
        (vec!["cw", "env"], "the top-level environment commands (`cw help`)"),
        (vec!["cw", "env", "--help"], "the top-level environment commands (`cw help --all`)"),
        (vec!["cw", "env", "bogus"], "the top-level environment commands (`cw help --all`)"),
    ] {
        assert_eq!(
            route(&argv),
            RetiredEnvRoute::Refused(format!("`cw env` was removed; use {replacement}")),
            "{argv:?}"
        );
    }
    // The hidden route stays out of every help.
    for all in [false, true] {
        let help = crate::cli_command_with(all).render_help().to_string();
        assert!(!help.lines().any(|line| line.trim_start().starts_with("env ")));
    }
}

#[test]
fn orchestration_arguments_preserve_terminal_and_semantic_boundaries() {
    let Command::Run(args) = Cli::try_parse_from([
        "cw",
        "run",
        "--name",
        "lead",
        "--agent",
        "codex",
        "--model",
        "gpt-6.1-sol",
        "--effort",
        "max",
        "--detach",
    ])
    .unwrap()
    .command
    else {
        panic!("run expected");
    };
    assert_eq!(args.name.as_deref(), Some("lead"));
    assert_eq!(args.agent.as_deref(), Some("codex"));
    assert!(args.command.is_empty());
    assert!(Cli::try_parse_from(["cw", "run", "--agent", "codex", "--", "sh"]).is_err());
    let Command::Send(args) = Cli::try_parse_from([
        "cw",
        "send",
        "host-team",
        "--session",
        "shell",
        "partial",
        "--no-newline",
    ])
    .unwrap()
    .command
    else {
        panic!("send expected");
    };
    assert_eq!(args.first.as_deref(), Some("host-team"));
    assert_eq!(args.second.as_deref(), Some("partial"));
    assert_eq!(args.session.as_deref(), Some("shell"));
    assert!(args.no_newline);
    assert!(
        Cli::try_parse_from(["cw", "send", "--session", "shell", "--no-newline", "--key", "ctrl-c"])
            .is_err()
    );
    // The inventory filters parse beside ENV and are refused before any lookup.
    assert!(Cli::try_parse_from(["cw", "ls", "--all", "host-team"]).is_ok());
}

#[tokio::test]
async fn wait_for_a_message_explains_that_its_id_names_the_session() {
    let Command::Wait(args) =
        Cli::try_parse_from(["cw", "wait", "builder", "--session", "shell", "--message", "task-id"])
            .unwrap()
            .command
    else {
        panic!("wait expected");
    };
    let error = handle_wait_command(&no_placement(), args).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "a message ID already names its session; run `cw wait --message task-id` without --session"
    );
}

#[tokio::test]
async fn wait_for_a_message_accepts_cloud_placement_and_optional_env() {
    for argv in [
        vec!["cw", "--cloud", "wait", "--message", "not-a-uuid"],
        vec!["cw", "--local", "wait", "--message", "not-a-uuid"],
        vec!["cw", "wait", "builder", "--message", "not-a-uuid"],
        vec!["cw", "--cloud", "wait", "builder", "--message", "not-a-uuid"],
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap();
        let globals = Globals {
            placement: cli.placement().unwrap(),
            ..no_placement()
        };
        let Command::Wait(args) = cli.command else {
            panic!("wait expected for {argv:?}");
        };
        assert!(
            wait_selection(&args).unwrap().is_none(),
            "wait_selection should accept {argv:?}"
        );
        let error = handle_wait_command(&globals, args).await.unwrap_err();
        assert!(
            error.to_string().contains("managed message \"not-a-uuid\" not found"),
            "expected flag validation to pass and reach message lookup for {argv:?}, got: {error}"
        );
    }
}

#[test]
fn logs_output_filter_renders_managed_agent_events_across_chunks_and_strips_ansi() {
    let mut filter = crate::commands::sessions::LogsOutputFilter::default();
    let mut rendered = Vec::new();
    let chunks: &[&[u8]] = &[
        b"\x1b[32mcw agent driver: ready\x1b[0m\n",
        b"\x1eCW_AG",
        b"ENT_V1 {\"v\":1,\"t\":\"turn_start\",\"msg\":\"m1\"}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"usage\",\"used\":100,\"size\":2000}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"Hello \"}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"world\"}\r\n",
        b"cw agent driver: says: ok\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"!\"}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"tool_start\",\"msg\":\"m1\",\"id\":\"t1\",\"kind\":\"run\",\"label\":\"Ran cargo test\"}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"tool_end\",\"msg\":\"m1\",\"id\":\"t1\",\"ok\":true,\"summary\":\"ok\"}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"tool_end\",\"msg\":\"m1\",\"id\":\"t2\",\"label\":\"Ran build\",\"ok\":false,\"summary\":\"exit 1\"}\n",
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_end\",\"msg\":\"m1\",\"state\":\"completed\"}\n",
    ];
    for chunk in chunks {
        rendered.extend_from_slice(&filter.process(chunk));
    }
    rendered.extend_from_slice(&filter.finish());
    let text = String::from_utf8(rendered).expect("utf-8");
    assert_eq!(
        text,
        "cw agent driver: ready\nHello world!\n[tool] Ran cargo test\n[tool error] Ran build: exit 1\n"
    );
}

#[test]
fn logs_output_filter_prints_managed_reply_once_across_full_turn() {
    let raw = concat!(
        "cw agent driver: message 11111111-1111-4111-8111-111111111111 running: [Mesh message]\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_start\",\"msg\":\"11111111-1111-4111-8111-111111111111\"}\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"delta\",\"msg\":\"11111111-1111-4111-8111-111111111111\",\"text\":\"pong\"}\n",
        "cw agent driver: says: pong\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_end\",\"msg\":\"11111111-1111-4111-8111-111111111111\",\"state\":\"completed\"}\n",
        "cw agent driver: message 11111111-1111-4111-8111-111111111111 completed\n",
        "pong\n",
    );

    // Whole-buffer pass and 1-byte chunked pass must produce identical output with `pong` once.
    for chunk_size in [raw.len(), 1] {
        let mut filter = crate::commands::sessions::LogsOutputFilter::default();
        let mut rendered = Vec::new();
        for chunk in raw.as_bytes().chunks(chunk_size) {
            rendered.extend_from_slice(&filter.process(chunk));
        }
        rendered.extend_from_slice(&filter.finish());
        let text = String::from_utf8(rendered).expect("utf-8");
        assert_eq!(
            text,
            concat!(
                "cw agent driver: message 11111111-1111-4111-8111-111111111111 running: [Mesh message]\n",
                "pong\n",
                "cw agent driver: message 11111111-1111-4111-8111-111111111111 completed\n",
            ),
            "chunk_size={chunk_size}"
        );
        assert_eq!(text.matches("pong").count(), 1, "chunk_size={chunk_size}: {text}");
    }

    // Legacy logs without CW_AGENT_V1 events keep driver lines intact.
    let mut legacy = crate::commands::sessions::LogsOutputFilter::default();
    let legacy_raw = b"cw agent driver: says: legacy reply\nlegacy reply\n";
    let mut legacy_out = legacy.process(legacy_raw);
    legacy_out.extend_from_slice(&legacy.finish());
    assert_eq!(
        String::from_utf8(legacy_out).unwrap(),
        "cw agent driver: says: legacy reply\nlegacy reply\n"
    );
}

#[test]
fn logs_output_filter_dedupes_multiline_pty_crlf_trailing_reply() {
    let raw = concat!(
        "cw agent driver: message 22222222-2222-4222-8222-222222222222 running: [Mesh message]\r\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_start\",\"msg\":\"22222222-2222-4222-8222-222222222222\"}\r\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"delta\",\"msg\":\"22222222-2222-4222-8222-222222222222\",\"text\":\"line one\\nline two\"}\r\n",
        "cw agent driver: says: line one line two\r\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_end\",\"msg\":\"22222222-2222-4222-8222-222222222222\",\"state\":\"completed\"}\r\n",
        "cw agent driver: message 22222222-2222-4222-8222-222222222222 completed\r\n",
        "line one\r\nline two\r\n",
    );

    for chunk_size in [raw.len(), 1] {
        let mut filter = crate::commands::sessions::LogsOutputFilter::default();
        let mut rendered = Vec::new();
        for chunk in raw.as_bytes().chunks(chunk_size) {
            rendered.extend_from_slice(&filter.process(chunk));
        }
        rendered.extend_from_slice(&filter.finish());
        let text = String::from_utf8(rendered).expect("utf-8");
        assert_eq!(text.matches("line one").count(), 1, "chunk_size={chunk_size}: {text}");
        assert_eq!(text.matches("line two").count(), 1, "chunk_size={chunk_size}: {text}");
        assert!(!text.contains("cw agent driver: says:"), "chunk_size={chunk_size}: {text}");
    }
}

#[test]
fn logs_output_filter_dedupes_stderr_before_stdout_reordered_turn() {
    // Reproduces real PTY stdout/stderr interleaving where stderr `completed`
    // and legacy `eprintln!("{reply}")` arrive before buffered stdout
    // `CW_AGENT_V1` events flush.
    let raw = concat!(
        "cw agent driver: message 33333333-3333-4333-8333-333333333333 running: [Mesh message]\r\n",
        "cw agent driver: message 33333333-3333-4333-8333-333333333333 completed\r\n",
        "RESULT:[Mesh message 3333]\r\nmesh-pong\r\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_start\",\"msg\":\"33333333-3333-4333-8333-333333333333\"}\r\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"delta\",\"msg\":\"33333333-3333-4333-8333-333333333333\",\"text\":\"RESULT:[Mesh message 3333]\\nmesh-pong\"}\r\n",
        "\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_end\",\"msg\":\"33333333-3333-4333-8333-333333333333\",\"state\":\"completed\"}\r\n",
    );

    for chunk_size in [raw.len(), 1] {
        let mut filter = crate::commands::sessions::LogsOutputFilter::default();
        let mut rendered = Vec::new();
        for chunk in raw.as_bytes().chunks(chunk_size) {
            rendered.extend_from_slice(&filter.process(chunk));
        }
        rendered.extend_from_slice(&filter.finish());
        let text = String::from_utf8(rendered).expect("utf-8");
        assert_eq!(
            text.matches("RESULT:[Mesh message 3333]").count(),
            1,
            "chunk_size={chunk_size}: {text}"
        );
        assert_eq!(text.matches("mesh-pong").count(), 1, "chunk_size={chunk_size}: {text}");
    }
}

/// A Mac host cannot be a member: Codewire has no public macOS API to keep
#[cfg(unix)]
#[test]
fn host_creation_is_explicit_and_rejects_vm_or_provider_projection_options() {
    let cli = Cli::try_parse_from([
        "cw", "create", "--local", "--type", "host", "--name", "team", "--path", ".",
    ])
    .unwrap();
    let placement = cli.placement().unwrap();
    let (_, _, EnvCommand::Create(create)) = env_operation(cli) else {
        panic!("create expected");
    };
    assert_eq!(create.environment_type, EnvironmentTypeArg::Host);
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        assert!(
            validate_host_create(&create, placement)
                .unwrap_err()
                .to_string()
                .contains("supported on Linux and macOS")
        );
        return;
    }
    validate_host_create(&create, placement).unwrap();
    assert!(validate_host_create(&create, Some(EnvironmentPlacement::Platform)).is_err());
    for option in ["--image", "--backend", "--profile", "--secrets"] {
        let cli = Cli::try_parse_from([
            "cw", "create", "--local", "--type", "host", "--name", "team", option, "native",
        ])
        .unwrap();
        let placement = cli.placement().unwrap();
        let (_, _, EnvCommand::Create(create)) = env_operation(cli) else {
            panic!("create expected");
        };
        assert!(validate_host_create(&create, placement).is_err());
    }

    // Bare --type host attaching to a Mesh network requires explicit --access / --network-access (#7478).
    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "--local",
        "--type",
        "host",
        "--name",
        "team",
        "--network",
        "cloud:team-net",
    ])
    .unwrap();
    let placement = cli.placement().unwrap();
    let (_, _, EnvCommand::Create(create)) = env_operation(cli) else {
        panic!("create expected");
    };
    assert!(
        validate_host_create(&create, placement)
            .unwrap_err()
            .to_string()
            .contains("explicit --access")
    );

    let cli = Cli::try_parse_from([
        "cw",
        "create",
        "--local",
        "--type",
        "host",
        "--name",
        "team",
        "--access",
        "managed",
    ])
    .unwrap();
    let placement = cli.placement().unwrap();
    let (_, _, EnvCommand::Create(create)) = env_operation(cli) else {
        panic!("create expected");
    };
    assert!(
        validate_host_create(&create, placement)
            .unwrap_err()
            .to_string()
            .contains("requires --network")
    );

    for (flag, level) in [
        ("--access", "managed"),
        ("--network-access", "commands"),
        ("--access", "ports"),
    ] {
        let cli = Cli::try_parse_from([
            "cw",
            "create",
            "--local",
            "--type",
            "host",
            "--name",
            "team",
            "--network",
            "cloud:team-net",
            flag,
            level,
        ])
        .unwrap();
        let placement = cli.placement().unwrap();
        let (_, _, EnvCommand::Create(create)) = env_operation(cli) else {
            panic!("create expected");
        };
        validate_host_create(&create, placement).unwrap();
    }
}

#[test]
fn foreground_run_fails_closed_on_session_exit_status() {
    let session = EnvironmentSessionView {
        name: String::new(),
        parent_session_id: String::new(),
        started_at: String::new(),
        cleanup_unknown: false,
        launch_generation: 1,
        session_id: "session-1".to_string(),
        state: "Exited".to_string(),
        command: vec!["false".to_string()],
        working_dir: LOCAL_WORKSPACE_PATH.to_string(),
        pty: false,
        exit_code: Some(42),
        output_end_offset: 0,
        output_start_offset: 0,
        status_message: String::new(),
        program_status: None,
    };
    assert_eq!(
        ensure_environment_session_succeeded(&session)
            .unwrap_err()
            .to_string(),
        "session exited with code 42"
    );

    let mut success = session.clone();
    success.exit_code = Some(0);
    ensure_environment_session_succeeded(&success).unwrap();
    let mut uncertain = success.clone();
    uncertain.cleanup_unknown = true;
    assert!(ensure_environment_session_succeeded(&uncertain).is_err());
    uncertain.cleanup_unknown = false;
    uncertain.state = "Interrupted".into();
    assert!(ensure_environment_session_succeeded(&uncertain).is_err());

    let mut missing = session;
    missing.exit_code = None;
    missing.status_message = "worker disconnected".to_string();
    assert_eq!(
        ensure_environment_session_succeeded(&missing)
            .unwrap_err()
            .to_string(),
        "session reached terminal state Exited without an exit code: worker disconnected"
    );
}

#[test]
fn an_exact_session_id_wins_over_another_sessions_name() {
    let first = EnvironmentSessionView {
        session_id: "session-other".into(),
        name: "session-real".into(),
        parent_session_id: String::new(),
        started_at: String::new(),
        cleanup_unknown: false,
        launch_generation: 1,
        state: "Running".into(),
        command: vec!["sh".into()],
        working_dir: "/workspace".into(),
        pty: false,
        exit_code: None,
        output_end_offset: 0,
        output_start_offset: 0,
        status_message: String::new(),
        program_status: None,
    };
    let mut real = first.clone();
    real.session_id = "session-real".into();
    real.name = "real".into();
    let views = vec![first, real];
    assert_eq!(
        requested_environment_session(&views, "session-real")
            .unwrap()
            .session_id,
        "session-real"
    );
}

#[test]
fn a_deleted_session_id_never_selects_a_replacement_with_that_name() {
    let old = "session-8fc6e44a-047a-4e65-8e56-26df709fee44";
    let replacement = EnvironmentSessionView {
        session_id: "session-d52a6f57-0f19-4b8c-b89b-b941abfc90b3".into(),
        name: old.into(),
        parent_session_id: String::new(),
        started_at: String::new(),
        cleanup_unknown: false,
        launch_generation: 1,
        state: "Running".into(),
        command: vec!["sh".into()],
        working_dir: "/workspace".into(),
        pty: false,
        exit_code: None,
        output_end_offset: 0,
        output_start_offset: 0,
        status_message: String::new(),
        program_status: None,
    };
    let views = [replacement];
    assert!(requested_environment_session(&views, old).is_none());
    assert_eq!(
        requested_environment_session(&views, &views[0].session_id)
            .unwrap()
            .session_id,
        views[0].session_id
    );
    let mut named = views[0].clone();
    named.name = "worker".into();
    assert!(requested_environment_session(&[named], "worker").is_some());
}
