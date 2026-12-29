// Command-tree regression tests for `-o`/`--output json` consistency and
// `--cloud` / `--local` placement scope on cloud-only commands (#9006).

#[test]
fn cli_command_tree_has_no_flag_collisions() {
    use clap::CommandFactory as _;
    Cli::command().debug_assert();
}

#[test]
fn every_structured_output_command_accepts_short_o_and_long_output_json() {
    use clap::CommandFactory as _;

    fn walk(cmd: &clap::Command, path: &mut Vec<String>, checked: &mut usize, failures: &mut Vec<String>) {
        if cmd.is_hide_set() {
            return;
        }
        let full_path = path.join(" ");
        let output_arg = cmd.get_arguments().find(|arg| arg.get_long() == Some("output"));
        let json_arg = cmd.get_arguments().find(|arg| arg.get_long() == Some("json"));

        if full_path == "cw artifacts download" {
            match output_arg {
                Some(arg) => {
                    if arg.get_short() != Some('o') {
                        failures.push(format!("{full_path}: --output must preserve -o <path>"));
                    }
                    let values: Vec<_> = arg
                        .get_possible_values()
                        .into_iter()
                        .map(|v| v.get_name().to_owned())
                        .collect();
                    if values.iter().any(|v| v == "json") {
                        failures.push(format!(
                            "{full_path}: -o/--output must stay a file path, not OutputFormat"
                        ));
                    }
                }
                None => failures.push(format!("{full_path}: missing -o/--output <path>")),
            }
            if json_arg.is_none() {
                failures.push(format!("{full_path}: missing --json flag"));
            }
        } else {
            if let Some(arg) = output_arg {
                *checked += 1;
                if arg.get_short() != Some('o') {
                    failures.push(format!("{full_path}: --output is missing short = 'o'"));
                }
                let values: Vec<_> = arg
                    .get_possible_values()
                    .into_iter()
                    .map(|v| v.get_name().to_owned())
                    .collect();
                if !values.iter().any(|v| v == "json") || !values.iter().any(|v| v == "text") {
                    failures.push(format!(
                        "{full_path}: --output does not accept text/json (got {values:?})"
                    ));
                }
            }
            if json_arg.is_some() && output_arg.is_none() {
                failures.push(format!(
                    "{full_path}: has --json without standardized -o/--output json"
                ));
            }
        }

        for sub in cmd.get_subcommands() {
            path.push(sub.get_name().to_owned());
            walk(sub, path, checked, failures);
            path.pop();
        }
    }

    let root = Cli::command();
    let mut path = vec!["cw".to_owned()];
    let mut checked = 0usize;
    let mut failures = Vec::new();
    walk(&root, &mut path, &mut checked, &mut failures);

    assert!(
        failures.is_empty(),
        "CLI output flag inconsistencies:\n{}",
        failures.join("\n")
    );
    assert!(
        checked >= 70,
        "expected to verify at least 70 commands with -o/--output, verified {checked}"
    );
}

#[test]
fn representative_commands_parse_short_o_json_and_long_output_json() {
    for argv in [
        vec!["cw", "cost", "-o", "json"],
        vec!["cw", "cost", "--output", "json"],
        vec!["cw", "--cloud", "cost", "-o", "json"],
        vec!["cw", "ls", "-o", "json"],
        vec!["cw", "ls", "--output", "json"],
        vec!["cw", "ports", "app", "-o", "json"],
        vec!["cw", "snapshot", "ls", "-o", "json"],
        vec!["cw", "snapshot", "create", "app", "-o", "json"],
        vec!["cw", "snapshot", "rm", "snap-1", "-o", "json"],
        vec!["cw", "resize", "app", "--cpu", "4", "-o", "json"],
        vec!["cw", "rm", "app", "-y", "-o", "json"],
        vec!["cw", "current", "-o", "json"],
        vec!["cw", "policy", "ls", "-o", "json"],
        vec!["cw", "policy", "log", "app", "-o", "json"],
        vec!["cw", "secrets", "list", "-o", "json"],
        vec!["cw", "secrets", "preview", "-o", "json"],
        vec!["cw", "audit", "app", "-o", "json"],
        vec!["cw", "org", "list", "-o", "json"],
        vec!["cw", "org", "members", "-o", "json"],
        vec!["cw", "org", "invitations", "-o", "json"],
        vec!["cw", "update", "app", "-y", "-o", "json"],
        vec!["cw", "artifacts", "publish", "report.txt", "-o", "json"],
        vec!["cw", "artifacts", "publish", "report.txt", "--json"],
        vec!["cw", "artifacts", "list", "-o", "json"],
        vec!["cw", "artifacts", "list", "--json"],
        vec!["cw", "artifacts", "share", "art_1", "--access", "org", "-o", "json"],
        vec!["cw", "artifacts", "share", "art_1", "--access", "org", "--json"],
        vec!["cw", "browser", "ls", "-o", "json"],
        vec!["cw", "browser", "ls", "--json"],
        vec!["cw", "browser", "create", "-o", "json"],
        vec!["cw", "upgrade", "status", "-o", "json"],
        vec!["cw", "upgrade", "status", "--json"],
        vec!["cw", "install", "--managed", "-o", "json"],
        vec!["cw", "install", "--managed", "--json"],
        vec!["cw", "doctor", "-o", "json"],
        vec!["cw", "retry", "app", "-o", "json"],
        vec!["cw", "create", "--cloud", "-o", "json"],
        vec!["cw", "start", "app", "-o", "json"],
        vec!["cw", "suspend", "app", "-o", "json"],
        vec!["cw", "resume", "app", "-o", "json"],
        vec!["cw", "hibernate", "app", "-o", "json"],
        vec!["cw", "credentials", "add", "github", "-o", "json"],
        vec!["cw", "credentials", "connect", "github", "-o", "json"],
        vec!["cw", "credentials", "revoke", "cred", "-y", "-o", "json"],
        vec!["cw", "runtime", "capabilities", "-o", "json"],
        vec!["cw", "runtime", "capabilities", "--output", "json"],
        vec!["cw", "runtime", "probe", "-o", "json"],
        vec!["cw", "runtime", "probe", "--output", "json"],
    ] {
        let matches = crate::cli_command()
            .try_get_matches_from(argv.clone())
            .unwrap_or_else(|err| panic!("{argv:?} failed to parse: {err}"));
        assert!(
            crate::command_line::requested_json_output(&matches),
            "{argv:?}: requested_json_output should be true"
        );
    }

    // `cw artifacts download` preserves `-o <path>` while accepting `--json`.
    let cli = Cli::try_parse_from([
        "cw",
        "artifacts",
        "download",
        "art_123",
        "-o",
        "/tmp/out.bin",
        "--json",
    ])
    .unwrap();
    let Command::Artifacts {
        command: ArtifactsCommand::Download(args),
    } = cli.command
    else {
        panic!("expected artifacts download");
    };
    assert_eq!(args.output, Some(std::path::PathBuf::from("/tmp/out.bin")));
    assert!(args.json);
}

#[test]
fn cloud_only_commands_accept_cloud_and_refuse_local() {
    let cases: &[(&[&str], &str)] = &[
        (&["cost", "-o", "json"], "cost"),
        (&["artifacts", "list", "-o", "json"], "artifacts"),
        (&["cache", "status", "-o", "json"], "cache"),
        (&["preset", "list"], "preset"),
        (&["api-keys", "list", "-o", "json"], "api-keys"),
        (&["org", "list", "-o", "json"], "org"),
        (&["identity", "audience", "list", "-o", "json"], "identity"),
        (&["browser", "ls", "-o", "json"], "browser"),
        (&["tailscale", "connections", "-o", "json"], "tailscale"),
        (&["host", "status", "-o", "json"], "host"),
        (&["hosts", "-o", "json"], "hosts"),
    ];

    for (args, expected_name) in cases {
        let mut cloud_before = vec!["cw", "--cloud"];
        cloud_before.extend_from_slice(args);
        let matches = crate::cli_command()
            .try_get_matches_from(cloud_before.clone())
            .unwrap_or_else(|err| panic!("{cloud_before:?}: {err}"));
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            cli.placement().unwrap(),
        )
        .unwrap_or_else(|err| panic!("{cloud_before:?} should accept --cloud: {err}"));

        let mut cloud_after = vec!["cw"];
        cloud_after.extend_from_slice(args);
        cloud_after.push("--cloud");
        let matches = crate::cli_command()
            .try_get_matches_from(cloud_after.clone())
            .unwrap_or_else(|err| panic!("{cloud_after:?}: {err}"));
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            cli.placement().unwrap(),
        )
        .unwrap_or_else(|err| panic!("{cloud_after:?} should accept --cloud: {err}"));

        let mut local_before = vec!["cw", "--local"];
        local_before.extend_from_slice(args);
        let matches = crate::cli_command()
            .try_get_matches_from(local_before.clone())
            .unwrap_or_else(|err| panic!("{local_before:?}: {err}"));
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        let err = crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            cli.placement().unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("`cw {expected_name}` targets Codewire Cloud only; --local does not apply"),
            "{local_before:?}"
        );
    }
}
