use std::ffi::OsString;

use clap::{Arg, Command};
use clap_complete::ArgValueCompleter;

use super::*;
use crate::commands::DoctorStatus;

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn the_registration_script_names_the_cw_that_wrote_it_and_the_cw_variable() {
    for shell in [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
    ] {
        let script = String::from_utf8(registration_script(shell).unwrap()).unwrap();
        assert_eq!(written_by(&script), Some(cli_version()), "{}", shell.name());
        assert!(script.contains(COMPLETE_VAR), "{}", shell.name());
        assert!(
            !script.contains("COMPLETE=") || script.contains("CW_COMPLETE"),
            "{}: only the cw variable may trigger completion",
            shell.name()
        );
    }
}

#[test]
fn zsh_keeps_compdef_as_its_first_line() {
    let script = String::from_utf8(registration_script(CompletionShell::Zsh).unwrap()).unwrap();
    assert!(script.starts_with("#compdef cw\n"), "{script}");
    assert_eq!(written_by(&script), Some(cli_version()));
    assert!(
        script.contains("function _clap_dynamic_completer_cw()")
            && script.contains("if [[ \"${funcstack[1]:-}\" == \"_cw\" ]]; then"),
        "autoloaded _cw must dispatch on the first Tab press:\n{script}"
    );
}

#[test]
fn a_file_cw_did_not_write_names_no_version() {
    assert_eq!(written_by("#compdef cw\n_cw() {}\n"), None);
    assert_eq!(written_by(""), None);
}

#[test]
fn the_words_before_the_cursor_follow_the_dashes_and_leave_out_the_program() {
    let argv = args(&["cw", "--", "cw", "--cloud", "attach", "fa"]);
    assert_eq!(
        words_before_cursor_of(argv.clone(), Some("3")),
        ["--cloud", "attach"]
    );
    assert_eq!(
        words_before_cursor_of(argv.clone(), Some("1")),
        Vec::<String>::new()
    );
    // fish passes no index: the word being completed is the last.
    assert_eq!(words_before_cursor_of(argv, None), ["--cloud", "attach"]);
}

/// Arguments found by what they say about themselves, not by the rule
/// `completer_for` attaches the completer by: an ID or value name that
/// mentions an environment, or help that asks for one.
fn mentions_an_environment(argument: &Arg) -> bool {
    let help = argument
        .get_help()
        .map(ToString::to_string)
        .unwrap_or_default();
    argument.get_id().as_str().contains("environment")
        || argument
            .get_value_names()
            .unwrap_or_default()
            .iter()
            .any(|name| name.as_str().starts_with("ENV"))
        || help.to_lowercase().contains("environment name")
}

/// Arguments that mention an environment and take something else: free text,
/// or a value that is not an environment's name. Each entry is `command
/// argument-id`. A new argument that is not here and has no completer fails
/// the test below.
const NOT_AN_ENVIRONMENT: &[&str] = &[
    // A name being chosen for an environment that does not exist yet.
    "init name",
    "create name",
    "move name",
    // The kind of environment, not a name.
    "ls environment_type",
    "create environment_type",
    // `[ENV] TEXT`: free text, and `cw msg` offers no environment until #5085
    // splits the argument.
    "msg positionals",
    "steer positionals",
    "report positionals",
    // The hidden roles cw starts itself, given an ID by the process that runs
    // them; nobody types these.
    "__native-runner environment_id",
    "__native-network-worker environment_id",
    "__native-egress-broker environment_id",
    "__native-mesh-transport environment_id",
    "__native-mesh-enrollment-broker environment_id",
    "__native-mesh-peer-bridge environment_id",
    "__local-credential-broker environment_id",
    "__local-credential-broker environment_generation",
    "__local-credential-broker environment_name",
];

fn walk<'a>(command: &'a Command, visit: &mut impl FnMut(&'a Command, &'a Arg)) {
    for argument in command.get_arguments() {
        visit(command, argument);
    }
    for subcommand in command.get_subcommands() {
        walk(subcommand, visit);
    }
}

#[test]
fn every_argument_that_names_an_environment_has_the_completer() {
    let tree = command_with_completers();
    let (mut with, mut without) = (0, Vec::new());
    walk(&tree, &mut |command, argument| {
        if !mentions_an_environment(argument) {
            return;
        }
        let label = format!("{} {}", command.get_name(), argument.get_id());
        let completed = argument.get::<ArgValueCompleter>().is_some();
        let excused = NOT_AN_ENVIRONMENT.contains(&label.as_str());
        match (completed, excused) {
            (true, false) => with += 1,
            (false, true) => {}
            (true, true) => panic!("{label} is listed as not an environment but has the completer"),
            (false, false) => without.push(label),
        }
    });
    assert!(
        with > 30,
        "found only {with} completed environment arguments"
    );
    assert!(
        without.is_empty(),
        "named an environment, no completer, not listed: {without:?}"
    );
}

#[test]
fn free_text_has_no_completer() {
    let tree = command_with_completers();
    let mut checked = Vec::new();
    walk(&tree, &mut |command, argument| {
        let free_text = argument.is_last_set()
            || command.is_trailing_var_arg_set()
            || argument
                .get_value_names()
                .unwrap_or_default()
                .iter()
                .any(|name| matches!(name.as_str(), "ENV_AND_TEXT" | "TEXT" | "COMMAND"));
        if free_text {
            checked.push(format!("{} {}", command.get_name(), argument.get_id()));
            assert!(
                argument.get::<ArgValueCompleter>().is_none(),
                "{} {} is free text and must complete nothing",
                command.get_name(),
                argument.get_id()
            );
        }
    });
    assert!(
        checked.iter().any(|label| label.starts_with("msg ")),
        "cw msg's message words were not found: {checked:?}"
    );
    assert!(
        checked.iter().any(|label| label.starts_with("exec ")),
        "cw exec's command was not found: {checked:?}"
    );
}

#[test]
fn doctor_says_when_the_installed_completion_needs_a_reinstall() {
    let missing = missing_file_check(CompletionShell::Zsh);
    assert_eq!(missing.status, DoctorStatus::Warn);
    assert!(
        missing.detail.contains("not installed")
            && missing.detail.contains("`cw completion --install`"),
        "{}",
        missing.detail
    );

    let path = std::path::Path::new("/home/u/.zfunc/_cw");
    let current = String::from_utf8(registration_script(CompletionShell::Zsh).unwrap()).unwrap();
    let ok = file_check(CompletionShell::Zsh, path, &current);
    assert_eq!(ok.status, DoctorStatus::Ok, "{}", ok.detail);
    assert!(
        ok.detail.contains("installed") && ok.detail.contains("names"),
        "{}",
        ok.detail
    );

    let older = current.replace(
        &format!("written by cw {}", cli_version()),
        "written by cw 0.0.1",
    );
    let stale = file_check(CompletionShell::Zsh, path, &older);
    assert_eq!(stale.status, DoctorStatus::Warn);
    assert!(
        stale.detail.contains("written by cw 0.0.1")
            && stale
                .detail
                .contains(&format!("this is cw {}", cli_version()))
            && stale.detail.contains("`cw completion --install`"),
        "{}",
        stale.detail
    );

    let static_script = file_check(CompletionShell::Zsh, path, "#compdef cw\n_cw() {}\n");
    assert_eq!(static_script.status, DoctorStatus::Warn);
    assert!(
        static_script.detail.contains("commands and flags only")
            && static_script.detail.contains("`cw completion --install`"),
        "{}",
        static_script.detail
    );

    // When an unwritable system static script coexists with a user-installed
    // dynamic file (`~/.zfunc/_cw`), doctor reports the user file instead of
    // sticking on the old system static script.
    let system_path = std::path::Path::new("/usr/local/share/zsh/site-functions/_cw");
    let shadowed_ok = check_installed_files(
        CompletionShell::Zsh,
        &[(system_path, "#compdef cw\n_cw() {}\n"), (path, &current)],
    );
    assert_eq!(
        shadowed_ok.status,
        DoctorStatus::Ok,
        "{}",
        shadowed_ok.detail
    );
    assert!(
        shadowed_ok.detail.contains(".zfunc/_cw"),
        "{}",
        shadowed_ok.detail
    );

    let shadowed_stale = check_installed_files(
        CompletionShell::Zsh,
        &[(system_path, "#compdef cw\n_cw() {}\n"), (path, &older)],
    );
    assert_eq!(shadowed_stale.status, DoctorStatus::Warn);
    assert!(
        shadowed_stale.detail.contains(".zfunc/_cw")
            && shadowed_stale.detail.contains("written by cw 0.0.1"),
        "{}",
        shadowed_stale.detail
    );

    let empty = check_installed_files(CompletionShell::Zsh, &[]);
    assert_eq!(empty.status, DoctorStatus::Warn);
    assert!(
        empty.detail.contains("not installed")
            && empty.detail.contains("`cw completion --install`"),
        "{}",
        empty.detail
    );
}

#[test]
fn the_watchdog_ends_a_stalled_answer_with_success() {
    // The child arms a short watchdog and then stalls for far longer; the
    // parent sees it end well before that, with success and so no suggestions.
    if std::env::var_os("CW_WATCHDOG_TEST_CHILD").is_some() {
        end_the_answer_after(Duration::from_millis(100));
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let started = std::time::Instant::now();
    let status = crate::process::command(std::env::current_exe().unwrap(), &[])
        .args([
            "--exact",
            "completion::tests::the_watchdog_ends_a_stalled_answer_with_success",
        ])
        .env("CW_WATCHDOG_TEST_CHILD", "1")
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_private_role_is_never_a_completion_request() {
    assert!(is_private_role(std::ffi::OsStr::new("__native-runner")));
    assert!(is_private_role(std::ffi::OsStr::new("__hosted-exec")));
    // A completion request passes `--` first, then the words.
    assert!(!is_private_role(std::ffi::OsStr::new("--")));
    assert!(!is_private_role(std::ffi::OsStr::new("attach")));
}

fn find_arg<'a>(tree: &'a Command, path: &[&str], arg_id: &str) -> &'a Arg {
    let mut command = tree;
    for segment in path {
        command = command
            .get_subcommands()
            .find(|sub| sub.get_name() == *segment)
            .unwrap_or_else(|| panic!("subcommand {segment} not found in {path:?}"));
    }
    command
        .get_arguments()
        .find(|arg| arg.get_id().as_str() == arg_id)
        .unwrap_or_else(|| panic!("argument {arg_id} not found in {path:?}"))
}

#[test]
fn every_slice3_name_argument_has_a_completer_and_new_names_do_not() {
    let tree = command_with_completers();
    let must_complete: &[(&[&str], &str)] = &[
        // Sessions
        (&["attach"], "session"),
        (&["msg"], "session"),
        (&["logs"], "session"),
        (&["steer"], "session"),
        (&["interrupt"], "session"),
        (&["stop"], "session"),
        (&["restart"], "session"),
        (&["send"], "session"),
        (&["wait"], "session"),
        (&["inbox"], "session"),
        (&["report"], "session"),
        (&["run"], "parent"),
        // Credentials & profiles
        (&["credentials"], "profile"),
        (&["credentials", "get"], "credential"),
        (&["credentials", "rename"], "credential"),
        (&["credentials", "rotate"], "credential"),
        (&["credentials", "revoke"], "credential"),
        (&["credentials", "delete"], "credential"),
        (&["credentials", "set"], "credential"),
        (&["credentials", "use"], "credential"),
        (&["credentials", "unset"], "credential"),
        (&["credentials", "profiles", "default"], "profile"),
        (&["create"], "profile"),
        (&["update"], "profile"),
        (&["init"], "profile"),
        // Network policies
        (&["create"], "policy"),
        (&["update"], "policy"),
        (&["policy", "create"], "from"),
        (&["policy", "allow"], "name"),
        (&["policy", "rm"], "name"),
        (&["policy", "check"], "name"),
        (&["policy", "delete"], "name"),
        // Mesh networks & nodes
        (&["create"], "network"),
        (&["network", "use"], "name"),
        (&["network", "delete"], "name"),
        (&["network", "nodes"], "network"),
        (&["network", "invite"], "network"),
        (&["network", "revoke"], "network"),
        (&["network", "revoke"], "node_name"),
        (&["network", "connect"], "node"),
        (&["network", "forward"], "node"),
        (&["network", "enroll", "create"], "network"),
        // Presets
        (&["create"], "preset_slug"),
        (&["init"], "preset_slug"),
        (&["preset", "info"], "selector"),
        // Snapshots & VM checkpoints
        (&["create"], "snapshot"),
        (&["snapshot", "inspect"], "snapshot"),
        (&["snapshot", "rm"], "snapshot"),
        (&["create"], "checkpoint"),
        (&["checkpoint", "inspect"], "checkpoint"),
        (&["checkpoint", "inspect"], "env"),
        (&["checkpoint", "restore"], "checkpoint"),
        (&["checkpoint", "restore"], "env"),
        (&["checkpoint", "rm"], "checkpoint"),
        (&["checkpoint", "rm"], "env"),
        // Organizations
        (&["login"], "org"),
        (&["setup"], "org"),
        (&["run"], "org"),
        (&["attach"], "org"),
        (&["cost"], "org"),
        (&["org", "set"], "id_or_slug"),
        (&["org", "delete"], "id_or_slug"),
        (&["org", "leave"], "org"),
        (&["org", "members"], "org"),
        (&["org", "invite"], "org"),
        (&["org", "member", "rm"], "org"),
        (&["org", "invitation", "list"], "org"),
        (&["org", "invitation", "revoke"], "org"),
        (&["network", "list"], "org"),
        (&["network", "create"], "org"),
        (&["network", "delete"], "org"),
        (&["network", "nodes"], "org"),
        // Saved Codewire servers
        (&[], "server"),
        (&["server", "use"], "server_name"),
        (&["server", "rename"], "old_name"),
        (&["server", "rm"], "server_name"),
    ];

    for (path, arg_id) in must_complete {
        let arg = find_arg(&tree, path, arg_id);
        assert!(
            arg.get::<ArgValueCompleter>().is_some(),
            "{path:?} {arg_id} must have a dynamic completer"
        );
    }

    // Names being newly chosen or non-name flags must NOT get a completer.
    let must_not_complete: &[(&[&str], &str)] = &[
        (&["run"], "name"),
        (&["policy", "create"], "name"),
        (&["network", "create"], "name"),
        (&["preset", "create"], "slug"),
        (&["org", "create"], "name"),
        (&["org", "accept"], "org"),
        (&["snapshot", "create"], "name"),
        (&["checkpoint", "create"], "name"),
        (&["credentials", "add"], "name"),
        (&["credentials", "add"], "preset"),
        (&["credentials", "rename"], "name"),
        (&["attach"], "retired_session"),
        (&["server", "rename"], "new_name"),
        (&["login"], "as_name"),
        (&["setup"], "as_name"),
    ];

    for (path, arg_id) in must_not_complete {
        let arg = find_arg(&tree, path, arg_id);
        assert!(
            arg.get::<ArgValueCompleter>().is_none(),
            "{path:?} {arg_id} must NOT have a dynamic completer"
        );
    }
}

#[test]
fn every_visible_name_argument_in_command_tree_is_accounted_for() {
    let tree = command_with_completers();
    let mut missing = Vec::new();
    fn visit(path: &[&str], command: &Command, missing: &mut Vec<String>) {
        if path.first().is_some_and(|name| name.starts_with("__")) {
            return;
        }
        for arg in command.get_arguments() {
            if arg.is_hide_set() {
                continue;
            }
            let values = arg.get_value_names().unwrap_or_default();
            let wants_completer = values.iter().any(|name| {
                matches!(
                    name.as_str(),
                    "ENV"
                        | "SERVER"
                        | "SESSION"
                        | "CREDENTIAL"
                        | "PROFILE"
                        | "POLICY"
                        | "NETWORK"
                        | "SNAPSHOT"
                        | "CHECKPOINT"
                        | "ID_OR_SLUG"
                )
            });
            let id = arg.get_id().as_str();
            let is_new_session_name = path == ["run"] && id == "name";
            if wants_completer && !is_new_session_name && arg.get::<ArgValueCompleter>().is_none() {
                missing.push(format!("{} {id}", path.join(" ")));
            }
        }
        for sub in command.get_subcommands() {
            let mut child = path.to_vec();
            child.push(sub.get_name());
            visit(&child, sub, missing);
        }
    }
    visit(&[], &tree, &mut missing);
    assert!(
        missing.is_empty(),
        "visible name arguments missing a completer: {missing:?}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn proxy_subcommands_wire_profile_and_org_completers() {
    let tree = command_with_completers();
    for sub in ["run", "shell", "serve"] {
        for arg_id in ["profile", "org"] {
            let arg = find_arg(&tree, &["proxy", sub], arg_id);
            assert!(
                arg.get::<ArgValueCompleter>().is_some(),
                "cw proxy {sub} --{arg_id} must have a dynamic completer"
            );
        }
    }
}
