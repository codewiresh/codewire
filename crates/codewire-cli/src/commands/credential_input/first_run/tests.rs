use clap::Parser as _;

use super::*;
use crate::commands::credentials::output::{
    format_credentials_text_with_style, format_profiles_text_with_style,
    format_revisions_text_with_style, next_step_after_profile_change, next_step_after_save,
};
use crate::commands::guided_credentials::command_profile_slot;
use crate::commands::{CredentialProfilesCommand, CredentialsArgs};
use crate::output::{Charset, Style};
use crate::{Cli, Command};

const PLAIN_UNICODE: Style = Style::new(false, Charset::Unicode);
const PLAIN_ASCII: Style = Style::new(false, Charset::Ascii);
const COLOR_UNICODE: Style = Style::new(true, Charset::Unicode);

fn no_server_error() -> anyhow::Error {
    crate::config::ConfigError::NoPlatformServer { cause: None }.into()
}

fn no_token_error() -> anyhow::Error {
    crate::config::ConfigError::NoPlatformToken {
        cause: None,
        sandbox: None,
    }
    .into()
}

#[test]
fn first_run_text_matches_approved_screen_and_has_no_escapes_when_plain() {
    let plain = format_credentials_first_run(PLAIN_UNICODE);
    assert_eq!(
        plain,
        "No credentials yet.\n\n\
         A credential is a sign-in or a key for a provider.\n\
         A profile is the set of credentials a sandbox or VM may use.\n\n\
         → cw credentials connect\n"
    );
    assert!(!plain.contains('\x1b'), "piped text must have no escapes");

    let ascii = format_credentials_first_run(PLAIN_ASCII);
    assert!(ascii.ends_with("-> cw credentials connect\n"), "{ascii}");
    assert!(!ascii.contains('\x1b'));

    let colored = format_credentials_first_run(COLOR_UNICODE);
    assert!(colored.contains("\x1b[36m→\x1b[0m cw credentials connect\n"));
}

#[test]
fn empty_lists_name_their_filling_command_and_respect_ascii_and_no_escapes() {
    let empty_creds = format_credentials_text_with_style(&[], true, 0, PLAIN_UNICODE);
    assert_eq!(
        empty_creds,
        "No credentials yet.\n→ cw credentials connect\n"
    );
    assert!(!empty_creds.contains('\x1b'));
    assert_eq!(
        format_credentials_text_with_style(&[], true, 0, PLAIN_ASCII),
        "No credentials yet.\n-> cw credentials connect\n"
    );

    let names = output::Names::new();
    let empty_profiles = format_profiles_text_with_style(&[], &names, PLAIN_UNICODE);
    assert_eq!(
        empty_profiles,
        "No profiles yet.\n→ cw credentials --profile NAME set PROVIDER CREDENTIAL\n"
    );
    assert!(!empty_profiles.contains('\x1b'));
    assert_eq!(
        format_profiles_text_with_style(&[], &names, PLAIN_ASCII),
        "No profiles yet.\n-> cw credentials --profile NAME set PROVIDER CREDENTIAL\n"
    );

    let empty_revisions = format_revisions_text_with_style(&[], &names, PLAIN_UNICODE);
    assert_eq!(
        empty_revisions,
        "No profile revisions yet.\n→ cw credentials --profile NAME set PROVIDER CREDENTIAL\n"
    );
    assert!(!empty_revisions.contains('\x1b'));
}

#[test]
fn bare_credentials_and_profiles_parse_with_default_and_json_output() {
    let cli = Cli::try_parse_from(["cw", "credentials"]).unwrap();
    let Command::Credentials(args) = cli.command else {
        panic!("expected credentials command");
    };
    assert!(args.profile.is_none());
    assert!(args.command.is_none());

    let cli = Cli::try_parse_from(["cw", "credentials", "profiles"]).unwrap();
    let Command::Credentials(CredentialsArgs {
        command: Some(command),
        ..
    }) = cli.command
    else {
        panic!("expected credentials profiles");
    };
    assert!(super::super::list_command(&command).is_some());
    assert!(!super::super::credential_command_json(&command));
    let op = resolve_credential_operation(None, command, StoragePlacement::Local).unwrap();
    assert!(matches!(
        op,
        CredentialOperation::Profile(CredentialProfileCommand::List(args))
            if args.output == OutputFormat::Text
    ));

    for argv in [
        vec![
            "cw",
            "credentials",
            "--local",
            "profiles",
            "--output",
            "json",
        ],
        vec!["cw", "credentials", "--local", "profiles", "-o", "json"],
        vec![
            "cw",
            "credentials",
            "--local",
            "profiles",
            "list",
            "--output",
            "json",
        ],
        vec![
            "cw",
            "credentials",
            "--local",
            "profiles",
            "--output",
            "json",
            "list",
        ],
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap();
        let Command::Credentials(CredentialsArgs {
            command: Some(command),
            ..
        }) = cli.command
        else {
            panic!("expected credentials profiles for {argv:?}");
        };
        assert!(
            super::super::credential_command_json(&command),
            "{argv:?} must be json"
        );
        let op = resolve_credential_operation(None, command, StoragePlacement::Local).unwrap();
        assert!(
            matches!(
                op,
                CredentialOperation::Profile(CredentialProfileCommand::List(args))
                    if args.output == OutputFormat::Json
            ),
            "{argv:?} should resolve to Profile::List(Json)"
        );
    }

    let cli = Cli::try_parse_from([
        "cw",
        "credentials",
        "--local",
        "profiles",
        "--output",
        "json",
        "default",
        "work",
    ])
    .unwrap();
    let Command::Credentials(CredentialsArgs {
        command: Some(command),
        ..
    }) = cli.command
    else {
        panic!("expected profiles default");
    };
    assert!(resolve_credential_operation(None, command, StoragePlacement::Local).is_err());
}

#[test]
fn signed_out_reads_succeed_and_writes_fail_with_uniform_message() {
    assert_eq!(
        format_signed_out_credentials(PLAIN_UNICODE),
        "Not signed in\n→ cw login\n"
    );
    assert_eq!(
        format_signed_out_credentials(PLAIN_ASCII),
        "Not signed in\n-> cw login\n"
    );
    assert!(!format_signed_out_credentials(PLAIN_UNICODE).contains('\x1b'));

    let read_argvs: &[&[&str]] = &[
        &["cw", "credentials", "--cloud", "list"],
        &["cw", "credentials", "--cloud", "list", "--output", "json"],
        &["cw", "credentials", "--cloud", "get", "work"],
        &["cw", "credentials", "--cloud", "profiles"],
        &[
            "cw",
            "credentials",
            "--cloud",
            "profiles",
            "--output",
            "json",
        ],
        &["cw", "credentials", "--cloud", "profiles", "list"],
        &["cw", "credentials", "--cloud", "--profile=work", "get"],
        &["cw", "credentials", "--cloud", "--profile=work", "list"],
        &[
            "cw",
            "credentials",
            "--cloud",
            "--profile=work",
            "revisions",
        ],
    ];
    for argv in read_argvs {
        let cli = Cli::try_parse_from(*argv).unwrap();
        let Command::Credentials(args) = cli.command else {
            panic!("expected credentials for {argv:?}");
        };
        let op = resolve_credential_operation(
            args.profile,
            args.command.expect("subcommand"),
            StoragePlacement::Platform,
        )
        .unwrap();
        assert!(read_output(&op).is_some(), "{argv:?} must be a read");
    }

    let write_argvs: &[&[&str]] = &[
        &[
            "cw",
            "credentials",
            "--cloud",
            "connect",
            "codex",
            "--name",
            "w",
        ],
        &[
            "cw",
            "credentials",
            "--cloud",
            "add",
            "openai",
            "--name",
            "w",
        ],
        &[
            "cw",
            "credentials",
            "--cloud",
            "generate",
            "ssh",
            "--name",
            "w",
        ],
        &["cw", "credentials", "--cloud", "rename", "a", "b"],
        &["cw", "credentials", "--cloud", "rotate", "a"],
        &["cw", "credentials", "--cloud", "revoke", "a", "--yes"],
        &["cw", "credentials", "--cloud", "delete", "a", "--yes"],
        &[
            "cw",
            "credentials",
            "--cloud",
            "--profile=p",
            "set",
            "openai",
            "a",
        ],
        &[
            "cw",
            "credentials",
            "--cloud",
            "--profile=p",
            "unset",
            "openai",
        ],
        &["cw", "credentials", "--cloud", "profiles", "default", "p"],
        &[
            "cw",
            "credentials",
            "--cloud",
            "--profile=p",
            "generate",
            "ssh",
            "--name",
            "k",
        ],
    ];
    for argv in write_argvs {
        let cli = Cli::try_parse_from(*argv).unwrap();
        let Command::Credentials(args) = cli.command else {
            panic!("expected credentials for {argv:?}");
        };
        let op = resolve_credential_operation(
            args.profile,
            args.command.expect("subcommand"),
            StoragePlacement::Platform,
        )
        .unwrap();
        let err = handle_signed_out_platform(&op, no_server_error()).unwrap_err();
        assert_eq!(
            crate::error_report::render(&err, PLAIN_UNICODE),
            "✗ Not signed in\n→ cw login\n",
            "write {argv:?} must render uniform Not signed in error"
        );
        let err_token = handle_signed_out_platform(&op, no_token_error()).unwrap_err();
        assert_eq!(
            crate::error_report::render(&err_token, PLAIN_ASCII),
            "x Not signed in\n-> cw login\n"
        );
    }

    // Inside a sandbox, preserve the sandbox-specific message without `cw login`.
    let sandbox_err: anyhow::Error = crate::config::ConfigError::NoPlatformToken {
        cause: None,
        sandbox: Some("https://api.example.test".to_owned()),
    }
    .into();
    let rendered = crate::error_report::render(&signed_out_write_error(sandbox_err), PLAIN_UNICODE);
    assert!(!rendered.contains("→ cw login"), "{rendered}");
}

#[test]
fn next_step_commands_cover_save_and_profile_changes() {
    assert_eq!(
        next_step_after_save(StoragePlacement::Local, Some("codex"), "work"),
        "cw credentials --local --profile PROFILE set codex work"
    );
    assert_eq!(
        next_step_after_save(StoragePlacement::Platform, Some("anthropic"), "Work Claude"),
        "cw credentials --cloud --profile PROFILE set anthropic 'Work Claude'"
    );
    assert_eq!(
        next_step_after_save(StoragePlacement::Local, None, "octocat"),
        "cw create --local"
    );
    assert_eq!(
        next_step_after_save(StoragePlacement::Platform, None, "octocat"),
        "cw create --cloud"
    );

    assert_eq!(
        next_step_after_profile_change(StoragePlacement::Local, Some("work")),
        "cw create --local --profile local:work"
    );
    assert_eq!(
        next_step_after_profile_change(StoragePlacement::Platform, Some("work")),
        "cw create --cloud --profile work"
    );
    assert_eq!(
        next_step_after_profile_change(StoragePlacement::Local, None),
        "cw create --local"
    );
    assert_eq!(
        next_step_after_profile_change(StoragePlacement::Platform, None),
        "cw create --cloud"
    );
    assert_eq!(
        crate::commands::credentials::output::next_step_after_github_without_profile(
            StoragePlacement::Platform,
            "walk-gh"
        ),
        "cw credentials --profile PROFILE use walk-gh"
    );
    assert_eq!(
        crate::commands::credentials::output::next_step_after_github_without_profile(
            StoragePlacement::Local,
            "walk-gh"
        ),
        "cw credentials --local --profile PROFILE use walk-gh"
    );
    assert_eq!(
        crate::commands::credentials::output::next_step_after_default_profile(
            StoragePlacement::Platform,
            "walk-gh-only",
            true
        ),
        "cw create"
    );
    assert_eq!(
        crate::commands::credentials::output::next_step_after_default_profile(
            StoragePlacement::Local,
            "walk-gh-only",
            true
        ),
        "cw create --local"
    );
    assert_eq!(
        crate::commands::credentials::output::next_step_after_default_profile(
            StoragePlacement::Platform,
            "walk-gh-two",
            false
        ),
        "cw create --cloud --profile walk-gh-two"
    );

    let slot_for = |argv: &[&str]| {
        let cli = Cli::try_parse_from(argv).unwrap();
        let Command::Credentials(CredentialsArgs {
            command: Some(mut command),
            ..
        }) = cli.command
        else {
            panic!("expected credentials for {argv:?}");
        };
        super::super::types::route(&mut command).unwrap();
        command_profile_slot(&command)
    };
    assert_eq!(
        slot_for(&[
            "cw",
            "credentials",
            "--local",
            "add",
            "openai",
            "--name",
            "w"
        ])
        .as_deref(),
        Some("openai")
    );
    assert_eq!(
        slot_for(&[
            "cw",
            "credentials",
            "--local",
            "connect",
            "codex",
            "--name",
            "w"
        ])
        .as_deref(),
        Some("codex")
    );
    assert_eq!(
        slot_for(&[
            "cw",
            "credentials",
            "--local",
            "connect",
            "claude-token",
            "--name",
            "w"
        ])
        .as_deref(),
        Some("anthropic")
    );
    assert_eq!(
        slot_for(&[
            "cw",
            "credentials",
            "--local",
            "connect",
            "github",
            "--name",
            "w"
        ]),
        None
    );
    assert_eq!(
        slot_for(&[
            "cw",
            "credentials",
            "--local",
            "generate",
            "ssh",
            "--name",
            "w"
        ])
        .as_deref(),
        Some("ssh")
    );
}

#[test]
fn missing_input_repair_names_the_command_specific_flags() {
    for (argv, expected_fragment) in [
        (vec!["cw", "credentials", "add"], "--name NAME"),
        (
            vec!["cw", "credentials", "add", "registry"],
            "--username USERNAME",
        ),
        (vec!["cw", "credentials", "connect"], "connect codex"),
        (vec!["cw", "credentials", "generate"], "generate ssh"),
        (vec!["cw", "credentials", "set"], "--profile PROFILE"),
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap();
        let Command::Credentials(CredentialsArgs {
            command: Some(command),
            ..
        }) = cli.command
        else {
            panic!("expected credentials for {argv:?}");
        };
        let repair = missing_input_repair(&command);
        assert!(
            repair.contains(expected_fragment),
            "{argv:?}: expected {expected_fragment:?} in {repair:?}"
        );
    }

    // Confirm `CredentialsCommand::Profiles` with no subcommand is not missing input.
    let cli = Cli::try_parse_from(["cw", "credentials", "profiles"]).unwrap();
    let Command::Credentials(CredentialsArgs {
        command: Some(command),
        ..
    }) = cli.command
    else {
        panic!("profiles");
    };
    assert!(matches!(
        command,
        CredentialsCommand::Profiles {
            command: None,
            output: OutputFormat::Text,
        }
    ));
    assert!(!matches!(
        command,
        CredentialsCommand::Profiles {
            command: Some(CredentialProfilesCommand::Default(_)),
            ..
        }
    ));
}
