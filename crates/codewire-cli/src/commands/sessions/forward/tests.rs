use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::{Cli, Command};

fn parse_cli(argv: &[&str]) -> Result<ForwardArgs, clap::Error> {
    let cli = Cli::try_parse_from(argv)?;
    match cli.command {
        Command::Forward(args) => Ok(args),
        other => panic!("expected Forward command, got {other:?}"),
    }
}

#[test]
fn parses_single_matching_port_with_env() {
    let args = parse_cli(&["cw", "forward", "my-env", "8788"]).expect("parse");
    let parsed = parse_forward_targets(args.in_environment, &args.targets).expect("targets");
    assert_eq!(parsed.environment.as_deref(), Some("my-env"));
    assert_eq!(
        parsed.mappings,
        vec![PortMapping {
            local: 8788,
            remote: 8788
        }]
    );
}

#[test]
fn parses_multiple_ports_and_explicit_local_remote() {
    let args = parse_cli(&["cw", "forward", "my-env", "8788", "9000:8799"]).expect("parse");
    let parsed = parse_forward_targets(args.in_environment, &args.targets).expect("targets");
    assert_eq!(parsed.environment.as_deref(), Some("my-env"));
    assert_eq!(
        parsed.mappings,
        vec![
            PortMapping {
                local: 8788,
                remote: 8788
            },
            PortMapping {
                local: 9000,
                remote: 8799
            },
        ]
    );
}

#[test]
fn parses_ports_without_env_using_selected_environment() {
    let args = parse_cli(&["cw", "forward", "8788", "8799"]).expect("parse");
    let parsed = parse_forward_targets(args.in_environment, &args.targets).expect("targets");
    assert_eq!(parsed.environment, None);
    assert_eq!(
        parsed.mappings,
        vec![
            PortMapping {
                local: 8788,
                remote: 8788
            },
            PortMapping {
                local: 8799,
                remote: 8799
            },
        ]
    );
}

#[test]
fn parses_in_flag_with_ports() {
    let args = parse_cli(&["cw", "forward", "--in", "my-env", "8788"]).expect("parse");
    let parsed = parse_forward_targets(args.in_environment, &args.targets).expect("targets");
    assert_eq!(parsed.environment.as_deref(), Some("my-env"));
    assert_eq!(
        parsed.mappings,
        vec![PortMapping {
            local: 8788,
            remote: 8788
        }]
    );
}

#[test]
fn rejects_duplicate_local_ports() {
    let err = parse_forward_targets(
        Some("my-env".to_owned()),
        &["8788".to_owned(), "8788:3000".to_owned()],
    )
    .expect_err("duplicate local port must fail");
    assert!(err.to_string().contains("mapped more than once"));
}

#[test]
fn rejects_zero_and_malformed_ports() {
    assert!(PortMapping::parse("0").is_err());
    assert!(PortMapping::parse("8788:0").is_err());
    assert!(PortMapping::parse("1:2:3").is_err());
    assert!(PortMapping::parse("abc").is_err());
}

#[test]
fn rejects_env_without_any_ports() {
    let err = parse_forward_targets(None, &["my-env".to_owned()]).expect_err("missing port");
    assert!(err.to_string().contains("at least one port"));
}

#[test]
fn builds_ssh_arguments_with_loopback_remote_and_exit_on_failure() {
    let args = ssh_forward_arguments(
        "cw-cloud-env123",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &[
            PortMapping {
                local: 8788,
                remote: 8788,
            },
            PortMapping {
                local: 9000,
                remote: 8799,
            },
        ],
    );
    assert_eq!(
        args,
        vec![
            "-N",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-L",
            "127.0.0.1:8788:127.0.0.1:8788",
            "-L",
            "127.0.0.1:9000:127.0.0.1:8799",
            "cw-cloud-env123",
        ]
    );
}
