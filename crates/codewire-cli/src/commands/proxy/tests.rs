//! Unit and CLI help/UX tests for `cw proxy` (#7774).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use clap::{CommandFactory as _, Parser as _};
use codewire_access::ManagedCredentialClients;
use codewire_project::{ProjectSpec, StoragePlacement};

use super::bootstrap::{
    CaFiles, ProxyEnvInputs, build_proxy_env_with_parent, write_ca_files_with_parent_env,
};
use super::render::{render_dry_run_with_next, render_serve_text_with_options};
use super::session::{
    DryRunBoundSecret, ResolvedProxySelection, empty_selection_error, parse_env_file_contents,
};
use super::{ProxyBindMode, ProxyCommand, ProxySelectionArgs};
use crate::commands::native::sources::{ResolvedProfile, ResolvedSources};
use crate::commands::{EnvironmentPlacement, Globals, StoragePlacementArg};
use crate::{Cli, Command};

fn render_plain_help(path: &[&str]) -> String {
    let mut cmd = Cli::command().color(clap::ColorChoice::Never);
    for segment in path {
        cmd = cmd
            .find_subcommand_mut(segment)
            .unwrap_or_else(|| panic!("subcommand {segment} missing"))
            .clone();
    }
    cmd.render_long_help().to_string()
}

#[test]
fn proxy_help_teaches_two_tier_model_examples_and_next_steps_without_ansi() {
    let top = render_plain_help(&["proxy"]);
    assert!(
        !top.contains('\x1b'),
        "plain help must have no ANSI escapes"
    );
    for expected in [
        "How credentials and environment variables work together:",
        "Proxied (real keys stay outside the process):",
        "Plain (readable environment variables):",
        "cwp1_",
        "--env-file",
        "Examples:",
        "cw proxy run claude",
        "cw proxy serve --bind container --secrets myapp/dev",
        "What to do next:",
        "cw credentials add",
        "cw secrets set STRIPE_KEY --host api.stripe.com",
        "cw proxy run --dry-run -- true",
    ] {
        assert!(
            top.contains(expected),
            "cw proxy --help missing {expected:?}:\n{top}"
        );
    }

    let run = render_plain_help(&["proxy", "run"]);
    assert!(!run.contains('\x1b'));
    for expected in [
        "Credentials and secrets:",
        "Environment variables:",
        "Diagnostics:",
        "--env-file <FILE>",
        "[possible values: local, cloud]",
        "Usage: cw proxy run [OPTIONS] [--] <COMMAND>...",
        "What to do next:",
        "--profile local:work --secrets cloud:myapp/dev",
    ] {
        assert!(
            run.contains(expected),
            "cw proxy run --help missing {expected:?}:\n{run}"
        );
    }

    let shell = render_plain_help(&["proxy", "shell"]);
    assert!(!shell.contains('\x1b'));
    for expected in [
        "Credentials and secrets:",
        "Environment variables:",
        "Diagnostics:",
        "CW_PROXY_SESSION=1",
        "What to do next:",
    ] {
        assert!(
            shell.contains(expected),
            "cw proxy shell --help missing {expected:?}:\n{shell}"
        );
    }

    let serve = render_plain_help(&["proxy", "serve"]);
    assert!(!serve.contains('\x1b'));
    for expected in [
        "Credentials and secrets:",
        "Environment variables:",
        "Listener and output:",
        "--dry-run",
        "--env-file <FILE>",
        "What to do next:",
        "docker run",
    ] {
        assert!(
            serve.contains(expected),
            "cw proxy serve --help missing {expected:?}:\n{serve}"
        );
    }
}

#[test]
fn proxy_help_uses_glossary_vocabulary_only() {
    const BANNED: &[&str] = &[
        "access profile",
        "credential profile",
        "provider identity",
        "local store",
        "cloud store",
        "platform",
        "oauth",
        "enrollment",
        "material",
        "slot",
        "projection",
    ];
    for path in [
        &["proxy"][..],
        &["proxy", "run"][..],
        &["proxy", "shell"][..],
        &["proxy", "serve"][..],
    ] {
        let help = render_plain_help(path).to_lowercase();
        for term in BANNED {
            assert!(
                !help.contains(term),
                "cw {} --help contains banned vocabulary {term:?}",
                path.join(" ")
            );
        }
    }
}

#[test]
fn user_secrets_accepts_both_cloud_and_platform_aliases() {
    let cloud = Cli::try_parse_from([
        "cw",
        "proxy",
        "shell",
        "--user-secrets",
        "cloud",
        "--env-file",
        ".env.local",
    ])
    .unwrap();
    let Command::Proxy(proxy) = cloud.command else {
        panic!("expected proxy");
    };
    let ProxyCommand::Shell(shell) = proxy.command else {
        panic!("expected shell");
    };
    assert_eq!(
        shell.selection.user_secrets,
        Some(StoragePlacementArg::Platform)
    );
    assert_eq!(shell.env_file, vec![Path::new(".env.local").to_path_buf()]);

    let legacy = Cli::try_parse_from([
        "cw",
        "proxy",
        "serve",
        "--user-secrets",
        "platform",
        "--dry-run",
    ])
    .unwrap();
    let Command::Proxy(proxy) = legacy.command else {
        panic!("expected proxy");
    };
    let ProxyCommand::Serve(serve) = proxy.command else {
        panic!("expected serve");
    };
    assert_eq!(
        serve.selection.user_secrets,
        Some(StoragePlacementArg::Platform)
    );
    assert!(serve.dry_run);
}

#[test]
fn env_file_parser_handles_comments_exports_quotes_and_never_echoes_values() {
    let parsed = parse_env_file_contents(
        "\
# comment
   
DATABASE_URL=postgres://localhost/app
export LOG_LEVEL=\"debug\"
SINGLE='hello world'
EMPTY=
",
        ".env.local",
    )
    .unwrap();
    assert_eq!(
        parsed.get("DATABASE_URL").map(String::as_str),
        Some("postgres://localhost/app")
    );
    assert_eq!(parsed.get("LOG_LEVEL").map(String::as_str), Some("debug"));
    assert_eq!(
        parsed.get("SINGLE").map(String::as_str),
        Some("hello world")
    );
    assert_eq!(parsed.get("EMPTY").map(String::as_str), Some(""));

    let canary = "sk-ant-synthetic-do-not-echo";
    let err = parse_env_file_contents(canary, ".env.bad")
        .unwrap_err()
        .to_string();
    assert!(!err.contains(canary), "error must not echo raw line: {err}");
    assert!(err.contains("line 1"));
}

#[test]
fn dry_run_renders_two_tier_summary_and_never_prints_empty() {
    let resolved = ResolvedProxySelection {
        spec: ProjectSpec {
            secrets: codewire_project::SecretBindings {
                project: "local:id:1".to_owned(),
                environment: String::new(),
                user: Some(StoragePlacement::Platform),
                organization: false,
            },
            ..Default::default()
        },
        sources: ResolvedSources {
            profile: Some(ResolvedProfile {
                id: "prof-1".to_owned(),
                reference: "work".to_owned(),
                revision: 2,
                profile_slots: BTreeSet::from(["anthropic".to_owned(), "github".to_owned()]),
                anthropic_form: String::new(),
            }),
            platform: None,
            project_name: Some("myapp".to_owned()),
            project_environment_name: Some("dev".to_owned()),
        },
        profile_placement: Some(StoragePlacement::Local),
        project_placement: Some(StoragePlacement::Local),
        spec_sha256: [0; 32],
        managed_clients: ManagedCredentialClients::from_profile_slots([
            "anthropic",
            "github",
            "ssh",
        ])
        .unwrap(),
        local_profile_id: None,
        local_profile_revision: None,
        local_projection: None,
        platform_binding: None,
        bound_hosts: vec!["api.anthropic.com".to_owned(), "api.stripe.com".to_owned()],
        bound_suffixes: Vec::new(),
        dry_run_bound_secrets: vec![DryRunBoundSecret {
            key: "STRIPE_KEY".to_owned(),
            hosts: vec!["api.stripe.com".to_owned()],
            source: "myapp/dev".to_owned(),
        }],
        dry_run_plain_vars: BTreeMap::from([
            ("DATABASE_URL".to_owned(), "myapp/dev".to_owned()),
            ("LOG_LEVEL".to_owned(), "--env".to_owned()),
        ]),
    };
    let globals = Globals {
        server: None,
        placement: Some(EnvironmentPlacement::Local),
        org: None,
    };
    let selection = ProxySelectionArgs {
        profile: Some("work".to_owned()),
        no_profile: false,
        secrets: Some("myapp/dev".to_owned()),
        user_secrets: Some(StoragePlacementArg::Platform),
        org_secrets: false,
        org: None,
    };

    let out = render_dry_run_with_next(
        &resolved,
        &globals,
        &selection,
        "run",
        &["claude".to_owned()],
        "→",
    );
    for expected in [
        "Profile:   work · on this computer (rev 2)",
        "Secrets:   myapp/dev · on this computer, personal (in your Codewire account)",
        "Proxied (cwp1_ placeholders — real keys stay outside):",
        "api.anthropic.com",
        "ANTHROPIC_API_KEY (profile: work)",
        "github.com, api.github.com",
        "api.stripe.com",
        "STRIPE_KEY (myapp/dev)",
        "SSH_AUTH_SOCK",
        "Plain environment variables (readable by process):",
        "DATABASE_URL",
        "LOG_LEVEL",
        "→ cw proxy run --local --profile work --secrets myapp/dev --user-secrets cloud -- claude",
    ] {
        assert!(
            out.contains(expected),
            "dry-run missing {expected:?}:\n{out}"
        );
    }
}

#[test]
fn serve_text_includes_copy_pasteable_docker_run_mounting_only_pem_files() {
    let ca = Path::new("/run/user/1000/cwp-12345678/ca.pem");
    let bundle = Path::new("/run/user/1000/cwp-12345678/ca-bundle.pem");
    let env_file = Path::new("/run/user/1000/cwp-12345678/session.env");

    let linux = render_serve_text_with_options(
        Some("http://cw:nonce@host.docker.internal:41920"),
        Some(ca),
        Some(bundle),
        env_file,
        &["api.anthropic.com".to_owned()],
        ProxyBindMode::Container,
        true,
        "→",
    );
    assert!(linux.contains("--add-host=host.docker.internal:host-gateway"));
    assert!(linux.contains("--env-file /run/user/1000/cwp-12345678/session.env"));
    assert!(
        linux.contains(
            "-v /run/user/1000/cwp-12345678/ca.pem:/run/user/1000/cwp-12345678/ca.pem:ro"
        )
    );
    assert!(linux.contains(
        "-v /run/user/1000/cwp-12345678/ca-bundle.pem:/run/user/1000/cwp-12345678/ca-bundle.pem:ro"
    ));
    assert!(!linux.contains("-v /run/user/1000/cwp-12345678:/run"));

    let macos = render_serve_text_with_options(
        Some("http://cw:nonce@host.docker.internal:41920"),
        Some(ca),
        Some(bundle),
        env_file,
        &[],
        ProxyBindMode::Container,
        false,
        "→",
    );
    assert!(!macos.contains("--add-host=host.docker.internal:host-gateway"));
}

#[test]
fn empty_selection_errors_attach_actionable_next_steps() {
    let local = Globals {
        server: None,
        placement: None,
        org: None,
    };
    let err = empty_selection_error(&local, false, "run");
    assert_eq!(
        crate::error_report::sentence(&err),
        "no profile or secrets selected to proxy"
    );
    assert_eq!(
        crate::error_report::next_step(&err).as_deref(),
        Some("cw credentials add")
    );

    let cloud = Globals {
        server: None,
        placement: Some(EnvironmentPlacement::Platform),
        org: None,
    };
    let err = empty_selection_error(&cloud, false, "run");
    assert_eq!(
        crate::error_report::next_step(&err).as_deref(),
        Some("cw credentials --cloud add")
    );

    let err = empty_selection_error(&local, true, "run");
    assert_eq!(
        crate::error_report::sentence(&err),
        "nothing selected to proxy with --no-profile"
    );
    assert_eq!(
        crate::error_report::next_step(&err).as_deref(),
        Some("cw proxy run --no-profile --secrets PROJECT -- COMMAND")
    );
}

#[test]
fn bootstrap_ca_and_git_env_parity() {
    let dir = tempfile::tempdir().unwrap();
    let parent_node_ca = dir.path().join("corp.pem");
    std::fs::write(
        &parent_node_ca,
        "-----BEGIN CERTIFICATE-----\nCORP\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let ca_files = write_ca_files_with_parent_env(
        dir.path(),
        b"synthetic-der",
        false,
        None,
        None,
        Some(parent_node_ca.to_str().unwrap()),
    )
    .unwrap();
    let merged_node_ca = std::fs::read_to_string(&ca_files.node_extra_ca_certs).unwrap();
    assert!(merged_node_ca.contains("CORP"));
    assert!(merged_node_ca.contains("-----BEGIN CERTIFICATE-----"));

    let ca_with_dir = CaFiles {
        ca_pem: ca_files.ca_pem.clone(),
        ca_bundle_pem: ca_files.ca_bundle_pem.clone(),
        ca_dir: Some(dir.path().join("ca.d")),
        node_extra_ca_certs: ca_files.node_extra_ca_certs.clone(),
    };
    let bound_hosts = vec!["api.anthropic.com".to_owned(), "github.com".to_owned()];
    let empty_extra = BTreeMap::new();

    // Linux host run: sets SSL_CERT_DIR without global SSL_CERT_FILE when parent has none.
    let host_env = build_proxy_env_with_parent(
        &ProxyEnvInputs {
            proxy_url: Some("http://cw:nonce@127.0.0.1:40000"),
            ca: Some(&ca_with_dir),
            ssh_auth_sock: None,
            github_placeholder: Some("cwp1_gh"),
            claude_config_dir: None,
            codex_home: None,
            antigravity_token_file: None,
            bound_hosts: &bound_hosts,
            codex_selected: true,
            for_container: false,
            extra_entries: &empty_extra,
        },
        false,
        false,
        false,
        false,
    );
    assert!(host_env.contains_key("SSL_CERT_DIR"));
    assert!(!host_env.contains_key("SSL_CERT_FILE"));
    assert_eq!(
        host_env.get("NODE_USE_ENV_PROXY").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        host_env.get("CODEX_CA_CERTIFICATE").map(String::as_str),
        Some(ca_with_dir.ca_bundle_pem.to_str().unwrap())
    );
    assert_eq!(
        host_env
            .get("CARGO_NET_GIT_FETCH_WITH_CLI")
            .map(String::as_str),
        Some("true")
    );
    assert!(!host_env.contains_key("GIT_SSL_CAINFO"));
    assert_eq!(
        host_env.get("GIT_CONFIG_COUNT").map(String::as_str),
        Some("4")
    );
    assert_eq!(
        host_env.get("GIT_CONFIG_KEY_2").map(String::as_str),
        Some("http.https://api.anthropic.com/.sslCAInfo")
    );
    assert_eq!(
        host_env.get("GIT_CONFIG_KEY_3").map(String::as_str),
        Some("http.https://github.com/.sslCAInfo")
    );

    // Container serve: omits SSL_CERT_DIR and sets SSL_CERT_FILE.
    let container_env = build_proxy_env_with_parent(
        &ProxyEnvInputs {
            proxy_url: Some("http://cw:nonce@host.docker.internal:40000"),
            ca: Some(&ca_with_dir),
            ssh_auth_sock: None,
            github_placeholder: None,
            claude_config_dir: None,
            codex_home: None,
            antigravity_token_file: None,
            bound_hosts: &bound_hosts,
            codex_selected: false,
            for_container: true,
            extra_entries: &empty_extra,
        },
        false,
        true,
        false,
        true,
    );
    assert!(!container_env.contains_key("SSL_CERT_DIR"));
    assert!(container_env.contains_key("SSL_CERT_FILE"));
    assert!(!container_env.contains_key("NODE_USE_ENV_PROXY"));
    assert!(!container_env.contains_key("CODEX_CA_CERTIFICATE"));
    assert!(!container_env.contains_key("CARGO_NET_GIT_FETCH_WITH_CLI"));
}

#[test]
fn publish_hosted_ca_dir_and_parent_bundle_merge() {
    let ca = codewire_egress_front_door::EnvironmentCa::generate_with_suffixes(
        vec!["api.anthropic.com"],
        Vec::<&str>::new(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = write_ca_files_with_parent_env(
        dir.path(),
        ca.certificate_der().as_ref(),
        true,
        None,
        None,
        None,
    )
    .unwrap();
    if std::env::consts::OS == "linux" {
        assert!(files.ca_dir.as_ref().is_some_and(|p| p.is_dir()));
    }
    assert!(files.ca_bundle_pem.is_file());

    // Merging a parent SSL_CERT_FILE over the read-only published bundle must succeed.
    let parent = dir.path().join("parent-ca.pem");
    std::fs::write(
        &parent,
        "-----BEGIN CERTIFICATE-----\nPARENT-CA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let files2 = write_ca_files_with_parent_env(
        dir2.path(),
        ca.certificate_der().as_ref(),
        true,
        Some(parent.to_str().unwrap()),
        None,
        None,
    )
    .unwrap();
    let bundle = std::fs::read_to_string(&files2.ca_bundle_pem).unwrap();
    assert!(bundle.contains("PARENT-CA"));
}
