use super::*;

#[test]
fn mesh_network_access_arg_round_trips_labels() {
    assert_eq!(
        access_label(MeshNetworkAccessArg::Ports.to_proto()),
        MeshNetworkAccessArg::Ports.as_str()
    );
    assert_eq!(
        access_label(MeshNetworkAccessArg::Managed.to_proto()),
        MeshNetworkAccessArg::Managed.as_str()
    );
    assert_eq!(
        access_label(MeshNetworkAccessArg::Commands.to_proto()),
        MeshNetworkAccessArg::Commands.as_str()
    );
}

#[test]
fn format_peers_table_renders_self_and_sessions() {
    let peers = vec![
        MeshPeer {
            peer_id: "env-1".into(),
            node_name: "frontend".into(),
            placement: MeshPeerPlacement::Cloud.into(),
            online: true,
            is_self: true,
            effective_access: MeshNetworkAccess::Managed.into(),
            sessions: vec![codewire_client::MeshPeerSession {
                session_id: "sess-1".into(),
                name: "agent".into(),
                managed: true,
                agent_kind: "codex".into(),
                state: "running".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        MeshPeer {
            peer_id: "env-2".into(),
            node_name: "backend".into(),
            placement: MeshPeerPlacement::HostVm.into(),
            online: false,
            is_self: false,
            effective_access: MeshNetworkAccess::Ports.into(),
            ..Default::default()
        },
    ];
    let rendered = format_peers_table("team-net", MeshNetworkAccess::Managed, &peers);
    assert!(rendered.contains("Network: team-net (access: managed)"));
    assert!(rendered.contains("frontend (self)"));
    assert!(rendered.contains("agent (codex)"));
    assert!(rendered.contains("backend"));
    assert!(rendered.contains("host-vm"));
    assert!(rendered.contains("ports"));
}

#[test]
fn network_nodes_parses_without_org_for_in_sandbox_use() {
    use clap::Parser;
    let cli = crate::commands::Cli::try_parse_from(["cw", "network", "nodes"])
        .expect("cw network nodes must parse without --org inside a Sandbox");
    match cli.command {
        crate::commands::Command::Network { command } => match command {
            crate::commands::NetworkCommand::Nodes(args) => {
                assert!(args.org.is_none());
            }
            other => panic!("unexpected network subcommand: {other:?}"),
        },
        other => panic!("unexpected command: {other:?}"),
    }
}

#[tokio::test]
async fn resolve_policy_org_id_resolves_slug_and_skips_listing_for_ids() {
    use buffa::Message as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG_UUID: &str = "d1573a66-b8cb-40b8-b00e-48ab97aa7c48";
    let server = MockServer::start().await;
    let body = codewire_client::ListOrganizationsResponse {
        organizations: vec![codewire_client::OrganizationMembership {
            organization: Some(codewire_client::Organization {
                id: ORG_UUID.into(),
                name: "Prod Smoke".into(),
                slug: "codewire-prod-smoke".into(),
                ..Default::default()
            })
            .into(),
            role: codewire_client::OrgRole::Owner.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
    .encode_to_vec();
    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(body),
        )
        .expect(2)
        .mount(&server)
        .await;

    let platform =
        ResolvedPlatformConfig::static_token(server.uri(), "synthetic-policy-token", false, None);
    assert_eq!(
        resolve_policy_org_id(&platform, Some(ORG_UUID))
            .await
            .unwrap(),
        ORG_UUID
    );
    assert_eq!(
        resolve_policy_org_id(&platform, Some("codewire-prod-smoke"))
            .await
            .unwrap(),
        ORG_UUID
    );
    let missing = resolve_policy_org_id(&platform, Some("unknown-slug"))
        .await
        .unwrap_err();
    assert_eq!(
        missing.root_cause().to_string(),
        "organization \"unknown-slug\" not found"
    );
    assert_eq!(
        crate::error_report::next_step(&missing).as_deref(),
        Some("cw org list")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn self_targeted_sandbox_commands_pass_through_and_cross_peer_inbox_refuses() {
    use axum::Router;
    use axum::routing::get;
    use clap::Parser;
    use tokio::net::UnixListener;

    use crate::commands::{Cli, Command};
    use crate::config::MapEnv;
    use crate::sandbox_api_client::{SANDBOX_API_SOCKET_ENV, SandboxSelfContext};

    let self_env_id = "00000000-0000-4000-8000-0000000000aa";
    let app = Router::new().route(
        codewire_daemon_proto::SANDBOX_API_SELF_PATH,
        get(move || async move {
            axum::Json(SandboxSelfContext {
                environment_id: self_env_id.to_owned(),
                environment_name: Some("host-lead".to_owned()),
                org_id: "org-mesh-1".to_owned(),
                server_url: "https://codewire.sh".to_owned(),
                capabilities: vec![
                    "self-read".to_owned(),
                    "mesh-message".to_owned(),
                    "mesh-command".to_owned(),
                ],
            })
        }),
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("cw-api.sock");
    let listener = UnixListener::bind(&sock).expect("bind sock");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let sock_str = sock.display().to_string();
    let cfg_str = dir.path().join("cfg").display().to_string();
    let data_str = dir.path().join("data").display().to_string();
    let env_map = MapEnv::new([
        (SANDBOX_API_SOCKET_ENV, sock_str.as_str()),
        ("XDG_CONFIG_HOME", cfg_str.as_str()),
        ("XDG_DATA_HOME", data_str.as_str()),
        ("CW_ENVIRONMENT", "lead-sandbox"),
    ]);
    let globals = Globals {
        server: None,
        org: None,
        placement: None,
    };

    // 1. Self/omitted `cw run` passes through (Ok(false)) rather than bailing.
    for argv in [
        vec!["cw", "run", "--", "sleep", "5"],
        vec!["cw", "run", "--in", "self", "--", "sleep", "5"],
        vec!["cw", "run", "--in", self_env_id, "--", "sleep", "5"],
        vec!["cw", "run", "--in", "lead-sandbox", "--", "sleep", "5"],
        vec!["cw", "run", "--in", "host-lead", "--", "sleep", "5"],
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap();
        let Command::Run(run_args) = cli.command else {
            panic!("expected Run");
        };
        assert!(
            !try_handle_sandbox_run_with(&globals, &run_args, &env_map)
                .await
                .unwrap_or_else(|e| panic!("expected pass-through for {argv:?}: {e:#}")),
            "self-targeted cw run should pass through: {argv:?}"
        );
    }

    // 2. Self/omitted `cw exec` passes through (Ok(false)).
    for argv in [
        vec!["cw", "exec", "--", "true"],
        vec!["cw", "exec", "--in", "self", "--", "true"],
        vec!["cw", "exec", "--in", "lead-sandbox", "--", "true"],
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap();
        let Command::Exec(exec_args) = cli.command else {
            panic!("expected Exec");
        };
        assert!(
            !try_handle_sandbox_exec_with(&globals, &exec_args, &env_map)
                .await
                .unwrap_or_else(|e| panic!("expected pass-through for {argv:?}: {e:#}")),
            "self-targeted cw exec should pass through: {argv:?}"
        );
    }

    // 3. Self/single-arg `cw msg` passes through (Ok(false)).
    for argv in [
        vec!["cw", "msg", "hello self conversation"],
        vec!["cw", "msg", "--session", "helper", "hello helper"],
        vec!["cw", "msg", "--in", "self", "hello self"],
        vec!["cw", "msg", "self", "hello self"],
        vec!["cw", "msg", "lead-sandbox", "hello self"],
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap();
        let Command::Msg(msg_args) = cli.command else {
            panic!("expected Msg");
        };
        assert!(
            !try_handle_sandbox_msg_with(&globals, &msg_args, &env_map)
                .await
                .unwrap_or_else(|e| panic!("expected pass-through for {argv:?}: {e:#}")),
            "self-targeted cw msg should pass through: {argv:?}"
        );
    }

    // 4. `cw wait --session helper` (without `--message`) passes through (Ok(false)).
    let cli = Cli::try_parse_from(["cw", "wait", "--session", "helper"]).unwrap();
    let Command::Wait(wait_args) = cli.command else {
        panic!("expected Wait");
    };
    assert!(
        !try_handle_sandbox_wait_with(&globals, &wait_args, &env_map)
            .await
            .expect("session wait should pass through"),
        "cw wait --session must pass through to self-VM session wait"
    );

    // 5. `cw inbox --in other-peer` fails closed enforcing single-message read isolation.
    let cli = Cli::try_parse_from(["cw", "inbox", "--in", "worker-peer"]).unwrap();
    let Command::Inbox(inbox_args) = cli.command else {
        panic!("expected Inbox");
    };
    let err = try_handle_sandbox_inbox_with(&globals, &inbox_args, &env_map)
        .await
        .expect_err("reading another peer's inbox must fail closed");
    assert!(
        err.to_string().contains("only read its own inbox"),
        "unexpected error: {err:#}"
    );

    server.abort();
}
