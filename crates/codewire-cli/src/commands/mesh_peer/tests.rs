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

#[cfg(unix)]
#[tokio::test]
async fn sandbox_spawn_exec_routes_via_exec_service_and_mesh_command_routes_via_mesh_peer() {
    use std::sync::Arc;
    use tokio::sync::Mutex;

    use axum::Router;
    use axum::routing::get;
    use clap::Parser;
    use codewire_proto::codewire::v1 as proto;
    use connectrpc::{RequestContext, handler_fn};
    use tokio::net::UnixListener;

    use crate::commands::{Cli, Command};
    use crate::config::MapEnv;
    use crate::sandbox_api_client::{SANDBOX_API_SOCKET_ENV, SandboxSelfContext};

    let parent_id = "11111111-1111-4111-8111-111111111111";
    let child_id = "22222222-2222-4222-8222-222222222222";
    let org_id = "org-spawn-exec-1";

    // Case 1: sandbox:spawn only -> routes both `cw exec` and `cw --cloud exec`
    // (by UUID and by name) via ExecService/Exec, never ExecMeshPeerCommand.
    let seen_execs: Arc<Mutex<Vec<proto::ExecRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_execs_handler = Arc::clone(&seen_execs);
    let child_for_list = child_id.to_owned();
    let org_for_list = org_id.to_owned();
    let connect_router = connectrpc::Router::new()
        .route(
            "codewire.v1.EnvironmentService",
            "ListEnvironments",
            handler_fn(
                move |_ctx: RequestContext, req: proto::ListEnvironmentsRequest| {
                    let org = org_for_list.clone();
                    let child = child_for_list.clone();
                    async move {
                        assert_eq!(req.org_id, org);
                        connectrpc::Response::ok(proto::ListEnvironmentsResponse {
                            environments: vec![proto::Environment {
                                id: child,
                                org_id: org,
                                r#type: "sandbox".into(),
                                name: "child-worker".into(),
                                state: proto::EnvironmentState::Running.into(),
                                isolation_tier: proto::IsolationTier::Standard.into(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        })
                    }
                },
            ),
        )
        .route(
            "codewire.v1.ExecService",
            "Exec",
            handler_fn(move |_ctx: RequestContext, req: proto::ExecRequest| {
                let seen = Arc::clone(&seen_execs_handler);
                async move {
                    let exit_code = if req.command.first().map(String::as_str) == Some("false") {
                        7
                    } else {
                        0
                    };
                    seen.lock().await.push(req);
                    connectrpc::Response::ok(proto::ExecResponse {
                        exit_code,
                        stdout: b"ok\n".to_vec(),
                        stderr: Vec::new(),
                        ..Default::default()
                    })
                }
            }),
        );
    // Intentionally do NOT mount ExecMeshPeerCommand on the spawn-only socket.
    let connect_service = connectrpc::ConnectRpcService::new(connect_router);
    let app = Router::new()
        .route(
            codewire_daemon_proto::SANDBOX_API_SELF_PATH,
            get(move || async move {
                axum::Json(SandboxSelfContext {
                    environment_id: parent_id.to_owned(),
                    environment_name: Some("parent-sandbox".to_owned()),
                    org_id: org_id.to_owned(),
                    server_url: "https://codewire.sh".to_owned(),
                    capabilities: vec!["self-read".to_owned(), "sandbox:spawn".to_owned()],
                })
            }),
        )
        .route_service(
            "/codewire.v1.EnvironmentService/ListEnvironments",
            connect_service.clone(),
        )
        .route_service("/codewire.v1.ExecService/Exec", connect_service);

    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("cw-api-spawn.sock");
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
    ]);

    // 1a. `cw exec --in <uuid> -- echo hi`
    let cli = Cli::try_parse_from(["cw", "exec", "--in", child_id, "--", "echo", "hi"]).unwrap();
    let Command::Exec(exec_args) = cli.command else {
        panic!("expected Exec");
    };
    let code = try_run_sandbox_exec_with(
        &Globals {
            server: None,
            org: None,
            placement: None,
        },
        &exec_args,
        &env_map,
    )
    .await
    .expect("exec by UUID over ExecService/Exec");
    assert_eq!(code, Some(0));

    // 1b. `cw --cloud exec --in child-worker --workdir /workspace --env FOO=bar -- false`
    let cli = Cli::try_parse_from([
        "cw",
        "--cloud",
        "exec",
        "--in",
        "child-worker",
        "--workdir",
        "/workspace",
        "--env",
        "FOO=bar",
        "--",
        "false",
    ])
    .unwrap();
    let Command::Exec(exec_args) = cli.command else {
        panic!("expected Exec");
    };
    let code = try_run_sandbox_exec_with(
        &Globals {
            server: None,
            org: None,
            placement: Some(crate::commands::EnvironmentPlacement::Platform),
        },
        &exec_args,
        &env_map,
    )
    .await
    .expect("cloud exec by name over ExecService/Exec");
    assert_eq!(code, Some(7));

    let recorded = seen_execs.lock().await;
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].org_id, org_id);
    assert_eq!(recorded[0].environment_id, child_id);
    assert_eq!(recorded[0].command, vec!["echo", "hi"]);
    assert_eq!(recorded[1].org_id, org_id);
    assert_eq!(recorded[1].environment_id, child_id);
    assert_eq!(recorded[1].working_dir, "/workspace");
    assert_eq!(recorded[1].env.get("FOO").map(String::as_str), Some("bar"));
    assert_eq!(recorded[1].command, vec!["false"]);
    drop(recorded);
    server.abort();

    // Case 2: sandbox with both `sandbox:spawn` and `mesh-command` routes a
    // spawned descendant via ExecService/Exec and a non-descendant peer via
    // MeshPeerService/ExecMeshPeerCommand.
    let mesh_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mesh_calls_handler = Arc::clone(&mesh_calls);
    let exec_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let exec_calls_handler = Arc::clone(&exec_calls);
    let child_for_both = child_id.to_owned();
    let org_for_both = org_id.to_owned();

    let both_router = connectrpc::Router::new()
        .route(
            "codewire.v1.EnvironmentService",
            "ListEnvironments",
            handler_fn(
                move |_ctx: RequestContext, _req: proto::ListEnvironmentsRequest| {
                    let org = org_for_both.clone();
                    let child = child_for_both.clone();
                    async move {
                        connectrpc::Response::ok(proto::ListEnvironmentsResponse {
                            environments: vec![proto::Environment {
                                id: child,
                                org_id: org,
                                r#type: "sandbox".into(),
                                name: "child-worker".into(),
                                state: proto::EnvironmentState::Running.into(),
                                isolation_tier: proto::IsolationTier::Standard.into(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        })
                    }
                },
            ),
        )
        .route(
            "codewire.v1.ExecService",
            "Exec",
            handler_fn(move |_ctx: RequestContext, req: proto::ExecRequest| {
                let calls = Arc::clone(&exec_calls_handler);
                async move {
                    calls.lock().await.push(req.environment_id);
                    connectrpc::Response::ok(proto::ExecResponse {
                        exit_code: 0,
                        ..Default::default()
                    })
                }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ExecMeshPeerCommand",
            handler_fn(
                move |_ctx: RequestContext, req: proto::ExecMeshPeerCommandRequest| {
                    let calls = Arc::clone(&mesh_calls_handler);
                    async move {
                        calls.lock().await.push(req.target_peer);
                        connectrpc::Response::ok(proto::ExecMeshPeerCommandResponse {
                            exit_code: 0,
                            ..Default::default()
                        })
                    }
                },
            ),
        );
    let both_service = connectrpc::ConnectRpcService::new(both_router);
    let both_app = Router::new()
        .route(
            codewire_daemon_proto::SANDBOX_API_SELF_PATH,
            get(move || async move {
                axum::Json(SandboxSelfContext {
                    environment_id: parent_id.to_owned(),
                    environment_name: Some("parent-sandbox".to_owned()),
                    org_id: org_id.to_owned(),
                    server_url: "https://codewire.sh".to_owned(),
                    capabilities: vec![
                        "self-read".to_owned(),
                        "sandbox:spawn".to_owned(),
                        "mesh-command".to_owned(),
                    ],
                })
            }),
        )
        .route_service(
            "/codewire.v1.EnvironmentService/ListEnvironments",
            both_service.clone(),
        )
        .route_service("/codewire.v1.ExecService/Exec", both_service.clone())
        .route_service(
            "/codewire.v1.MeshPeerService/ExecMeshPeerCommand",
            both_service,
        );

    let both_sock = dir.path().join("cw-api-both.sock");
    let both_listener = UnixListener::bind(&both_sock).expect("bind both sock");
    let both_server = tokio::spawn(async move {
        axum::serve(both_listener, both_app).await.expect("serve");
    });
    let both_sock_str = both_sock.display().to_string();
    let both_env = MapEnv::new([
        (SANDBOX_API_SOCKET_ENV, both_sock_str.as_str()),
        ("XDG_CONFIG_HOME", cfg_str.as_str()),
        ("XDG_DATA_HOME", data_str.as_str()),
    ]);
    let globals = Globals {
        server: None,
        org: None,
        placement: None,
    };

    let cli = Cli::try_parse_from(["cw", "exec", "--in", "child-worker", "--", "true"]).unwrap();
    let Command::Exec(child_args) = cli.command else {
        panic!("expected Exec");
    };
    assert_eq!(
        try_run_sandbox_exec_with(&globals, &child_args, &both_env)
            .await
            .unwrap(),
        Some(0)
    );

    let cli = Cli::try_parse_from(["cw", "exec", "--in", "mesh-peer-b", "--", "true"]).unwrap();
    let Command::Exec(peer_args) = cli.command else {
        panic!("expected Exec");
    };
    assert_eq!(
        try_run_sandbox_exec_with(&globals, &peer_args, &both_env)
            .await
            .unwrap(),
        Some(0)
    );

    assert_eq!(*exec_calls.lock().await, vec![child_id.to_owned()]);
    assert_eq!(*mesh_calls.lock().await, vec!["mesh-peer-b".to_owned()]);
    both_server.abort();
}

#[test]
fn mesh_message_json_pins_canonical_snake_case_key_set() {
    let msg = MeshPeerMessage {
        message_id: "33333333-3333-4333-8333-333333333333".into(),
        request_id: "11111111-1111-4111-8111-111111111111".into(),
        from_peer_name: "lead".into(),
        to_peer_name: "worker-1".into(),
        to_session_id: "session-22222222-2222-4222-8222-222222222222".into(),
        delivery: "managed".into(),
        state: MeshMessageState::Accepted.into(),
        reply_text: String::new(),
        error_reason: String::new(),
        hop_count: 1,
        ..Default::default()
    };
    let payload = mesh_message_json(&msg);
    let obj = payload.as_object().expect("JSON object");
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "delivery",
            "error_reason",
            "from_peer",
            "hop_count",
            "message_id",
            "reply_text",
            "request_id",
            "session_id",
            "state",
            "to_peer",
            "to_session",
        ]
    );
    assert_eq!(
        obj.get("session_id"),
        Some(&serde_json::json!(
            "session-22222222-2222-4222-8222-222222222222"
        ))
    );
}

#[tokio::test]
async fn sandbox_wait_message_validates_expected_environment_match_and_mismatch() {
    use axum::{Router, routing::get};
    use clap::Parser as _;
    use codewire_proto::codewire::v1 as proto;
    use connectrpc::{RequestContext, Router as ConnectRouter, handler_fn};
    use tokio::net::UnixListener;

    use crate::commands::{Cli, Command};
    use crate::config::MapEnv;
    use crate::sandbox_api_client::SANDBOX_API_SOCKET_ENV;

    let org_id = "22222222-2222-4222-8222-222222222222";
    let self_id = "33333333-3333-4333-8333-333333333333";
    let w1_id = "44444444-4444-4444-8444-444444444444";
    let msg_done_id = "55555555-5555-4555-8555-555555555555";
    let msg_running_id = "66666666-6666-4666-8666-666666666666";

    let router = ConnectRouter::new().route(
        "codewire.v1.MeshPeerService",
        "GetMeshMessage",
        handler_fn(
            move |_ctx: RequestContext, req: proto::GetMeshMessageRequest| async move {
                let state = if req.message_id == msg_running_id {
                    proto::MeshMessageState::Running
                } else {
                    proto::MeshMessageState::Completed
                };
                connectrpc::Response::ok(proto::GetMeshMessageResponse {
                    message: Some(proto::MeshPeerMessage {
                        message_id: req.message_id,
                        request_id: "77777777-7777-4777-8777-777777777777".into(),
                        from_peer_id: self_id.into(),
                        from_peer_name: "lead".into(),
                        to_peer_id: w1_id.into(),
                        to_peer_name: "w1".into(),
                        to_session_id: "session-w1".into(),
                        delivery: "managed".into(),
                        state: state.into(),
                        reply_text: "pong".into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                })
            },
        ),
    );
    let service = connectrpc::ConnectRpcService::new(router);
    let app = Router::new()
        .route(
            codewire_daemon_proto::SANDBOX_API_SELF_PATH,
            get(move || async move {
                axum::Json(SandboxSelfContext {
                    environment_id: self_id.to_owned(),
                    environment_name: Some("lead".to_owned()),
                    org_id: org_id.to_owned(),
                    server_url: "https://codewire.sh".to_owned(),
                    capabilities: vec!["self-read".to_owned(), "mesh-message".to_owned()],
                })
            }),
        )
        .route_service("/codewire.v1.MeshPeerService/GetMeshMessage", service);

    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = dir.path().join("cw-api.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let sock_str = sock.display().to_string();
    let cfg_str = cfg_dir.display().to_string();
    let data_str = data_dir.display().to_string();
    let env = MapEnv::new([
        (SANDBOX_API_SOCKET_ENV, sock_str.as_str()),
        ("XDG_CONFIG_HOME", cfg_str.as_str()),
        ("XDG_DATA_HOME", data_str.as_str()),
    ]);
    let globals = Globals {
        server: None,
        org: None,
        placement: None,
    };

    let run = |argv: &[&str]| {
        let cli = Cli::try_parse_from(argv).unwrap();
        let Command::Wait(args) = cli.command else {
            panic!("expected Wait");
        };
        let globals = globals.clone();
        let env = env.clone();
        async move {
            tokio::time::timeout(
                Duration::from_secs(30),
                try_handle_sandbox_wait_with(&globals, &args, &env),
            )
            .await
            .expect("sandbox wait must not hang")
        }
    };

    // Omitted ENV succeeds.
    assert!(
        run(&["cw", "wait", "--message", msg_done_id])
            .await
            .unwrap()
    );
    // Matching peer name via --in and positional succeeds.
    assert!(
        run(&["cw", "wait", "--message", msg_done_id, "--in", "w1"])
            .await
            .unwrap()
    );
    assert!(
        run(&["cw", "wait", "w1", "--message", msg_done_id])
            .await
            .unwrap()
    );
    // Matching peer UUID succeeds.
    assert!(
        run(&["cw", "wait", "--message", msg_done_id, "--in", w1_id])
            .await
            .unwrap()
    );

    // Negative cases: mismatched ENV is refused immediately with the host's error.
    for argv in [
        &["cw", "wait", "--message", msg_done_id, "--in", "w2"][..],
        &["cw", "wait", "w2", "--message", msg_done_id][..],
        &[
            "cw",
            "wait",
            "--message",
            msg_running_id,
            "--in",
            "w2",
            "--timeout",
            "30s",
        ][..],
    ] {
        let err = run(argv).await.expect_err("mismatched ENV must be refused");
        assert!(
            format!("{err:#}")
                .contains("selected platform or environment differs from saved managed message"),
            "{err:#}"
        );
    }

    server.abort();
}

#[tokio::test]
async fn sandbox_phase2_report_inbox_ack_and_wait_events_over_cw_api_sock() {
    use axum::{Router, routing::get};
    use clap::Parser as _;
    use codewire_proto::codewire::v1 as proto;
    use connectrpc::{RequestContext, Router as ConnectRouter, handler_fn};
    use tokio::net::UnixListener;

    use crate::commands::{Cli, Command};
    use crate::config::MapEnv;

    let temp = tempfile::tempdir().expect("tempdir");
    let sock_path = temp.path().join("cw-api.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let captured_report = std::sync::Arc::new(tokio::sync::Mutex::new(
        Option::<proto::SendMeshMessageRequest>::None,
    ));
    let captured_ack = std::sync::Arc::new(tokio::sync::Mutex::new(
        Option::<proto::AckSelfInboxRequest>::None,
    ));
    let captured_wait = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<
        proto::WaitMeshEventsRequest,
    >::new()));

    let report_slot = captured_report.clone();
    let ack_slot = captured_ack.clone();
    let wait_slot = captured_wait.clone();

    let connect_router = ConnectRouter::new()
        .route(
            "codewire.v1.MeshPeerService",
            "SendMeshMessage",
            handler_fn(
                move |_ctx: RequestContext, req: proto::SendMeshMessageRequest| {
                    let slot = report_slot.clone();
                    async move {
                        *slot.lock().await = Some(req.clone());
                        connectrpc::Response::ok(proto::SendMeshMessageResponse {
                            message: Some(proto::MeshPeerMessage {
                                message_id: "11111111-1111-4111-8111-111111111111".into(),
                                request_id: req.request_id,
                                from_peer_name: "worker-1".into(),
                                to_peer_name: req.target_peer,
                                delivery: "mailbox".into(),
                                state: proto::MeshMessageState::Completed.into(),
                                status: req.status,
                                metadata: req.metadata,
                                seq: 7,
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        })
                    }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ReadSelfInbox",
            handler_fn(
                move |_ctx: RequestContext, req: proto::ReadSelfInboxRequest| async move {
                    assert!(req.unread_only);
                    assert!(req.all_sessions);
                    assert_eq!(
                        req.status_filter.as_known(),
                        Some(proto::MeshReportStatus::Blocked)
                    );
                    connectrpc::Response::ok(proto::ReadSelfInboxResponse {
                        session_name: "mailbox".into(),
                        acked_through_seq: 3,
                        entries: vec![proto::MeshInboxEntry {
                            message_id: "11111111-1111-4111-8111-111111111111".into(),
                            action: "report".into(),
                            state: proto::MeshMessageState::Completed.into(),
                            from_peer_name: "worker-1".into(),
                            text: "waiting on CI".into(),
                            status: proto::MeshReportStatus::Blocked.into(),
                            seq: 7,
                            acked: false,
                            ..Default::default()
                        }],
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "AckSelfInbox",
            handler_fn(
                move |_ctx: RequestContext, req: proto::AckSelfInboxRequest| {
                    let slot = ack_slot.clone();
                    async move {
                        *slot.lock().await = Some(req);
                        connectrpc::Response::ok(proto::AckSelfInboxResponse {
                            acked_through_seq: 7,
                            acked_count: 1,
                            ..Default::default()
                        })
                    }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "WaitMeshEvents",
            handler_fn(
                move |_ctx: RequestContext, req: proto::WaitMeshEventsRequest| {
                    let slot = wait_slot.clone();
                    async move {
                        let watch_inbox = req.watch_inbox;
                        let first_id = req.message_ids.first().cloned().unwrap_or_default();
                        slot.lock().await.push(req);
                        if watch_inbox {
                            connectrpc::Response::ok(proto::WaitMeshEventsResponse {
                                inbox_entries: vec![proto::MeshInboxEntry {
                                    message_id: "11111111-1111-4111-8111-111111111111".into(),
                                    action: "report".into(),
                                    state: proto::MeshMessageState::Completed.into(),
                                    from_peer_name: "worker-1".into(),
                                    text: "done".into(),
                                    status: proto::MeshReportStatus::Done.into(),
                                    seq: 8,
                                    ..Default::default()
                                }],
                                ..Default::default()
                            })
                        } else {
                            connectrpc::Response::ok(proto::WaitMeshEventsResponse {
                                settled_messages: vec![proto::MeshPeerMessage {
                                    message_id: first_id,
                                    to_peer_name: "worker-1".into(),
                                    delivery: "managed".into(),
                                    state: proto::MeshMessageState::Completed.into(),
                                    reply_text: "ok".into(),
                                    ..Default::default()
                                }],
                                ..Default::default()
                            })
                        }
                    }
                },
            ),
        );

    let connect_svc = connectrpc::ConnectRpcService::new(connect_router);
    let app = Router::new()
        .route(
            "/_codewire/sandbox/self",
            get(|| async {
                axum::Json(serde_json::json!({
                    "environment_id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                    "org_id": "org-test",
                    "server_url": "https://api.example.test",
                    "capabilities": ["self-read", "mesh-message"]
                }))
            }),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/SendMeshMessage",
            connect_svc.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/ReadSelfInbox",
            connect_svc.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/AckSelfInbox",
            connect_svc.clone(),
        )
        .route_service("/codewire.v1.MeshPeerService/WaitMeshEvents", connect_svc);

    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let env = MapEnv::new([
        (
            crate::sandbox_api_client::SANDBOX_API_SOCKET_ENV,
            sock_path.to_str().expect("utf-8 path"),
        ),
        ("CW_SESSION_ID", "session-worker-1"),
    ]);

    // 1. cw report coordinator --status blocked --meta pr=7785 "waiting on CI" --output json
    let cli = Cli::try_parse_from([
        "cw",
        "report",
        "coordinator",
        "--status",
        "blocked",
        "--meta",
        "pr=7785",
        "waiting on CI",
        "--output",
        "json",
    ])
    .expect("parse report");
    let Command::Report(report_args) = cli.command else {
        panic!("expected Report");
    };
    let globals = Globals {
        server: None,
        placement: None,
        org: None,
    };
    let handled = tokio::time::timeout(
        Duration::from_secs(10),
        try_handle_sandbox_report_with(&globals, &report_args, &env),
    )
    .await
    .expect("report timeout")
    .expect("report ok");
    assert!(handled);
    let sent = captured_report
        .lock()
        .await
        .clone()
        .expect("captured report");
    assert!(sent.report);
    assert_eq!(sent.target_peer, "coordinator");
    assert_eq!(
        sent.status.as_known(),
        Some(proto::MeshReportStatus::Blocked)
    );
    assert_eq!(sent.metadata.get("pr").map(String::as_str), Some("7785"));

    // 2. cw inbox --unread --all --status blocked --output json
    let cli = Cli::try_parse_from([
        "cw", "inbox", "--unread", "--all", "--status", "blocked", "--output", "json",
    ])
    .expect("parse inbox");
    let Command::Inbox(inbox_args) = cli.command else {
        panic!("expected Inbox");
    };
    assert!(
        tokio::time::timeout(
            Duration::from_secs(10),
            try_handle_sandbox_inbox_with(&globals, &inbox_args, &env),
        )
        .await
        .expect("inbox timeout")
        .expect("inbox ok")
    );

    // 3. cw inbox --ack-all --output json
    let cli = Cli::try_parse_from(["cw", "inbox", "--ack-all", "--output", "json"])
        .expect("parse ack-all");
    let Command::Inbox(ack_args) = cli.command else {
        panic!("expected Inbox");
    };
    assert!(
        tokio::time::timeout(
            Duration::from_secs(10),
            try_handle_sandbox_inbox_with(&globals, &ack_args, &env),
        )
        .await
        .expect("ack timeout")
        .expect("ack ok")
    );
    let acked = captured_ack.lock().await.clone().expect("captured ack");
    assert!(acked.ack_all);

    // 4. cw wait --inbox and cw wait --any --message ID1 --message ID2
    for argv in [
        vec![
            "cw",
            "wait",
            "--inbox",
            "--timeout",
            "5s",
            "--output",
            "json",
        ],
        vec![
            "cw",
            "wait",
            "--any",
            "--message",
            "22222222-2222-4222-8222-222222222222",
            "--message",
            "33333333-3333-4333-8333-333333333333",
            "--timeout",
            "5s",
            "--output",
            "json",
        ],
    ] {
        let cli = Cli::try_parse_from(argv).expect("parse wait");
        let Command::Wait(wait_args) = cli.command else {
            panic!("expected Wait");
        };
        assert!(
            tokio::time::timeout(
                Duration::from_secs(10),
                try_handle_sandbox_wait_with(&globals, &wait_args, &env),
            )
            .await
            .expect("wait timeout")
            .expect("wait ok")
        );
    }
    let waits = captured_wait.lock().await;
    assert_eq!(waits.len(), 2);
    assert!(waits[0].watch_inbox);
    assert_eq!(waits[1].message_ids.len(), 2);

    server.abort();
}
