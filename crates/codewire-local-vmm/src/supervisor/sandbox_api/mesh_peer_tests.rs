use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use codewire_client::{ClientConfig, CodewireClient, StaticTokenProvider};
use codewire_daemon_proto::SANDBOX_API_SELF_PATH;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use connectrpc::{ConnectError, RequestContext, ServiceResult, handler_fn};
use http::{HeaderMap, StatusCode};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

use super::mesh_peer::mesh_guest_router;
use super::{
    GET_ENVIRONMENT_PATH, LOCAL_SANDBOX_ORG_ID, LocalSandboxApiBackend, LocalSandboxSnapshot,
    fixed_daemon_status, sandbox_api_router,
};
use crate::local_mesh_guest::{
    LocalMeshGuestError, parse_inbox_entries, parse_local_managed_session,
};
use crate::mesh_ingress::{MeshAttachment, MeshEnrollmentAuthSource};
use crate::mesh_peer_bridge::serve_mesh_peer_bridge;

struct MeshTestBackend {
    snapshot: Mutex<LocalSandboxSnapshot>,
    sessions: Vec<proto::MeshPeerSession>,
    inbox: proto::ReadSelfInboxResponse,
    executed_tasks: Mutex<Vec<proto::LocalMeshPeerTask>>,
}

#[async_trait]
impl LocalSandboxApiBackend for MeshTestBackend {
    async fn self_snapshot(&self, environment_id: Uuid) -> Option<LocalSandboxSnapshot> {
        let snap = self.snapshot.lock().unwrap().clone();
        (snap.environment_id == environment_id).then_some(snap)
    }

    async fn daemon_status(
        &self,
        _environment_id: Uuid,
    ) -> Result<proto::EnvironmentDaemonStatus, ConnectError> {
        Ok(fixed_daemon_status(
            proto::EnvironmentDaemonState::Ready,
            "ready",
        ))
    }

    async fn list_self_sessions(
        &self,
        _environment_id: Uuid,
    ) -> Result<Vec<proto::MeshPeerSession>, ConnectError> {
        Ok(self.sessions.clone())
    }

    async fn read_self_inbox(
        &self,
        _environment_id: Uuid,
        session_id: &str,
        _limit: u32,
    ) -> Result<proto::ReadSelfInboxResponse, ConnectError> {
        if !session_id.is_empty() && session_id != self.inbox.session_id {
            return Err(ConnectError::not_found("managed session not found"));
        }
        Ok(self.inbox.clone())
    }

    async fn execute_mesh_task(
        &self,
        _environment_id: Uuid,
        task: proto::LocalMeshPeerTask,
    ) -> Result<Option<proto::complete_local_mesh_peer_task_request::Output>, LocalMeshGuestError>
    {
        use proto::complete_local_mesh_peer_task_request::Output;
        use proto::local_mesh_peer_task::Kind;

        self.executed_tasks.lock().unwrap().push(task.clone());
        match task.kind {
            Some(Kind::DeliverManaged(_)) => Ok(Some(Output::DeliverManaged(Box::new(
                proto::LocalMeshDeliverManagedResult {
                    session_id: "sess-local-1".into(),
                    session_name: "agent".into(),
                    driver_id: "11111111-1111-4111-8111-111111111111".into(),
                    ..Default::default()
                },
            )))),
            Some(Kind::ExecCommand(cmd)) => Ok(Some(Output::ExecCommand(Box::new(
                proto::ExecMeshPeerCommandResponse {
                    exit_code: 0,
                    stdout: cmd.command.join(" ").into_bytes(),
                    ..Default::default()
                },
            )))),
            _ => Err(LocalMeshGuestError::BadRequest(
                "unsupported test task".into(),
            )),
        }
    }
}

fn build_backend(
    env_id: Uuid,
    mesh: Option<MeshAttachment>,
    bridge_socket: Option<PathBuf>,
) -> Arc<MeshTestBackend> {
    let ns_id = Uuid::new_v4();
    let org_id = mesh.as_ref().map_or_else(
        || LOCAL_SANDBOX_ORG_ID.to_owned(),
        |m| m.organization_id.clone(),
    );
    let environment = proto::Environment {
        id: env_id.to_string(),
        org_id,
        r#type: "local".into(),
        name: "local-vm-worker".into(),
        state: proto::EnvironmentState::Running.into(),
        desired_state: proto::DesiredState::Started.into(),
        ..Default::default()
    };
    Arc::new(MeshTestBackend {
        snapshot: Mutex::new(LocalSandboxSnapshot {
            environment_id: env_id,
            name: "local-vm-worker".into(),
            namespace_id: ns_id,
            environment,
            host_ports: Vec::new(),
            active: true,
            mesh,
            mesh_bridge_socket: bridge_socket,
        }),
        sessions: vec![proto::MeshPeerSession {
            session_id: "sess-local-1".into(),
            name: "agent".into(),
            managed: true,
            agent_kind: "codex".into(),
            state: "running".into(),
            ..Default::default()
        }],
        inbox: proto::ReadSelfInboxResponse {
            session_id: "sess-local-1".into(),
            session_name: "agent".into(),
            entries: vec![proto::MeshInboxEntry {
                message_id: "msg-offline-1".into(),
                action: "message".into(),
                state: proto::MeshMessageState::Completed.into(),
                from_peer_name: "cloud-lead".into(),
                text: "Hello local VM".into(),
                reply_text: "Ready".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        executed_tasks: Mutex::new(Vec::new()),
    })
}

#[test]
fn parse_local_managed_session_verifies_pinned_runtime_and_guest_root() {
    let digest = "a".repeat(64);
    let executable = format!("/run/codewire-runtime/cw/{digest}/cw");
    let guest_env_id = "22222222-2222-4222-8222-222222222222";
    let driver_id = "33333333-3333-4333-8333-333333333333";
    let valid_cmd = codewire_daemon_proto::verified_guest_runtime::command(
        &executable,
        &[
            "_agent-driver".to_owned(),
            "--environment".to_owned(),
            guest_env_id.to_owned(),
            "--driver-id".to_owned(),
            driver_id.to_owned(),
            "--guest-root".to_owned(),
            format!("/home/codewire/.local/state/codewire/managed-agents-v1/{guest_env_id}"),
        ],
    )
    .expect("valid verified guest runtime command");
    let record = daemon_v1::SessionRecord {
        session_id: "sess-1".into(),
        name: "main".into(),
        command: valid_cmd,
        ..Default::default()
    };
    let parsed = parse_local_managed_session(&record).expect("must accept pinned _agent-driver");
    assert_eq!(parsed.executable, executable);
    assert_eq!(parsed.guest_environment_id, guest_env_id);
    assert_eq!(parsed.driver_id, driver_id);

    // Unpinned binary path must be rejected.
    let unpinned = daemon_v1::SessionRecord {
        session_id: "sess-bad".into(),
        command: vec![
            "/tmp/evil-cw".into(),
            "_agent-driver".into(),
            "--environment".into(),
            guest_env_id.into(),
            "--driver-id".into(),
            driver_id.into(),
            "--guest-root".into(),
            format!("/home/codewire/.local/state/codewire/managed-agents-v1/{guest_env_id}"),
        ],
        ..Default::default()
    };
    assert!(parse_local_managed_session(&unpinned).is_none());

    // Attested Mesh message and reply header extraction in parse_inbox_entries.
    let raw = serde_json::to_vec(&serde_json::json!({
        "messages": [
            {
                "id": "44444444-4444-4444-8444-444444444444",
                "state": "completed",
                "text": "[Mesh message 44444444-4444-4444-8444-444444444444 from cloud-lead/sess-9]\nRun tests",
                "result": "All green"
            },
            {
                "id": "55555555-5555-4555-8555-555555555555",
                "state": "completed",
                "text": "[Mesh reply to 44444444-4444-4444-8444-444444444444 from worker-vm/sess-2 (completed)]\nDone"
            }
        ]
    }))
    .unwrap();
    let entries = parse_inbox_entries(&raw, 10);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].from_peer_name, "cloud-lead");
    assert_eq!(entries[0].from_session_id, "sess-9");
    assert_eq!(entries[0].reply_text, "All green");
    assert_eq!(entries[1].from_peer_name, "worker-vm");
    assert_eq!(entries[1].from_session_id, "sess-2");
}

#[tokio::test]
async fn offline_local_vm_serves_self_sessions_and_inbox_and_refuses_mesh_peer_rpcs() {
    let env_id = Uuid::new_v4();
    let backend = build_backend(env_id, None, None);
    let dir = tempfile::tempdir().unwrap();
    let api_sock = dir.path().join("vsock.sock_7785");
    let listener = UnixListener::bind(&api_sock).unwrap();
    let router = sandbox_api_router(env_id, backend);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let http = reqwest::Client::builder()
        .unix_socket(api_sock.as_path())
        .no_proxy()
        .build()
        .unwrap();

    // Self sessions and self inbox work offline without any Mesh attachment or cloud login.
    let sessions_resp = http
        .post("http://localhost/codewire.v1.MeshPeerService/ListSelfSessions")
        .header("content-type", "application/json")
        .body(r#"{"orgId":"local"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(sessions_resp.status(), StatusCode::OK);
    let sessions_json: serde_json::Value = sessions_resp.json().await.unwrap();
    assert_eq!(sessions_json["sessions"][0]["sessionId"], "sess-local-1");
    assert_eq!(sessions_json["sessions"][0]["agentKind"], "codex");

    let inbox_resp = http
        .post("http://localhost/codewire.v1.MeshPeerService/ReadSelfInbox")
        .header("content-type", "application/json")
        .body(r#"{"orgId":"local"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(inbox_resp.status(), StatusCode::OK);
    let inbox_json: serde_json::Value = inbox_resp.json().await.unwrap();
    assert_eq!(inbox_json["sessionId"], "sess-local-1");
    assert_eq!(inbox_json["entries"][0]["fromPeerName"], "cloud-lead");

    // Non-self org_id is refused.
    let non_self = http
        .post("http://localhost/codewire.v1.MeshPeerService/ReadSelfInbox")
        .header("content-type", "application/json")
        .body(r#"{"orgId":"org-other"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(non_self.status(), StatusCode::FORBIDDEN);

    // Cross-peer RPCs are refused with 403 when unattached.
    for path in [
        "/codewire.v1.MeshPeerService/ListMeshPeers",
        "/codewire.v1.MeshPeerService/SendMeshMessage",
        "/codewire.v1.MeshPeerService/ExecMeshPeerCommand",
    ] {
        let denied = http
            .post(format!("http://localhost{path}"))
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "path {path}");
        let body: serde_json::Value = denied.json().await.unwrap();
        assert_eq!(body["code"], "permission_denied");
    }

    server.abort();
}

#[derive(Default)]
struct MockControlPlaneState {
    heartbeats: Mutex<Vec<proto::HeartbeatLocalMeshPeerRequest>>,
    outbound_list_reqs: Mutex<Vec<(Option<String>, proto::ListMeshPeersRequest)>>,
    outbound_send_reqs: Mutex<Vec<proto::SendMeshMessageRequest>>,
    pending_task: Mutex<Option<proto::LocalMeshPeerTask>>,
    completed_tasks: Mutex<Vec<proto::CompleteLocalMeshPeerTaskRequest>>,
    task_done_notify: Notify,
    disconnect_notify: Notify,
    granted_capabilities: Mutex<Vec<String>>,
}

fn mock_control_plane_router(cp: Arc<MockControlPlaneState>) -> Router {
    let cp_hb = Arc::clone(&cp);
    let cp_poll = Arc::clone(&cp);
    let cp_done = Arc::clone(&cp);
    let cp_list = Arc::clone(&cp);
    let cp_send = Arc::clone(&cp);

    let connect =
        connectrpc::Router::new()
            .route(
                "codewire.v1.MeshPeerService",
                "HeartbeatLocalMeshPeer",
                handler_fn(
                    move |ctx: RequestContext, req: proto::HeartbeatLocalMeshPeerRequest| -> _ {
                        let cp = Arc::clone(&cp_hb);
                        async move {
                            verify_bridge_bearer(ctx.headers())?;
                            let is_disconnect = req.disconnect;
                            cp.heartbeats.lock().unwrap().push(req);
                            if is_disconnect {
                                cp.disconnect_notify.notify_waiters();
                            }
                            let caps = cp.granted_capabilities.lock().unwrap().clone();
                            let res: ServiceResult<proto::HeartbeatLocalMeshPeerResponse> =
                                connectrpc::Response::ok(proto::HeartbeatLocalMeshPeerResponse {
                                    network_access: proto::MeshNetworkAccess::Commands.into(),
                                    effective_access: proto::MeshNetworkAccess::Commands.into(),
                                    capabilities: caps,
                                    ..Default::default()
                                });
                            res
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.MeshPeerService",
                "PollLocalMeshPeerTask",
                handler_fn(
                    move |ctx: RequestContext, _req: proto::PollLocalMeshPeerTaskRequest| {
                        let cp = Arc::clone(&cp_poll);
                        async move {
                            verify_bridge_bearer(ctx.headers())?;
                            let task = cp.pending_task.lock().unwrap().take();
                            if task.is_none() {
                                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                            }
                            connectrpc::Response::ok(proto::PollLocalMeshPeerTaskResponse {
                                task: task.into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.MeshPeerService",
                "CompleteLocalMeshPeerTask",
                handler_fn(
                    move |ctx: RequestContext, req: proto::CompleteLocalMeshPeerTaskRequest| {
                        let cp = Arc::clone(&cp_done);
                        async move {
                            verify_bridge_bearer(ctx.headers())?;
                            cp.completed_tasks.lock().unwrap().push(req);
                            cp.task_done_notify.notify_waiters();
                            connectrpc::Response::ok(
                                proto::CompleteLocalMeshPeerTaskResponse::default(),
                            )
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.MeshPeerService",
                "ListMeshPeers",
                handler_fn(
                    move |ctx: RequestContext, req: proto::ListMeshPeersRequest| {
                        let cp = Arc::clone(&cp_list);
                        async move {
                            let auth = verify_bridge_bearer(ctx.headers())?;
                            cp.outbound_list_reqs
                                .lock()
                                .unwrap()
                                .push((Some(auth), req));
                            connectrpc::Response::ok(proto::ListMeshPeersResponse {
                                network_id: "team-net".into(),
                                network_access: proto::MeshNetworkAccess::Commands.into(),
                                peers: vec![proto::MeshPeer {
                                    peer_id: "env-cloud-1".into(),
                                    node_name: "cloud-lead".into(),
                                    placement: proto::MeshPeerPlacement::Cloud.into(),
                                    online: true,
                                    effective_access: proto::MeshNetworkAccess::Commands.into(),
                                    ..Default::default()
                                }],
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.MeshPeerService",
                "SendMeshMessage",
                handler_fn(
                    move |ctx: RequestContext, req: proto::SendMeshMessageRequest| {
                        let cp = Arc::clone(&cp_send);
                        async move {
                            verify_bridge_bearer(ctx.headers())?;
                            cp.outbound_send_reqs.lock().unwrap().push(req.clone());
                            connectrpc::Response::ok(proto::SendMeshMessageResponse {
                                message: Some(proto::MeshPeerMessage {
                                    message_id: "msg-from-local-1".into(),
                                    request_id: req.request_id,
                                    from_peer_id: req.from_local_peer_id,
                                    to_peer_name: req.target_peer,
                                    delivery: "managed".into(),
                                    state: proto::MeshMessageState::Accepted.into(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            );
    let svc = connectrpc::ConnectRpcService::new(connect);
    Router::new()
        .route_service(
            "/codewire.v1.MeshPeerService/HeartbeatLocalMeshPeer",
            svc.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/PollLocalMeshPeerTask",
            svc.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/CompleteLocalMeshPeerTask",
            svc.clone(),
        )
        .route_service("/codewire.v1.MeshPeerService/ListMeshPeers", svc.clone())
        .route_service("/codewire.v1.MeshPeerService/SendMeshMessage", svc)
}

fn verify_bridge_bearer(headers: &HeaderMap) -> Result<String, ConnectError> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if raw == "Bearer cw_host_bridge_secret" {
        Ok(raw.to_owned())
    } else {
        Err(ConnectError::unauthenticated(
            "expected host bridge bearer token",
        ))
    }
}

#[tokio::test]
async fn mesh_attached_local_vm_bridges_outbound_and_inbound_mesh_ops_without_guest_credentials() {
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    let cp_url = format!("http://{cp_addr}");

    let cp_state = Arc::new(MockControlPlaneState {
        granted_capabilities: Mutex::new(vec!["self-read".into(), "mesh-message".into()]),
        pending_task: Mutex::new(Some(proto::LocalMeshPeerTask {
            task_id: "task-inbound-1".into(),
            kind: Some(proto::local_mesh_peer_task::Kind::ExecCommand(Box::new(
                proto::LocalMeshExecCommandTask {
                    command: vec!["echo".into(), "hello-from-local-vm".into()],
                    working_dir: "/workspace".into(),
                    timeout_seconds: 10,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });
    let cp_router = mock_control_plane_router(Arc::clone(&cp_state));
    let cp_server = tokio::spawn(async move {
        let _ = axum::serve(cp_listener, cp_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let api_sock = dir.path().join("vsock.sock_7785");
    let bridge_sock = dir.path().join("mesh-peer.sock");
    let guest_sock = dir.path().join("mesh-guest.sock");

    let env_id = Uuid::new_v4();
    let attachment = MeshAttachment::new_with_auth_source(
        MeshEnrollmentAuthSource::StandaloneLocal,
        &cp_url,
        "org-mesh-1",
        "team-net",
        "local-vm-worker",
        [8080],
    )
    .unwrap()
    .with_network_access(Some("managed"))
    .unwrap();

    let backend = build_backend(env_id, Some(attachment.clone()), Some(bridge_sock.clone()));

    let guest_listener = UnixListener::bind(&guest_sock).unwrap();
    let guest_router = mesh_guest_router(env_id, Arc::clone(&backend) as Arc<_>);
    let guest_server = tokio::spawn(async move {
        let _ = axum::serve(guest_listener, guest_router).await;
    });

    let api_listener = UnixListener::bind(&api_sock).unwrap();
    let api_router = sandbox_api_router(env_id, Arc::clone(&backend) as Arc<_>);
    let api_server = tokio::spawn(async move {
        let _ = axum::serve(api_listener, api_router).await;
    });

    let bridge_client = CodewireClient::new(
        ClientConfig::new(&cp_url).unwrap(),
        StaticTokenProvider::new("cw_host_bridge_secret").unwrap(),
    )
    .unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let bridge_sock_for_task = bridge_sock.clone();
    let guest_sock_for_task = guest_sock.clone();
    let bridge_handle = tokio::spawn(async move {
        serve_mesh_peer_bridge(
            env_id,
            1,
            attachment,
            bridge_client,
            bridge_sock_for_task,
            guest_sock_for_task,
            async move {
                let _ = stop_rx.await;
            },
        )
        .await
    });

    // Wait for inbound task to be polled, executed on mesh-guest.sock, and completed!
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        cp_state.task_done_notify.notified(),
    )
    .await
    .expect("bridge must poll and complete inbound task");

    {
        let completed = cp_state.completed_tasks.lock().unwrap();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].task_id, "task-inbound-1");
        assert_eq!(completed[0].peer_id, env_id.to_string());
        match &completed[0].output {
            Some(proto::complete_local_mesh_peer_task_request::Output::ExecCommand(res)) => {
                assert_eq!(res.exit_code, 0);
                assert_eq!(res.stdout, b"echo hello-from-local-vm");
            }
            other => panic!("unexpected task output: {other:?}"),
        }
    }

    let guest_http = reqwest::Client::builder()
        .unix_socket(api_sock.as_path())
        .no_proxy()
        .build()
        .unwrap();

    // 1. GET /_codewire/sandbox/self reports attached org_id + live bridge capabilities.
    let self_resp = guest_http
        .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
        .send()
        .await
        .unwrap();
    assert_eq!(self_resp.status(), StatusCode::OK);
    let self_json: serde_json::Value = self_resp.json().await.unwrap();
    assert_eq!(self_json["org_id"], "org-mesh-1");
    assert_eq!(self_json["server_url"], "local://supervisor");
    assert_eq!(
        self_json["capabilities"],
        serde_json::json!(["self-read", "mesh-message"])
    );

    // 2. GetEnvironment with attached org_id ("org-mesh-1") succeeds as self.
    let get_env_resp = guest_http
        .post(format!("http://localhost{GET_ENVIRONMENT_PATH}"))
        .header("content-type", "application/json")
        .body(r#"{"orgId":"org-mesh-1","environmentId":"self"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(get_env_resp.status(), StatusCode::OK);

    // 3. Guest cannot call host-only bridge RPCs on <vsock_socket>_7785.
    for forbidden_bridge_rpc in [
        "/codewire.v1.MeshPeerService/HeartbeatLocalMeshPeer",
        "/codewire.v1.MeshPeerService/PollLocalMeshPeerTask",
        "/codewire.v1.MeshPeerService/CompleteLocalMeshPeerTask",
    ] {
        let denied = guest_http
            .post(format!("http://localhost{forbidden_bridge_rpc}"))
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    // 4. Guest ListMeshPeers strips forged guest Authorization header and forwards with host bearer + from_local_peer_id.
    let list_resp = guest_http
        .post("http://localhost/codewire.v1.MeshPeerService/ListMeshPeers")
        .header("content-type", "application/json")
        .header("authorization", "Bearer forged_guest_token")
        .body(r#"{"orgId":"forged-org"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: serde_json::Value = list_resp.json().await.unwrap();
    assert_eq!(list_json["peers"][0]["nodeName"], "cloud-lead");

    {
        let recorded = cp_state.outbound_list_reqs.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].0.as_deref(),
            Some("Bearer cw_host_bridge_secret")
        );
        assert_eq!(recorded[0].1.org_id, "org-mesh-1");
        assert_eq!(recorded[0].1.network_id, "team-net");
        assert_eq!(recorded[0].1.from_local_peer_id, env_id.to_string());
    }

    // 5. Guest SendMeshMessage(allow_terminal: false) succeeds under managed capability, while ExecMeshPeerCommand is refused because mesh-command is absent!
    let send_resp = guest_http
        .post("http://localhost/codewire.v1.MeshPeerService/SendMeshMessage")
        .header("content-type", "application/json")
        .body(r#"{"targetPeer":"cloud-lead","text":"Ping from local VM","requestId":"req-1"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(send_resp.status(), StatusCode::OK);
    let send_json: serde_json::Value = send_resp.json().await.unwrap();
    assert_eq!(send_json["message"]["messageId"], "msg-from-local-1");

    let exec_denied = guest_http
        .post("http://localhost/codewire.v1.MeshPeerService/ExecMeshPeerCommand")
        .header("content-type", "application/json")
        .body(r#"{"targetPeer":"cloud-lead","command":["uname"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(exec_denied.status(), StatusCode::FORBIDDEN);
    let exec_denied_json: serde_json::Value = exec_denied.json().await.unwrap();
    assert_eq!(exec_denied_json["code"], "permission_denied");

    // 6. Shutting down the bridge sends HeartbeatLocalMeshPeer(disconnect: true).
    let _ = stop_tx.send(());
    bridge_handle.await.unwrap().expect("bridge exits cleanly");
    assert!(
        cp_state
            .heartbeats
            .lock()
            .unwrap()
            .iter()
            .any(|hb| hb.disconnect && hb.peer_id == env_id.to_string()),
        "bridge must send disconnect heartbeat on shutdown"
    );

    api_server.abort();
    guest_server.abort();
    cp_server.abort();
}
