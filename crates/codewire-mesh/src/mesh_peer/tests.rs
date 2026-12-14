//! End-to-end verification of `MeshPeerService` on standalone offline
//! `codewire-mesh` (`cw mesh up`, #7478) across a Local VM peer and a Trusted
//! Local Host peer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use codewire_client::{
    ClientConfig, CodewireClient, CompleteLocalMeshPeerTaskRequest, ErrorCode,
    ExecMeshPeerCommandRequest, ExecMeshPeerCommandResponse, GetMeshMessageRequest,
    GetMeshNetworkPolicyRequest, HeartbeatLocalMeshPeerRequest, LaunchMeshPeerSessionRequest,
    LaunchMeshPeerSessionResponse, ListMeshPeersRequest, LocalMeshDeliverManagedResult,
    LocalMeshDeliverReplyResult, LocalMeshReadManagedRecordResult, MeshMessageState,
    MeshNetworkAccess, MeshPeerPlacement, MeshPeerSession, PollLocalMeshPeerTaskRequest,
    SendMeshMessageRequest, StaticTokenProvider, UpdateMeshNetworkPolicyRequest,
};
use codewire_proto::codewire::v1::{
    CreateMeshNetworkRequest, MeshNetworkServiceClient, complete_local_mesh_peer_task_request,
    local_mesh_peer_task,
};
use codewire_server_core::auth::hash_api_key;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::config::{Config, LocalMeshAuthorizationConfig};

const TEST_ORG: &str = "local-offline-org";
const TEST_KEY: &str = "cw_local_offline_test_key";
const TEST_NET: &str = "offline-mesh";

async fn spawn_standalone_mesh() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let config = Config {
        bind_addr: addr,
        base_url: base_url.clone(),
        derp_url: None,
        derp_regions: Vec::new(),
        stun_servers: Vec::new(),
        derp_verify_addr: None,
        database_url: None,
        mesh_authorization: None,
        local_authorization: Some(LocalMeshAuthorizationConfig {
            organization_id: TEST_ORG.to_owned(),
            api_key_hash: hash_api_key(TEST_KEY),
        }),
        nats: None,
    };
    let app = crate::router(config);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base_url, handle)
}

fn build_client(base_url: &str) -> CodewireClient {
    CodewireClient::with_token_provider(
        ClientConfig::new(base_url).unwrap(),
        Arc::new(StaticTokenProvider::new(TEST_KEY).unwrap()),
    )
    .unwrap()
}

async fn create_network(base_url: &str, network_id: &str) {
    use axum::http::{HeaderValue, header::AUTHORIZATION};
    use connectrpc::client::{CallOptions, ClientConfig as RpcConfig, HttpClient};

    let transport = HttpClient::plaintext();
    let cfg = RpcConfig::new(base_url.parse().unwrap());
    let client = MeshNetworkServiceClient::new(transport, cfg);
    let mut auth = HeaderValue::from_str(&format!("Bearer {TEST_KEY}")).unwrap();
    auth.set_sensitive(true);
    let opts = CallOptions::default()
        .try_with_header(AUTHORIZATION, auth)
        .unwrap();
    client
        .create_mesh_network_with_options(
            CreateMeshNetworkRequest {
                org_id: TEST_ORG.to_owned(),
                network_id: network_id.to_owned(),
                ..Default::default()
            },
            opts,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn standalone_offline_mesh_peer_messaging_commands_and_access_ladder() {
    let (base_url, server_handle) = spawn_standalone_mesh().await;
    create_network(&base_url, TEST_NET).await;
    let client = build_client(&base_url);

    // 1. Default policy is `managed`; update to `commands`.
    let initial_pol = client
        .get_mesh_network_policy(GetMeshNetworkPolicyRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        initial_pol.peer_access.as_known(),
        Some(MeshNetworkAccess::Managed)
    );

    let updated_pol = client
        .update_mesh_network_policy(UpdateMeshNetworkPolicyRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            peer_access: MeshNetworkAccess::Commands.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        updated_pol.peer_access.as_known(),
        Some(MeshNetworkAccess::Commands)
    );

    // 2. Trusted Local Host (`MeshPeerPlacement::Host`) without explicit `network_access` is refused.
    let host_peer_id = Uuid::new_v4().hyphenated().to_string();
    let host_session_id = Uuid::new_v4().hyphenated().to_string();
    let missing_access = client
        .heartbeat_local_mesh_peer(HeartbeatLocalMeshPeerRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            peer_id: host_peer_id.clone(),
            node_name: "trusted-host".to_owned(),
            placement: MeshPeerPlacement::Host.into(),
            network_access: MeshNetworkAccess::Unspecified.into(),
            session_id: host_session_id.clone(),
            generation: 1,
            ..Default::default()
        })
        .await
        .expect_err("bare host omitting explicit --access must be refused");
    assert_eq!(missing_access.code(), ErrorCode::InvalidArgument);

    // 3. Register Trusted Local Host (`--access commands`) and Local VM (`--network-access managed`).
    let host_hb = client
        .heartbeat_local_mesh_peer(HeartbeatLocalMeshPeerRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            peer_id: host_peer_id.clone(),
            node_name: "trusted-host".to_owned(),
            placement: MeshPeerPlacement::Host.into(),
            network_access: MeshNetworkAccess::Commands.into(),
            session_id: host_session_id.clone(),
            generation: 1,
            sessions: vec![MeshPeerSession {
                session_id: "session-host-lead".to_owned(),
                name: "lead".to_owned(),
                managed: true,
                agent_kind: "claude".to_owned(),
                state: "running".to_owned(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(host_hb.capabilities.iter().any(|c| c == "mesh-command"));

    let vm_peer_id = Uuid::new_v4().hyphenated().to_string();
    let vm_session_id = Uuid::new_v4().hyphenated().to_string();
    let vm_hb = client
        .heartbeat_local_mesh_peer(HeartbeatLocalMeshPeerRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            peer_id: vm_peer_id.clone(),
            node_name: "local-vm".to_owned(),
            placement: MeshPeerPlacement::LocalVm.into(),
            network_access: MeshNetworkAccess::Managed.into(),
            session_id: vm_session_id.clone(),
            generation: 1,
            sessions: vec![MeshPeerSession {
                session_id: "session-vm-worker".to_owned(),
                name: "worker".to_owned(),
                managed: true,
                agent_kind: "codex".to_owned(),
                state: "running".to_owned(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(vm_hb.capabilities.iter().any(|c| c == "mesh-message"));
    assert!(
        !vm_hb.capabilities.iter().any(|c| c == "mesh-command"),
        "local VM narrowed to managed must not receive mesh-command"
    );

    // 4. Spawn fake bridge task loops for both peers.
    let vm_received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let host_replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let host_reply_notify = Arc::new(Notify::new());

    let vm_client = client.clone();
    let vm_id_loop = vm_peer_id.clone();
    let vm_sess_loop = vm_session_id.clone();
    let vm_received_loop = Arc::clone(&vm_received);
    let vm_worker = tokio::spawn(async move {
        while let Ok(resp) = vm_client
            .poll_local_mesh_peer_task(PollLocalMeshPeerTaskRequest {
                org_id: TEST_ORG.to_owned(),
                peer_id: vm_id_loop.clone(),
                session_id: vm_sess_loop.clone(),
                wait_up_to_seconds: 5,
                ..Default::default()
            })
            .await
        {
            let Some(task) = resp.task.into_option() else {
                continue;
            };
            let output = match task.kind {
                Some(local_mesh_peer_task::Kind::DeliverManaged(req)) => {
                    vm_received_loop
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(req.framed_text);
                    Some(
                        complete_local_mesh_peer_task_request::Output::DeliverManaged(Box::new(
                            LocalMeshDeliverManagedResult {
                                session_id: "session-vm-worker".to_owned(),
                                session_name: "worker".to_owned(),
                                driver_id: "00000000-0000-4000-8000-000000000011".to_owned(),
                                ..Default::default()
                            },
                        )),
                    )
                }
                Some(local_mesh_peer_task::Kind::ReadManagedRecord(_)) => Some(
                    complete_local_mesh_peer_task_request::Output::ReadManagedRecord(Box::new(
                        LocalMeshReadManagedRecordResult {
                            found: true,
                            state: MeshMessageState::Completed.into(),
                            reply_text: "offline VM completed task".to_owned(),
                            ..Default::default()
                        },
                    )),
                ),
                _ => None,
            };
            let _ = vm_client
                .complete_local_mesh_peer_task(CompleteLocalMeshPeerTaskRequest {
                    org_id: TEST_ORG.to_owned(),
                    peer_id: vm_id_loop.clone(),
                    session_id: vm_sess_loop.clone(),
                    task_id: task.task_id,
                    output,
                    ..Default::default()
                })
                .await;
        }
    });

    let host_client = client.clone();
    let host_id_loop = host_peer_id.clone();
    let host_sess_loop = host_session_id.clone();
    let host_replies_loop = Arc::clone(&host_replies);
    let host_notify_loop = Arc::clone(&host_reply_notify);
    let host_worker = tokio::spawn(async move {
        while let Ok(resp) = host_client
            .poll_local_mesh_peer_task(PollLocalMeshPeerTaskRequest {
                org_id: TEST_ORG.to_owned(),
                peer_id: host_id_loop.clone(),
                session_id: host_sess_loop.clone(),
                wait_up_to_seconds: 5,
                ..Default::default()
            })
            .await
        {
            let Some(task) = resp.task.into_option() else {
                continue;
            };
            let output = match task.kind {
                Some(local_mesh_peer_task::Kind::DeliverReply(req)) => {
                    host_replies_loop
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(req.framed_notification);
                    host_notify_loop.notify_one();
                    Some(complete_local_mesh_peer_task_request::Output::DeliverReply(
                        Box::new(LocalMeshDeliverReplyResult {
                            delivered: true,
                            ..Default::default()
                        }),
                    ))
                }
                Some(local_mesh_peer_task::Kind::ExecCommand(req)) => {
                    Some(complete_local_mesh_peer_task_request::Output::ExecCommand(
                        Box::new(ExecMeshPeerCommandResponse {
                            exit_code: 0,
                            stdout: req.command.join(" ").into_bytes(),
                            ..Default::default()
                        }),
                    ))
                }
                Some(local_mesh_peer_task::Kind::LaunchSession(req)) => Some(
                    complete_local_mesh_peer_task_request::Output::LaunchSession(Box::new(
                        LaunchMeshPeerSessionResponse {
                            session: Some(MeshPeerSession {
                                session_id: "session-launched".to_owned(),
                                name: req.name,
                                state: "running".to_owned(),
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        },
                    )),
                ),
                _ => None,
            };
            let _ = host_client
                .complete_local_mesh_peer_task(CompleteLocalMeshPeerTaskRequest {
                    org_id: TEST_ORG.to_owned(),
                    peer_id: host_id_loop.clone(),
                    session_id: host_sess_loop.clone(),
                    task_id: task.task_id,
                    output,
                    ..Default::default()
                })
                .await;
        }
    });

    // 5. Peer discovery (`ListMeshPeers`) from Trusted Local Host reports both placements and effective access.
    let peers = client
        .list_mesh_peers(ListMeshPeersRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            from_local_peer_id: host_peer_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(peers.peers.len(), 2);
    let self_peer = peers
        .peers
        .iter()
        .find(|p| p.node_name == "trusted-host")
        .unwrap();
    assert!(self_peer.is_self);
    assert_eq!(
        self_peer.placement.as_known(),
        Some(MeshPeerPlacement::Host)
    );
    assert_eq!(
        self_peer.effective_access.as_known(),
        Some(MeshNetworkAccess::Commands)
    );
    let vm_peer = peers
        .peers
        .iter()
        .find(|p| p.node_name == "local-vm")
        .unwrap();
    assert!(!vm_peer.is_self);
    assert_eq!(
        vm_peer.placement.as_known(),
        Some(MeshPeerPlacement::LocalVm)
    );
    assert_eq!(
        vm_peer.effective_access.as_known(),
        Some(MeshNetworkAccess::Managed)
    );

    // 6. Trusted Local Host -> Local VM managed message + reconciliation + automatic `[Mesh reply ...]` notification.
    let sent = client
        .send_mesh_message(SendMeshMessageRequest {
            org_id: TEST_ORG.to_owned(),
            target_peer: "local-vm".to_owned(),
            text: "check offline build".to_owned(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            notify_sender_session: Some("session-host-lead".to_owned()),
            from_local_peer_id: host_peer_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .message
        .into_option()
        .unwrap();
    assert_eq!(sent.from_peer_name, "trusted-host");
    assert_eq!(sent.to_peer_name, "local-vm");

    let settled = client
        .get_mesh_message(GetMeshMessageRequest {
            org_id: TEST_ORG.to_owned(),
            message_id: sent.message_id.clone(),
            wait_up_to_seconds: 5,
            from_local_peer_id: host_peer_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .message
        .into_option()
        .unwrap();
    assert_eq!(settled.state.as_known(), Some(MeshMessageState::Completed));
    assert_eq!(settled.reply_text, "offline VM completed task");

    tokio::time::timeout(Duration::from_secs(3), host_reply_notify.notified())
        .await
        .expect("sender session must receive automatic [Mesh reply ...] notification");
    let replies = host_replies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(replies.len(), 1);
    assert!(
        replies[0].contains(&format!(
            "[Mesh reply to {} from local-vm/worker (completed)]",
            sent.message_id
        )),
        "unexpected reply framing: {}",
        replies[0]
    );

    // 7. `ExecMeshPeerCommand` toward `--network-access managed` Local VM is refused (`Forbidden`),
    //    while `ExecMeshPeerCommand` toward `--access commands` Trusted Local Host succeeds!
    let exec_refused = client
        .exec_mesh_peer_command(ExecMeshPeerCommandRequest {
            org_id: TEST_ORG.to_owned(),
            target_peer: "local-vm".to_owned(),
            command: vec!["echo".to_owned(), "nope".to_owned()],
            from_local_peer_id: host_peer_id.clone(),
            ..Default::default()
        })
        .await
        .expect_err("commands must be refused when target narrowed to managed");
    assert_eq!(exec_refused.code(), ErrorCode::PermissionDenied);

    let exec_ok = client
        .exec_mesh_peer_command(ExecMeshPeerCommandRequest {
            org_id: TEST_ORG.to_owned(),
            target_peer: "trusted-host".to_owned(),
            command: vec!["echo".to_owned(), "host-ok".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(exec_ok.exit_code, 0);
    assert_eq!(exec_ok.stdout, b"echo host-ok");

    let launched = client
        .launch_mesh_peer_session(LaunchMeshPeerSessionRequest {
            org_id: TEST_ORG.to_owned(),
            target_peer: "trusted-host".to_owned(),
            name: "offline-shell".to_owned(),
            command: vec!["bash".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap()
        .session
        .into_option()
        .unwrap();
    assert_eq!(launched.name, "offline-shell");

    // 8. Downgrading network policy to `ports` immediately blocks `ListMeshPeers`.
    client
        .update_mesh_network_policy(UpdateMeshNetworkPolicyRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            peer_access: MeshNetworkAccess::Ports.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let ports_blocked = client
        .list_mesh_peers(ListMeshPeersRequest {
            org_id: TEST_ORG.to_owned(),
            network_id: TEST_NET.to_owned(),
            from_local_peer_id: host_peer_id,
            ..Default::default()
        })
        .await
        .expect_err("ports policy must immediately block ListMeshPeers");
    assert_eq!(ports_blocked.code(), ErrorCode::PermissionDenied);

    vm_worker.abort();
    host_worker.abort();
    server_handle.abort();
}
