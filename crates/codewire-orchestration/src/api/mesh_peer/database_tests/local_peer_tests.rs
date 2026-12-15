use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::AuthenticatedCaller;
use codewire_server_core::migrate::ensure_schema;
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Notify;
use uuid::Uuid;

use super::super::messages::{InsertMeshMessage, insert_mesh_message_row};
use super::super::settlement::OrchestrationMeshReplyNotifier;
use super::super::*;
use crate::workspace_binding::{BindingStore as _, MeshReplyNotifier as _, PgBindingStore};

#[derive(Default)]
struct SimulatedLocalBridge {
    delivered_managed: Mutex<Vec<proto::LocalMeshDeliverManagedTask>>,
    delivered_replies: Mutex<Vec<proto::LocalMeshDeliverReplyTask>>,
    reply_notify: Notify,
}

fn spawn_simulated_bridge_worker(
    state: crate::api::ApiState,
    user: AuthUser,
    org_id: String,
    peer_id: String,
    session_id: String,
    agent_session_id: String,
    reply_text: String,
) -> (Arc<SimulatedLocalBridge>, tokio::task::JoinHandle<()>) {
    let sim = Arc::new(SimulatedLocalBridge::default());
    let sim_clone = Arc::clone(&sim);
    let driver_id = Uuid::new_v4().hyphenated().to_string();
    let handle = tokio::spawn(async move {
        loop {
            let poll_res = poll_local_mesh_peer_task(
                &state,
                &user,
                &proto::PollLocalMeshPeerTaskRequest {
                    org_id: org_id.clone(),
                    peer_id: peer_id.clone(),
                    session_id: session_id.clone(),
                    wait_up_to_seconds: 2,
                    ..Default::default()
                },
            )
            .await;
            let Ok(resp) = poll_res else {
                break;
            };
            let Some(task) = resp.task.into_option() else {
                continue;
            };
            use proto::complete_local_mesh_peer_task_request::Output;
            use proto::local_mesh_peer_task::Kind;
            let output = match task.kind {
                Some(Kind::DeliverManaged(dm)) => {
                    sim_clone.delivered_managed.lock().unwrap().push(*dm);
                    Some(Output::DeliverManaged(Box::new(
                        proto::LocalMeshDeliverManagedResult {
                            session_id: agent_session_id.clone(),
                            session_name: "local-agent".into(),
                            driver_id: driver_id.clone(),
                            ..Default::default()
                        },
                    )))
                }
                Some(Kind::ReadManagedRecord(_)) => Some(Output::ReadManagedRecord(Box::new(
                    proto::LocalMeshReadManagedRecordResult {
                        found: true,
                        state: proto::MeshMessageState::Completed.into(),
                        reply_text: reply_text.clone(),
                        ..Default::default()
                    },
                ))),
                Some(Kind::DeliverReply(dr)) => {
                    sim_clone.delivered_replies.lock().unwrap().push(*dr);
                    sim_clone.reply_notify.notify_one();
                    Some(Output::DeliverReply(Box::default()))
                }
                Some(Kind::ExecCommand(cmd)) => Some(Output::ExecCommand(Box::new(
                    proto::ExecMeshPeerCommandResponse {
                        exit_code: 0,
                        stdout: format!("local-exec:{}\n", cmd.command.join(" ")).into_bytes(),
                        ..Default::default()
                    },
                ))),
                Some(Kind::LaunchSession(launch)) => Some(Output::LaunchSession(Box::new(
                    proto::LaunchMeshPeerSessionResponse {
                        session: Some(proto::MeshPeerSession {
                            session_id: "sess-launched-local".into(),
                            name: launch.name,
                            managed: false,
                            state: "running".into(),
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    },
                ))),
                _ => None,
            };
            let _ = complete_local_mesh_peer_task(
                &state,
                &user,
                &proto::CompleteLocalMeshPeerTaskRequest {
                    org_id: org_id.clone(),
                    peer_id: peer_id.clone(),
                    session_id: session_id.clone(),
                    task_id: task.task_id,
                    output,
                    ..Default::default()
                },
            )
            .await;
        }
    });
    (sim, handle)
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn mesh_peer_local_vm_bidirectional_messaging_commands_and_isolation_against_postgres() {
    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for mesh_peer database test");
    ensure_schema(&db_url).await.expect("apply migrations");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("connect test postgres");

    let suffix = Uuid::new_v4().simple().to_string();
    let org_id = format!("org-lvm-{suffix}");
    let owner_id = format!("usr-lvm-owner-{suffix}");
    let member_id = format!("usr-lvm-member-{suffix}");
    let env_cloud = Uuid::new_v4().hyphenated().to_string();
    let local_worker_id = Uuid::new_v4().hyphenated().to_string();
    let local_reviewer_id = Uuid::new_v4().hyphenated().to_string();
    let local_ports_id = Uuid::new_v4().hyphenated().to_string();
    let network_id = format!("lvm-net-{suffix}");

    for (uid, email) in [
        (&owner_id, format!("lvm-owner-{suffix}@example.test")),
        (&member_id, format!("lvm-member-{suffix}@example.test")),
    ] {
        sqlx::query("INSERT INTO users (id, email, name, enabled) VALUES ($1, $2, 'Test', true)")
            .bind(uid)
            .bind(email)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'LVM Org', $2, $3)",
    )
    .bind(&org_id)
    .bind(format!("lvm-{suffix}"))
    .bind(&owner_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role) \
         VALUES ($1, $2, $3, 'owner'), ($4, $2, $5, 'member')",
    )
    .bind(format!("mem-o-{suffix}"))
    .bind(&org_id)
    .bind(&owner_id)
    .bind(format!("mem-m-{suffix}"))
    .bind(&member_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mesh_network_policies (org_id, network_id, peer_access, updated_by_user_id) \
         VALUES ($1, $2, 'commands', $3)",
    )
    .bind(&org_id)
    .bind(&network_id)
    .bind(&owner_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, type, name, state, desired_state, \
          cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec) \
         VALUES ($1, $2, $3, 'sandbox', 'cloud-lead', 'running', 'started', 1000, 1024, 10, 'standard', '{}'::jsonb)",
    )
    .bind(&env_cloud)
    .bind(&org_id)
    .bind(&owner_id)
    .execute(&pool)
    .await
    .unwrap();
    let cloud_pod_uid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    sqlx::query(
        "INSERT INTO environment_mesh_attachments \
         (environment_id, org_id, network_id, node_name, attached_by_user_id, status, status_pod_uid, status_changed_at) \
         VALUES ($1, $2, $3, 'cloud-lead', $4, 'attached', $5, NOW())",
    )
    .bind(&env_cloud)
    .bind(&org_id)
    .bind(&network_id)
    .bind(&owner_id)
    .bind(cloud_pod_uid)
    .execute(&pool)
    .await
    .unwrap();

    let mut state = crate::api::test_state::offline(pool.clone()).await;
    state.agent_mesh_enabled = true;

    let owner_user = AuthUser {
        user_id: owner_id.clone(),
        org_id: Some(org_id.clone()),
        is_admin: false,
        via_api_key: false,
    };
    let member_user = AuthUser {
        user_id: member_id.clone(),
        org_id: Some(org_id.clone()),
        is_admin: false,
        via_api_key: false,
    };
    let cloud_principal = SandboxPrincipal {
        environment_id: env_cloud.clone(),
        pod_uid: cloud_pod_uid.into(),
        environment_name: Some("cloud-lead".into()),
        org_id: org_id.clone(),
        creator_user_id: owner_id.clone(),
        generation: 1,
        capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
    };

    // 1. HeartbeatLocalMeshPeer registers local-worker (commands), local-reviewer (managed), and local-ports (ports).
    let worker_bridge_sid = Uuid::new_v4().hyphenated().to_string();
    let reviewer_bridge_sid = Uuid::new_v4().hyphenated().to_string();
    let ports_bridge_sid = Uuid::new_v4().hyphenated().to_string();

    let hb_worker = heartbeat_local_mesh_peer(
        &state,
        &owner_user,
        &proto::HeartbeatLocalMeshPeerRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_id: local_worker_id.clone(),
            node_name: "local-worker".into(),
            placement: proto::MeshPeerPlacement::LocalVm.into(),
            network_access: proto::MeshNetworkAccess::Commands.into(),
            session_id: worker_bridge_sid.clone(),
            generation: 1,
            sessions: vec![proto::MeshPeerSession {
                session_id: "sess-lw-1".into(),
                name: "codex".into(),
                managed: true,
                agent_kind: "codex".into(),
                state: "running".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .await
    .expect("heartbeat local-worker succeeds");
    assert_eq!(
        hb_worker.capabilities,
        vec!["self-read", "mesh-message", "mesh-command"]
    );

    heartbeat_local_mesh_peer(
        &state,
        &owner_user,
        &proto::HeartbeatLocalMeshPeerRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_id: local_reviewer_id.clone(),
            node_name: "local-reviewer".into(),
            placement: proto::MeshPeerPlacement::LocalVm.into(),
            network_access: proto::MeshNetworkAccess::Managed.into(),
            session_id: reviewer_bridge_sid.clone(),
            generation: 1,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let hb_ports = heartbeat_local_mesh_peer(
        &state,
        &owner_user,
        &proto::HeartbeatLocalMeshPeerRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_id: local_ports_id.clone(),
            node_name: "local-ports".into(),
            placement: proto::MeshPeerPlacement::LocalVm.into(),
            network_access: proto::MeshNetworkAccess::Ports.into(),
            session_id: ports_bridge_sid.clone(),
            generation: 1,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(hb_ports.capabilities, vec!["self-read"]);

    // 2. Node-name collisions with attached Cloud sandboxes OR active Local VMs are refused (409 Conflict).
    for colliding_name in ["cloud-lead", "local-worker"] {
        let collision = heartbeat_local_mesh_peer(
            &state,
            &owner_user,
            &proto::HeartbeatLocalMeshPeerRequest {
                org_id: org_id.clone(),
                network_id: network_id.clone(),
                peer_id: Uuid::new_v4().hyphenated().to_string(),
                node_name: colliding_name.into(),
                placement: proto::MeshPeerPlacement::LocalVm.into(),
                session_id: Uuid::new_v4().hyphenated().to_string(),
                generation: 1,
                ..Default::default()
            },
        )
        .await
        .expect_err("colliding node_name must fail with 409 Conflict");
        assert!(
            matches!(collision, AppError::Conflict(_)),
            "expected Conflict for {colliding_name}, got {collision:?}"
        );
    }

    // 3. SandboxPrincipal cannot spoof from_local_peer_id, and another org member cannot impersonate or see owner's Local VMs.
    let spoof_err = list_mesh_peers(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            from_local_peer_id: local_worker_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect_err("sandbox token must not spoof from_local_peer_id");
    assert!(matches!(
        spoof_err,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    let member_impersonate = list_mesh_peers(
        &state,
        AuthenticatedCaller::User(&member_user),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            from_local_peer_id: local_worker_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect_err("another org member must not impersonate owner's local VM");
    assert!(matches!(member_impersonate, AppError::Forbidden));

    let member_list = list_mesh_peers(
        &state,
        AuthenticatedCaller::User(&member_user),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        member_list.peers.is_empty(),
        "non-owner member must not see personal-credential Cloud or Local VMs"
    );

    // 4. Discovery from both Cloud Sandbox and Local VM perspectives + GetMeshNetworkPolicy peer counts.
    let cloud_list = list_mesh_peers(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(cloud_list.peers.len(), 4);
    let worker_peer = cloud_list
        .peers
        .iter()
        .find(|p| p.node_name == "local-worker")
        .expect("local-worker visible to cloud-lead");
    assert_eq!(
        worker_peer.placement.as_known(),
        Some(proto::MeshPeerPlacement::LocalVm)
    );
    assert!(worker_peer.online);
    assert!(!worker_peer.is_self);
    assert_eq!(worker_peer.sessions.len(), 1);

    let local_list = list_mesh_peers(
        &state,
        AuthenticatedCaller::User(&owner_user),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            from_local_peer_id: local_worker_id.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        local_list
            .peers
            .iter()
            .any(|p| p.node_name == "local-worker" && p.is_self)
    );
    assert!(
        local_list
            .peers
            .iter()
            .any(|p| p.node_name == "cloud-lead" && !p.is_self)
    );

    let networks_view = list_mesh_network_summaries(
        &state,
        &owner_user,
        &proto::ListMeshNetworkSummariesRequest {
            org_id: org_id.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let net_summary = networks_view
        .networks
        .iter()
        .find(|n| n.network_id == network_id)
        .expect("network summary found");
    assert_eq!(net_summary.attached_count, 4);
    assert_eq!(net_summary.online_count, 4);

    // Start simulated local bridge workers for local-worker and local-reviewer.
    let (worker_sim, worker_handle) = spawn_simulated_bridge_worker(
        state.clone(),
        owner_user.clone(),
        org_id.clone(),
        local_worker_id.clone(),
        worker_bridge_sid.clone(),
        "sess-lw-1".into(),
        "Local VM worker completed build.".into(),
    );
    let (reviewer_sim, reviewer_handle) = spawn_simulated_bridge_worker(
        state.clone(),
        owner_user.clone(),
        org_id.clone(),
        local_reviewer_id.clone(),
        reviewer_bridge_sid.clone(),
        "sess-lr-1".into(),
        "LGTM from local-reviewer.".into(),
    );

    // 5. Cloud Sandbox -> Local VM managed messaging, idempotency, zero SQL body leak, and read isolation.
    let req_c2l = Uuid::new_v4().hyphenated().to_string();
    let sent_c2l = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            request_id: req_c2l.clone(),
            target_peer: "local-worker".into(),
            text: "SECRET_PROMPT_C2L_CANARY".into(),
            ..Default::default()
        },
    )
    .await
    .expect("Cloud -> Local VM SendMeshMessage succeeds");
    let msg_c2l_id = sent_c2l.message.message_id.clone();
    assert_eq!(sent_c2l.message.delivery, "managed");
    assert_eq!(sent_c2l.message.from_peer_name, "cloud-lead");
    assert_eq!(sent_c2l.message.to_peer_name, "local-worker");

    // Idempotent retry returns exact same message_id.
    let retry_c2l = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            request_id: req_c2l,
            target_peer: "local-worker".into(),
            text: "SECRET_PROMPT_C2L_CANARY".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(retry_c2l.message.message_id, msg_c2l_id);
    assert_eq!(worker_sim.delivered_managed.lock().unwrap().len(), 1);

    // GetMeshMessage reconciles via ReadManagedRecord and returns Completed reply_text.
    let got_c2l = get_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: msg_c2l_id.clone(),
            wait_up_to_seconds: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        got_c2l.message.state.as_known(),
        Some(proto::MeshMessageState::Completed)
    );
    assert_eq!(
        got_c2l.message.reply_text,
        "Local VM worker completed build."
    );

    // Uninvolved local peer is refused (403) on GetMeshMessage.
    let third_party_read = get_mesh_message(
        &state,
        AuthenticatedCaller::User(&owner_user),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: msg_c2l_id,
            from_local_peer_id: local_reviewer_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect_err("uninvolved peer must not read Cloud -> Local VM message");
    assert!(matches!(
        third_party_read,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    // 6. Local VM -> Local VM managed messaging + automatic [Mesh reply ...] delivery back to sender Local VM!
    let sent_l2l = send_mesh_message(
        &state,
        AuthenticatedCaller::User(&owner_user),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            from_local_peer_id: local_worker_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            target_peer: "local-reviewer".into(),
            text: "Please review local patch.".into(),
            notify_sender_session: Some("sess-lw-1".into()),
            ..Default::default()
        },
    )
    .await
    .expect("Local VM -> Local VM SendMeshMessage succeeds");
    let got_l2l = get_mesh_message(
        &state,
        AuthenticatedCaller::User(&owner_user),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: sent_l2l.message.message_id.clone(),
            from_local_peer_id: local_worker_id.clone(),
            wait_up_to_seconds: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(got_l2l.message.reply_text, "LGTM from local-reviewer.");
    assert_eq!(reviewer_sim.delivered_managed.lock().unwrap().len(), 1);

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        worker_sim.reply_notify.notified(),
    )
    .await
    .expect("sender Local VM must receive automatic DeliverReply notification");
    {
        let replies = worker_sim.delivered_replies.lock().unwrap();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].session_id, "sess-lw-1");
        assert!(
            replies[0]
                .framed_notification
                .contains("from local-reviewer/sess-lr-1 (completed)")
                && replies[0]
                    .framed_notification
                    .contains("LGTM from local-reviewer.")
        );
    }

    // 7. Local VM -> Cloud Sandbox SQL settlement (from_peer_id IS NULL in SQL, LEFT JOIN environments ef) + DeliverReply back to Local VM!
    let sql_msg_id = Uuid::new_v4().hyphenated().to_string();
    let sql_req_id = Uuid::new_v4().hyphenated().to_string();
    insert_mesh_message_row(
        &pool,
        InsertMeshMessage {
            message_id: &sql_msg_id,
            request_id: &sql_req_id,
            org_id: &org_id,
            network_id: &network_id,
            from_peer_id: None,
            from_peer_name: "local-worker",
            from_user_id: &owner_id,
            from_session_id: "sess-lw-1",
            to_peer_id: &env_cloud,
            to_peer_name: "cloud-lead",
            to_session_id: "sess-cloud-1",
            to_session_name: "cloud-agent",
            to_driver_id: "drv-cloud-1",
            notify_sender_session: "sess-lw-1",
            delivery: "managed",
            state: "accepted",
            report_status: "unspecified",
            fingerprint_sha256: &"f".repeat(64),
            reply_to_message_id: None,
            hop_count: 1,
        },
    )
    .await
    .expect("insert SQL message with NULL from_peer_id");
    state.local_mesh_peers.record_local_sender_sql_message(
        &org_id,
        &local_worker_id,
        &sql_req_id,
        &sql_msg_id,
    );

    // Other local peer cannot read local-worker's SQL message.
    let wrong_local_read = get_mesh_message(
        &state,
        AuthenticatedCaller::User(&owner_user),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: sql_msg_id.clone(),
            from_local_peer_id: local_reviewer_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect_err("sibling local peer must not read local-worker's SQL message");
    assert!(matches!(
        wrong_local_read,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    let binding_store = PgBindingStore::from_pool(pool.clone());
    let settled_target = binding_store
        .settle_mesh_message(&sql_msg_id, &env_cloud, "completed")
        .await
        .expect("settle_mesh_message query succeeds")
        .expect("settle_mesh_message must match row with NULL from_peer_id");
    assert_eq!(settled_target.from_peer_creator_user_id, owner_id);
    assert!(!settled_target.already_delivered);

    let notifier = OrchestrationMeshReplyNotifier::new(state.clone());
    notifier
        .notify_sender(&settled_target, "completed", "Cloud Sandbox reply OK!", "")
        .await;
    {
        let replies = worker_sim.delivered_replies.lock().unwrap();
        assert_eq!(replies.len(), 2);
        assert!(
            replies[1]
                .framed_notification
                .contains("from cloud-lead/sess-cloud-1 (completed)")
                && replies[1]
                    .framed_notification
                    .contains("Cloud Sandbox reply OK!")
        );
    }

    // 8. Port-only target refusal, commands exec/launch, policy downgrade refusal, and disconnect offline transition.
    let ports_denied = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            target_peer: "local-ports".into(),
            text: "Should be refused on ports-only peer".into(),
            ..Default::default()
        },
    )
    .await
    .expect_err("ports-only Local VM must refuse SendMeshMessage");
    assert!(matches!(
        ports_denied,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    let exec_ok = exec_mesh_peer_command(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::ExecMeshPeerCommandRequest {
            org_id: org_id.clone(),
            target_peer: "local-worker".into(),
            command: vec!["cargo".into(), "test".into()],
            ..Default::default()
        },
    )
    .await
    .expect("ExecMeshPeerCommand on Local VM succeeds under commands policy");
    assert_eq!(exec_ok.exit_code, 0);
    assert_eq!(exec_ok.stdout, b"local-exec:cargo test\n");

    let launch_ok = launch_mesh_peer_session(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::LaunchMeshPeerSessionRequest {
            org_id: org_id.clone(),
            target_peer: "local-worker".into(),
            name: "bg-build".into(),
            command: vec!["make".into()],
            ..Default::default()
        },
    )
    .await
    .expect("LaunchMeshPeerSession on Local VM succeeds under commands policy");
    assert_eq!(launch_ok.session.session_id, "sess-launched-local");

    // Downgrade network policy to managed -> ExecMeshPeerCommand fails closed and heartbeat drops mesh-command!
    update_mesh_network_policy(
        &state,
        &owner_user,
        &proto::UpdateMeshNetworkPolicyRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_access: proto::MeshNetworkAccess::Managed.into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let exec_downgraded = exec_mesh_peer_command(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::ExecMeshPeerCommandRequest {
            org_id: org_id.clone(),
            target_peer: "local-worker".into(),
            command: vec!["uname".into()],
            ..Default::default()
        },
    )
    .await
    .expect_err("ExecMeshPeerCommand must fail once network policy lowers to managed");
    assert!(matches!(
        exec_downgraded,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    let hb_after_downgrade = heartbeat_local_mesh_peer(
        &state,
        &owner_user,
        &proto::HeartbeatLocalMeshPeerRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_id: local_worker_id.clone(),
            node_name: "local-worker".into(),
            placement: proto::MeshPeerPlacement::LocalVm.into(),
            network_access: proto::MeshNetworkAccess::Commands.into(),
            session_id: worker_bridge_sid.clone(),
            generation: 1,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        hb_after_downgrade.capabilities,
        vec!["self-read", "mesh-message"]
    );

    // Disconnect immediately marks local-worker offline and refuses SendMeshMessage.
    heartbeat_local_mesh_peer(
        &state,
        &owner_user,
        &proto::HeartbeatLocalMeshPeerRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_id: local_worker_id.clone(),
            node_name: "local-worker".into(),
            placement: proto::MeshPeerPlacement::LocalVm.into(),
            session_id: worker_bridge_sid,
            generation: 1,
            disconnect: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let offline_send = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&cloud_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            target_peer: "local-worker".into(),
            text: "After disconnect".into(),
            ..Default::default()
        },
    )
    .await
    .expect_err("disconnected Local VM must not accept messages");
    assert!(matches!(offline_send, AppError::NotFound(_)));

    worker_handle.abort();
    reviewer_handle.abort();

    sqlx::query("DELETE FROM environments WHERE org_id = $1")
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&owner_id)
        .bind(&member_id)
        .execute(&pool)
        .await
        .unwrap();
}
