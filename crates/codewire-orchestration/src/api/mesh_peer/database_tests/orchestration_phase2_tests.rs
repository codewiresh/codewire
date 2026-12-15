//! PostgreSQL integration tests for Phase 2 multi-agent orchestration
//! (`SendMeshMessage(report=true)`, `ReadSelfInbox`, `AckSelfInbox`,
//! `WaitMeshEvents`, and migration `0126_mesh_orchestration_mailbox_cursors`,
//! #7785).

use std::time::Duration;

use axum::http::StatusCode;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::AuthenticatedCaller;
use codewire_server_core::migrate::ensure_schema;
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::super::*;
use crate::api::mesh_peer::local_peers::LocalPeerSnapshot;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn mesh_phase2_report_cursor_and_wait_events_against_postgres() {
    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for Phase 2 database test");
    ensure_schema(&db_url)
        .await
        .expect("apply migrations through 0126");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("connect test postgres");

    let suffix = Uuid::new_v4().simple().to_string();
    let org_id = format!("org-p2-{suffix}");
    let owner_id = format!("usr-p2-{suffix}");
    let env_worker = format!("env-p2-w-{suffix}");
    let env_offline = format!("env-p2-off-{suffix}");
    let network_id = format!("net-p2-{suffix}");

    sqlx::query("INSERT INTO users (id, email, name, enabled) VALUES ($1, $2, $3, true)")
        .bind(&owner_id)
        .bind(format!("p2-{suffix}@example.test"))
        .bind("Phase2 User")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind("Phase2 Org")
        .bind(format!("p2-{suffix}"))
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')")
        .bind(format!("mem-p2-{suffix}"))
        .bind(&org_id)
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();

    for (eid, name, env_state, pod_uid) in [
        (
            &env_worker,
            "worker-a",
            "running",
            "11111111-1111-4111-8111-111111111111",
        ),
        (
            &env_offline,
            "coord-off",
            "stopped",
            "22222222-2222-4222-8222-222222222222",
        ),
    ] {
        sqlx::query(
            r#"INSERT INTO environments
                   (id, org_id, created_by, type, name, state, desired_state,
                    cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec)
               VALUES ($1, $2, $3, 'sandbox', $4, $5, 'started', 1000, 1024, 10, 'standard', '{}'::jsonb)"#,
        )
        .bind(eid)
        .bind(&org_id)
        .bind(&owner_id)
        .bind(name)
        .bind(env_state)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO environment_mesh_attachments
                   (environment_id, org_id, network_id, node_name, attached_by_user_id,
                    status, status_pod_uid, status_changed_at, network_access)
               VALUES ($1, $2, $3, $4, $5, 'attached', $6, NOW(), 'managed')"#,
        )
        .bind(eid)
        .bind(&org_id)
        .bind(&network_id)
        .bind(name)
        .bind(&owner_id)
        .bind(pod_uid)
        .execute(&pool)
        .await
        .unwrap();
    }

    let mut state = crate::api::test_state::offline(pool.clone()).await;
    state.agent_mesh_enabled = true;
    let worker_managed = SandboxPrincipal {
        environment_id: env_worker.clone(),
        pod_uid: "11111111-1111-4111-8111-111111111111".into(),
        environment_name: Some("worker-a".into()),
        org_id: org_id.clone(),
        creator_user_id: owner_id.clone(),
        generation: 1,
        capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("managed")),
    };
    let worker_ports = SandboxPrincipal {
        environment_id: env_worker.clone(),
        pod_uid: "11111111-1111-4111-8111-111111111111".into(),
        environment_name: Some("worker-a".into()),
        org_id: org_id.clone(),
        creator_user_id: owner_id.clone(),
        generation: 1,
        capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("ports")),
    };

    // 1. Offline cloud coordinator fails fast with 503 target_offline and inserts zero PG rows.
    let offline_req_id = Uuid::new_v4().hyphenated().to_string();
    let offline_err = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&worker_managed),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            target_peer: "coord-off".into(),
            text: "report while offline".into(),
            request_id: offline_req_id.clone(),
            report: true,
            status: proto::MeshReportStatus::Blocked.into(),
            ..Default::default()
        },
    )
    .await
    .expect_err("offline coordinator must fail fast");
    assert!(
        matches!(
            offline_err,
            AppError::Coded {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "target_offline",
                ..
            }
        ),
        "expected target_offline, got {offline_err:?}"
    );
    let offline_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_agent_messages WHERE org_id = $1 AND request_id = $2",
    )
    .bind(&org_id)
    .bind(&offline_req_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        offline_rows, 0,
        "offline failure must not persist a ledger row"
    );

    // 2. ports-only sandbox cannot send reports or wait on sent message_ids.
    let ports_report = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&worker_ports),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            target_peer: "coord-off".into(),
            text: "blocked".into(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            report: true,
            status: proto::MeshReportStatus::Done.into(),
            ..Default::default()
        },
    )
    .await
    .expect_err("ports-only must refuse cw report");
    assert!(matches!(
        ports_report,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: "sandbox_permission_denied",
            ..
        }
    ));

    let ports_wait = wait_mesh_events(
        &state,
        AuthenticatedCaller::Sandbox(&worker_ports),
        &proto::WaitMeshEventsRequest {
            org_id: org_id.clone(),
            message_ids: vec![Uuid::new_v4().hyphenated().to_string()],
            wait_up_to_seconds: 0,
            ..Default::default()
        },
    )
    .await
    .expect_err("ports-only must refuse WaitMeshEvents with message_ids");
    assert!(matches!(
        ports_wait,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: "sandbox_permission_denied",
            ..
        }
    ));

    // 3. Cross-placement Local Coordinator mailbox delivery, ReadSelfInbox,
    //    WaitMeshEvents, and explicit AckSelfInbox cursor against real PG.
    let coord_peer_id = Uuid::new_v4().hyphenated().to_string();
    let coord_session_id = Uuid::new_v4().hyphenated().to_string();
    let owner_user = AuthUser {
        user_id: owner_id.clone(),
        org_id: Some(org_id.clone()),
        is_admin: false,
        via_api_key: false,
    };
    state
        .local_mesh_peers
        .upsert_heartbeat(
            LocalPeerSnapshot {
                peer_id: coord_peer_id.clone(),
                org_id: org_id.clone(),
                network_id: network_id.clone(),
                node_name: "coord-local".into(),
                placement: proto::MeshPeerPlacement::Host,
                owner_user_id: owner_id.clone(),
                network_access: Some("managed".into()),
                session_id: coord_session_id.clone(),
                generation: 1,
                sessions: Vec::new(),
                online: true,
            },
            false,
        )
        .unwrap();

    // Background bridge loop handling DeliverMailbox and ReadMailbox for coord-local.
    let mailbox_store: std::sync::Arc<std::sync::Mutex<Vec<proto::MeshInboxEntry>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let store_bg = mailbox_store.clone();
    let state_bg = state.clone();
    let owner_bg = owner_user.clone();
    let org_bg = org_id.clone();
    let peer_bg = coord_peer_id.clone();
    let sess_bg = coord_session_id.clone();
    let bridge_task = tokio::spawn(async move {
        for _ in 0..10 {
            let polled = poll_local_mesh_peer_task(
                &state_bg,
                &owner_bg,
                &proto::PollLocalMeshPeerTaskRequest {
                    org_id: org_bg.clone(),
                    peer_id: peer_bg.clone(),
                    session_id: sess_bg.clone(),
                    wait_up_to_seconds: 2,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let Some(task) = polled.task.into_option() else {
                continue;
            };
            let output = match task.kind {
                Some(proto::local_mesh_peer_task::Kind::DeliverMailbox(req)) => {
                    let mut guard = store_bg.lock().unwrap();
                    guard.push(proto::MeshInboxEntry {
                        message_id: req.message_id,
                        action: "report".into(),
                        state: proto::MeshMessageState::Completed.into(),
                        from_peer_name: req.from_peer_name,
                        from_session_id: req.from_session_id,
                        text: req.text,
                        status: req.status,
                        metadata: req.metadata,
                        seq: req.seq,
                        ..Default::default()
                    });
                    Some(
                        proto::complete_local_mesh_peer_task_request::Output::DeliverMailbox(
                            Box::new(proto::LocalMeshDeliverMailboxResult {
                                delivered: true,
                                already_present: false,
                                ..Default::default()
                            }),
                        ),
                    )
                }
                Some(proto::local_mesh_peer_task::Kind::ReadMailbox(_)) => {
                    let entries = store_bg.lock().unwrap().clone();
                    Some(
                        proto::complete_local_mesh_peer_task_request::Output::ReadMailbox(
                            Box::new(proto::LocalMeshReadMailboxResult {
                                entries,
                                ..Default::default()
                            }),
                        ),
                    )
                }
                _ => None,
            };
            complete_local_mesh_peer_task(
                &state_bg,
                &owner_bg,
                &proto::CompleteLocalMeshPeerTaskRequest {
                    org_id: org_bg.clone(),
                    peer_id: peer_bg.clone(),
                    session_id: sess_bg.clone(),
                    task_id: task.task_id,
                    output,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
    });

    let mut report_req = proto::SendMeshMessageRequest {
        org_id: org_id.clone(),
        target_peer: "coord-local".into(),
        text: "Grype flaked on runner-3".into(),
        request_id: Uuid::new_v4().hyphenated().to_string(),
        report: true,
        status: proto::MeshReportStatus::Blocked.into(),
        ..Default::default()
    };
    report_req.metadata.insert("pr".into(), "7785".into());
    let sent = tokio::time::timeout(
        Duration::from_secs(10),
        send_mesh_message(
            &state,
            AuthenticatedCaller::Sandbox(&worker_managed),
            &report_req,
        ),
    )
    .await
    .expect("send report timeout")
    .expect("send report ok");
    let msg = sent.message.into_option().unwrap();
    assert_eq!(msg.delivery, "mailbox");
    assert_eq!(
        msg.status.as_known(),
        Some(proto::MeshReportStatus::Blocked)
    );
    assert!(msg.seq >= 1);

    // WaitMeshEvents returns immediately (level-triggered) when unread report exists.
    let waited = tokio::time::timeout(
        Duration::from_secs(10),
        wait_mesh_events(
            &state,
            AuthenticatedCaller::User(&owner_user),
            &proto::WaitMeshEventsRequest {
                org_id: org_id.clone(),
                watch_inbox: true,
                all_sessions: true,
                status_filter: proto::MeshReportStatus::Blocked.into(),
                wait_up_to_seconds: 1,
                from_local_peer_id: coord_peer_id.clone(),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("wait events timeout")
    .expect("wait events ok");
    assert!(!waited.timed_out);
    assert_eq!(waited.inbox_entries.len(), 1);
    assert_eq!(waited.inbox_entries[0].message_id, msg.message_id);
    assert!(!waited.inbox_entries[0].acked);

    // Reading never auto-acks: AckSelfInbox advances cursor explicitly in PG.
    let acked = ack_self_inbox(
        &state,
        AuthenticatedCaller::User(&owner_user),
        &proto::AckSelfInboxRequest {
            org_id: org_id.clone(),
            all_sessions: true,
            ack_all: true,
            from_local_peer_id: coord_peer_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("ack self inbox");
    assert!(acked.acked_through_seq >= msg.seq);

    let after_ack = tokio::time::timeout(
        Duration::from_secs(10),
        read_self_inbox(
            &state,
            AuthenticatedCaller::User(&owner_user),
            &proto::ReadSelfInboxRequest {
                org_id: org_id.clone(),
                unread_only: true,
                all_sessions: true,
                from_local_peer_id: coord_peer_id.clone(),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("read after ack timeout")
    .expect("read after ack ok");
    assert!(after_ack.entries.is_empty());

    bridge_task.abort();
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
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
}
