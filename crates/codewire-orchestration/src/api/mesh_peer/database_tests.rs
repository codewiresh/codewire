use axum::http::StatusCode;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::AuthenticatedCaller;
use codewire_server_core::migrate::ensure_schema;
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::messages::{InsertMeshMessage, insert_mesh_message_row};
use super::settlement::settle_mesh_message_in_pool;
use super::*;
use crate::workspace_binding::{BindingStore as _, PgBindingStore};

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn mesh_peer_sql_policy_idempotency_and_settlement_against_postgres() {
    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for mesh_peer database test");
    ensure_schema(&db_url)
        .await
        .expect("apply migrations through 0108");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("connect test postgres");

    let suffix = Uuid::new_v4().simple().to_string();
    let org_id = format!("org-{suffix}");
    let owner_id = format!("usr-owner-{suffix}");
    let member_id = format!("usr-member-{suffix}");
    let env_from = format!("env-from-{suffix}");
    let env_to = format!("env-to-{suffix}");
    let env_other = format!("env-other-{suffix}");
    let network_id = format!("net-{suffix}");

    for (uid, email) in [
        (&owner_id, format!("owner-{suffix}@example.test")),
        (&member_id, format!("member-{suffix}@example.test")),
    ] {
        sqlx::query("INSERT INTO users (id, email, name, enabled) VALUES ($1, $2, $3, true)")
            .bind(uid)
            .bind(&email)
            .bind("Test User")
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind("Mesh Test Org")
        .bind(format!("mesh-{suffix}"))
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role) \
         VALUES ($1, $2, $3, 'owner'), ($4, $2, $5, 'member')",
    )
    .bind(format!("mem-owner-{suffix}"))
    .bind(&org_id)
    .bind(&owner_id)
    .bind(format!("mem-member-{suffix}"))
    .bind(&member_id)
    .execute(&pool)
    .await
    .unwrap();

    for (eid, name) in [
        (&env_from, "frontend"),
        (&env_to, "backend"),
        (&env_other, "outsider"),
    ] {
        sqlx::query(
            r#"INSERT INTO environments
                   (id, org_id, created_by, type, name, state, desired_state,
                    cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec)
               VALUES ($1, $2, $3, 'sandbox', $4, 'running', 'started', 1000, 1024, 10, 'standard', '{}'::jsonb)"#,
        )
        .bind(eid)
        .bind(&org_id)
        .bind(&owner_id)
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (eid, node, status, pod_uid) in [
        (
            &env_from,
            "frontend",
            "attached",
            "11111111-1111-4111-8111-111111111111",
        ),
        (
            &env_to,
            "backend",
            "attached",
            "22222222-2222-4222-8222-222222222222",
        ),
        (
            &env_other,
            "outsider",
            "revoked",
            "33333333-3333-4333-8333-333333333333",
        ),
    ] {
        sqlx::query(
            r#"INSERT INTO environment_mesh_attachments
                   (environment_id, org_id, network_id, node_name, attached_by_user_id, status, status_pod_uid, status_changed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())"#,
        )
        .bind(eid)
        .bind(&org_id)
        .bind(&network_id)
        .bind(node)
        .bind(&owner_id)
        .bind(status)
        .bind(pod_uid)
        .execute(&pool)
        .await
        .unwrap();
    }

    let mut state = crate::api::test_state::offline(pool.clone()).await;
    state.agent_mesh_enabled = true;

    // 1. Non-admin org member must be refused (403) on update_mesh_network_policy.
    let member_user = AuthUser {
        user_id: member_id.clone(),
        org_id: Some(org_id.clone()),
        is_admin: false,
        via_api_key: false,
    };
    let err = update_mesh_network_policy(
        &state,
        &member_user,
        &proto::UpdateMeshNetworkPolicyRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_access: proto::MeshNetworkAccess::Commands.into(),
            ..Default::default()
        },
    )
    .await
    .expect_err("non-admin member must be refused on UpdateMeshNetworkPolicy");
    assert!(
        matches!(
            err,
            AppError::Coded {
                status: StatusCode::FORBIDDEN,
                ..
            }
        ),
        "expected 403 Forbidden, got {err:?}"
    );

    // Org owner can update policy to commands, and get_mesh_network_policy reflects it.
    let owner_user = AuthUser {
        user_id: owner_id.clone(),
        org_id: Some(org_id.clone()),
        is_admin: false,
        via_api_key: false,
    };
    let updated = update_mesh_network_policy(
        &state,
        &owner_user,
        &proto::UpdateMeshNetworkPolicyRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            peer_access: proto::MeshNetworkAccess::Commands.into(),
            ..Default::default()
        },
    )
    .await
    .expect("owner updates mesh network policy");
    assert_eq!(
        updated.peer_access.as_known(),
        Some(proto::MeshNetworkAccess::Commands)
    );
    let summaries = list_mesh_network_summaries(
        &state,
        &member_user,
        &proto::ListMeshNetworkSummariesRequest {
            org_id: org_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("org member lists mesh network summaries");
    assert_eq!(summaries.networks.len(), 1);
    assert_eq!(summaries.networks[0].network_id, network_id);
    assert_eq!(
        summaries.networks[0].peer_access.as_known(),
        Some(proto::MeshNetworkAccess::Commands)
    );
    assert_eq!(summaries.networks[0].attached_count, 2);
    assert_eq!(summaries.networks[0].online_count, 2);

    // 2. PgBindingStore::lookup_sandbox_api_subject filters out revoked attachments.
    let binding_store = PgBindingStore::connect_lazy(&db_url).expect("binding store");
    let active_subject = binding_store
        .lookup_sandbox_api_subject(&env_from)
        .await
        .expect("lookup active subject")
        .expect("active subject exists");
    assert_eq!(active_subject.mesh_peer_access.as_deref(), Some("commands"));

    let revoked_subject = binding_store
        .lookup_sandbox_api_subject(&env_other)
        .await
        .expect("lookup revoked subject")
        .expect("revoked subject exists");
    assert_eq!(
        revoked_subject.mesh_peer_access, None,
        "revoked Mesh attachment must not grant Mesh capabilities"
    );

    // 3. Insert message metadata row (empty notify_sender_session), verify idempotency
    //    lookup, single-message read isolation, and settle_mesh_message pod fence.
    let msg_id = Uuid::new_v4().hyphenated().to_string();
    let req_id = Uuid::new_v4().hyphenated().to_string();
    let fp = sha256_hex("hello backend");
    insert_mesh_message_row(
        &pool,
        InsertMeshMessage {
            message_id: &msg_id,
            request_id: &req_id,
            org_id: &org_id,
            network_id: &network_id,
            from_peer_id: &env_from,
            from_peer_name: "frontend",
            from_user_id: &owner_id,
            from_session_id: "",
            to_peer_id: &env_to,
            to_peer_name: "backend",
            to_session_id: "session-1",
            to_session_name: "main",
            to_driver_id: "driver-1",
            notify_sender_session: "",
            delivery: "managed",
            state: "accepted",
            fingerprint_sha256: &fp,
            reply_to_message_id: None,
            hop_count: 0,
        },
    )
    .await
    .expect("insert mesh message metadata row");

    let sender_principal = SandboxPrincipal {
        environment_id: env_from.clone(),
        pod_uid: "pod-from".into(),
        environment_name: Some("frontend".into()),
        org_id: org_id.clone(),
        creator_user_id: owner_id.clone(),
        generation: 1,
        capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
    };
    let other_principal = SandboxPrincipal {
        environment_id: env_to.clone(),
        pod_uid: "pod-to".into(),
        environment_name: Some("backend".into()),
        org_id: org_id.clone(),
        creator_user_id: owner_id.clone(),
        generation: 1,
        capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
    };

    // Idempotent replay with same request_id + body returns existing row.
    let replay = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&sender_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            target_peer: "backend".into(),
            text: "hello backend".into(),
            request_id: req_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("idempotent replay returns existing message");
    assert_eq!(replay.message.message_id, msg_id);

    // Mismatched body for same request_id returns Conflict.
    let conflict = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&sender_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            target_peer: "backend".into(),
            text: "different body".into(),
            request_id: req_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect_err("mismatched request_id body must conflict");
    assert!(matches!(conflict, AppError::Conflict(_)));

    // Single-message read isolation: sender succeeds, another peer is refused (403).
    let read_ok = get_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&sender_principal),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: msg_id.clone(),
            wait_up_to_seconds: 0,
            ..Default::default()
        },
    )
    .await
    .expect("sender reads own message");
    assert_eq!(read_ok.message.message_id, msg_id);

    let read_denied = get_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&other_principal),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: msg_id.clone(),
            wait_up_to_seconds: 0,
            ..Default::default()
        },
    )
    .await
    .expect_err("non-sender peer must be refused on GetMeshMessage");
    assert!(matches!(
        read_denied,
        AppError::Coded {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    // settle_mesh_message pod-binding fence: wrong to_peer_id returns None.
    let fenced = binding_store
        .settle_mesh_message(&msg_id, &env_from, "completed")
        .await
        .expect("settle query succeeds");
    assert!(fenced.is_none(), "wrong pod must be fenced out");

    // Right to_peer_id settles once and decodes empty notify_sender_session as None.
    let settled = binding_store
        .settle_mesh_message(&msg_id, &env_to, "completed")
        .await
        .expect("settle query succeeds")
        .expect("target pod settles message");
    assert!(!settled.already_delivered);
    assert_eq!(settled.notify_sender_session, None);

    // Second settlement is idempotent (already_delivered = true).
    let settled_again = binding_store
        .settle_mesh_message(&msg_id, &env_to, "completed")
        .await
        .expect("second settle succeeds")
        .expect("row still found");
    assert!(settled_again.already_delivered);

    // 4. Orchestration-side managed settlement CAS coordinates on reply_delivered_at
    //    and wakes a concurrent GetMeshMessage long-poll waiter via pg_notify.
    let watched_msg_id = Uuid::new_v4().hyphenated().to_string();
    let watched_req_id = Uuid::new_v4().hyphenated().to_string();
    insert_mesh_message_row(
        &pool,
        InsertMeshMessage {
            message_id: &watched_msg_id,
            request_id: &watched_req_id,
            org_id: &org_id,
            network_id: &network_id,
            from_peer_id: &env_from,
            from_peer_name: "frontend",
            from_user_id: &owner_id,
            from_session_id: "session-sender-1",
            to_peer_id: &env_to,
            to_peer_name: "backend",
            to_session_id: "session-target-1",
            to_session_name: "worker",
            to_driver_id: "target-1",
            notify_sender_session: "session-sender-1",
            delivery: "managed",
            state: "accepted",
            fingerprint_sha256: &fp,
            reply_to_message_id: None,
            hop_count: 0,
        },
    )
    .await
    .expect("insert watched managed message");

    let wait_state = state.clone();
    let wait_org = org_id.clone();
    let wait_msg = watched_msg_id.clone();
    let wait_sender = sender_principal.clone();
    let waiter = tokio::spawn(async move {
        get_mesh_message(
            &wait_state,
            AuthenticatedCaller::Sandbox(&wait_sender),
            &proto::GetMeshMessageRequest {
                org_id: wait_org,
                message_id: wait_msg,
                wait_up_to_seconds: 8,
                ..Default::default()
            },
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let first_cas = settle_mesh_message_in_pool(
        &pool,
        &watched_msg_id,
        &env_to,
        ManagedRecordState::Completed,
    )
    .await
    .expect("orchestration settle query succeeds")
    .expect("target row found");
    assert!(!first_cas.already_delivered);
    assert_eq!(
        first_cas.notify_sender_session.as_deref(),
        Some("session-sender-1")
    );

    // Subsequent DeliverMeshReply / PgBindingStore settlement sees already_delivered = true.
    let cross_path = binding_store
        .settle_mesh_message(&watched_msg_id, &env_to, "completed")
        .await
        .expect("binding store settle succeeds")
        .expect("row still present");
    assert!(cross_path.already_delivered);

    let waited_resp = waiter
        .await
        .expect("waiter task joined")
        .expect("GetMeshMessage long-poll woke cleanly");
    assert_eq!(
        waited_resp.message.state.as_known(),
        Some(proto::MeshMessageState::Completed)
    );

    // Cleanup test org (cascades environments, attachments, policies, messages).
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
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![owner_id, member_id])
        .execute(&pool)
        .await
        .unwrap();
}
