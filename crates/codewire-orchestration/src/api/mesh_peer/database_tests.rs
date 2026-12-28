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
            from_peer_id: Some(&env_from),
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
            report_status: "unspecified",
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
            from_peer_id: Some(&env_from),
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
            report_status: "unspecified",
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

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn byom_host_vm_mesh_peer_discovery_managed_messaging_and_self_inbox_over_host_tunnels() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};

    use codewire_daemon_proto::daemon::v1 as daemon_v1;
    use codewire_daemon_proto::daemon::v1::daemon_service_server::{
        DaemonService, DaemonServiceServer,
    };
    use codewire_daemon_proto::{
        DAEMON_AUTH_TOKEN_HEADER, DAEMON_CAPABILITY_EXEC, DAEMON_CAPABILITY_SESSION_INPUT,
        DAEMON_CAPABILITY_SESSIONS, DAEMON_PROTOCOL_VERSION,
    };
    use serde_json::{Value, json};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::{Request, Response, Status, Streaming};
    use zeroize::Zeroizing;

    use crate::api::host_tunnels::OpenedTunnel;

    const DAEMON_CAP: &str = "byom-test-daemon-cap-secret";

    #[derive(Clone)]
    struct FakeByomGuestDaemon {
        guest_env_id: String,
        driver_id: String,
        session_id: String,
        session_name: String,
        executable: String,
        messages: Arc<StdMutex<HashMap<String, Value>>>,
        delivered_lines: Arc<StdMutex<Vec<String>>>,
    }

    impl FakeByomGuestDaemon {
        fn new(guest_env_id: Uuid, driver_id: Uuid, session_name: &str) -> Self {
            let digest = "c".repeat(64);
            let driver_str = driver_id.hyphenated().to_string();
            Self {
                guest_env_id: guest_env_id.hyphenated().to_string(),
                session_id: format!("session-{driver_str}"),
                driver_id: driver_str,
                session_name: session_name.to_owned(),
                executable: format!("/run/codewire-runtime/cw/{digest}/cw"),
                messages: Arc::new(StdMutex::new(HashMap::new())),
                delivered_lines: Arc::new(StdMutex::new(Vec::new())),
            }
        }

        fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
            let got = req
                .metadata()
                .get(DAEMON_AUTH_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok());
            if got != Some(DAEMON_CAP) {
                return Err(Status::unauthenticated("bad daemon capability"));
            }
            Ok(())
        }

        fn handle_agent_control(
            &self,
            command: &[String],
            stdin: &[u8],
        ) -> Result<Vec<u8>, String> {
            let guest_root = format!(
                "/home/codewire/.local/state/codewire/managed-agents-v1/{}",
                self.guest_env_id
            );
            let expected = codewire_daemon_proto::verified_guest_runtime::command(
                &self.executable,
                &[
                    "_agent-control".to_owned(),
                    "--environment".to_owned(),
                    self.guest_env_id.clone(),
                    "--guest-root".to_owned(),
                    guest_root,
                ],
            )
            .map_err(|e| e.to_owned())?;
            if command != expected {
                return Err(format!("unexpected _agent-control command: {command:?}"));
            }
            let req: Value = serde_json::from_slice(stdin).map_err(|e| e.to_string())?;
            match req.get("op").and_then(Value::as_str) {
                Some("queue") => {
                    let msg_id = req["message_id"].as_str().unwrap().to_owned();
                    let text = req["text"].as_str().unwrap().to_owned();
                    let action = req["action"].as_str().unwrap_or("message").to_owned();
                    let record = json!({
                        "id": msg_id,
                        "driver_id": self.driver_id,
                        "target_session_id": self.session_id,
                        "action": action,
                        "state": "requested",
                        "text": text,
                        "result": Value::Null,
                        "error": Value::Null,
                        "created_at": "2026-12-13T00:00:00Z",
                        "updated_at": "2026-12-13T00:00:01Z",
                    });
                    self.messages.lock().unwrap().insert(msg_id, record.clone());
                    serde_json::to_vec(&json!({ "record": record })).map_err(|e| e.to_string())
                }
                Some("mark_delivery") => {
                    let msg_id = req["message_id"].as_str().unwrap();
                    let outcome = req["outcome"].as_str().unwrap();
                    let mut guard = self.messages.lock().unwrap();
                    let entry = guard.get_mut(msg_id).ok_or("missing queued message")?;
                    if outcome == "written" {
                        // Simulate the BYOM guest agent completing its turn once delivered.
                        entry["state"] = json!("completed");
                        entry["result"] = json!("BYOM worker finished checks.");
                    } else {
                        entry["state"] = json!("undelivered");
                    }
                    let cloned = entry.clone();
                    serde_json::to_vec(&json!({ "record": cloned })).map_err(|e| e.to_string())
                }
                Some("get_message") => {
                    let msg_id = req["message_id"].as_str().unwrap();
                    let guard = self.messages.lock().unwrap();
                    let record = guard.get(msg_id).cloned().ok_or("unknown message_id")?;
                    serde_json::to_vec(&json!({ "record": record })).map_err(|e| e.to_string())
                }
                Some("status") => {
                    let guard = self.messages.lock().unwrap();
                    let mut list: Vec<Value> = guard.values().cloned().collect();
                    list.sort_by(|a, b| {
                        a.get("id")
                            .and_then(Value::as_str)
                            .cmp(&b.get("id").and_then(Value::as_str))
                    });
                    serde_json::to_vec(&json!({ "messages": list })).map_err(|e| e.to_string())
                }
                other => Err(format!("unsupported op: {other:?}")),
            }
        }
    }

    macro_rules! impl_byom_daemon {
        ($( $method:ident ( $input:ty ) -> $output:ty ),* $(,)?) => {
            #[tonic::async_trait]
            impl DaemonService for FakeByomGuestDaemon {
                type ExecSessionStream = ReceiverStream<Result<daemon_v1::ExecMessage, Status>>;
                type PtySessionStream = ReceiverStream<Result<daemon_v1::PtyMessage, Status>>;
                type ForwardTcpStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
                type ForwardUnixStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
                type AttachSessionStream = ReceiverStream<Result<daemon_v1::SessionAttachMessage, Status>>;
                type CredentialBridgeStream =
                    ReceiverStream<Result<codewire_daemon_proto::codewire::bridge::v1::CredentialBridgeGuestMessage, Status>>;
                type IdentityBridgeStream =
                    ReceiverStream<Result<daemon_v1::IdentityBridgeGuestMessage, Status>>;
                type StreamMetricsStream = ReceiverStream<Result<daemon_v1::StreamMetricsResponse, Status>>;
                type ReadStreamStream = ReceiverStream<Result<daemon_v1::ReadResponse, Status>>;

                async fn read_stream(
                    &self,
                    _request: Request<daemon_v1::ReadRequest>,
                ) -> Result<Response<Self::ReadStreamStream>, Status> {
                    Err(Status::unimplemented("fixture unused read stream RPC"))
                }

                async fn get_capabilities(
                    &self,
                    req: Request<daemon_v1::GetCapabilitiesRequest>,
                ) -> Result<Response<daemon_v1::GetCapabilitiesResponse>, Status> {
                    self.check_auth(&req)?;
                    Ok(Response::new(daemon_v1::GetCapabilitiesResponse {
                        protocol_version: DAEMON_PROTOCOL_VERSION,
                        minimum_protocol_version: 1,
                        capabilities: vec![
                            DAEMON_CAPABILITY_EXEC.into(),
                            DAEMON_CAPABILITY_SESSIONS.into(),
                            DAEMON_CAPABILITY_SESSION_INPUT.into(),
                        ],
                        state: daemon_v1::DaemonState::Ready as i32,
                        message: "ready".into(),
                        ..Default::default()
                    }))
                }

                async fn get_health(
                    &self,
                    req: Request<daemon_v1::GetHealthRequest>,
                ) -> Result<Response<daemon_v1::GetHealthResponse>, Status> {
                    self.check_auth(&req)?;
                    Ok(Response::new(daemon_v1::GetHealthResponse {
                        message: "ready".into(),
                        ..Default::default()
                    }))
                }

                async fn list_sessions(
                    &self,
                    req: Request<daemon_v1::ListSessionsRequest>,
                ) -> Result<Response<daemon_v1::ListSessionsResponse>, Status> {
                    self.check_auth(&req)?;
                    let guest_root = format!(
                        "/home/codewire/.local/state/codewire/managed-agents-v1/{}",
                        self.guest_env_id
                    );
                    let cmd = codewire_daemon_proto::verified_guest_runtime::command(
                        &self.executable,
                        &[
                            "_agent-driver".to_owned(),
                            "--environment".to_owned(),
                            self.guest_env_id.clone(),
                            "--driver-id".to_owned(),
                            self.driver_id.clone(),
                            "--guest-root".to_owned(),
                            guest_root,
                        ],
                    )
                    .unwrap();
                    Ok(Response::new(daemon_v1::ListSessionsResponse {
                        sessions: vec![daemon_v1::SessionRecord {
                            session_id: self.session_id.clone(),
                            name: self.session_name.clone(),
                            state: daemon_v1::SessionLifecycleState::Running as i32,
                            command: cmd,
                            program_status: Some(daemon_v1::SessionProgramStatus {
                                state: daemon_v1::ProgramStatusState::Idle as i32,
                                app: "codex".into(),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                    }))
                }

                async fn send_session_input(
                    &self,
                    req: Request<daemon_v1::SendSessionInputRequest>,
                ) -> Result<Response<daemon_v1::SendSessionInputResponse>, Status> {
                    self.check_auth(&req)?;
                    let inner = req.into_inner();
                    if inner.session_id != self.session_id {
                        return Err(Status::not_found("unknown session_id"));
                    }
                    self.delivered_lines
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&inner.data).into_owned());
                    Ok(Response::new(daemon_v1::SendSessionInputResponse {}))
                }

                async fn exec_session(
                    &self,
                    req: Request<Streaming<daemon_v1::ExecMessage>>,
                ) -> Result<Response<Self::ExecSessionStream>, Status> {
                    self.check_auth(&req)?;
                    let mut inbound = req.into_inner();
                    let this = self.clone();
                    let (tx, rx) = mpsc::channel(8);
                    tokio::spawn(async move {
                        let mut command = Vec::new();
                        let mut stdin = Vec::new();
                        while let Ok(Some(msg)) = inbound.message().await {
                            match msg.payload {
                                Some(daemon_v1::exec_message::Payload::Start(start)) => {
                                    command = start.command;
                                }
                                Some(daemon_v1::exec_message::Payload::Stdin(chunk)) => {
                                    stdin.extend_from_slice(&chunk);
                                }
                                Some(daemon_v1::exec_message::Payload::CloseStdin(())) => break,
                                _ => {}
                            }
                        }
                        let (stdout, stderr, code) = if command.first().map(String::as_str)
                            == Some("echo")
                        {
                            (b"byom-exec-ok\n".to_vec(), Vec::new(), 0)
                        } else {
                            match this.handle_agent_control(&command, &stdin) {
                                Ok(out) => (out, Vec::new(), 0),
                                Err(err) => (Vec::new(), err.into_bytes(), 1),
                            }
                        };
                        if !stdout.is_empty() {
                            let _ = tx
                                .send(Ok(daemon_v1::ExecMessage {
                                    payload: Some(daemon_v1::exec_message::Payload::Stdout(stdout)),
                                }))
                                .await;
                        }
                        if !stderr.is_empty() {
                            let _ = tx
                                .send(Ok(daemon_v1::ExecMessage {
                                    payload: Some(daemon_v1::exec_message::Payload::Stderr(stderr)),
                                }))
                                .await;
                        }
                        let _ = tx
                            .send(Ok(daemon_v1::ExecMessage {
                                payload: Some(daemon_v1::exec_message::Payload::Exit(
                                    daemon_v1::ExitStatus { code },
                                )),
                            }))
                            .await;
                    });
                    Ok(Response::new(ReceiverStream::new(rx)))
                }

                $(
                    async fn $method(&self, _req: Request<$input>) -> Result<Response<$output>, Status> {
                        Err(Status::unimplemented("unused in BYOM Mesh test"))
                    }
                )*
            }
        };
    }

    impl_byom_daemon! {
        poweroff_guest(daemon_v1::PoweroffGuestRequest) -> daemon_v1::PoweroffGuestResponse,
        set_app_ports(daemon_v1::SetAppPortsRequest) -> daemon_v1::SetAppPortsResponse,
        refresh_workspace_access(daemon_v1::RefreshWorkspaceAccessRequest) -> daemon_v1::RefreshWorkspaceAccessResponse,
        get_activity(daemon_v1::GetActivityRequest) -> daemon_v1::GetActivityResponse,
        notify_idle_stop_warning(daemon_v1::NotifyIdleStopWarningRequest) -> daemon_v1::NotifyIdleStopWarningResponse,
        stream_metrics(daemon_v1::StreamMetricsRequest) -> Self::StreamMetricsStream,
        suspend(daemon_v1::SuspendRequest) -> daemon_v1::SuspendResponse,
        hibernate(daemon_v1::HibernateRequest) -> daemon_v1::HibernateResponse,
        read_daemon_log(daemon_v1::ReadDaemonLogRequest) -> daemon_v1::ReadDaemonLogResponse,
        launch_session(daemon_v1::LaunchSessionRequest) -> daemon_v1::LaunchSessionResponse,
        get_session(daemon_v1::GetSessionRequest) -> daemon_v1::GetSessionResponse,
        stop_session(daemon_v1::StopSessionRequest) -> daemon_v1::StopSessionResponse,
        restart_session(daemon_v1::RestartSessionRequest) -> daemon_v1::RestartSessionResponse,
        read_session_output(daemon_v1::ReadSessionOutputRequest) -> daemon_v1::ReadSessionOutputResponse,
        attach_session(Streaming<daemon_v1::SessionAttachMessage>) -> Self::AttachSessionStream,
        pty_session(Streaming<daemon_v1::PtyMessage>) -> Self::PtySessionStream,
        forward_tcp(Streaming<daemon_v1::ForwardTcpMessage>) -> Self::ForwardTcpStream,
        forward_unix(Streaming<daemon_v1::ForwardTcpMessage>) -> Self::ForwardUnixStream,
        credential_bridge(Streaming<codewire_daemon_proto::codewire::bridge::v1::CredentialBridgeHostMessage>) -> Self::CredentialBridgeStream,
        identity_bridge(Streaming<daemon_v1::IdentityBridgeHostMessage>) -> Self::IdentityBridgeStream,
        start_desktop(daemon_v1::StartDesktopRequest) -> daemon_v1::StartDesktopResponse,
        get_desktop(daemon_v1::GetDesktopRequest) -> daemon_v1::GetDesktopResponse,
        stop_desktop(daemon_v1::StopDesktopRequest) -> daemon_v1::StopDesktopResponse,
        start_browser(daemon_v1::StartBrowserRequest) -> daemon_v1::StartBrowserResponse,
        get_browser(daemon_v1::GetBrowserRequest) -> daemon_v1::GetBrowserResponse,
        stop_browser(daemon_v1::StopBrowserRequest) -> daemon_v1::StopBrowserResponse,
        list(daemon_v1::ListRequest) -> daemon_v1::ListResponse,
        stat(daemon_v1::StatRequest) -> daemon_v1::StatResponse,
        open_file(daemon_v1::OpenFileRequest) -> daemon_v1::OperationStatus,
        read(daemon_v1::ReadRequest) -> daemon_v1::ReadResponse,
        write(daemon_v1::WriteRequest) -> daemon_v1::WriteResponse,
        mkdir(daemon_v1::MkdirRequest) -> daemon_v1::OperationStatus,
        remove(daemon_v1::RemoveRequest) -> daemon_v1::OperationStatus,
        rename(daemon_v1::RenameRequest) -> daemon_v1::OperationStatus,
        set_stat(daemon_v1::SetStatRequest) -> daemon_v1::OperationStatus,
        readlink(daemon_v1::ReadlinkRequest) -> daemon_v1::ReadlinkResponse,
        append_mesh_mailbox(daemon_v1::AppendMeshMailboxRequest) -> daemon_v1::AppendMeshMailboxResponse,
        read_mesh_mailbox(daemon_v1::ReadMeshMailboxRequest) -> daemon_v1::ReadMeshMailboxResponse,
    }

    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for mesh_peer database test");
    ensure_schema(&db_url).await.expect("apply migrations");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("connect test postgres");

    let suffix = Uuid::new_v4().simple().to_string();
    let org_id = format!("org-byom-{suffix}");
    let owner_id = format!("usr-byom-{suffix}");
    let host_id = Uuid::new_v4().hyphenated().to_string();
    let env_lead = Uuid::new_v4().hyphenated().to_string();
    let env_worker = Uuid::new_v4().hyphenated().to_string();
    let local_lead = Uuid::new_v4();
    let local_worker = Uuid::new_v4();
    let network_id = format!("byom-net-{suffix}");

    sqlx::query("INSERT INTO users (id, email, name, enabled) VALUES ($1, $2, 'BYOM Owner', true)")
        .bind(&owner_id)
        .bind(format!("byom-{suffix}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'BYOM Org', $2, $3)",
    )
    .bind(&org_id)
    .bind(format!("byom-{suffix}"))
    .bind(&owner_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')")
        .bind(format!("mem-{suffix}"))
        .bind(&org_id)
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO hosts (id, org_id, owner_user_id, name, platform, capability_version, public_key, provide, max_vms, last_seen_at) \
         VALUES ($1, $2, $3, 'byom-metal-box', 'linux-x86_64-kvm', 3, decode(repeat('11', 32), 'hex'), true, 4, NOW())",
    )
    .bind(&host_id)
    .bind(&org_id)
    .bind(&owner_id)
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

    for (eid, name, local_id) in [
        (&env_lead, "lead-byom", local_lead),
        (&env_worker, "worker-byom", local_worker),
    ] {
        sqlx::query(
            "INSERT INTO environments \
             (id, org_id, created_by, type, name, state, desired_state, runtime_backend, host_id, \
              cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec) \
             VALUES ($1, $2, $3, 'sandbox', $4, 'running', 'started', 'host', $5, 1000, 1024, 10, 'standard', '{}'::jsonb)",
        )
        .bind(eid)
        .bind(&org_id)
        .bind(&owner_id)
        .bind(name)
        .bind(&host_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO host_environments (host_id, environment_id, local_environment_id, generation, state) \
             VALUES ($1, $2, $3, 1, 'running')",
        )
        .bind(&host_id)
        .bind(eid)
        .bind(local_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_mesh_attachments \
             (environment_id, org_id, network_id, node_name, attached_by_user_id, status, status_pod_uid, status_changed_at) \
             VALUES ($1, $2, $3, $4, $5, 'attached', $6, NOW())",
        )
        .bind(eid)
        .bind(&org_id)
        .bind(&network_id)
        .bind(name)
        .bind(&owner_id)
        .bind(local_id.hyphenated().to_string())
        .execute(&pool)
        .await
        .unwrap();
    }

    let mut state = crate::api::test_state::offline(pool.clone()).await;
    state.agent_mesh_enabled = true;

    let lead_daemon = FakeByomGuestDaemon::new(local_lead, Uuid::new_v4(), "lead-agent");
    let worker_daemon = FakeByomGuestDaemon::new(local_worker, Uuid::new_v4(), "worker-agent");

    let mut registration = state.host_tunnels.register(&host_id, 1);
    let tunnels = Arc::clone(&state.host_tunnels);
    let env_lead_clone = env_lead.clone();
    let lead_daemon_clone = lead_daemon.clone();
    let worker_daemon_clone = worker_daemon.clone();
    let tunnel_pump = tokio::spawn(async move {
        while let Some(open_req) = registration.requests.recv().await {
            let Some(pending) = tunnels.take_pending(&open_req.tunnel_id) else {
                continue;
            };
            let daemon = if open_req.environment_id == env_lead_clone {
                lead_daemon_clone.clone()
            } else {
                worker_daemon_clone.clone()
            };
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let _ = pending.opened.send(Ok(OpenedTunnel {
                stream: client_io,
                daemon_capability: Zeroizing::new(DAEMON_CAP.to_owned()),
            }));
            tokio::spawn(async move {
                let incoming =
                    futures::stream::once(async move { Ok::<_, std::io::Error>(server_io) });
                let _ = tonic::transport::Server::builder()
                    .add_service(DaemonServiceServer::new(daemon))
                    .serve_with_incoming(incoming)
                    .await;
            });
        }
    });

    let lead_principal = SandboxPrincipal {
        environment_id: env_lead.clone(),
        pod_uid: format!("host:{host_id}"),
        environment_name: Some("lead-byom".into()),
        org_id: org_id.clone(),
        creator_user_id: owner_id.clone(),
        generation: 1,
        capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
    };

    // 1. ListMeshPeers reports both BYOM Host VMs online with HostVm placement and running _agent-driver sessions.
    let peers_resp = list_mesh_peers(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("ListMeshPeers succeeds for BYOM Host VMs");
    assert_eq!(peers_resp.peers.len(), 2);
    for peer in &peers_resp.peers {
        assert_eq!(
            peer.placement.as_known(),
            Some(proto::MeshPeerPlacement::HostVm)
        );
        assert_eq!(peer.host_name, "byom-metal-box");
        assert!(peer.online);
        assert_eq!(peer.sessions.len(), 1);
        assert!(peer.sessions[0].managed);
        assert_eq!(peer.sessions[0].agent_kind, "codex");
    }

    // 2. SendMeshMessage dispatches a managed message to worker-byom over HostTunnels (_agent-control queue + SendSessionInput + mark_delivery).
    let send_resp = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            target_peer: "worker-byom".into(),
            text: "Please verify the BYOM build.".into(),
            notify_sender_session: Some(lead_daemon.session_id.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("SendMeshMessage to BYOM Host VM succeeds");
    let msg_id = send_resp.message.message_id.clone();
    assert_eq!(send_resp.message.delivery, "managed");
    assert_eq!(worker_daemon.delivered_lines.lock().unwrap().len(), 1);

    // 3. GetMeshMessage reconciles the single MessageRecord via _agent-control, settles in Postgres, and notifies lead-byom's inbox.
    let got = get_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::GetMeshMessageRequest {
            org_id: org_id.clone(),
            message_id: msg_id.clone(),
            wait_up_to_seconds: 2,
            ..Default::default()
        },
    )
    .await
    .expect("GetMeshMessage from BYOM Host VM succeeds");
    assert_eq!(
        got.message.state.as_known(),
        Some(proto::MeshMessageState::Completed)
    );
    assert_eq!(got.message.reply_text, "BYOM worker finished checks.");

    // 4. ReadSelfInbox on lead-byom sees the automatic [Mesh reply to ...] notification from worker-byom!
    let inbox_resp = read_self_inbox(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::ReadSelfInboxRequest {
            org_id: org_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("ReadSelfInbox on BYOM Host VM succeeds");
    assert_eq!(inbox_resp.session_id, lead_daemon.session_id);
    assert_eq!(inbox_resp.entries.len(), 1);
    assert_eq!(inbox_resp.entries[0].from_peer_name, "worker-byom");
    assert!(
        inbox_resp.entries[0]
            .text
            .contains("BYOM worker finished checks.")
    );

    // 5. ExecMeshPeerCommand executes on worker-byom over HostTunnels under commands policy.
    let exec_resp = exec_mesh_peer_command(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::ExecMeshPeerCommandRequest {
            org_id: org_id.clone(),
            target_peer: "worker-byom".into(),
            command: vec!["echo".into(), "byom-exec-ok".into()],
            ..Default::default()
        },
    )
    .await
    .expect("ExecMeshPeerCommand on BYOM Host VM succeeds");
    assert_eq!(exec_resp.exit_code, 0);
    assert_eq!(exec_resp.stdout, b"byom-exec-ok\n");

    // 6. Revoking the BYOM host immediately marks peers offline and refuses SendMeshMessage.
    sqlx::query("UPDATE hosts SET revoked_at = NOW() WHERE id = $1")
        .bind(&host_id)
        .execute(&pool)
        .await
        .unwrap();
    let offline_peers = list_mesh_peers(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::ListMeshPeersRequest {
            org_id: org_id.clone(),
            network_id: network_id.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(offline_peers.peers.iter().all(|p| !p.online));

    let refused_err = send_mesh_message(
        &state,
        AuthenticatedCaller::Sandbox(&lead_principal),
        &proto::SendMeshMessageRequest {
            org_id: org_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            target_peer: "worker-byom".into(),
            text: "Should fail closed.".into(),
            ..Default::default()
        },
    )
    .await
    .expect_err("SendMeshMessage to revoked BYOM host must fail closed");
    assert!(
        matches!(refused_err, AppError::Precondition(ref detail) if detail.contains("offline or revoked")),
        "unexpected error: {refused_err:?}"
    );

    tunnel_pump.abort();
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

mod local_peer_tests;
mod multi_replica_tests;
mod orchestration_phase2_tests;
