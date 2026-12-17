use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use buffa::Message;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::{api_key_prefix, generate_api_key, hash_api_key};
use codewire_server_core::connect::{ConnectAuthLayer, connect_router_with_auth};
use codewire_server_core::migrate::ensure_schema;
use codewire_server_core::sandbox_api_token::{
    SandboxApiIssueInput, SandboxCapabilities, issue as issue_sandbox_api_token,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::super::messages::{InsertMeshMessage, insert_mesh_message_row};
use super::super::settlement::OrchestrationMeshReplyNotifier;
use crate::api::ApiState;
use crate::connect::mesh_peer::{
    LEADER_FORWARDED_HEADER, MeshPeerLeaderForwarder, router_with_leader_forwarder,
};
use crate::workspace_binding::{BindingStore as _, MeshReplyNotifier as _, PgBindingStore};

struct MultiReplicaFixture {
    org_id: String,
    owner_id: String,
    env_cloud: String,
    local_host_id: String,
    network_id: String,
    user_bearer: String,
    cloud_token: String,
}

async fn seed_multi_replica_fixture(pool: &PgPool, session_secret: &str) -> MultiReplicaFixture {
    let suffix = Uuid::new_v4().simple().to_string();
    let org_id = format!("org-mr-{suffix}");
    let owner_id = format!("usr-mr-owner-{suffix}");
    let env_cloud = Uuid::new_v4().hyphenated().to_string();
    let cloud_pod_uid = Uuid::new_v4().hyphenated().to_string();
    let local_host_id = Uuid::new_v4().hyphenated().to_string();
    let network_id = format!("mr-net-{suffix}");

    sqlx::query("INSERT INTO users (id, email, name, enabled) VALUES ($1, $2, 'Owner', true)")
        .bind(&owner_id)
        .bind(format!("mr-owner-{suffix}@example.test"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'MR Org', $2, $3)",
    )
    .bind(&org_id)
    .bind(format!("mr-{suffix}"))
    .bind(&owner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')")
        .bind(format!("mem-mr-{suffix}"))
        .bind(&org_id)
        .bind(&owner_id)
        .execute(pool)
        .await
        .unwrap();

    let user_bearer = generate_api_key();
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix) \
         VALUES ($1, $2, $3, 'MR Key', $4, $5)",
    )
    .bind(format!("key-mr-{suffix}"))
    .bind(&owner_id)
    .bind(&org_id)
    .bind(hash_api_key(&user_bearer))
    .bind(api_key_prefix(&user_bearer))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO mesh_network_policies (org_id, network_id, peer_access, updated_by_user_id) \
         VALUES ($1, $2, 'commands', $3)",
    )
    .bind(&org_id)
    .bind(&network_id)
    .bind(&owner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, type, name, state, desired_state, environment_operation_generation, \
          cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec) \
         VALUES ($1, $2, $3, 'sandbox', 'cloud-mr', 'running', 'started', 1, 1000, 1024, 10, 'standard', '{}'::jsonb)",
    )
    .bind(&env_cloud)
    .bind(&org_id)
    .bind(&owner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings \
         (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid, \
          operation_generation, managed_credential_clients, credential_scope) \
         VALUES ($1, $2, 'mr-ns', 'sandbox-mr', $3, $4, 1, '', 'pod')",
    )
    .bind(&cloud_pod_uid)
    .bind(&env_cloud)
    .bind(Uuid::new_v4().hyphenated().to_string())
    .bind(Uuid::new_v4().hyphenated().to_string())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environment_mesh_attachments \
         (environment_id, org_id, network_id, node_name, attached_by_user_id, status, status_pod_uid, status_changed_at) \
         VALUES ($1, $2, $3, 'cloud-mr', $4, 'attached', $5, NOW())",
    )
    .bind(&env_cloud)
    .bind(&org_id)
    .bind(&network_id)
    .bind(&owner_id)
    .bind(&cloud_pod_uid)
    .execute(pool)
    .await
    .unwrap();

    let now_secs = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let cloud_token = issue_sandbox_api_token(
        session_secret,
        &SandboxApiIssueInput {
            environment_id: &env_cloud,
            pod_uid: &cloud_pod_uid,
            org_id: &org_id,
            creator_user_id: &owner_id,
            generation: 1,
            capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
            issued_at: now_secs,
            expires_at: now_secs + 300,
        },
    )
    .unwrap();

    MultiReplicaFixture {
        org_id,
        owner_id,
        env_cloud,
        local_host_id,
        network_id,
        user_bearer,
        cloud_token,
    }
}

fn spawn_mesh_peer_replica(
    pool: PgPool,
    state: ApiState,
    listener: TcpListener,
    addr: SocketAddr,
) -> JoinHandle<()> {
    let auth_layer = ConnectAuthLayer::authenticated(state.auth.clone())
        .with_sandbox_api_secret(&state.session_secret);
    let forwarder = MeshPeerLeaderForwarder::for_testing(pool, addr);
    let app = connect_router_with_auth(router_with_leader_forwarder(state, forwarder), auth_layer);
    tokio::spawn(async move {
        // Server task exits when aborted at test teardown.
        let _ = axum::serve(listener, app).await;
    })
}

async fn call_mesh_unary<Req: Message, Resp: Message + Default>(
    http: &reqwest::Client,
    addr: SocketAddr,
    bearer: &str,
    extra_header: Option<(&str, &str)>,
    method: &str,
    req: &Req,
) -> Result<Resp, (StatusCode, String)> {
    let mut builder = http
        .post(format!(
            "http://{addr}/codewire.v1.MeshPeerService/{method}"
        ))
        .header("content-type", "application/proto")
        .header("connect-protocol-version", "1")
        .header("authorization", format!("Bearer {bearer}"));
    if let Some((k, v)) = extra_header {
        builder = builder.header(k, v);
    }
    let resp = builder.body(req.encode_to_vec()).send().await.unwrap();
    let status = resp.status();
    let bytes = resp.bytes().await.unwrap();
    if !status.is_success() {
        return Err((status, String::from_utf8_lossy(&bytes).into_owned()));
    }
    Ok(Resp::decode_from_slice(&bytes).unwrap())
}

fn spawn_standby_poller(
    http: reqwest::Client,
    standby_addr: SocketAddr,
    org_id: String,
    peer_id: String,
    session_id: String,
    bearer: String,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok(poll): Result<proto::PollLocalMeshPeerTaskResponse, _> = call_mesh_unary(
                &http,
                standby_addr,
                &bearer,
                None,
                "PollLocalMeshPeerTask",
                &proto::PollLocalMeshPeerTaskRequest {
                    org_id: org_id.clone(),
                    peer_id: peer_id.clone(),
                    session_id: session_id.clone(),
                    wait_up_to_seconds: 2,
                    ..Default::default()
                },
            )
            .await
            else {
                break;
            };
            let Some(task) = poll.task.into_option() else {
                continue;
            };
            use proto::complete_local_mesh_peer_task_request::Output;
            use proto::local_mesh_peer_task::Kind;
            let output = match task.kind {
                Some(Kind::ExecCommand(_)) => Some(Output::ExecCommand(Box::new(
                    proto::ExecMeshPeerCommandResponse {
                        exit_code: 0,
                        stdout: b"cross-replica-exec-ok".to_vec(),
                        ..Default::default()
                    },
                ))),
                Some(Kind::DeliverManaged(_)) => Some(Output::DeliverManaged(Box::new(
                    proto::LocalMeshDeliverManagedResult {
                        session_id: "sess-host-mr".into(),
                        session_name: "host-agent".into(),
                        driver_id: Uuid::new_v4().hyphenated().to_string(),
                        ..Default::default()
                    },
                ))),
                Some(Kind::DeliverReply(_)) => Some(Output::DeliverReply(Box::new(
                    proto::LocalMeshDeliverReplyResult {
                        delivered: true,
                        ..Default::default()
                    },
                ))),
                _ => None,
            };
            let _: proto::CompleteLocalMeshPeerTaskResponse = call_mesh_unary(
                &http,
                standby_addr,
                &bearer,
                None,
                "CompleteLocalMeshPeerTask",
                &proto::CompleteLocalMeshPeerTaskRequest {
                    org_id: org_id.clone(),
                    peer_id: peer_id.clone(),
                    session_id: session_id.clone(),
                    task_id: task.task_id,
                    output,
                    ..Default::default()
                },
            )
            .await
            .expect("complete task via standby");
        }
    })
}

async fn verify_standby_settlement_preserves_local_reply_delivery(
    pool: &PgPool,
    fx: &MultiReplicaFixture,
    state_leader: &ApiState,
    state_standby: &ApiState,
) {
    let local_to_cloud_msg_id = Uuid::new_v4().hyphenated().to_string();
    let local_req_id = Uuid::new_v4().hyphenated().to_string();
    let fingerprint = "00".repeat(32);
    insert_mesh_message_row(
        pool,
        InsertMeshMessage {
            message_id: &local_to_cloud_msg_id,
            request_id: &local_req_id,
            org_id: &fx.org_id,
            network_id: &fx.network_id,
            from_peer_id: None,
            from_peer_name: "host-mr",
            from_user_id: &fx.owner_id,
            from_session_id: "sess-host-mr",
            to_peer_id: &fx.env_cloud,
            to_peer_name: "cloud-mr",
            to_session_id: "sess-cloud-1",
            to_session_name: "cloud-agent",
            to_driver_id: "",
            notify_sender_session: "sess-host-mr",
            delivery: "managed",
            state: "accepted",
            report_status: "unspecified",
            fingerprint_sha256: &fingerprint,
            reply_to_message_id: None,
            hop_count: 0,
        },
    )
    .await
    .unwrap();
    state_leader
        .local_mesh_peers
        .record_local_sender_sql_message(
            &fx.org_id,
            &fx.local_host_id,
            &local_req_id,
            &local_to_cloud_msg_id,
        );

    let binding_store = PgBindingStore::from_pool(pool.clone());
    let settled = binding_store
        .settle_mesh_message(&local_to_cloud_msg_id, &fx.env_cloud, "completed")
        .await
        .unwrap()
        .expect("settled row");
    assert!(!settled.already_delivered);

    OrchestrationMeshReplyNotifier::new(state_standby.clone())
        .notify_sender(&settled, "completed", "cloud reply", "")
        .await;
    let delivered_after_standby: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT reply_delivered_at FROM mesh_agent_messages WHERE message_id = $1",
    )
    .bind(&local_to_cloud_msg_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(
        delivered_after_standby.is_none(),
        "standby replica without local sender must not consume reply_delivered_at"
    );

    OrchestrationMeshReplyNotifier::new(state_leader.clone())
        .notify_sender(&settled, "completed", "cloud reply", "")
        .await;
    let delivered_after_leader: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT reply_delivered_at FROM mesh_agent_messages WHERE message_id = $1",
    )
    .bind(&local_to_cloud_msg_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(
        delivered_after_leader.is_some(),
        "leader replica must claim reply_delivered_at and deliver reply to local sender"
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn multi_replica_standby_forwards_mesh_peer_rpcs_to_leader_and_settles_replies() {
    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for mesh_peer database test");
    ensure_schema(&db_url).await.expect("apply migrations");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("connect test postgres");

    let mut state_leader = crate::api::test_state::offline(pool.clone()).await;
    state_leader.agent_mesh_enabled = true;
    let mut state_standby = crate::api::test_state::offline(pool.clone()).await;
    state_standby.agent_mesh_enabled = true;
    state_standby.session_secret = state_leader.session_secret.clone();

    let fx = seed_multi_replica_fixture(&pool, &state_leader.session_secret).await;

    let leader_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leader_addr = leader_listener.local_addr().unwrap();
    let standby_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let standby_addr = standby_listener.local_addr().unwrap();

    sqlx::query(
        "INSERT INTO orchestration_leader (singleton, pod_ip, internal_port, updated_at) \
         VALUES (TRUE, '127.0.0.1', $1, NOW()) \
         ON CONFLICT (singleton) DO UPDATE \
            SET pod_ip = '127.0.0.1', internal_port = EXCLUDED.internal_port, updated_at = NOW()",
    )
    .bind(i32::from(leader_addr.port()))
    .execute(&pool)
    .await
    .unwrap();

    let leader_srv = spawn_mesh_peer_replica(
        pool.clone(),
        state_leader.clone(),
        leader_listener,
        leader_addr,
    );
    let standby_srv = spawn_mesh_peer_replica(
        pool.clone(),
        state_standby.clone(),
        standby_listener,
        standby_addr,
    );

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let bridge_sid = Uuid::new_v4().hyphenated().to_string();
    let hb: proto::HeartbeatLocalMeshPeerResponse = call_mesh_unary(
        &http,
        standby_addr,
        &fx.user_bearer,
        None,
        "HeartbeatLocalMeshPeer",
        &proto::HeartbeatLocalMeshPeerRequest {
            org_id: fx.org_id.clone(),
            network_id: fx.network_id.clone(),
            peer_id: fx.local_host_id.clone(),
            node_name: "host-mr".into(),
            placement: proto::MeshPeerPlacement::Host.into(),
            network_access: proto::MeshNetworkAccess::Commands.into(),
            session_id: bridge_sid.clone(),
            generation: 1,
            sessions: vec![proto::MeshPeerSession {
                session_id: "sess-host-mr".into(),
                name: "host-agent".into(),
                managed: true,
                agent_kind: "noel".into(),
                state: "running".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .await
    .expect("heartbeat via standby");
    assert_eq!(
        hb.capabilities,
        vec!["self-read", "mesh-message", "mesh-command"]
    );

    let peers_on_leader: proto::ListMeshPeersResponse = call_mesh_unary(
        &http,
        leader_addr,
        &fx.cloud_token,
        None,
        "ListMeshPeers",
        &proto::ListMeshPeersRequest {
            org_id: fx.org_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("list peers on leader");
    assert!(
        peers_on_leader
            .peers
            .iter()
            .any(|p| p.node_name == "host-mr" && p.online && p.sessions.len() == 1),
        "leader replica must hold standby-forwarded heartbeat: {:?}",
        peers_on_leader.peers
    );

    let peers_hop_guarded: proto::ListMeshPeersResponse = call_mesh_unary(
        &http,
        standby_addr,
        &fx.cloud_token,
        Some((LEADER_FORWARDED_HEADER, "1")),
        "ListMeshPeers",
        &proto::ListMeshPeersRequest {
            org_id: fx.org_id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("hop-guarded standby call stays local");
    assert!(
        !peers_hop_guarded
            .peers
            .iter()
            .any(|p| p.node_name == "host-mr"),
        "hop-guarded call must not re-forward from standby to leader"
    );

    let poller = spawn_standby_poller(
        http.clone(),
        standby_addr,
        fx.org_id.clone(),
        fx.local_host_id.clone(),
        bridge_sid.clone(),
        fx.user_bearer.clone(),
    );

    let exec_resp: proto::ExecMeshPeerCommandResponse = call_mesh_unary(
        &http,
        leader_addr,
        &fx.cloud_token,
        None,
        "ExecMeshPeerCommand",
        &proto::ExecMeshPeerCommandRequest {
            org_id: fx.org_id.clone(),
            target_peer: "host-mr".into(),
            command: vec!["echo".into(), "hi".into()],
            timeout_seconds: 5,
            ..Default::default()
        },
    )
    .await
    .expect("exec on leader while poller polls standby");
    assert_eq!(exec_resp.stdout, b"cross-replica-exec-ok");

    let send_resp: proto::SendMeshMessageResponse = call_mesh_unary(
        &http,
        standby_addr,
        &fx.cloud_token,
        None,
        "SendMeshMessage",
        &proto::SendMeshMessageRequest {
            org_id: fx.org_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            target_peer: "host-mr".into(),
            target_session: "host-agent".into(),
            text: "hello across replicas".into(),
            ..Default::default()
        },
    )
    .await
    .expect("send message via standby");
    assert_eq!(
        send_resp.message.into_option().unwrap().state.as_known(),
        Some(proto::MeshMessageState::Accepted)
    );

    verify_standby_settlement_preserves_local_reply_delivery(
        &pool,
        &fx,
        &state_leader,
        &state_standby,
    )
    .await;

    verify_standby_byom_host_stays_local(
        &pool,
        &fx,
        &state_leader,
        &state_standby,
        standby_addr,
        &http,
    )
    .await;

    poller.abort();
    leader_srv.abort();
    standby_srv.abort();
    sqlx::query("DELETE FROM orchestration_leader WHERE pod_ip = '127.0.0.1'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM api_keys WHERE org_id = $1")
        .bind(&fx.org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environments WHERE org_id = $1")
        .bind(&fx.org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM hosts WHERE org_id = $1")
        .bind(&fx.org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&fx.org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&fx.owner_id)
        .execute(&pool)
        .await
        .unwrap();
}

/// Proves that when a BYOM host (`runtime_backend = 'host'`) is attached to a
/// standby replica's `HostTunnels` (and not the leader's), `ExecMeshPeerCommand`
/// arriving at that standby stays local and opens the standby's host tunnel
/// instead of forwarding away to the leader.
async fn verify_standby_byom_host_stays_local(
    pool: &PgPool,
    fx: &MultiReplicaFixture,
    state_leader: &ApiState,
    state_standby: &ApiState,
    standby_addr: SocketAddr,
    http: &reqwest::Client,
) {
    let byom_host_id = Uuid::new_v4().hyphenated().to_string();
    let byom_env_id = Uuid::new_v4().hyphenated().to_string();
    let byom_local_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO hosts (id, org_id, owner_user_id, name, platform, capability_version, public_key, provide, max_vms, last_seen_at) \
         VALUES ($1, $2, $3, 'byom-standby-mr', 'linux-x86_64-kvm', 4, decode(repeat('22', 32), 'hex'), true, 2, NOW())",
    )
    .bind(&byom_host_id)
    .bind(&fx.org_id)
    .bind(&fx.owner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, type, name, state, desired_state, runtime_backend, host_id, \
          cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec) \
         VALUES ($1, $2, $3, 'sandbox', 'byom-mr', 'running', 'started', 'host', $4, 1000, 1024, 10, 'standard', '{}'::jsonb)",
    )
    .bind(&byom_env_id)
    .bind(&fx.org_id)
    .bind(&fx.owner_id)
    .bind(&byom_host_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO host_environments (host_id, environment_id, local_environment_id, generation, state) \
         VALUES ($1, $2, $3, 1, 'running')",
    )
    .bind(&byom_host_id)
    .bind(&byom_env_id)
    .bind(byom_local_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environment_mesh_attachments \
         (environment_id, org_id, network_id, node_name, attached_by_user_id, status, status_pod_uid, status_changed_at) \
         VALUES ($1, $2, $3, 'byom-mr', $4, 'attached', $5, NOW())",
    )
    .bind(&byom_env_id)
    .bind(&fx.org_id)
    .bind(&fx.network_id)
    .bind(&fx.owner_id)
    .bind(byom_local_id.hyphenated().to_string())
    .execute(pool)
    .await
    .unwrap();

    let mut reg = state_standby.host_tunnels.register(&byom_host_id, 1);
    assert!(state_standby.host_tunnels.has_host(&byom_host_id));
    assert!(!state_leader.host_tunnels.has_host(&byom_host_id));

    let http_call = http.clone();
    let token = fx.cloud_token.clone();
    let org_id = fx.org_id.clone();
    let rpc_task = tokio::spawn(async move {
        let _ = call_mesh_unary::<_, proto::ExecMeshPeerCommandResponse>(
            &http_call,
            standby_addr,
            &token,
            None,
            "ExecMeshPeerCommand",
            &proto::ExecMeshPeerCommandRequest {
                org_id,
                target_peer: "byom-mr".into(),
                command: vec!["true".into()],
                timeout_seconds: 5,
                ..Default::default()
            },
        )
        .await;
    });

    let open_req = tokio::time::timeout(std::time::Duration::from_secs(5), reg.requests.recv())
        .await
        .expect("standby must open its local HostTunnels instead of forwarding to leader")
        .expect("host tunnel request");
    assert_eq!(
        open_req.local_environment_id,
        byom_local_id.hyphenated().to_string()
    );

    drop(reg);
    assert!(!state_standby.host_tunnels.has_host(&byom_host_id));
    let _ = rpc_task.await;
}
