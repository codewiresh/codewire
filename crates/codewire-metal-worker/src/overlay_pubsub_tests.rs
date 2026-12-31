use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::{Json, Router, http::HeaderMap, routing::get};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

use crate::cgroup::InMemoryCgroupManager;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::migration::{
    DEFAULT_EPOCH_CERT_TTL_SECS, EpochAuthority, EpochIssueParams, RemoveOverlayRouteRequest,
    SyncOverlayRouteRequest,
};
use crate::netns::InMemoryNetnsManager;
use crate::overlay::{DEFAULT_GENEVE_PORT, derive_tenant_vni};
use crate::uid_pool::DEFAULT_UID_BASE;
use crate::vmm::InProcessVmmBackend;

use super::*;

type MockHashStore = Arc<StdMutex<HashMap<String, HashMap<String, String>>>>;

async fn read_mock_resp_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Option<Vec<String>> {
    let mut line = String::new();
    if reader.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let count: usize = line.trim().strip_prefix('*')?.parse().ok()?;
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        line.clear();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0_u8; len + 2];
        reader.read_exact(&mut buf).await.ok()?;
        buf.truncate(len);
        parts.push(String::from_utf8(buf).ok()?);
    }
    Some(parts)
}

fn encode_hgetall_reply(map: &HashMap<String, String>) -> Vec<u8> {
    let mut out = format!("*{}\r\n", map.len() * 2).into_bytes();
    for (field, value) in map {
        out.extend_from_slice(format!("${}\r\n{}\r\n", field.len(), field).as_bytes());
        out.extend_from_slice(format!("${}\r\n{}\r\n", value.len(), value).as_bytes());
    }
    out
}

/// Emulate our two 4-line Lua `EVAL` scripts in the mock Valkey server.
fn eval_mock_lua(
    cmd: &[String],
    store: &MockHashStore,
    tx: &broadcast::Sender<(String, String)>,
) -> Result<i64, String> {
    if cmd.len() < 4 {
        return Err("ERR wrong number of arguments for EVAL".to_owned());
    }
    let script = &cmd[1];
    let numkeys: usize = cmd[2]
        .parse()
        .map_err(|_| "ERR invalid numkeys".to_owned())?;
    if numkeys != 1 || cmd.len() < 4 + numkeys {
        return Err("ERR expected 1 key".to_owned());
    }
    let key = &cmd[3];
    let args = &cmd[4..];

    let stored_epoch = {
        let guard = store.lock().expect("lock store");
        guard
            .get(key)
            .and_then(|h| h.get(&args[0]))
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|v| v.get("certificate")?.get("epoch")?.as_u64())
    };

    if script == UPSERT_STATE_AND_PUBLISH_LUA && args.len() == 5 {
        let field = &args[0];
        let state_json = &args[1];
        let new_epoch: u64 = args[2]
            .parse()
            .map_err(|_| "ERR invalid upsert epoch".to_owned())?;
        let channel = &args[3];
        let broadcast_json = &args[4];
        if stored_epoch.is_some_and(|se| new_epoch < se) {
            return Ok(0);
        }
        {
            let mut guard = store.lock().expect("lock store");
            guard
                .entry(key.clone())
                .or_default()
                .insert(field.clone(), state_json.clone());
        }
        let receivers = tx
            .send((channel.clone(), broadcast_json.clone()))
            .unwrap_or(0);
        Ok(i64::try_from(receivers).unwrap_or(i64::MAX))
    } else if script == REMOVE_STATE_AND_PUBLISH_LUA && args.len() == 4 {
        let field = &args[0];
        let remove_epoch: u64 = args[1]
            .parse()
            .map_err(|_| "ERR invalid remove epoch".to_owned())?;
        let channel = &args[2];
        let broadcast_json = &args[3];
        if stored_epoch.is_some_and(|se| remove_epoch < se) {
            return Ok(0);
        }
        {
            let mut guard = store.lock().expect("lock store");
            if let Some(h) = guard.get_mut(key) {
                h.remove(field);
            }
        }
        let receivers = tx
            .send((channel.clone(), broadcast_json.clone()))
            .unwrap_or(0);
        Ok(i64::try_from(receivers).unwrap_or(i64::MAX))
    } else {
        Err("ERR unsupported EVAL script".to_owned())
    }
}

struct MockValkeyHandle {
    port: u16,
    store: MockHashStore,
    hgetall_count: Arc<AtomicUsize>,
    partition_subscribers: Arc<AtomicBool>,
    partition_notify: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockValkeyHandle {
    fn set_subscriber_partitioned(&self, partitioned: bool) {
        self.partition_subscribers
            .store(partitioned, Ordering::SeqCst);
        let _ = self.partition_notify.send(partitioned);
    }

    fn stored_fields(&self, key: &str) -> HashMap<String, String> {
        self.store
            .lock()
            .expect("lock store")
            .get(key)
            .cloned()
            .unwrap_or_default()
    }

    fn insert_raw_state(&self, key: &str, field: String, raw_json: String) {
        self.store
            .lock()
            .expect("lock store")
            .entry(key.to_owned())
            .or_default()
            .insert(field, raw_json);
    }
}

async fn spawn_mock_valkey_pubsub() -> MockValkeyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, _) = broadcast::channel::<(String, String)>(256);
    let store: MockHashStore = Arc::new(StdMutex::new(HashMap::new()));
    let hgetall_count = Arc::new(AtomicUsize::new(0));
    let partition_subscribers = Arc::new(AtomicBool::new(false));
    let (partition_tx, partition_rx) = watch::channel(false);

    let store_srv = Arc::clone(&store);
    let hgetall_srv = Arc::clone(&hgetall_count);
    let part_flag_srv = Arc::clone(&partition_subscribers);

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tx = tx.clone();
            let store = Arc::clone(&store_srv);
            let hgetall_count = Arc::clone(&hgetall_srv);
            let part_flag = Arc::clone(&part_flag_srv);
            let mut part_rx = partition_rx.clone();
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                while let Some(cmd) = read_mock_resp_command(&mut reader).await {
                    let Some(op) = cmd.first().map(|s| s.to_ascii_uppercase()) else {
                        break;
                    };
                    match op.as_str() {
                        "PUBLISH" if cmd.len() == 3 => {
                            let receivers = tx.send((cmd[1].clone(), cmd[2].clone())).unwrap_or(0);
                            let _ = writer
                                .write_all(format!(":{receivers}\r\n").as_bytes())
                                .await;
                        }
                        "EVAL" => match eval_mock_lua(&cmd, &store, &tx) {
                            Ok(receivers) => {
                                let _ = writer
                                    .write_all(format!(":{receivers}\r\n").as_bytes())
                                    .await;
                            }
                            Err(err) => {
                                let _ = writer.write_all(format!("-{err}\r\n").as_bytes()).await;
                            }
                        },
                        "HGETALL" if cmd.len() == 2 => {
                            if part_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            hgetall_count.fetch_add(1, Ordering::SeqCst);
                            let snapshot = {
                                let guard = store.lock().expect("lock store");
                                guard.get(&cmd[1]).cloned().unwrap_or_default()
                            };
                            let reply = encode_hgetall_reply(&snapshot);
                            if writer.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        "SUBSCRIBE" if cmd.len() == 2 => {
                            if part_flag.load(Ordering::SeqCst) {
                                // Simulate network partition: drop subscriber socket before ack.
                                break;
                            }
                            let ch = cmd[1].clone();
                            let mut rx = tx.subscribe();
                            let ack = format!(
                                "*3\r\n$9\r\nsubscribe\r\n${}\r\n{}\r\n:1\r\n",
                                ch.len(),
                                ch
                            );
                            if writer.write_all(ack.as_bytes()).await.is_err() {
                                break;
                            }
                            loop {
                                tokio::select! {
                                    _ = part_rx.changed() => {
                                        if *part_rx.borrow() {
                                            break;
                                        }
                                    }
                                    msg = rx.recv() => {
                                        let Ok((msg_ch, payload)) = msg else { break; };
                                        if msg_ch != ch {
                                            continue;
                                        }
                                        let frame = format!(
                                            "*3\r\n$7\r\nmessage\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                                            msg_ch.len(),
                                            msg_ch,
                                            payload.len(),
                                            payload
                                        );
                                        if writer.write_all(frame.as_bytes()).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            break;
                        }
                        _ => {
                            let _ = writer.write_all(b"-ERR unsupported\r\n").await;
                        }
                    }
                }
            });
        }
    });

    MockValkeyHandle {
        port,
        store,
        hgetall_count,
        partition_subscribers,
        partition_notify: partition_tx,
        task,
    }
}

fn new_test_manager(
    node_name: &str,
    authority: &EpochAuthority,
) -> (tempfile::TempDir, Arc<MetalVmManager>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 32,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
            Some(authority.verifier()),
        )
        .expect("init manager"),
    );
    (dir, manager)
}

fn make_upsert_req(
    authority: &EpochAuthority,
    vm_id: &str,
    org_id: &str,
    vip: Ipv4Addr,
    epoch: u64,
    owner_node: &str,
    owner_node_ip: Ipv4Addr,
) -> SyncOverlayRouteRequest {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: derive_tenant_vni(org_id),
            virtual_ip: vip,
            epoch,
            owner_node: owner_node.into(),
            previous_owner_node: None,
            migration_id: format!("mig-{vm_id}-e{epoch}"),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue cert");
    SyncOverlayRouteRequest {
        certificate: cert,
        owner_node_ip,
        geneve_port: DEFAULT_GENEVE_PORT,
    }
}

fn make_remove_req(
    authority: &EpochAuthority,
    vm_id: &str,
    org_id: &str,
    vip: Ipv4Addr,
    epoch: u64,
    owner_node: &str,
) -> RemoveOverlayRouteRequest {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: derive_tenant_vni(org_id),
            virtual_ip: vip,
            epoch,
            owner_node: owner_node.into(),
            previous_owner_node: None,
            migration_id: format!("rm-{vm_id}-e{epoch}"),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue remove cert");
    RemoveOverlayRouteRequest { certificate: cert }
}

#[test]
fn overlay_pubsub_endpoint_parses_urls_and_env_fallbacks() {
    let ep = OverlayPubSubEndpoint::parse("valkey://user:secret@10.0.0.5:6380/2", None)
        .expect("parse valkey URL");
    assert_eq!(ep.host, "10.0.0.5");
    assert_eq!(ep.port, 6380);
    assert_eq!(ep.username.as_deref(), Some("user"));
    assert_eq!(ep.password.as_deref(), Some("secret"));
    assert_eq!(ep.db, Some(2));

    let ep_default = OverlayPubSubEndpoint::parse("redis://valkey.internal", Some("override-pw"))
        .expect("parse default port");
    assert_eq!(ep_default.host, "valkey.internal");
    assert_eq!(ep_default.port, 6379);
    assert_eq!(ep_default.password.as_deref(), Some("override-pw"));

    assert!(OverlayPubSubEndpoint::parse("http://127.0.0.1:6379", None).is_err());

    let env_map: HashMap<&str, &str> = HashMap::from([
        (FALLBACK_VALKEY_URL_ENV, "valkey://127.0.0.1:6390"),
        (FALLBACK_VALKEY_PASSWORD_ENV, "pw-fallback"),
    ]);
    let from_env =
        OverlayPubSubEndpoint::parse_from_env(|k| env_map.get(k).map(|v| (*v).to_owned()))
            .expect("resolve fallback env");
    assert_eq!(from_env.host, "127.0.0.1");
    assert_eq!(from_env.port, 6390);
    assert_eq!(from_env.password.as_deref(), Some("pw-fallback"));
}

#[test]
fn overlay_pull_fallback_parses_urls_and_env() {
    let fb = OverlayPullFallback::parse("https://orch.internal:8443/", Some("tok-1"))
        .expect("parse fallback");
    assert_eq!(fb.base_url, "https://orch.internal:8443");
    assert_eq!(fb.bearer_token.as_deref(), Some("tok-1"));
    assert_eq!(
        fb.routes_url(),
        "https://orch.internal:8443/v1/overlay/routes"
    );
    assert!(OverlayPullFallback::parse("valkey://127.0.0.1:6379", None).is_err());

    let env_map: HashMap<&str, &str> = HashMap::from([
        (CW_METAL_OVERLAY_FALLBACK_URL_ENV, "http://127.0.0.1:9000/"),
        (CW_METAL_OVERLAY_FALLBACK_TOKEN_ENV, "secret-tok"),
    ]);
    let from_env = OverlayPullFallback::parse_from_env(|k| env_map.get(k).map(|v| (*v).to_owned()))
        .expect("resolve fallback env");
    assert_eq!(from_env.base_url, "http://127.0.0.1:9000");
    assert_eq!(from_env.bearer_token.as_deref(), Some("secret-tok"));
}

#[tokio::test]
async fn overlay_pubsub_delivers_signed_upsert_and_remove_and_rejects_stale_epochs() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-pubsub-1", &authority);

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle =
        spawn_overlay_pubsub_subscriber(endpoint.clone(), Arc::clone(&manager), shutdown_rx);
    let publisher = OverlayPubSubPublisher::new(endpoint);

    // Wait briefly for SUBSCRIBE + initial HGETALL to register on the mock broker.
    for _ in 0..40 {
        if broker.hgetall_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(broker.hgetall_count.load(Ordering::SeqCst) >= 1);

    let vip = Ipv4Addr::new(100, 96, 1, 10);

    // Publish epoch 2 upsert.
    let req_e2 = make_upsert_req(
        &authority,
        "vm-pubsub-1",
        "org-pubsub",
        vip,
        2,
        "worker-target",
        Ipv4Addr::new(10, 60, 0, 2),
    );
    let receivers = publisher
        .publish_upsert(&req_e2)
        .await
        .expect("publish upsert");
    assert_eq!(receivers, 1);

    for _ in 0..40 {
        if manager.list_overlay_routes().routes.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let routes = manager.list_overlay_routes().routes;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].active_epoch, 2);
    assert_eq!(routes[0].owner_node, "worker-target");

    // Stale epoch 1 upsert must be rejected by both Lua epoch guard and local fencing.
    let req_e1 = make_upsert_req(
        &authority,
        "vm-pubsub-1",
        "org-pubsub",
        vip,
        1,
        "worker-source",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    let stale_receivers = publisher
        .publish_upsert(&req_e1)
        .await
        .expect("publish stale upsert");
    assert_eq!(stale_receivers, 0);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let routes_after_stale = manager.list_overlay_routes().routes;
    assert_eq!(routes_after_stale.len(), 1);
    assert_eq!(routes_after_stale[0].active_epoch, 2);
    assert_eq!(routes_after_stale[0].owner_node, "worker-target");

    // Publish epoch 2 remove and verify route disappears from both Valkey and worker.
    let req_rm = make_remove_req(
        &authority,
        "vm-pubsub-1",
        "org-pubsub",
        vip,
        2,
        "worker-target",
    );
    publisher
        .publish_remove(&req_rm)
        .await
        .expect("publish remove");
    for _ in 0..40 {
        if manager.list_overlay_routes().routes.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(manager.list_overlay_routes().routes.is_empty());
    assert!(broker.stored_fields(OVERLAY_STATE_HASH_KEY).is_empty());

    // Shutdown terminates the subscriber promptly.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), sub_handle)
        .await
        .expect("subscriber exits on shutdown")
        .expect("join ok");
    broker.task.abort();
}

#[tokio::test]
async fn overlay_pubsub_lua_eval_prevents_valkey_state_epoch_regression() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let publisher = OverlayPubSubPublisher::new(endpoint);
    let vip = Ipv4Addr::new(100, 96, 9, 10);
    let field = overlay_state_field(derive_tenant_vni("org-lua"), vip);

    // Upsert epoch 3 -> persisted in cw:metal:overlay:state.
    let req_e3 = make_upsert_req(
        &authority,
        "vm-lua-1",
        "org-lua",
        vip,
        3,
        "worker-b",
        Ipv4Addr::new(10, 60, 0, 20),
    );
    publisher.publish_upsert(&req_e3).await.expect("upsert e3");
    let stored = broker.stored_fields(OVERLAY_STATE_HASH_KEY);
    let stored_req: SyncOverlayRouteRequest =
        serde_json::from_str(stored.get(&field).expect("stored e3")).expect("decode");
    assert_eq!(stored_req.certificate.epoch, 3);
    assert_eq!(stored_req.certificate.owner_node, "worker-b");

    // Out-of-order epoch 2 upsert -> Lua guard must NOT regress stored epoch 3.
    let req_e2 = make_upsert_req(
        &authority,
        "vm-lua-1",
        "org-lua",
        vip,
        2,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 10),
    );
    assert_eq!(
        publisher.publish_upsert(&req_e2).await.expect("upsert e2"),
        0
    );
    let stored = broker.stored_fields(OVERLAY_STATE_HASH_KEY);
    let stored_req: SyncOverlayRouteRequest =
        serde_json::from_str(stored.get(&field).expect("still e3")).expect("decode");
    assert_eq!(stored_req.certificate.epoch, 3);
    assert_eq!(stored_req.certificate.owner_node, "worker-b");

    // Out-of-order epoch 2 remove -> Lua guard must NOT delete epoch 3 entry.
    let rm_e2 = make_remove_req(&authority, "vm-lua-1", "org-lua", vip, 2, "worker-a");
    assert_eq!(
        publisher.publish_remove(&rm_e2).await.expect("remove e2"),
        0
    );
    assert!(
        broker
            .stored_fields(OVERLAY_STATE_HASH_KEY)
            .contains_key(&field)
    );

    // Epoch 3 remove (`epoch >= stored_epoch`) -> deletes field from Valkey state.
    let rm_e3 = make_remove_req(&authority, "vm-lua-1", "org-lua", vip, 3, "worker-b");
    publisher.publish_remove(&rm_e3).await.expect("remove e3");
    assert!(
        !broker
            .stored_fields(OVERLAY_STATE_HASH_KEY)
            .contains_key(&field)
    );

    broker.task.abort();
}

#[tokio::test]
async fn overlay_pubsub_partition_and_reconnect_converges_via_hgetall_and_prunes_stale_routes() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-partition-1", &authority);

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let publisher = OverlayPubSubPublisher::new(endpoint.clone());

    // Pre-populate 20 VMs that will be removed during the partition, plus 10 VMs
    // that will receive epoch bumps during the partition.
    for i in 0_u8..20 {
        let req = make_upsert_req(
            &authority,
            &format!("vm-remove-{i}"),
            "org-part",
            Ipv4Addr::new(100, 96, 10, i + 1),
            2,
            "worker-a",
            Ipv4Addr::new(10, 60, 0, 1),
        );
        publisher
            .publish_upsert(&req)
            .await
            .expect("seed remove vm");
    }
    for i in 0_u8..10 {
        let req = make_upsert_req(
            &authority,
            &format!("vm-bump-{i}"),
            "org-part",
            Ipv4Addr::new(100, 96, 11, i + 1),
            1,
            "worker-a",
            Ipv4Addr::new(10, 60, 0, 1),
        );
        publisher.publish_upsert(&req).await.expect("seed bump vm");
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber(endpoint, Arc::clone(&manager), shutdown_rx);

    // Wait for initial HGETALL sync to load all 30 seeded VMs.
    for _ in 0..80 {
        if manager.list_overlay_routes().routes.len() == 30 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(manager.list_overlay_routes().routes.len(), 30);
    let hgetall_before = broker.hgetall_count.load(Ordering::SeqCst);

    // Partition worker from Valkey: disconnect subscriber and block reconnects.
    broker.set_subscriber_partitioned(true);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // While partitioned, publish 20 Removes + 50 Upserts (10 epoch bumps + 40 new VMs).
    for i in 0_u8..20 {
        let rm = make_remove_req(
            &authority,
            &format!("vm-remove-{i}"),
            "org-part",
            Ipv4Addr::new(100, 96, 10, i + 1),
            2,
            "worker-a",
        );
        publisher
            .publish_remove(&rm)
            .await
            .expect("remove during partition");
    }
    for i in 0_u8..10 {
        let bump = make_upsert_req(
            &authority,
            &format!("vm-bump-{i}"),
            "org-part",
            Ipv4Addr::new(100, 96, 11, i + 1),
            3,
            "worker-b",
            Ipv4Addr::new(10, 60, 0, 2),
        );
        publisher
            .publish_upsert(&bump)
            .await
            .expect("bump during partition");
    }
    for i in 0_u8..40 {
        let fresh = make_upsert_req(
            &authority,
            &format!("vm-new-{i}"),
            "org-part",
            Ipv4Addr::new(100, 96, 12, i + 1),
            1,
            "worker-c",
            Ipv4Addr::new(10, 60, 0, 3),
        );
        publisher
            .publish_upsert(&fresh)
            .await
            .expect("new vm during partition");
    }

    // Worker must still hold pre-partition state while partitioned.
    assert_eq!(manager.list_overlay_routes().routes.len(), 30);

    // Heal partition: worker reconnects, runs HGETALL, converges to 50 routes,
    // and prunes all 20 removed routes.
    broker.set_subscriber_partitioned(false);
    for _ in 0..150 {
        if broker.hgetall_count.load(Ordering::SeqCst) > hgetall_before
            && manager.list_overlay_routes().routes.len() == 50
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let routes = manager.list_overlay_routes().routes;
    assert_eq!(
        routes.len(),
        50,
        "local overlay table must converge to exact 50 authoritative routes"
    );
    let by_vm: HashMap<String, _> = routes
        .into_iter()
        .map(|entry| (entry.vm_id.clone(), entry))
        .collect();
    for i in 0_u8..20 {
        assert!(
            !by_vm.contains_key(&format!("vm-remove-{i}")),
            "pruned route vm-remove-{i} must be absent after HGETALL resync"
        );
    }
    for i in 0_u8..10 {
        let entry = by_vm
            .get(&format!("vm-bump-{i}"))
            .expect("bumped route present");
        assert_eq!(entry.active_epoch, 3);
        assert_eq!(entry.owner_node, "worker-b");
    }
    for i in 0_u8..40 {
        let entry = by_vm
            .get(&format!("vm-new-{i}"))
            .expect("new route present");
        assert_eq!(entry.active_epoch, 1);
        assert_eq!(entry.owner_node, "worker-c");
    }

    // Pruned routes must retain their monotonic epoch watermark (>= 2), so
    // replaying an old epoch-2 cert cannot resurrect a pruned VM.
    let stale_resurrect = make_upsert_req(
        &authority,
        "vm-remove-0",
        "org-part",
        Ipv4Addr::new(100, 96, 10, 1),
        2,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    assert!(
        manager.sync_overlay_route(stale_resurrect).is_err(),
        "stale epoch-2 certificate must not resurrect pruned route"
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), sub_handle)
        .await
        .expect("subscriber exits on shutdown")
        .expect("join ok");
    broker.task.abort();
}

#[tokio::test]
async fn overlay_pubsub_resync_preserves_higher_local_epoch_and_rejects_forged_certs() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let rogue_authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-epoch-guard", &authority);

    let high_vip = Ipv4Addr::new(100, 96, 20, 1);
    let local_high = make_upsert_req(
        &authority,
        "vm-local-high",
        "org-guard",
        high_vip,
        5,
        "worker-new",
        Ipv4Addr::new(10, 60, 0, 50),
    );
    manager
        .sync_overlay_route(local_high)
        .expect("install local epoch 5");

    // Seed Valkey hash with:
    // 1. Stale epoch-3 cert for vm-local-high (valid signature, older epoch)
    // 2. Forged cert signed by untrusted authority
    // 3. Valid epoch-2 cert for vm-valid
    let stale_valkey = make_upsert_req(
        &authority,
        "vm-local-high",
        "org-guard",
        high_vip,
        3,
        "worker-old",
        Ipv4Addr::new(10, 60, 0, 10),
    );
    broker.insert_raw_state(
        OVERLAY_STATE_HASH_KEY,
        overlay_state_field(derive_tenant_vni("org-guard"), high_vip),
        serde_json::to_string(&stale_valkey).expect("encode stale"),
    );

    let forged_vip = Ipv4Addr::new(100, 96, 20, 2);
    let forged = make_upsert_req(
        &rogue_authority,
        "vm-forged",
        "org-guard",
        forged_vip,
        9,
        "worker-rogue",
        Ipv4Addr::new(10, 60, 0, 99),
    );
    broker.insert_raw_state(
        OVERLAY_STATE_HASH_KEY,
        overlay_state_field(derive_tenant_vni("org-guard"), forged_vip),
        serde_json::to_string(&forged).expect("encode forged"),
    );

    let valid_vip = Ipv4Addr::new(100, 96, 20, 3);
    let valid = make_upsert_req(
        &authority,
        "vm-valid",
        "org-guard",
        valid_vip,
        2,
        "worker-good",
        Ipv4Addr::new(10, 60, 0, 20),
    );
    broker.insert_raw_state(
        OVERLAY_STATE_HASH_KEY,
        overlay_state_field(derive_tenant_vni("org-guard"), valid_vip),
        serde_json::to_string(&valid).expect("encode valid"),
    );

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber(endpoint, Arc::clone(&manager), shutdown_rx);

    for _ in 0..60 {
        if broker.hgetall_count.load(Ordering::SeqCst) >= 1
            && manager.list_overlay_routes().routes.len() == 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let routes = manager.list_overlay_routes().routes;
    assert_eq!(routes.len(), 2);
    let by_vm: HashMap<String, _> = routes.into_iter().map(|r| (r.vm_id.clone(), r)).collect();
    let high = by_vm
        .get("vm-local-high")
        .expect("vm-local-high must not be pruned");
    assert_eq!(high.active_epoch, 5, "local higher epoch must not regress");
    assert_eq!(high.owner_node, "worker-new");
    assert!(
        !by_vm.contains_key("vm-forged"),
        "forged cert must be rejected"
    );
    let valid_entry = by_vm
        .get("vm-valid")
        .expect("valid route must be installed");
    assert_eq!(valid_entry.active_epoch, 2);

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), sub_handle)
        .await
        .expect("subscriber exits on shutdown")
        .expect("join ok");
    broker.task.abort();
}

#[tokio::test]
async fn overlay_pubsub_orchestration_pull_fallback_when_valkey_unreachable() {
    let authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-fallback-1", &authority);

    // Install a stale local route that should be pruned by the fallback pull.
    let stale_local = make_upsert_req(
        &authority,
        "vm-stale-before-outage",
        "org-fb",
        Ipv4Addr::new(100, 96, 30, 1),
        2,
        "worker-old",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    manager
        .sync_overlay_route(stale_local)
        .expect("install stale local route");

    // Authoritative route returned by mock orchestration GET /v1/overlay/routes.
    let fallback_route = make_upsert_req(
        &authority,
        "vm-from-fallback",
        "org-fb",
        Ipv4Addr::new(100, 96, 30, 2),
        4,
        "worker-target",
        Ipv4Addr::new(10, 60, 0, 44),
    );
    let expected_token = "orch-fallback-secret".to_owned();
    let pull_hits = Arc::new(AtomicUsize::new(0));
    let pull_hits_srv = Arc::clone(&pull_hits);
    let route_srv = fallback_route.clone();
    let token_srv = expected_token.clone();

    let app = Router::new().route(
        "/v1/overlay/routes",
        get(move |headers: HeaderMap| {
            let pull_hits = Arc::clone(&pull_hits_srv);
            let route = route_srv.clone();
            let expected = format!("Bearer {token_srv}");
            async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok());
                assert_eq!(auth, Some(expected.as_str()));
                pull_hits.fetch_add(1, Ordering::SeqCst);
                Json(OverlayRoutesSnapshotResponse {
                    routes: vec![route],
                })
            }
        }),
    );
    let orch_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind orch");
    let orch_addr = orch_listener.local_addr().expect("orch addr");
    let orch_task = tokio::spawn(async move {
        let _ = axum::serve(orch_listener, app).await;
    });

    // Allocate an unreachable Valkey port by binding then immediately dropping.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dead");
    let dead_port = dead_listener.local_addr().expect("dead addr").port();
    drop(dead_listener);

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{dead_port}"), None).expect("ep");
    let fallback =
        OverlayPullFallback::parse(&format!("http://{orch_addr}"), Some(&expected_token))
            .expect("fallback");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber_with_fallback(
        endpoint,
        Arc::clone(&manager),
        Some(fallback),
        shutdown_rx,
    );

    for _ in 0..80 {
        if pull_hits.load(Ordering::SeqCst) >= 1 {
            let routes = manager.list_overlay_routes().routes;
            if routes.len() == 1 && routes[0].vm_id == "vm-from-fallback" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    assert!(pull_hits.load(Ordering::SeqCst) >= 1);
    let routes = manager.list_overlay_routes().routes;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].vm_id, "vm-from-fallback");
    assert_eq!(routes[0].active_epoch, 4);
    assert_eq!(routes[0].owner_node, "worker-target");

    // Stale pruned VM must still reject epoch-2 replay.
    let replay = make_upsert_req(
        &authority,
        "vm-stale-before-outage",
        "org-fb",
        Ipv4Addr::new(100, 96, 30, 1),
        2,
        "worker-old",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    assert!(manager.sync_overlay_route(replay).is_err());

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), sub_handle)
        .await
        .expect("subscriber exits on shutdown")
        .expect("join ok");
    orch_task.abort();
}

#[tokio::test]
async fn overlay_pubsub_subscriber_ping_keepalive_keeps_healthy_socket_and_reconnects_on_silent_drop()
 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, _) = broadcast::channel::<(String, String)>(64);
    let store: MockHashStore = Arc::new(StdMutex::new(HashMap::new()));
    let subscribe_conns = Arc::new(AtomicUsize::new(0));
    let pings_answered = Arc::new(AtomicUsize::new(0));
    let subscribe_conns_srv = Arc::clone(&subscribe_conns);
    let pings_answered_srv = Arc::clone(&pings_answered);
    let store_srv = Arc::clone(&store);

    // Mock broker:
    // - Connection 1 (SUBSCRIBE): accepts SUBSCRIBE, then blackholes (ignores PING,
    //   never closes TCP) to simulate a silent TCP drop.
    // - Connection 2+ (SUBSCRIBE): answers PING with RESP2 pub/sub PONG and forwards
    //   published messages, proving clean reconnect + healthy keepalive retention.
    let broker_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let store = Arc::clone(&store_srv);
            let subscribe_conns = Arc::clone(&subscribe_conns_srv);
            let pings_answered = Arc::clone(&pings_answered_srv);
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                while let Some(cmd) = read_mock_resp_command(&mut reader).await {
                    let Some(op) = cmd.first().map(|s| s.to_ascii_uppercase()) else {
                        break;
                    };
                    match op.as_str() {
                        "PUBLISH" if cmd.len() == 3 => {
                            let receivers = tx.send((cmd[1].clone(), cmd[2].clone())).unwrap_or(0);
                            let _ = writer
                                .write_all(format!(":{receivers}\r\n").as_bytes())
                                .await;
                        }
                        "EVAL" => match eval_mock_lua(&cmd, &store, &tx) {
                            Ok(receivers) => {
                                let _ = writer
                                    .write_all(format!(":{receivers}\r\n").as_bytes())
                                    .await;
                            }
                            Err(err) => {
                                let _ = writer.write_all(format!("-{err}\r\n").as_bytes()).await;
                            }
                        },
                        "HGETALL" if cmd.len() == 2 => {
                            let snapshot = {
                                let guard = store.lock().expect("lock store");
                                guard.get(&cmd[1]).cloned().unwrap_or_default()
                            };
                            let reply = encode_hgetall_reply(&snapshot);
                            if writer.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        "SUBSCRIBE" if cmd.len() == 2 => {
                            let ch = cmd[1].clone();
                            let conn_num = subscribe_conns.fetch_add(1, Ordering::SeqCst) + 1;
                            let ack = format!(
                                "*3\r\n$9\r\nsubscribe\r\n${}\r\n{}\r\n:1\r\n",
                                ch.len(),
                                ch
                            );
                            if writer.write_all(ack.as_bytes()).await.is_err() {
                                break;
                            }
                            if conn_num == 1 {
                                // Simulate a silent/half-open TCP drop: keep socket open
                                // without responding to PING.
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                break;
                            }
                            let mut rx = tx.subscribe();
                            loop {
                                tokio::select! {
                                    cmd_opt = read_mock_resp_command(&mut reader) => {
                                        let Some(sub_cmd) = cmd_opt else { break; };
                                        if sub_cmd.first().is_some_and(|s| s.eq_ignore_ascii_case("PING")) {
                                            pings_answered.fetch_add(1, Ordering::SeqCst);
                                            if writer.write_all(b"*2\r\n$4\r\npong\r\n$0\r\n\r\n").await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    msg_res = rx.recv() => {
                                        let Ok((msg_ch, payload)) = msg_res else { break; };
                                        if msg_ch != ch {
                                            continue;
                                        }
                                        let frame = format!(
                                            "*3\r\n$7\r\nmessage\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                                            msg_ch.len(),
                                            msg_ch,
                                            payload.len(),
                                            payload
                                        );
                                        if writer.write_all(frame.as_bytes()).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            break;
                        }
                        _ => {
                            let _ = writer.write_all(b"-ERR unsupported\r\n").await;
                        }
                    }
                }
            });
        }
    });

    let authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-keepalive-1", &authority);

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).expect("ep");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber_with_keepalive(
        endpoint.clone(),
        OVERLAY_PUBSUB_CHANNEL.to_owned(),
        Arc::clone(&manager),
        shutdown_rx,
        Duration::from_millis(40),
        Duration::from_millis(40),
    );
    let publisher = OverlayPubSubPublisher::new(endpoint);

    // Wait for connection 1 to time out on PONG and reconnect as connection 2,
    // then verify connection 2 stays alive across multiple PING/PONG cycles.
    for _ in 0..80 {
        if subscribe_conns.load(Ordering::SeqCst) >= 2 && pings_answered.load(Ordering::SeqCst) >= 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        subscribe_conns.load(Ordering::SeqCst),
        2,
        "subscriber must reconnect once after silent drop and keep healthy socket alive via PING/PONG"
    );
    assert!(
        pings_answered.load(Ordering::SeqCst) >= 2,
        "healthy subscriber must exchange periodic PING/PONG keepalives"
    );

    // Publish a signed route after reconnect and verify delivery.
    let req = make_upsert_req(
        &authority,
        "vm-after-reconnect",
        "org-keepalive",
        Ipv4Addr::new(100, 96, 2, 10),
        1,
        "worker-keepalive-1",
        Ipv4Addr::new(10, 60, 0, 5),
    );
    let receivers = publisher
        .publish_upsert(&req)
        .await
        .expect("publish after reconnect");
    assert_eq!(receivers, 1);

    for _ in 0..40 {
        if manager.list_overlay_routes().routes.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(manager.list_overlay_routes().routes.len(), 1);
    assert_eq!(
        manager.list_overlay_routes().routes[0].vm_id,
        "vm-after-reconnect"
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), sub_handle)
        .await
        .expect("subscriber exits on shutdown")
        .expect("join ok");
    broker_task.abort();
}
