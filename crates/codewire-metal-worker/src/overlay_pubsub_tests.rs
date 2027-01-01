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
type MockTombstoneStore = Arc<StdMutex<HashMap<String, u64>>>;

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

/// Emulate our two Lua `EVAL` scripts (state hash + per-VM removal tombstone)
/// in the mock Valkey server.
fn eval_mock_lua(
    cmd: &[String],
    store: &MockHashStore,
    tombstones: &MockTombstoneStore,
    tx: &broadcast::Sender<(String, String)>,
) -> Result<i64, String> {
    if cmd.len() < 4 {
        return Err("ERR wrong number of arguments for EVAL".to_owned());
    }
    let script = &cmd[1];
    let numkeys: usize = cmd[2]
        .parse()
        .map_err(|_| "ERR invalid numkeys".to_owned())?;
    if numkeys != 2 || cmd.len() < 4 + numkeys {
        return Err("ERR expected 2 keys".to_owned());
    }
    let key = &cmd[3];
    let tombstone_key = &cmd[4];
    let args = &cmd[5..];

    let stored_entry: Option<(String, u64)> = {
        let guard = store.lock().expect("lock store");
        guard
            .get(key)
            .and_then(|h| h.get(&args[0]))
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|v| {
                let cert = v.get("certificate")?;
                let vm_id = cert.get("vm_id")?.as_str()?.to_owned();
                let epoch = cert.get("epoch")?.as_u64()?;
                Some((vm_id, epoch))
            })
    };

    if script == UPSERT_STATE_AND_PUBLISH_LUA && args.len() == 6 {
        let field = &args[0];
        let state_json = &args[1];
        let new_epoch: u64 = args[2]
            .parse()
            .map_err(|_| "ERR invalid upsert epoch".to_owned())?;
        let channel = &args[3];
        let broadcast_json = &args[4];
        let candidate_vm_id = &args[5];

        if let Some(rm_epoch) = tombstones
            .lock()
            .expect("lock tombstones")
            .get(tombstone_key)
            .copied()
            && new_epoch <= rm_epoch
        {
            return Ok(0);
        }
        if let Some((stored_vm_id, se)) = stored_entry
            && stored_vm_id == *candidate_vm_id
            && new_epoch < se
        {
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
    } else if script == REMOVE_STATE_AND_PUBLISH_LUA && args.len() == 6 {
        let field = &args[0];
        let remove_epoch: u64 = args[1]
            .parse()
            .map_err(|_| "ERR invalid remove epoch".to_owned())?;
        let channel = &args[2];
        let broadcast_json = &args[3];
        let remove_vm_id = &args[4];
        let _ttl_secs: u64 = args[5]
            .parse()
            .map_err(|_| "ERR invalid tombstone ttl".to_owned())?;

        if let Some((stored_vm_id, se)) = stored_entry
            && stored_vm_id == *remove_vm_id
        {
            if remove_epoch < se {
                return Ok(0);
            }
            let mut guard = store.lock().expect("lock store");
            if let Some(h) = guard.get_mut(key) {
                h.remove(field);
            }
        }
        {
            let mut ts = tombstones.lock().expect("lock tombstones");
            let entry = ts.entry(tombstone_key.clone()).or_insert(0);
            if remove_epoch > *entry {
                *entry = remove_epoch;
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
    tombstones: MockTombstoneStore,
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

    fn simulate_restart_wipe(&self) {
        self.store.lock().expect("lock store").clear();
        self.tombstones.lock().expect("lock tombstones").clear();
    }
}

async fn spawn_mock_valkey_pubsub() -> MockValkeyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, _) = broadcast::channel::<(String, String)>(256);
    let store: MockHashStore = Arc::new(StdMutex::new(HashMap::new()));
    let tombstones: MockTombstoneStore = Arc::new(StdMutex::new(HashMap::new()));
    let hgetall_count = Arc::new(AtomicUsize::new(0));
    let partition_subscribers = Arc::new(AtomicBool::new(false));
    let (partition_tx, partition_rx) = watch::channel(false);

    let store_srv = Arc::clone(&store);
    let tombstones_srv = Arc::clone(&tombstones);
    let hgetall_srv = Arc::clone(&hgetall_count);
    let part_flag_srv = Arc::clone(&partition_subscribers);

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tx = tx.clone();
            let store = Arc::clone(&store_srv);
            let tombstones = Arc::clone(&tombstones_srv);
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
                        "EVAL" => match eval_mock_lua(&cmd, &store, &tombstones, &tx) {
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
        tombstones,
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

    // Valkey's per-VM removal tombstone must prevent delayed epoch-2 upserts
    // from resurrecting vm-remove-0 in Valkey, while local bulk resync pruning
    // must NOT poison local epoch_watermarks.
    let stale_resurrect = make_upsert_req(
        &authority,
        "vm-remove-0",
        "org-part",
        Ipv4Addr::new(100, 96, 10, 1),
        2,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    assert_eq!(
        publisher
            .publish_upsert(&stale_resurrect)
            .await
            .expect("publish stale resurrect"),
        0,
        "Valkey removal tombstone must reject delayed epoch-2 upsert"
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

    // Bulk fallback resync pruning must NOT poison epoch_watermarks: if a live
    // VM was temporarily absent from a fallback snapshot, re-syncing it at the
    // same epoch must succeed without StaleEpoch fencing.
    let resync_same_epoch = make_upsert_req(
        &authority,
        "vm-stale-before-outage",
        "org-fb",
        Ipv4Addr::new(100, 96, 30, 1),
        2,
        "worker-old",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    assert!(
        manager.sync_overlay_route(resync_same_epoch).is_ok(),
        "bulk fallback prune must not poison epoch_watermarks with StaleEpoch"
    );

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
    let tombstones: MockTombstoneStore = Arc::new(StdMutex::new(HashMap::new()));
    let subscribe_conns = Arc::new(AtomicUsize::new(0));
    let pings_answered = Arc::new(AtomicUsize::new(0));
    let subscribe_conns_srv = Arc::clone(&subscribe_conns);
    let pings_answered_srv = Arc::clone(&pings_answered);
    let store_srv = Arc::clone(&store);
    let tombstones_srv = Arc::clone(&tombstones);

    // Mock broker:
    // - Connection 1 (SUBSCRIBE): accepts SUBSCRIBE, then blackholes (ignores PING,
    //   never closes TCP) to simulate a silent TCP drop.
    // - Connection 2+ (SUBSCRIBE): answers PING with RESP2 pub/sub PONG and forwards
    //   published messages, proving clean reconnect + healthy keepalive retention.
    let broker_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let store = Arc::clone(&store_srv);
            let tombstones = Arc::clone(&tombstones_srv);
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
                        "EVAL" => match eval_mock_lua(&cmd, &store, &tombstones, &tx) {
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

fn make_upsert_req_at(
    authority: &EpochAuthority,
    vm_id: &str,
    org_id: &str,
    vip: Ipv4Addr,
    epoch: u64,
    owner: (&str, Ipv4Addr),
    issued_at_unix_secs: i64,
) -> SyncOverlayRouteRequest {
    let (owner_node, owner_node_ip) = owner;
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
            now_unix_secs: issued_at_unix_secs,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue cert");
    SyncOverlayRouteRequest {
        certificate: cert,
        owner_node_ip,
        geneve_port: DEFAULT_GENEVE_PORT,
    }
}

#[tokio::test]
async fn live_vm_older_than_10m_survives_valkey_reconnect_resync_without_prune_or_watermark_poison()
{
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let (_dir_existing, existing_worker) = new_test_manager("worker-existing", &authority);
    let (_dir_fresh, fresh_worker) = new_test_manager("worker-fresh", &authority);

    let vip = Ipv4Addr::new(100, 96, 40, 1);
    let vni = derive_tenant_vni("org-longlived");
    let field = overlay_state_field(vni, vip);

    // Install the VM on `existing_worker` while its epoch-2 cert was fresh.
    let fresh_install = make_upsert_req(
        &authority,
        "vm-longlived-1",
        "org-longlived",
        vip,
        2,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 11),
    );
    existing_worker
        .sync_overlay_route(fresh_install)
        .expect("install live vm");

    // In Valkey, the stored certificate was minted >10 minutes ago (660s ago,
    // well past the 300s DEFAULT_EPOCH_CERT_TTL_SECS).
    let old_issued_at = OffsetDateTime::now_utc().unix_timestamp() - 660;
    let aged_valkey_req = make_upsert_req_at(
        &authority,
        "vm-longlived-1",
        "org-longlived",
        vip,
        2,
        ("worker-a", Ipv4Addr::new(10, 60, 0, 11)),
        old_issued_at,
    );
    broker.insert_raw_state(
        OVERLAY_STATE_HASH_KEY,
        field,
        serde_json::to_string(&aged_valkey_req).expect("encode aged route"),
    );

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_existing = spawn_overlay_pubsub_subscriber(
        endpoint.clone(),
        Arc::clone(&existing_worker),
        shutdown_rx.clone(),
    );
    let sub_fresh =
        spawn_overlay_pubsub_subscriber(endpoint, Arc::clone(&fresh_worker), shutdown_rx);

    for _ in 0..80 {
        if broker.hgetall_count.load(Ordering::SeqCst) >= 2
            && fresh_worker.list_overlay_routes().routes.len() == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Existing worker MUST keep its live >10m old VM without pruning or poisoning.
    let existing_routes = existing_worker.list_overlay_routes().routes;
    assert_eq!(existing_routes.len(), 1);
    assert_eq!(existing_routes[0].vm_id, "vm-longlived-1");
    assert_eq!(existing_routes[0].active_epoch, 2);

    // Fresh worker MUST also learn the live >10m old VM from HGETALL.
    let fresh_routes = fresh_worker.list_overlay_routes().routes;
    assert_eq!(fresh_routes.len(), 1);
    assert_eq!(fresh_routes[0].vm_id, "vm-longlived-1");
    assert_eq!(fresh_routes[0].active_epoch, 2);

    // Neither worker's watermark map should have been poisoned by resync.
    let next_epoch = make_upsert_req(
        &authority,
        "vm-longlived-1",
        "org-longlived",
        vip,
        3,
        "worker-b",
        Ipv4Addr::new(10, 60, 0, 12),
    );
    existing_worker
        .sync_overlay_route(next_epoch.clone())
        .expect("future migration epoch 3 succeeds on existing worker");
    fresh_worker
        .sync_overlay_route(next_epoch)
        .expect("future migration epoch 3 succeeds on fresh worker");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), sub_existing).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), sub_fresh).await;
    broker.task.abort();
}

#[tokio::test]
async fn empty_valkey_restart_and_fallback_resync_do_not_fence_live_vms_with_stale_epoch() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-restart-safe", &authority);

    let vip = Ipv4Addr::new(100, 96, 41, 1);
    let live_vm = make_upsert_req(
        &authority,
        "vm-survives-restart",
        "org-restart",
        vip,
        3,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 21),
    );
    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let publisher = OverlayPubSubPublisher::new(endpoint.clone());
    publisher
        .publish_upsert(&live_vm)
        .await
        .expect("seed live vm");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber(endpoint, Arc::clone(&manager), shutdown_rx);

    for _ in 0..80 {
        if manager.list_overlay_routes().routes.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(manager.list_overlay_routes().routes.len(), 1);
    let hgetall_before = broker.hgetall_count.load(Ordering::SeqCst);

    // Simulate Valkey restart wiping its in-memory state hash + dropping subscriber.
    broker.simulate_restart_wipe();
    broker.set_subscriber_partitioned(true);
    tokio::time::sleep(Duration::from_millis(40)).await;
    broker.set_subscriber_partitioned(false);

    for _ in 0..100 {
        if broker.hgetall_count.load(Ordering::SeqCst) > hgetall_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(broker.hgetall_count.load(Ordering::SeqCst) > hgetall_before);

    // Empty Valkey restart snapshot must NOT wipe live local routes!
    let routes = manager.list_overlay_routes().routes;
    assert_eq!(
        routes.len(),
        1,
        "empty Valkey restart snapshot must not prune live local routes"
    );
    assert_eq!(routes[0].vm_id, "vm-survives-restart");
    assert_eq!(routes[0].active_epoch, 3);

    // Now simulate a partial/racy fallback snapshot containing only another VM
    // (temporarily omitting `vm-survives-restart`). It prunes the route diff
    // WITHOUT poisoning `epoch_watermarks`, so re-syncing `vm-survives-restart`
    // at the SAME epoch 3 must NOT fail with StaleEpoch.
    let other_vm = make_upsert_req(
        &authority,
        "vm-other",
        "org-restart",
        Ipv4Addr::new(100, 96, 41, 2),
        1,
        "worker-b",
        Ipv4Addr::new(10, 60, 0, 22),
    );
    let report = manager.reconcile_overlay_snapshot(vec![other_vm]);
    assert_eq!(report.pruned, 1);
    manager
        .sync_overlay_route(live_vm.clone())
        .expect("re-syncing live VM at same epoch after resync diff must not fail with StaleEpoch");

    // In contrast, an explicit authoritative Remove DOES advance the watermark
    // and permanently fences stale epoch <= 3.
    let explicit_rm = make_remove_req(
        &authority,
        "vm-survives-restart",
        "org-restart",
        vip,
        3,
        "worker-a",
    );
    manager
        .remove_overlay_route(explicit_rm)
        .expect("explicit remove");
    assert!(matches!(
        manager.sync_overlay_route(live_vm),
        Err(crate::error::WorkerError::StaleEpoch { .. })
    ));

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), sub_handle).await;
    broker.task.abort();
}

#[tokio::test]
async fn vip_reuse_after_missed_remove_cleanly_switches_to_new_vm_id() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let (_dir, manager) = new_test_manager("worker-vip-reuse", &authority);

    let shared_vip = Ipv4Addr::new(100, 96, 42, 7);
    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let publisher = OverlayPubSubPublisher::new(endpoint.clone());

    // Initial owner `vm-dead` at epoch 4.
    let dead_vm = make_upsert_req(
        &authority,
        "vm-dead",
        "org-reuse",
        shared_vip,
        4,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 31),
    );
    publisher.publish_upsert(&dead_vm).await.expect("seed dead");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber(endpoint, Arc::clone(&manager), shutdown_rx);

    for _ in 0..80 {
        if manager.list_overlay_routes().routes.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(manager.list_overlay_routes().routes[0].vm_id, "vm-dead");
    let hgetall_before = broker.hgetall_count.load(Ordering::SeqCst);

    // Partition worker so it misses `Remove(vm-dead, epoch 4)` and `Upsert(vm-new, epoch 1)`.
    broker.set_subscriber_partitioned(true);
    tokio::time::sleep(Duration::from_millis(40)).await;

    let rm_dead = make_remove_req(
        &authority,
        "vm-dead",
        "org-reuse",
        shared_vip,
        4,
        "worker-a",
    );
    publisher.publish_remove(&rm_dead).await.expect("rm dead");

    let new_vm = make_upsert_req(
        &authority,
        "vm-new",
        "org-reuse",
        shared_vip,
        1,
        "worker-b",
        Ipv4Addr::new(10, 60, 0, 32),
    );
    publisher
        .publish_upsert(&new_vm)
        .await
        .expect("upsert new vm reusing vip");

    // Heal partition: worker reconnects, runs HGETALL, and MUST switch cleanly
    // from `vm-dead` (epoch 4) to `vm-new` (epoch 1) on `shared_vip`.
    broker.set_subscriber_partitioned(false);
    for _ in 0..100 {
        if broker.hgetall_count.load(Ordering::SeqCst) > hgetall_before {
            let routes = manager.list_overlay_routes().routes;
            if routes.len() == 1 && routes[0].vm_id == "vm-new" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let routes = manager.list_overlay_routes().routes;
    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes[0].vm_id, "vm-new",
        "VIP reuse after missed Remove must cleanly switch from dead VM to new VM"
    );
    assert_eq!(routes[0].active_epoch, 1);
    assert_eq!(routes[0].owner_node, "worker-b");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), sub_handle).await;
    broker.task.abort();
}

#[tokio::test]
async fn lua_scripts_prevent_hdel_resurrection_and_protect_vip_reuse() {
    let broker = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{}", broker.port), None)
            .expect("ep");
    let publisher = OverlayPubSubPublisher::new(endpoint);

    let vip = Ipv4Addr::new(100, 96, 43, 1);
    let field = overlay_state_field(derive_tenant_vni("org-lua-guard"), vip);

    // 1. Upsert vm-old at epoch 5, then Remove at epoch 5.
    let old_e5 = make_upsert_req(
        &authority,
        "vm-old",
        "org-lua-guard",
        vip,
        5,
        "worker-a",
        Ipv4Addr::new(10, 60, 0, 1),
    );
    publisher.publish_upsert(&old_e5).await.expect("upsert old");
    let rm_old_e5 = make_remove_req(&authority, "vm-old", "org-lua-guard", vip, 5, "worker-a");
    publisher
        .publish_remove(&rm_old_e5)
        .await
        .expect("remove old");
    assert!(
        !broker
            .stored_fields(OVERLAY_STATE_HASH_KEY)
            .contains_key(&field)
    );

    // 2. Delayed upsert for vm-old at epoch 5 must NOT resurrect the HDELed entry.
    assert_eq!(
        publisher
            .publish_upsert(&old_e5)
            .await
            .expect("delayed upsert old"),
        0
    );
    assert!(
        !broker
            .stored_fields(OVERLAY_STATE_HASH_KEY)
            .contains_key(&field)
    );

    // 3. New VM `vm-new` reuses the VIP at epoch 1 -> must succeed.
    let new_e1 = make_upsert_req(
        &authority,
        "vm-new",
        "org-lua-guard",
        vip,
        1,
        "worker-b",
        Ipv4Addr::new(10, 60, 0, 2),
    );
    publisher
        .publish_upsert(&new_e1)
        .await
        .expect("upsert new vip owner");
    let stored = broker.stored_fields(OVERLAY_STATE_HASH_KEY);
    let stored_req: SyncOverlayRouteRequest =
        serde_json::from_str(stored.get(&field).expect("vm-new stored")).expect("decode");
    assert_eq!(stored_req.certificate.vm_id, "vm-new");
    assert_eq!(stored_req.certificate.epoch, 1);

    // 4. Delayed Remove for `vm-old` at epoch 5 must NOT delete `vm-new`!
    publisher
        .publish_remove(&rm_old_e5)
        .await
        .expect("delayed remove old");
    let stored_after = broker.stored_fields(OVERLAY_STATE_HASH_KEY);
    let stored_req: SyncOverlayRouteRequest =
        serde_json::from_str(stored_after.get(&field).expect("vm-new still stored"))
            .expect("decode");
    assert_eq!(stored_req.certificate.vm_id, "vm-new");

    broker.task.abort();
}

#[test]
fn overlay_pull_fallback_validates_host_path_and_tls_errors() {
    assert!(OverlayPullFallback::parse("https://", None).is_err());
    assert!(OverlayPullFallback::parse("http://:8080", None).is_err());

    let already_full =
        OverlayPullFallback::parse("https://orch.internal:8443/v1/overlay/routes", None)
            .expect("parse full path");
    assert_eq!(
        already_full.routes_url(),
        "https://orch.internal:8443/v1/overlay/routes"
    );

    let missing_tls = OverlayPullFallback::parse("https://orch.internal:8443", None)
        .expect("parse https")
        .with_tls(Some(PeerTlsConfig {
            ca_cert_path: PathBuf::from("/nonexistent/ca.pem"),
            client_cert_path: PathBuf::from("/nonexistent/client.pem"),
            client_key_path: PathBuf::from("/nonexistent/client.key"),
            server_dns_name: None,
        }));
    assert!(
        missing_tls.build_http_client().is_err(),
        "missing TLS files must surface an error rather than silently falling back"
    );
}
