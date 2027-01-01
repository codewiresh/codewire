//! Chaos Scenario 2 (#9227): Valkey disconnect & cold restart (wiping overlay
//! state) mid-burst with orchestration pull fallback and strict tenant/epoch
//! isolation.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::{Json, Router, http::HeaderMap, routing::get};
use codewire_metal_types::overlay_pubsub::{
    OVERLAY_PUBSUB_CHANNEL, OVERLAY_STATE_HASH_KEY, OverlayPubSubEndpoint, OverlayRouteBroadcast,
    OverlayRoutesSnapshotResponse,
};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::MetalVmManager;
use codewire_metal_worker::migration::{
    DEFAULT_EPOCH_CERT_TTL_SECS, EpochAuthority, EpochIssueParams, RemoveOverlayRouteRequest,
    SyncOverlayRouteRequest,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::{DEFAULT_GENEVE_PORT, derive_tenant_vni};
use codewire_metal_worker::overlay_pubsub::{
    OverlayPullFallback, spawn_overlay_pubsub_subscriber_with_fallback,
};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

use crate::common::{assert_zero_manager_leaks, base_worker_config};

type HashState = Arc<Mutex<HashMap<String, String>>>;

struct MockValkeyServer {
    port: u16,
    state: HashState,
    publish_tx: broadcast::Sender<(String, String)>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockValkeyServer {
    async fn start_on_port(port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind mock Valkey");
        let bound_port = listener.local_addr().expect("valkey addr").port();
        let state: HashState = Arc::new(Mutex::new(HashMap::new()));
        let (publish_tx, _) = broadcast::channel::<(String, String)>(128);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let state_srv = Arc::clone(&state);
        let tx_srv = publish_tx.clone();
        let task = tokio::spawn(async move {
            let mut client_tasks = Vec::new();
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let st = Arc::clone(&state_srv);
                        let mut rx = tx_srv.subscribe();
                        let mut client_shutdown = shutdown_rx.clone();
                        client_tasks.push(tokio::spawn(async move {
                            handle_valkey_client(stream, st, &mut rx, &mut client_shutdown).await;
                        }));
                    }
                }
            }
            for handle in client_tasks {
                handle.abort();
            }
        });

        Self {
            port: bound_port,
            state,
            publish_tx,
            shutdown_tx,
            task,
        }
    }

    fn upsert_and_publish(&self, req: &SyncOverlayRouteRequest) {
        let field = format!(
            "{}:{}",
            req.certificate.tenant_vni, req.certificate.virtual_ip
        );
        let state_json = serde_json::to_string(req).expect("encode state");
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(field, state_json);
        let broadcast_json =
            serde_json::to_string(&OverlayRouteBroadcast::Upsert(req.clone())).expect("encode");
        let _ = self
            .publish_tx
            .send((OVERLAY_PUBSUB_CHANNEL.to_owned(), broadcast_json));
    }

    fn remove_and_publish(&self, req: &RemoveOverlayRouteRequest) {
        let field = format!(
            "{}:{}",
            req.certificate.tenant_vni, req.certificate.virtual_ip
        );
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&field);
        let broadcast_json =
            serde_json::to_string(&OverlayRouteBroadcast::Remove(req.clone())).expect("encode");
        let _ = self
            .publish_tx
            .send((OVERLAY_PUBSUB_CHANNEL.to_owned(), broadcast_json));
    }

    fn publish_raw_upsert(&self, req: &SyncOverlayRouteRequest) {
        let broadcast_json =
            serde_json::to_string(&OverlayRouteBroadcast::Upsert(req.clone())).expect("encode");
        let _ = self
            .publish_tx
            .send((OVERLAY_PUBSUB_CHANNEL.to_owned(), broadcast_json));
    }

    async fn kill_and_wipe(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

async fn handle_valkey_client(
    stream: tokio::net::TcpStream,
    state: HashState,
    rx: &mut broadcast::Receiver<(String, String)>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut subscribed = false;

    loop {
        if subscribed {
            tokio::select! {
                _ = shutdown.changed() => break,
                msg = rx.recv() => {
                    let Ok((chan, payload)) = msg else { break; };
                    let frame = format!(
                        "*3\r\n$7\r\nmessage\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                        chan.len(), chan, payload.len(), payload
                    );
                    if writer.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                }
                cmd = read_resp_command(&mut reader) => {
                    let Some(parts) = cmd else { break; };
                    if parts.first().is_some_and(|c| c.eq_ignore_ascii_case("PING")) {
                        let _ = writer.write_all(b"*2\r\n$4\r\npong\r\n$0\r\n\r\n").await;
                    }
                }
            }
        } else {
            let cmd = tokio::select! {
                _ = shutdown.changed() => break,
                cmd = read_resp_command(&mut reader) => cmd,
            };
            let Some(parts) = cmd else { break };
            let op = parts.first().map(|s| s.to_ascii_uppercase());
            match op.as_deref() {
                Some("SUBSCRIBE") => {
                    let chan = parts
                        .get(1)
                        .map(String::as_str)
                        .unwrap_or(OVERLAY_PUBSUB_CHANNEL);
                    let ack = format!(
                        "*3\r\n$9\r\nsubscribe\r\n${}\r\n{}\r\n:1\r\n",
                        chan.len(),
                        chan
                    );
                    if writer.write_all(ack.as_bytes()).await.is_err() {
                        break;
                    }
                    subscribed = true;
                }
                Some("HGETALL") => {
                    let key = parts.get(1).map(String::as_str).unwrap_or("");
                    let snapshot = if key == OVERLAY_STATE_HASH_KEY {
                        state.lock().unwrap_or_else(PoisonError::into_inner).clone()
                    } else {
                        HashMap::new()
                    };
                    let reply = encode_hgetall_reply(&snapshot);
                    if writer.write_all(&reply).await.is_err() {
                        break;
                    }
                }
                Some("PING") => {
                    let _ = writer.write_all(b"+PONG\r\n").await;
                }
                _ => {
                    let _ = writer.write_all(b"+OK\r\n").await;
                }
            }
        }
    }
}

async fn read_resp_command(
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

fn signed_upsert(
    authority: &EpochAuthority,
    vm_id: &str,
    org_id: &str,
    vip: Ipv4Addr,
    epoch: u64,
    owner_node: &str,
    owner_ip: Ipv4Addr,
) -> SyncOverlayRouteRequest {
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.to_owned(),
            organization_id: org_id.to_owned(),
            tenant_vni: derive_tenant_vni(org_id),
            virtual_ip: vip,
            epoch,
            owner_node: owner_node.to_owned(),
            previous_owner_node: None,
            migration_id: format!("mig-{vm_id}-e{epoch}"),
            now_unix_secs: OffsetDateTime::now_utc().unix_timestamp(),
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue upsert cert");
    SyncOverlayRouteRequest {
        owner_node_ip: owner_ip,
        geneve_port: DEFAULT_GENEVE_PORT,
        certificate: cert,
    }
}

fn signed_remove(
    authority: &EpochAuthority,
    vm_id: &str,
    org_id: &str,
    vip: Ipv4Addr,
    epoch: u64,
    owner_node: &str,
) -> RemoveOverlayRouteRequest {
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.to_owned(),
            organization_id: org_id.to_owned(),
            tenant_vni: derive_tenant_vni(org_id),
            virtual_ip: vip,
            epoch,
            owner_node: owner_node.to_owned(),
            previous_owner_node: None,
            migration_id: format!("mig-{vm_id}-e{epoch}"),
            now_unix_secs: OffsetDateTime::now_utc().unix_timestamp(),
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue remove cert");
    RemoveOverlayRouteRequest { certificate: cert }
}

async fn spawn_mock_orch_fallback(
    routes: Arc<Mutex<Vec<SyncOverlayRouteRequest>>>,
    hits: Arc<AtomicUsize>,
    token: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/v1/overlay/routes",
        get(move |headers: HeaderMap| {
            let routes = Arc::clone(&routes);
            let hits = Arc::clone(&hits);
            let expected = format!("Bearer {token}");
            async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok());
                assert_eq!(auth, Some(expected.as_str()));
                hits.fetch_add(1, Ordering::SeqCst);
                let snapshot = routes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                Json(OverlayRoutesSnapshotResponse { routes: snapshot })
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind orch");
    let addr = listener.local_addr().expect("orch addr");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), task)
}

fn assert_converged_tenant_routes(manager: &MetalVmManager) {
    let routes = manager.list_overlay_routes().routes;
    assert_eq!(routes.len(), 2, "forged route must be rejected: {routes:?}");
    let alpha_vni = derive_tenant_vni("org-alpha");
    let beta_vni = derive_tenant_vni("org-beta");
    assert_ne!(alpha_vni, beta_vni);
    let alpha_entry = routes
        .iter()
        .find(|r| r.vm_id == "vm-alpha-route")
        .expect("alpha route");
    let beta_entry = routes
        .iter()
        .find(|r| r.vm_id == "vm-beta-route")
        .expect("beta route");
    assert_eq!(alpha_entry.tenant_vni, alpha_vni);
    assert_eq!(alpha_entry.active_epoch, 3);
    assert_eq!(alpha_entry.owner_node, "worker-a3");
    assert_eq!(beta_entry.tenant_vni, beta_vni);
    assert_eq!(beta_entry.active_epoch, 1);
    assert_eq!(beta_entry.owner_node, "worker-b");
}

#[tokio::test]
async fn chaos_valkey_disconnect_and_restart_mid_burst_converges_without_cross_tenant_leak() {
    let started = Instant::now();
    let dir = TempDir::new().expect("tempdir");
    let authority = EpochAuthority::generate();
    let rogue_authority = EpochAuthority::generate();

    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            base_worker_config("chaos-valkey-node", dir.path(), 16),
            Arc::clone(&cgroups) as _,
            Arc::clone(&netns) as _,
            Arc::new(InProcessVmmBackend::new()),
            Some(authority.verifier()),
        )
        .expect("init manager"),
    );

    let valkey = MockValkeyServer::start_on_port(0).await;
    let valkey_port = valkey.port;

    let fallback_routes: Arc<Mutex<Vec<SyncOverlayRouteRequest>>> =
        Arc::new(Mutex::new(Vec::new()));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let fb_token = "chaos-orch-fallback-tok";
    let (orch_url, orch_task) = spawn_mock_orch_fallback(
        Arc::clone(&fallback_routes),
        Arc::clone(&fallback_hits),
        fb_token,
    )
    .await;

    let endpoint = OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{valkey_port}"), None)
        .expect("ep");
    let fallback = OverlayPullFallback::parse(&orch_url, Some(fb_token)).expect("fb");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = spawn_overlay_pubsub_subscriber_with_fallback(
        endpoint,
        Arc::clone(&manager),
        Some(fallback),
        shutdown_rx,
    );

    // 1. Pre-outage burst across two distinct tenants (org-alpha & org-beta).
    let alpha_ep1 = signed_upsert(
        &authority,
        "vm-alpha-route",
        "org-alpha",
        Ipv4Addr::new(100, 96, 10, 1),
        1,
        "worker-a",
        Ipv4Addr::new(10, 50, 0, 1),
    );
    let beta_ep1 = signed_upsert(
        &authority,
        "vm-beta-route",
        "org-beta",
        Ipv4Addr::new(100, 96, 20, 1),
        1,
        "worker-b",
        Ipv4Addr::new(10, 50, 0, 2),
    );
    *fallback_routes
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = vec![alpha_ep1.clone(), beta_ep1.clone()];
    valkey.upsert_and_publish(&alpha_ep1);
    valkey.upsert_and_publish(&beta_ep1);
    wait_until(Duration::from_secs(5), || {
        manager.list_overlay_routes().routes.len() == 2
    })
    .await;

    // 2. Kill & wipe Valkey mid-burst while publishing epoch=2 + forged cross-tenant route.
    valkey.kill_and_wipe().await;
    let alpha_ep2 = signed_upsert(
        &authority,
        "vm-alpha-route",
        "org-alpha",
        Ipv4Addr::new(100, 96, 10, 1),
        2,
        "worker-a2",
        Ipv4Addr::new(10, 50, 0, 12),
    );
    let forged_cross_tenant = signed_upsert(
        &rogue_authority,
        "vm-forged",
        "org-alpha",
        Ipv4Addr::new(100, 96, 20, 1),
        99,
        "worker-evil",
        Ipv4Addr::new(10, 99, 99, 99),
    );
    *fallback_routes
        .lock()
        .unwrap_or_else(PoisonError::into_inner) =
        vec![alpha_ep2.clone(), beta_ep1.clone(), forged_cross_tenant];
    wait_until(Duration::from_secs(5), || {
        fallback_hits.load(Ordering::SeqCst) >= 1
            && manager
                .list_overlay_routes()
                .routes
                .iter()
                .any(|r| r.vm_id == "vm-alpha-route" && r.active_epoch == 2)
    })
    .await;

    // 3. Restart Valkey cold on same port, push epoch=3 + stale downgrade attempt.
    let restarted_valkey = MockValkeyServer::start_on_port(valkey_port).await;
    let alpha_ep3 = signed_upsert(
        &authority,
        "vm-alpha-route",
        "org-alpha",
        Ipv4Addr::new(100, 96, 10, 1),
        3,
        "worker-a3",
        Ipv4Addr::new(10, 50, 0, 13),
    );
    *fallback_routes
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = vec![alpha_ep3.clone(), beta_ep1.clone()];
    restarted_valkey.upsert_and_publish(&beta_ep1);
    restarted_valkey.upsert_and_publish(&alpha_ep3);
    restarted_valkey.publish_raw_upsert(&alpha_ep1);
    wait_until(Duration::from_secs(5), || {
        manager
            .list_overlay_routes()
            .routes
            .iter()
            .any(|r| r.vm_id == "vm-alpha-route" && r.active_epoch == 3)
    })
    .await;
    assert_converged_tenant_routes(&manager);

    // 4. Clean route removal leaves 0 routes.
    restarted_valkey.remove_and_publish(&signed_remove(
        &authority,
        "vm-alpha-route",
        "org-alpha",
        Ipv4Addr::new(100, 96, 10, 1),
        4,
        "worker-a3",
    ));
    restarted_valkey.remove_and_publish(&signed_remove(
        &authority,
        "vm-beta-route",
        "org-beta",
        Ipv4Addr::new(100, 96, 20, 1),
        2,
        "worker-b",
    ));
    wait_until(Duration::from_secs(5), || {
        manager.list_overlay_routes().routes.is_empty()
    })
    .await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), sub_handle)
        .await
        .expect("subscriber exits cleanly")
        .expect("subscriber join");
    restarted_valkey.kill_and_wipe().await;
    orch_task.abort();

    assert_zero_manager_leaks(&manager, &cgroups, &netns, dir.path());
    assert!(started.elapsed() < Duration::from_secs(20));
}

async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("condition not met within {timeout:?}");
}
