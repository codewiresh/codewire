use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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

async fn spawn_mock_valkey_pubsub() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, _) = broadcast::channel::<(String, String)>(64);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tx = tx.clone();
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
                        "SUBSCRIBE" if cmd.len() == 2 => {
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
                            while let Ok((msg_ch, payload)) = rx.recv().await {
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
    (port, task)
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

#[tokio::test]
async fn overlay_pubsub_delivers_signed_upsert_and_remove_and_rejects_stale_epochs() {
    let (port, broker_task) = spawn_mock_valkey_pubsub().await;
    let authority = EpochAuthority::generate();
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "worker-pubsub-1".to_owned(),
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

    let endpoint =
        OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).expect("ep");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle =
        spawn_overlay_pubsub_subscriber(endpoint.clone(), Arc::clone(&manager), shutdown_rx);
    let publisher = OverlayPubSubPublisher::new(endpoint);

    // Wait briefly for SUBSCRIBE to register on the mock broker.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let vni = derive_tenant_vni("org-pubsub");
    let vip = Ipv4Addr::new(100, 96, 1, 10);

    // Publish epoch 2 upsert.
    let cert_e2 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "vm-pubsub-1".into(),
            organization_id: "org-pubsub".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "worker-target".into(),
            previous_owner_node: Some("worker-source".into()),
            migration_id: "mig-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch 2");
    let receivers = publisher
        .publish_upsert(&SyncOverlayRouteRequest {
            certificate: cert_e2,
            owner_node_ip: Ipv4Addr::new(10, 60, 0, 2),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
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

    // Stale epoch 1 upsert must be rejected by monotonic epoch fencing.
    let cert_e1 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "vm-pubsub-1".into(),
            organization_id: "org-pubsub".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "worker-source".into(),
            previous_owner_node: None,
            migration_id: "stale-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch 1");
    publisher
        .publish_upsert(&SyncOverlayRouteRequest {
            certificate: cert_e1,
            owner_node_ip: Ipv4Addr::new(10, 60, 0, 1),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
        .await
        .expect("publish stale upsert");
    tokio::time::sleep(Duration::from_millis(40)).await;
    let routes_after_stale = manager.list_overlay_routes().routes;
    assert_eq!(routes_after_stale.len(), 1);
    assert_eq!(routes_after_stale[0].active_epoch, 2);
    assert_eq!(routes_after_stale[0].owner_node, "worker-target");

    // Publish epoch 2 remove and verify route disappears.
    let cert_rm = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "vm-pubsub-1".into(),
            organization_id: "org-pubsub".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "worker-target".into(),
            previous_owner_node: None,
            migration_id: "teardown-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue remove cert");
    publisher
        .publish_remove(&RemoveOverlayRouteRequest {
            certificate: cert_rm,
        })
        .await
        .expect("publish remove");
    for _ in 0..40 {
        if manager.list_overlay_routes().routes.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(manager.list_overlay_routes().routes.is_empty());

    // Shutdown terminates the subscriber promptly.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), sub_handle)
        .await
        .expect("subscriber exits on shutdown")
        .expect("join ok");
    broker_task.abort();
}
