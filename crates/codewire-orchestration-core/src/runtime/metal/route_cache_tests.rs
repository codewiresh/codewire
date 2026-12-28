//! Unit tests for [`super::MetalRouteCache`] covering bounded in-memory O(1)
//! lookups, cross-replica Valkey persistence/invalidation, and fail-open
//! resilience when Valkey is unreachable (#8837).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::BufReader;
use tokio::net::TcpListener;

use super::*;

async fn spawn_mock_valkey() -> (u16, Arc<Mutex<HashMap<String, String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let store: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let store_bg = Arc::clone(&store);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let store = Arc::clone(&store_bg);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                loop {
                    let Some(args) = read_resp_command(&mut reader).await else {
                        break;
                    };
                    if args.is_empty() {
                        continue;
                    }
                    match args[0].to_ascii_uppercase().as_str() {
                        "GET" if args.len() >= 2 => {
                            let val = store.lock().unwrap().get(&args[1]).cloned();
                            let reply = match val {
                                Some(v) => format!("${}\r\n{v}\r\n", v.len()),
                                None => "$-1\r\n".to_owned(),
                            };
                            if w.write_all(reply.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        "SET" if args.len() >= 3 => {
                            store
                                .lock()
                                .unwrap()
                                .insert(args[1].clone(), args[2].clone());
                            if w.write_all(b"+OK\r\n").await.is_err() {
                                break;
                            }
                        }
                        "DEL" if args.len() >= 2 => {
                            let removed =
                                i32::from(store.lock().unwrap().remove(&args[1]).is_some());
                            if w.write_all(format!(":{removed}\r\n").as_bytes())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => {
                            if w.write_all(b"-ERR unsupported\r\n").await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, store)
}

async fn read_resp_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Option<Vec<String>> {
    let mut header = String::new();
    let n = reader.read_line(&mut header).await.ok()?;
    if n == 0 {
        return None;
    }
    let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await.ok()?;
        let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0_u8; len + 2];
        reader.read_exact(&mut buf).await.ok()?;
        buf.truncate(len);
        out.push(String::from_utf8(buf).ok()?);
    }
    Some(out)
}

#[tokio::test]
async fn cross_replica_valkey_route_cache_resolves_and_invalidates_in_o1() {
    let (port, store) = spawn_mock_valkey().await;
    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();

    // Replica A records the newly created VM route.
    let replica_a = MetalRouteCache::new(Some(ep.clone()));
    replica_a.record_env("env-1", "sandbox-env-1", "metal-ams-2");

    // Wait briefly for the bounded background Valkey write to commit.
    for _ in 0..50 {
        if store
            .lock()
            .unwrap()
            .contains_key("cw:metal:route:env:v2:env-1")
            && store
                .lock()
                .unwrap()
                .contains_key("cw:metal:route:vm:v2:sandbox-env-1")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Replica B starts cold (empty local maps) and resolves O(1) via Valkey.
    let replica_b = MetalRouteCache::new(Some(ep));
    assert_eq!(replica_b.get_vm_local("sandbox-env-1"), None);
    assert_eq!(
        replica_b.lookup_env("env-1").await,
        Some(("sandbox-env-1".to_owned(), "metal-ams-2".to_owned()))
    );
    // Valkey hit warms local memory on Replica B.
    assert_eq!(
        replica_b.get_vm_local("sandbox-env-1"),
        Some("metal-ams-2".to_owned())
    );

    // Invalidating on Replica A removes both local and Valkey entries.
    replica_a.invalidate_vm("sandbox-env-1");
    for _ in 0..50 {
        if !store
            .lock()
            .unwrap()
            .contains_key("cw:metal:route:vm:v2:sandbox-env-1")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(replica_a.get_vm_local("sandbox-env-1"), None);
    assert_eq!(replica_a.get_env_local("env-1"), None);
    assert!(
        !store
            .lock()
            .unwrap()
            .contains_key("cw:metal:route:vm:v2:sandbox-env-1")
    );
}

#[tokio::test]
async fn route_cache_rejects_mismatched_env_or_vm_key_binding() {
    let (port, store) = spawn_mock_valkey().await;
    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
    let cache = MetalRouteCache::new(Some(ep));

    // Poison Valkey with another tenant's env_id / vm_id payload under env-target / vm-target.
    store.lock().unwrap().insert(
        "cw:metal:route:env:v2:env-target".into(),
        encode_env_route("env-other", "sandbox-env-other", "metal-ams-9"),
    );
    store.lock().unwrap().insert(
        "cw:metal:route:vm:v2:sandbox-target".into(),
        encode_vm_route("sandbox-other", "metal-ams-9"),
    );

    assert_eq!(
        cache.lookup_env("env-target").await,
        None,
        "mismatched env_id in route payload must fail closed"
    );
    assert_eq!(
        cache.lookup_vm("sandbox-target").await,
        None,
        "mismatched vm_id in route payload must fail closed"
    );
}

#[tokio::test]
async fn valkey_route_client_cancelled_round_trip_drops_socket() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_a = Arc::new(tokio::sync::Notify::new());
    let release_a = Arc::new(tokio::sync::Notify::new());
    let connections = Arc::new(AtomicUsize::new(0));

    let seen_bg = Arc::clone(&seen_a);
    let release_bg = Arc::clone(&release_a);
    let conns_bg = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            conns_bg.fetch_add(1, Ordering::SeqCst);
            let seen_a = Arc::clone(&seen_bg);
            let release_a = Arc::clone(&release_bg);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                while let Some(args) = read_resp_command(&mut reader).await {
                    let key = args.get(1).map(String::as_str).unwrap_or_default();
                    let reply = match key {
                        "key-a" => {
                            seen_a.notify_one();
                            release_a.notified().await;
                            "$7\r\nvalue-a\r\n"
                        }
                        "key-b" => "$7\r\nvalue-b\r\n",
                        _ => "$-1\r\n",
                    };
                    if w.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ep = ValkeyEndpoint::parse(&format!("valkey://127.0.0.1:{port}"), None).unwrap();
    let client = Arc::new(ValkeyRouteClient::with_pool_size(ep, 1));

    // Warm the single pooled slot.
    assert_eq!(client.get("warm").await, None);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // Cancel caller A mid-flight after server receives GET key-a.
    let client_a = Arc::clone(&client);
    let handle = tokio::spawn(async move { client_a.get("key-a").await });
    seen_a.notified().await;
    handle.abort();
    let _ = handle.await;
    release_a.notify_one();

    // Caller B must reconnect on a fresh socket and receive value-b, never value-a.
    assert_eq!(client.get("key-b").await.as_deref(), Some("value-b"));
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "cancelled route cache round_trip must drop the socket"
    );

    server.abort();
}

#[tokio::test]
async fn unreachable_valkey_degrades_cleanly_to_local_memory() {
    let ep = ValkeyEndpoint::parse("valkey://127.0.0.1:1", None).unwrap();
    let cache = MetalRouteCache::new(Some(ep));
    cache.record_env("env-local", "sandbox-env-local", "metal-ams-0");
    assert_eq!(
        cache.lookup_env("env-local").await,
        Some(("sandbox-env-local".to_owned(), "metal-ams-0".to_owned()))
    );
    assert_eq!(cache.lookup_vm("sandbox-missing").await, None);
}

#[test]
fn endpoint_index_by_node_name_matches_trimmed_exact_name() {
    let endpoints = vec![
        MetalWorkerEndpoint {
            node_name: "metal-a".into(),
            base_url: "http://10.0.0.1:9443".into(),
        },
        MetalWorkerEndpoint {
            node_name: "metal-b".into(),
            base_url: "http://10.0.0.2:9443".into(),
        },
    ];
    assert_eq!(endpoint_index_by_node_name(&endpoints, "metal-b"), Some(1));
    assert_eq!(
        endpoint_index_by_node_name(&endpoints, " metal-a "),
        Some(0)
    );
    assert_eq!(endpoint_index_by_node_name(&endpoints, "metal-c"), None);
    assert_eq!(endpoint_index_by_node_name(&endpoints, ""), None);
}
