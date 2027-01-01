use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use super::*;

fn layer_key(label: &str) -> String {
    erofs_layer_cache_key(&[Sha256Value::calculate(label.as_bytes())], false).to_string()
}

fn write_sealed_erofs_layer(cache_dir: &Path, key: &str, fill_byte: u8) {
    fs::create_dir_all(cache_dir).unwrap();
    let tmp = cache_dir.join(format!(".tmp-{key}-{}", uuid::Uuid::new_v4()));
    let dst = cache_dir.join(format!("{key}.erofs"));
    fs::write(&tmp, vec![fill_byte; 4096]).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444)).unwrap();
    match fs::hard_link(&tmp, &dst) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
        }
        Err(err) => panic!("hard_link failed: {err}"),
    }
}

#[test]
fn collect_bounded_cached_oci_images_deduplicates_prioritizes_and_bounds() {
    let warm = vec![
        "docker.io/library/ubuntu:24.04".to_owned(),
        "  ".to_owned(),
        "ghcr.io/org/warm:v1".to_owned(),
    ];
    let golden = vec![
        "ghcr.io/org/warm:v1".to_owned(), // duplicate of warm
        "ghcr.io/org/golden-mru:v2".to_owned(),
        "ghcr.io/org/golden-old:v1".to_owned(),
    ];
    let oci_cache = vec![
        "ghcr.io/org/golden-mru:v2".to_owned(), // duplicate of golden
        "ghcr.io/org/cache-mru:v3".to_owned(),
        "ghcr.io/org/cache-old:v1".to_owned(),
    ];

    // Unbounded: all 5 distinct images returned, deduplicated and sorted.
    let all = collect_bounded_cached_oci_images(
        warm.clone(),
        golden.clone(),
        oci_cache.clone(),
        MAX_SCHEDULER_HINT_CACHED_OCI_IMAGES,
    );
    assert_eq!(
        all,
        vec![
            "docker.io/library/ubuntu:24.04",
            "ghcr.io/org/cache-mru:v3",
            "ghcr.io/org/cache-old:v1",
            "ghcr.io/org/golden-mru:v2",
            "ghcr.io/org/golden-old:v1",
            "ghcr.io/org/warm:v1",
        ]
    );

    // Bounded to 4: keeps both warm images + both golden images, drops lower-priority cache entries.
    let bounded = collect_bounded_cached_oci_images(warm, golden, oci_cache, 4);
    assert_eq!(
        bounded,
        vec![
            "docker.io/library/ubuntu:24.04",
            "ghcr.io/org/golden-mru:v2",
            "ghcr.io/org/golden-old:v1",
            "ghcr.io/org/warm:v1",
        ]
    );

    // Bound 0 returns empty.
    assert!(collect_bounded_cached_oci_images(vec!["a:1".to_owned()], [], [], 0).is_empty());
}

#[tokio::test]
async fn singleflight_deduplicates_shared_base_layers_across_concurrent_pulls() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let sf = ErofsLayerSingleflight::new();

    let base_1 = layer_key("debian-base-1");
    let base_2 = layer_key("debian-base-2");
    let app_a = layer_key("python-app-a");
    let app_b = layer_key("node-app-b");

    let convert_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let pull_a_claimed = Arc::new(tokio::sync::Notify::new());

    // Pull A claims [base_1, base_2, app_a], pauses briefly to simulate KVM
    // conversion so Pull B overlaps, then writes all 3 .erofs blobs.
    let sf_a = sf.clone();
    let cache_a = cache_dir.clone();
    let counts_a = Arc::clone(&convert_counts);
    let notified_a = Arc::clone(&pull_a_claimed);
    let keys_a = vec![base_1.clone(), base_2.clone(), app_a.clone()];
    let task_a = tokio::spawn(async move {
        let guard = sf_a
            .acquire_or_wait(&keys_a, |k| is_erofs_layer_cached(&cache_a, k))
            .await;
        let claimed = guard.claimed_keys();
        notified_a.notify_one();
        tokio::time::sleep(Duration::from_millis(40)).await;
        for key in &claimed {
            *counts_a.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
            write_sealed_erofs_layer(&cache_a, key, 0xAA);
        }
        drop(guard);
        claimed
    });

    // Wait until Pull A holds the singleflight claims, then start Pull B
    // needing [base_1, base_2, app_b].
    pull_a_claimed.notified().await;

    let sf_b = sf.clone();
    let cache_b = cache_dir.clone();
    let counts_b = Arc::clone(&convert_counts);
    let keys_b = vec![base_1.clone(), base_2.clone(), app_b.clone()];
    let task_b = tokio::spawn(async move {
        let guard = sf_b
            .acquire_or_wait(&keys_b, |k| is_erofs_layer_cached(&cache_b, k))
            .await;
        let claimed = guard.claimed_keys();
        for key in &claimed {
            *counts_b.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
            write_sealed_erofs_layer(&cache_b, key, 0xBB);
        }
        drop(guard);
        claimed
    });

    let claimed_a = task_a.await.unwrap();
    let claimed_b = task_b.await.unwrap();

    // Pull A converted all 3 of its layers; Pull B waited for base_1 & base_2
    // and ONLY converted app_b.
    assert_eq!(claimed_a.len(), 3);
    assert_eq!(claimed_b, vec![app_b.clone()]);
    assert_eq!(sf.in_flight_count(), 0);

    let counts = convert_counts.lock().unwrap();
    for key in [&base_1, &base_2, &app_a, &app_b] {
        assert_eq!(
            counts.get(key).copied(),
            Some(1),
            "layer {key} must be converted exactly once"
        );
        assert!(is_erofs_layer_cached(&cache_dir, key));
    }
    // Base layers keep Pull A's bytes untouched (zero overwrite/corruption).
    assert_eq!(
        fs::read(cache_dir.join(format!("{base_1}.erofs"))).unwrap(),
        vec![0xAA; 4096]
    );
    assert_eq!(
        fs::read(cache_dir.join(format!("{app_b}.erofs"))).unwrap(),
        vec![0xBB; 4096]
    );
}

#[tokio::test]
async fn singleflight_crossing_layer_sets_are_deadlock_free_and_convert_once() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let sf = ErofsLayerSingleflight::new();

    let l_a = layer_key("cross-a");
    let l_b = layer_key("cross-b");
    let l_c = layer_key("cross-c");
    let sets = vec![
        vec![l_a.clone(), l_b.clone()],
        vec![l_b.clone(), l_c.clone()],
        vec![l_c.clone(), l_a.clone()],
        vec![l_a.clone(), l_b.clone(), l_c.clone()],
    ];

    let counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut handles = Vec::new();
    for set in sets {
        let sf = sf.clone();
        let cache = cache_dir.clone();
        let counts = Arc::clone(&counts);
        handles.push(tokio::spawn(async move {
            let guard = sf
                .acquire_or_wait(&set, |k| is_erofs_layer_cached(&cache, k))
                .await;
            let claimed = guard.claimed_keys();
            tokio::time::sleep(Duration::from_millis(15)).await;
            for key in &claimed {
                *counts.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
                write_sealed_erofs_layer(&cache, key, 0x55);
            }
            drop(guard);
        }));
    }

    tokio::time::timeout(Duration::from_secs(5), futures::future::join_all(handles))
        .await
        .expect("crossing layer sets must not deadlock");

    assert_eq!(sf.in_flight_count(), 0);
    let counts = counts.lock().unwrap();
    for key in [&l_a, &l_b, &l_c] {
        assert_eq!(counts.get(key).copied(), Some(1));
        assert!(is_erofs_layer_cached(&cache_dir, key));
    }
}

#[tokio::test]
async fn singleflight_releases_claims_on_owner_cancel_or_failure() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let sf = ErofsLayerSingleflight::new();
    let shared = layer_key("cancel-base");

    let owner_ready = Arc::new(tokio::sync::Notify::new());
    let sf_owner = sf.clone();
    let cache_owner = cache_dir.clone();
    let key_owner = shared.clone();
    let ready_tx = Arc::clone(&owner_ready);
    let owner = tokio::spawn(async move {
        let _guard = sf_owner
            .acquire_or_wait(&[key_owner], |k| is_erofs_layer_cached(&cache_owner, k))
            .await;
        ready_tx.notify_one();
        // Stall forever until aborted by test.
        std::future::pending::<()>().await;
    });

    owner_ready.notified().await;
    assert_eq!(sf.in_flight_count(), 1);

    let sf_waiter = sf.clone();
    let cache_waiter = cache_dir.clone();
    let key_waiter = shared.clone();
    let completed = Arc::new(AtomicUsize::new(0));
    let completed_clone = Arc::clone(&completed);
    let waiter = tokio::spawn(async move {
        let guard = sf_waiter
            .acquire_or_wait(std::slice::from_ref(&key_waiter), |k| {
                is_erofs_layer_cached(&cache_waiter, k)
            })
            .await;
        assert_eq!(guard.claimed_keys(), vec![key_waiter.clone()]);
        write_sealed_erofs_layer(&cache_waiter, &key_waiter, 0xCC);
        completed_clone.fetch_add(1, Ordering::SeqCst);
    });

    // Abort the stalled owner; its RAII guard must release `shared` and wake waiter.
    owner.abort();
    let _ = owner.await;

    tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must wake after owner abort")
        .unwrap();
    assert_eq!(completed.load(Ordering::SeqCst), 1);
    assert_eq!(sf.in_flight_count(), 0);
    assert!(is_erofs_layer_cached(&cache_dir, &shared));
}

#[tokio::test]
async fn resolve_zot_erofs_layer_keys_resolves_multi_arch_index_and_fails_open() {
    let diff_1 = Sha256Value::calculate(b"layer-1");
    let diff_2 = Sha256Value::calculate(b"layer-2");
    let child_digest = format!("sha256:{}", "1".repeat(64));
    let config_digest = format!("sha256:{}", "2".repeat(64));
    let target_arch = current_oci_arch();

    let index_body = format!(
        r#"{{"manifests":[{{"digest":"{child_digest}","platform":{{"os":"linux","architecture":"{target_arch}"}}}}]}}"#
    );
    let manifest_body = format!(
        r#"{{"config":{{"digest":"{config_digest}"}},"layers":[{{"digest":"sha256:{}"}},{{"digest":"sha256:{}"}}]}}"#,
        "3".repeat(64),
        "4".repeat(64),
    );
    let config_body =
        format!(r#"{{"rootfs":{{"diff_ids":["sha256:{diff_1}","sha256:{diff_2}"]}}}}"#);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = match listener.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => v4,
        other => panic!("expected IPv4 addr, got {other}"),
    };

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("GET /v2/docker.io/library/ubuntu/manifests/24.04 ") {
                Some(index_body.as_str())
            } else if req.starts_with(&format!(
                "GET /v2/docker.io/library/ubuntu/manifests/{child_digest} "
            )) {
                Some(manifest_body.as_str())
            } else if req.starts_with(&format!(
                "GET /v2/docker.io/library/ubuntu/blobs/{config_digest} "
            )) {
                Some(config_body.as_str())
            } else {
                None
            };
            let resp = match body {
                Some(json) => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{json}",
                    json.len()
                ),
                None => "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    .to_owned(),
            };
            stream.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let client = reqwest::Client::new();
    let resolved =
        resolve_zot_erofs_layer_keys(&client, addr, "docker.io/library/ubuntu:24.04").await;
    assert_eq!(
        resolved,
        vec![
            erofs_layer_cache_key(&[diff_1], false).to_string(),
            erofs_layer_cache_key(&[diff_2], true).to_string(),
        ]
    );

    // 404 fails open to empty list.
    assert!(
        resolve_zot_erofs_layer_keys(&client, addr, "docker.io/library/missing:latest")
            .await
            .is_empty()
    );
    // Unmirrored registry never hits the mirror and fails open.
    assert!(
        resolve_zot_erofs_layer_keys(&client, addr, "registry.example.com/org/app:v1")
            .await
            .is_empty()
    );

    server.await.unwrap();
}

#[test]
fn is_official_zot_library_image_accepts_only_single_segment_docker_library_refs() {
    assert!(is_official_zot_library_image(
        "docker.io/library/ubuntu:24.04"
    ));
    assert!(is_official_zot_library_image(
        "docker.io/library/python:3.12-slim"
    ));
    assert!(is_official_zot_library_image("alpine:3.21"));
    assert!(!is_official_zot_library_image(
        "docker.io/attacker/ubuntu:24.04"
    ));
    assert!(!is_official_zot_library_image(
        "docker.io/library/nested/img:v1"
    ));
    assert!(!is_official_zot_library_image(
        "ghcr.io/library/ubuntu:24.04"
    ));
    assert!(!is_official_zot_library_image(
        "registry.example.com/library/ubuntu:24.04"
    ));
}
