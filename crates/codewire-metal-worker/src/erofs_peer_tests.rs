use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::routing::get;
use codewire_tls::PeerTlsListener;
use codewire_tls::test_support::SyntheticPki;
use codewire_vmm_guest_probe::Sha256Value;
use codewire_vmm_guest_probe::erofs_layer::erofs_layer_cache_key;

use super::*;
use crate::cgroup::InMemoryCgroupManager;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::mtls::MtlsAuthorizer;
use crate::netns::InMemoryNetnsManager;
use crate::server::{ServerState, build_mtls_router, build_router};
use crate::vmm::InProcessVmmBackend;

fn test_digest(label: &str) -> String {
    erofs_layer_cache_key(&[Sha256Value::calculate(label.as_bytes())], false).to_string()
}

fn write_sealed_layer(cache_dir: &Path, digest: &str, bytes: &[u8]) -> String {
    fs::create_dir_all(cache_dir).unwrap();
    let sha = sha256_hex(bytes);
    let sidecar_path = crate::erofs_nvme_cache::erofs_sidecar_path(cache_dir, digest);
    fs::write(&sidecar_path, &sha).unwrap();
    fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o444)).unwrap();
    let path = cache_dir.join(format!("{digest}.erofs"));
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
    sha
}

fn write_sealed_record(
    oci_root: &Path,
    image_key: &str,
    image_ref: &str,
    erofs_layers: Vec<String>,
) {
    let dir = oci_root.join(image_key);
    fs::create_dir_all(&dir).unwrap();
    let record = PeerCustomImageRecord {
        format_version: 1,
        build_id: "build-peer-test-001".to_owned(),
        image_reference: image_ref.to_owned(),
        disk_bytes: 16 * 4096,
        erofs_layers,
    };
    let rec_path = dir.join("record.json");
    fs::write(&rec_path, serde_json::to_vec(&record).unwrap()).unwrap();
    fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o444)).unwrap();
}

fn make_peer_server_state(
    dir: &Path,
    auth_token: &str,
    oci_root: PathBuf,
    erofs_dir: PathBuf,
) -> ServerState {
    let cfg = WorkerConfig {
        node_name: "peer-node-1".to_owned(),
        state_root: dir.join("state"),
        snapshot_root: dir.join("snapshots"),
        kernel_path: dir.join("vmlinux"),
        total_vcpus: 4,
        total_memory_mib: 4096,
        max_vms: 4,
        uid_base: 200_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .unwrap()
        .with_erofs_cache_roots(oci_root, erofs_dir),
    );
    ServerState {
        manager,
        auth_token: Arc::new(auth_token.to_owned()),
    }
}

fn assert_no_temp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        assert!(
            !name_str.starts_with(".tmp-peer-"),
            "unexpected leftover temp file in cache dir: {name_str}"
        );
    }
}

#[test]
fn parse_erofs_peer_urls_trims_deduplicates_and_caps() {
    assert!(parse_erofs_peer_urls(None).is_empty());
    assert!(parse_erofs_peer_urls(Some("  , , ")).is_empty());

    let parsed = parse_erofs_peer_urls(Some(
        " https://peer-a:9443/ , https://peer-b:9443 , https://peer-a:9443 ",
    ));
    assert_eq!(
        parsed,
        vec![
            "https://peer-a:9443".to_owned(),
            "https://peer-b:9443".to_owned()
        ]
    );

    let many = (0..(MAX_PEER_EROFS_ENDPOINTS + 10))
        .map(|i| format!("https://peer-{i}:9443"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        parse_erofs_peer_urls(Some(&many)).len(),
        MAX_PEER_EROFS_ENDPOINTS
    );
}

#[test]
fn peer_client_enforces_fail_closed_mtls_scheme_rules() {
    let dir = tempfile::tempdir().unwrap();
    let pki = SyntheticPki::new("localhost");
    let (client_cert, client_key) = pki.client_identity("cw-metal-worker-peer");
    let tls = PeerTlsConfig {
        ca_cert_path: pki.roots.clone(),
        client_cert_path: client_cert,
        client_key_path: client_key,
        server_dns_name: None,
    };

    // Plaintext http:// is forbidden when PeerTlsConfig is enabled.
    let err =
        HttpPeerErofsClient::new_with_tls("http://127.0.0.1:9443", None, Some(&tls)).unwrap_err();
    assert!(
        err.to_string().contains("forbidden"),
        "expected plaintext rejection, got: {err}"
    );

    // https:// requires PeerTlsConfig.
    let err = HttpPeerErofsClient::new_with_tls("https://127.0.0.1:9443", None, None).unwrap_err();
    assert!(
        err.to_string().contains("requires peer mTLS"),
        "expected mTLS requirement error, got: {err}"
    );

    let _ = dir;
}

#[tokio::test]
async fn verified_mtls_peer_fetch_commits_record_and_layers_atomically() {
    let peer_dir = tempfile::tempdir().unwrap();
    let local_dir = tempfile::tempdir().unwrap();
    let peer_oci = peer_dir.path().join("oci-images");
    let peer_erofs = peer_dir.path().join("erofs-layer-cache");
    let local_erofs = local_dir.path().join("erofs-layer-cache");

    let image_ref = "docker.io/library/python:3.12-slim";
    let image_key = sha256_hex(b"image-key-python-3.12");
    let layer_base = test_digest("python-base");
    let layer_app = test_digest("python-app");
    let base_bytes = vec![0x41_u8; 3 * 4096];
    let app_bytes = vec![0x7b_u8; 5 * 4096];
    let base_sha = write_sealed_layer(&peer_erofs, &layer_base, &base_bytes);
    let app_sha = write_sealed_layer(&peer_erofs, &layer_app, &app_bytes);
    write_sealed_record(
        &peer_oci,
        &image_key,
        image_ref,
        vec![layer_base.clone(), layer_app.clone()],
    );

    let token = "peer-mtls-secret-token";
    let state = make_peer_server_state(peer_dir.path(), token, peer_oci, peer_erofs);

    let pki = SyntheticPki::new("localhost");
    let (peer_cert, peer_key) = pki.client_identity("cw-metal-worker-2");
    let (untrusted_cert, untrusted_key) = pki.client_identity("rogue-client");
    let server_files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .unwrap();
    server_files.validate().await.unwrap();

    let authorizer =
        MtlsAuthorizer::from_csv(Some("codewire-orchestration"), Some("cw-metal-worker-2"))
            .unwrap();
    let router = build_mtls_router(state, authorizer);

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let tls_listener = PeerTlsListener::new(tcp, server_files).unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            router.into_make_service_with_connect_info::<codewire_tls::TlsPeer>(),
        )
        .await;
    });

    let peer_url = format!("https://localhost:{port}");

    // 1. Unauthorized mTLS SAN must be rejected fail-closed (403).
    let rogue_tls = PeerTlsConfig {
        ca_cert_path: pki.roots.clone(),
        client_cert_path: untrusted_cert,
        client_key_path: untrusted_key,
        server_dns_name: None,
    };
    let rogue_client = HttpPeerErofsClient::new_with_tls(
        &peer_url,
        Some(Arc::new(token.to_owned())),
        Some(&rogue_tls),
    )
    .unwrap();
    let rogue_err = rogue_client
        .fetch_layer_into_cache(&layer_base, Some(&base_sha), &local_erofs, None)
        .await
        .unwrap_err();
    assert!(
        matches!(rogue_err, WorkerError::Forbidden(_)),
        "expected 403 Forbidden for rogue SAN, got: {rogue_err:?}"
    );
    assert!(!local_erofs.join(format!("{layer_base}.erofs")).exists());

    // 2. Authorized mTLS peer with wrong bearer token must be rejected (401).
    let peer_tls = PeerTlsConfig {
        ca_cert_path: pki.roots.clone(),
        client_cert_path: peer_cert,
        client_key_path: peer_key,
        server_dns_name: None,
    };
    let bad_tok_client = HttpPeerErofsClient::new_with_tls(
        &peer_url,
        Some(Arc::new("wrong-token".to_owned())),
        Some(&peer_tls),
    )
    .unwrap();
    assert!(matches!(
        bad_tok_client
            .fetch_record(&image_key, Some(image_ref))
            .await,
        Err(WorkerError::Unauthorized)
    ));

    // 3. Authorized mTLS peer fetches verified record.json + both .erofs layers.
    let client = HttpPeerErofsClient::new_with_tls(
        &peer_url,
        Some(Arc::new(token.to_owned())),
        Some(&peer_tls),
    )
    .unwrap();
    let record = client
        .fetch_record(&image_key, Some(image_ref))
        .await
        .unwrap();
    assert_eq!(record.record.image_reference, image_ref);
    assert_eq!(
        record.record.erofs_layers,
        vec![layer_base.clone(), layer_app.clone()]
    );
    assert_eq!(record.layer_sha256s.get(&layer_base), Some(&base_sha));
    assert_eq!(record.layer_sha256s.get(&layer_app), Some(&app_sha));

    let fetcher = PeerErofsFetcher::from_clients(vec![client.clone()]);
    let summary = fetcher
        .prewarm_layers_from_peers(
            &record.record.erofs_layers,
            &record.layer_sha256s,
            &local_erofs,
            None,
        )
        .await;
    assert_eq!(summary.fetched, 2);
    assert_eq!(summary.already_cached, 0);
    assert_eq!(summary.missed, 0);
    assert_eq!(
        summary.bytes_fetched,
        (base_bytes.len() + app_bytes.len()) as u64
    );

    // Verify committed files are read-only 0444 with exact bytes and no temp leftovers.
    for (digest, expected_bytes) in [(&layer_base, &base_bytes), (&layer_app, &app_bytes)] {
        let path = local_erofs.join(format!("{digest}.erofs"));
        assert_eq!(fs::read(&path).unwrap(), *expected_bytes);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }
    assert_no_temp_files(&local_erofs);

    // 4. Second fetch hits local cache without re-downloading.
    let second = fetcher
        .prewarm_layers_from_peers(
            &record.record.erofs_layers,
            &record.layer_sha256s,
            &local_erofs,
            None,
        )
        .await;
    assert_eq!(second.fetched, 0);
    assert_eq!(second.already_cached, 2);
    assert_eq!(second.missed, 0);

    server_task.abort();
}

#[tokio::test]
async fn tamper_rejection_and_fail_closed_cleanup() {
    let local_dir = tempfile::tempdir().unwrap();
    let local_erofs = local_dir.path().join("erofs-layer-cache");
    let digest_tampered_body = test_digest("tampered-body");
    let digest_missing_hdr = test_digest("missing-header");
    let digest_unaligned = test_digest("unaligned");
    let digest_oversized = test_digest("oversized");
    let digest_wrong_sha = test_digest("wrong-expected-sha");
    let record_key_tampered = sha256_hex(b"tampered-record-key");

    let honest_bytes = vec![0xaa_u8; 2 * 4096];
    let honest_sha = sha256_hex(&honest_bytes);
    let mut tampered_bytes = honest_bytes.clone();
    tampered_bytes[17] ^= 0x01; // Flip 1 bit in transit.

    let tb = tampered_bytes.clone();
    let hs = honest_sha.clone();
    let dtb = digest_tampered_body.clone();
    let dmh = digest_missing_hdr.clone();
    let du = digest_unaligned.clone();
    let dov = digest_oversized.clone();
    let dws = digest_wrong_sha.clone();
    let rkt = record_key_tampered.clone();

    let app = Router::new()
        .route(
            "/v1/erofs/layers/{digest}",
            get(move |axum::extract::Path(d): axum::extract::Path<String>| {
                let tb = tb.clone();
                let hs = hs.clone();
                let dtb = dtb.clone();
                let dmh = dmh.clone();
                let du = du.clone();
                let dov = dov.clone();
                let dws = dws.clone();
                async move {
                    if d == dtb {
                        // Claims honest SHA-256 header but serves 1-bit-flipped body.
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert(
                            HeaderName::from_static(EROFS_SHA256_HEADER),
                            HeaderValue::from_str(&hs).unwrap(),
                        );
                        hdrs.insert(
                            HeaderName::from_static(EROFS_DIGEST_HEADER),
                            HeaderValue::from_str(&d).unwrap(),
                        );
                        return (StatusCode::OK, hdrs, tb).into_response();
                    }
                    if d == dmh {
                        // Missing mandatory SHA-256 header.
                        return (StatusCode::OK, vec![0xbb_u8; 4096]).into_response();
                    }
                    if d == du {
                        let bad = vec![0xcc_u8; 1024]; // Not 4 KiB-aligned.
                        let sha = sha256_hex(&bad);
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert(
                            HeaderName::from_static(EROFS_SHA256_HEADER),
                            HeaderValue::from_str(&sha).unwrap(),
                        );
                        return (StatusCode::OK, hdrs, bad).into_response();
                    }
                    if d == dov {
                        let big = vec![0xdd_u8; 8 * 4096]; // Exceeds 16 KiB test cap.
                        let sha = sha256_hex(&big);
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert(
                            HeaderName::from_static(EROFS_SHA256_HEADER),
                            HeaderValue::from_str(&sha).unwrap(),
                        );
                        return (StatusCode::OK, hdrs, big).into_response();
                    }
                    if d == dws {
                        let other = vec![0xee_u8; 4096];
                        let sha = sha256_hex(&other);
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert(
                            HeaderName::from_static(EROFS_SHA256_HEADER),
                            HeaderValue::from_str(&sha).unwrap(),
                        );
                        return (StatusCode::OK, hdrs, other).into_response();
                    }
                    StatusCode::NOT_FOUND.into_response()
                }
            }),
        )
        .route(
            "/v1/erofs/records/{key}",
            get(move |axum::extract::Path(k): axum::extract::Path<String>| {
                let rkt = rkt.clone();
                async move {
                    if k == rkt {
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        );
                        hdrs.insert(
                            HeaderName::from_static(EROFS_SHA256_HEADER),
                            HeaderValue::from_str(&"0".repeat(64)).unwrap(),
                        );
                        return (StatusCode::OK, hdrs, b"{}".to_vec()).into_response();
                    }
                    StatusCode::NOT_FOUND.into_response()
                }
            }),
        );

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(tcp, app).await;
    });

    let client = HttpPeerErofsClient::new_with_tls(&format!("http://{addr}"), None, None)
        .unwrap()
        .with_max_layer_bytes(16 * 1024);

    // 1-bit tampered body must be rejected and leave no file or temp file.
    let err = client
        .fetch_layer_into_cache(&digest_tampered_body, Some(&honest_sha), &local_erofs, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch, got: {err}"
    );
    assert!(
        !local_erofs
            .join(format!("{digest_tampered_body}.erofs"))
            .exists()
    );

    // Missing SHA-256 header must be rejected.
    assert!(
        client
            .fetch_layer_into_cache(&digest_missing_hdr, None, &local_erofs, None)
            .await
            .is_err()
    );
    assert!(
        !local_erofs
            .join(format!("{digest_missing_hdr}.erofs"))
            .exists()
    );

    // Non-4 KiB-aligned blob must be rejected.
    assert!(
        client
            .fetch_layer_into_cache(&digest_unaligned, None, &local_erofs, None)
            .await
            .is_err()
    );
    assert!(
        !local_erofs
            .join(format!("{digest_unaligned}.erofs"))
            .exists()
    );

    // Oversized blob (> max_layer_bytes) must be rejected.
    assert!(
        client
            .fetch_layer_into_cache(&digest_oversized, None, &local_erofs, None)
            .await
            .is_err()
    );
    assert!(
        !local_erofs
            .join(format!("{digest_oversized}.erofs"))
            .exists()
    );

    // Header SHA-256 mismatch against expected record SHA-256 must be rejected.
    let err = client
        .fetch_layer_into_cache(&digest_wrong_sha, Some(&honest_sha), &local_erofs, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match expected"));
    assert!(
        !local_erofs
            .join(format!("{digest_wrong_sha}.erofs"))
            .exists()
    );

    // Tampered record.json response must be rejected.
    let rec_err = client
        .fetch_record(&record_key_tampered, None)
        .await
        .unwrap_err();
    assert!(rec_err.to_string().contains("SHA-256 mismatch"));

    assert_no_temp_files(&local_erofs);
    server_task.abort();
}

#[tokio::test]
async fn multi_peer_failover_and_fail_closed_fallback_to_local_pull() {
    let peer2_dir = tempfile::tempdir().unwrap();
    let local_dir = tempfile::tempdir().unwrap();
    let peer2_oci = peer2_dir.path().join("oci-images");
    let peer2_erofs = peer2_dir.path().join("erofs-layer-cache");
    let local_erofs = local_dir.path().join("erofs-layer-cache");

    let layer_hit = test_digest("layer-on-peer2");
    let layer_miss = test_digest("layer-nowhere");
    let hit_bytes = vec![0x5c_u8; 4 * 4096];
    let hit_sha = write_sealed_layer(&peer2_erofs, &layer_hit, &hit_bytes);

    let token = "cluster-peer-token";
    let state = make_peer_server_state(peer2_dir.path(), token, peer2_oci, peer2_erofs);
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer2_addr = tcp.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(tcp, build_router(state)).await;
    });

    // Reserve an unused loopback port and close it immediately to simulate an
    // unreachable peer 1.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let peer1 = HttpPeerErofsClient::new_with_tls(
        &format!("http://{dead_addr}"),
        Some(Arc::new(token.to_owned())),
        None,
    )
    .unwrap()
    .with_timeouts(Duration::from_secs(1), Duration::from_secs(1));
    let peer2 = HttpPeerErofsClient::new_with_tls(
        &format!("http://{peer2_addr}"),
        Some(Arc::new(token.to_owned())),
        None,
    )
    .unwrap();

    let fetcher = PeerErofsFetcher::from_clients(vec![peer1, peer2]);
    let expected_shas = BTreeMap::from([(layer_hit.clone(), hit_sha.clone())]);
    let summary = fetcher
        .prewarm_layers_from_peers(
            &[layer_hit.clone(), layer_miss.clone()],
            &expected_shas,
            &local_erofs,
            None,
        )
        .await;

    // Peer 1 failure fails over to Peer 2 for `layer_hit`; `layer_miss` fails
    // closed (missed = 1, no partial file) so the caller falls back to local pull VM.
    assert_eq!(summary.fetched, 1);
    assert_eq!(summary.missed, 1);
    assert_eq!(summary.already_cached, 0);
    assert_eq!(summary.bytes_fetched, hit_bytes.len() as u64);
    assert_eq!(
        fs::read(local_erofs.join(format!("{layer_hit}.erofs"))).unwrap(),
        hit_bytes
    );
    assert!(!local_erofs.join(format!("{layer_miss}.erofs")).exists());
    assert_no_temp_files(&local_erofs);

    server_task.abort();
}

#[test]
fn server_store_rejects_symlinks_writable_files_and_incomplete_records() {
    let dir = tempfile::tempdir().unwrap();
    let oci_root = dir.path().join("oci-images");
    let erofs_dir = dir.path().join("erofs-layer-cache");
    fs::create_dir_all(&oci_root).unwrap();
    fs::create_dir_all(&erofs_dir).unwrap();

    let store = ErofsPeerStore::new();

    let d_valid = test_digest("valid");
    write_sealed_layer(&erofs_dir, &d_valid, &vec![0x11_u8; 4096]);

    // Symlinked layer must be rejected fail-closed (NotFound via O_NOFOLLOW).
    let d_sym = test_digest("symlink");
    std::os::unix::fs::symlink(
        erofs_dir.join(format!("{d_valid}.erofs")),
        erofs_dir.join(format!("{d_sym}.erofs")),
    )
    .unwrap();
    assert!(matches!(
        store.open_verified_layer(&erofs_dir, &d_sym, MAX_PEER_EROFS_LAYER_BYTES),
        Err(WorkerError::NotFound(_))
    ));

    // Writable 0644 layer must be rejected fail-closed.
    let d_writable = test_digest("writable");
    let w_path = erofs_dir.join(format!("{d_writable}.erofs"));
    fs::write(&w_path, vec![0x22_u8; 4096]).unwrap();
    fs::set_permissions(&w_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        store.open_verified_layer(&erofs_dir, &d_writable, MAX_PEER_EROFS_LAYER_BYTES),
        Err(WorkerError::NotFound(_))
    ));

    // Record referencing a missing layer must fail closed with NotFound.
    let d_missing = test_digest("missing");
    let img_key = sha256_hex(b"incomplete-image");
    write_sealed_record(
        &oci_root,
        &img_key,
        "docker.io/library/alpine:latest",
        vec![d_valid, d_missing],
    );
    assert!(matches!(
        store.load_verified_record(&oci_root, &erofs_dir, &img_key, MAX_PEER_EROFS_LAYER_BYTES),
        Err(WorkerError::NotFound(_))
    ));
}

#[tokio::test]
async fn concurrent_peer_layer_fetches_commit_atomically_without_corruption() {
    let peer_dir = tempfile::tempdir().unwrap();
    let local_dir = tempfile::tempdir().unwrap();
    let peer_oci = peer_dir.path().join("oci-images");
    let peer_erofs = peer_dir.path().join("erofs-layer-cache");
    let local_erofs = local_dir.path().join("erofs-layer-cache");

    let digest = test_digest("concurrent-shared-base");
    let payload = vec![0x9e_u8; 8 * 4096];
    let sha = write_sealed_layer(&peer_erofs, &digest, &payload);

    let token = "concurrent-token";
    let state = make_peer_server_state(peer_dir.path(), token, peer_oci, peer_erofs);
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(tcp, build_router(state)).await;
    });

    let client = HttpPeerErofsClient::new_with_tls(
        &format!("http://{addr}"),
        Some(Arc::new(token.to_owned())),
        None,
    )
    .unwrap();

    let mut handles = Vec::new();
    for _ in 0..6 {
        let c = client.clone();
        let d = digest.clone();
        let s = sha.clone();
        let dir = local_erofs.clone();
        handles.push(tokio::spawn(async move {
            c.fetch_layer_into_cache(&d, Some(&s), &dir, None).await
        }));
    }

    let mut fetched_count = 0usize;
    let mut cached_count = 0usize;
    for handle in handles {
        match handle.await.unwrap().unwrap() {
            PeerLayerFetchOutcome::Fetched { bytes, sha256 } => {
                assert_eq!(bytes, payload.len() as u64);
                assert_eq!(sha256, sha);
                fetched_count += 1;
            }
            PeerLayerFetchOutcome::AlreadyCached => {
                cached_count += 1;
            }
        }
    }
    assert_eq!(
        fetched_count, 1,
        "exactly one concurrent fetcher should win atomic hard_link commit"
    );
    assert_eq!(cached_count, 5);
    assert_eq!(
        fs::read(local_erofs.join(format!("{digest}.erofs"))).unwrap(),
        payload
    );
    assert_eq!(
        fs::read_to_string(crate::erofs_nvme_cache::erofs_sidecar_path(
            &local_erofs,
            &digest
        ))
        .unwrap(),
        sha
    );
    assert_no_temp_files(&local_erofs);

    // Tampering with the peer's sidecar causes open_verified_layer to fail closed.
    let store = ErofsPeerStore::new();
    let bad_sidecar = local_dir.path().join("bad.sha256");
    fs::write(&bad_sidecar, "0".repeat(64)).unwrap();
    fs::set_permissions(&bad_sidecar, fs::Permissions::from_mode(0o444)).unwrap();
    fs::rename(
        &bad_sidecar,
        crate::erofs_nvme_cache::erofs_sidecar_path(&local_erofs, &digest),
    )
    .unwrap();
    assert!(matches!(
        store.open_verified_layer(&local_erofs, &digest, MAX_PEER_EROFS_LAYER_BYTES),
        Err(WorkerError::NotFound(_))
    ));

    server_task.abort();
}

#[tokio::test]
async fn server_store_and_client_reject_sidecarless_blobs() {
    let peer_dir = tempfile::tempdir().unwrap();
    let local_dir = tempfile::tempdir().unwrap();
    let peer_oci = peer_dir.path().join("oci-images");
    let peer_erofs = peer_dir.path().join("erofs-layer-cache");
    let local_erofs = local_dir.path().join("erofs-layer-cache");
    fs::create_dir_all(&peer_erofs).unwrap();
    fs::create_dir_all(&local_erofs).unwrap();

    // 1. ErofsPeerStore must refuse a sidecar-less 0444 blob fail-closed.
    let store = ErofsPeerStore::new();
    let d_no_sidecar = test_digest("no-sidecar");
    let no_sidecar_path = peer_erofs.join(format!("{d_no_sidecar}.erofs"));
    fs::write(&no_sidecar_path, vec![0x33_u8; 4096]).unwrap();
    fs::set_permissions(&no_sidecar_path, fs::Permissions::from_mode(0o444)).unwrap();
    assert!(matches!(
        store.open_verified_layer(&peer_erofs, &d_no_sidecar, MAX_PEER_EROFS_LAYER_BYTES),
        Err(WorkerError::NotFound(_))
    ));

    // 2. HttpPeerErofsClient must NOT treat a local sidecar-less blob as
    // AlreadyCached; it must fetch from peer, replace it, and write a verified sidecar.
    let d_valid = test_digest("peer-replaces-sidecarless");
    let valid_bytes = vec![0x42_u8; 4096];
    let valid_sha = write_sealed_layer(&peer_erofs, &d_valid, &valid_bytes);

    let stale_local = local_erofs.join(format!("{d_valid}.erofs"));
    fs::write(&stale_local, vec![0x99_u8; 4096]).unwrap();
    fs::set_permissions(&stale_local, fs::Permissions::from_mode(0o444)).unwrap();

    let token = "sidecar-strict-token";
    let state = make_peer_server_state(peer_dir.path(), token, peer_oci, peer_erofs);
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(tcp, build_router(state)).await;
    });

    let client = HttpPeerErofsClient::new_with_tls(
        &format!("http://{addr}"),
        Some(Arc::new(token.to_owned())),
        None,
    )
    .unwrap();
    let outcome = client
        .fetch_layer_into_cache(&d_valid, Some(&valid_sha), &local_erofs, None)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        PeerLayerFetchOutcome::Fetched {
            bytes: 4096,
            sha256: valid_sha.clone(),
        }
    );
    assert_eq!(fs::read(&stale_local).unwrap(), valid_bytes);
    assert_eq!(
        fs::read_to_string(crate::erofs_nvme_cache::erofs_sidecar_path(
            &local_erofs,
            &d_valid
        ))
        .unwrap(),
        valid_sha
    );

    server_task.abort();
}
