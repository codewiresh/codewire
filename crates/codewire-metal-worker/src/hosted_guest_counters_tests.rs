//! Regression tests verifying `HostedGuestVmmBackend::counters()` polls Cloud
//! Hypervisor `GET /api/v1/vm.counters` rather than falling back to the
//! `VmmBackend` default no-op (#8552).

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex};

use codewire_local_vmm::pod_runtime::metal_guest::MetalHostedGuestConfig;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

use super::{HashMapEntry, HostedGuestVmmBackend, OciImageCacheState, RuntimeLogStore};
use crate::vmm::{VmmBackend as _, VmmHandle};

fn test_hosted_backend(state_root: &std::path::Path) -> HostedGuestVmmBackend {
    let config = MetalHostedGuestConfig {
        runtime_root: state_root.join("runtime"),
        cw_binary: state_root.join("cw"),
        image_disk_dir: state_root.join("image"),
        workspace_image: "ghcr.io/example/workspace:test".to_owned(),
        image_disk_id: "img-test".to_owned(),
        image_disk_build_id: "build-test".to_owned(),
        platform_peers: vec!["127.0.0.1:443".parse::<SocketAddrV4>().unwrap()],
        binding_tls_roots_dir: state_root.join("roots"),
        hosted_env: std::collections::BTreeMap::new(),
        pre_admitted_runtime: None,
        inline_binding_pubkey: None,
        disk_rate_limiter: None,
    };
    HostedGuestVmmBackend {
        state_root: state_root.to_path_buf(),
        config,
        pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
        vms: Mutex::new(HashMapEntry::new()),
        engine_roots: Mutex::new(HashMap::new()),
        runtime_logs: Arc::new(RuntimeLogStore::default()),
        warm_pool: None,
        warm_pool_metrics: Mutex::new(None),
        memory_budget: Mutex::new(None),
        golden_snapshots: None,
        dm_thin: None,
        oci_image_cache: OciImageCacheState::new(
            state_root.join("oci-images"),
            state_root.join("oci-images-staging"),
            230_000,
        ),
    }
}

#[tokio::test]
async fn hosted_guest_vmm_backend_counters_polls_real_ch_api_socket() {
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("ch-api.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut req_buf = [0u8; 1024];
        let n = stream.read(&mut req_buf).await.expect("read request");
        let req = String::from_utf8_lossy(&req_buf[..n]);
        assert!(
            req.starts_with("GET /api/v1/vm.counters HTTP/1.1"),
            "unexpected CH API request: {req:?}"
        );
        let body = r#"{
            "net0": {"device_type": "net", "rx_bytes": 12345, "tx_bytes": 67890, "rx_frames": 100, "tx_frames": 200},
            "_disk0": {"device_type": "block", "read_bytes": 40960, "write_bytes": 81920, "read_ops": 10, "write_ops": 20, "read_latency_avg": 363}
        }"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .expect("write response");
    });

    let backend = test_hosted_backend(tmp.path());
    let handle = VmmHandle {
        pid: 4242,
        api_socket: sock_path,
    };

    let counters = backend
        .counters("vm-hosted-counters", &handle)
        .await
        .expect("counters should succeed");
    server.await.expect("mock CH server task");

    assert_eq!(counters.net_rx_bytes, 12_345);
    assert_eq!(counters.net_tx_bytes, 67_890);
    assert_eq!(counters.net_rx_frames, 100);
    assert_eq!(counters.net_tx_frames, 200);
    assert_eq!(counters.block_read_bytes, 40_960);
    assert_eq!(counters.block_write_bytes, 81_920);
    assert_eq!(counters.block_read_ops, 10);
    assert_eq!(counters.block_write_ops, 20);
}

#[tokio::test]
async fn hosted_guest_vmm_backend_wires_external_uffd_restore_to_ch_api() {
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("ch-uffd-api.sock");
    let snap_dir = tmp.path().join("snap-1");
    let uffd_sock = tmp.path().join("uffd.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let expected_source_url = format!("file://{}", snap_dir.display());
    let expected_uffd_sock = uffd_sock.display().to_string();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut req_buf = [0u8; 2048];
        let n = stream.read(&mut req_buf).await.expect("read request");
        let req = String::from_utf8_lossy(&req_buf[..n]);
        assert!(
            req.starts_with("PUT /api/v1/vm.restore HTTP/1.1"),
            "unexpected CH API request: {req:?}"
        );
        let body_start = req.find("\r\n\r\n").expect("http header separator") + 4;
        let payload: serde_json::Value =
            serde_json::from_str(&req[body_start..]).expect("parse vm.restore JSON");
        assert_eq!(payload["source_url"], expected_source_url);
        assert_eq!(payload["prefault"], false);
        assert_eq!(payload["memory_restore_mode"], "ExternalUffd");
        assert_eq!(payload["uffd_socket"], expected_uffd_sock);
        assert_eq!(payload["resume"], true);

        let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream
            .write_all(resp.as_bytes())
            .await
            .expect("write response");
    });

    let backend = test_hosted_backend(tmp.path());
    assert!(
        backend.supports_external_uffd_restore(),
        "HostedGuestVmmBackend must advertise external UFFD restore support"
    );

    let handle = VmmHandle {
        pid: 4243,
        api_socket: sock_path,
    };
    backend
        .restore_uffd("vm-hosted-uffd", &handle, &snap_dir, &uffd_sock)
        .await
        .expect("restore_uffd should succeed");
    server.await.expect("mock CH server task");
}

#[tokio::test]
async fn hosted_guest_vmm_backend_counters_fails_when_api_socket_missing() {
    let tmp = TempDir::new().expect("tempdir");
    let backend = test_hosted_backend(tmp.path());
    let handle = VmmHandle {
        pid: 4242,
        api_socket: tmp.path().join("missing-ch-api.sock"),
    };

    let err = backend
        .counters("vm-hosted-missing", &handle)
        .await
        .expect_err("missing CH API socket must return an error, not silent zeros");
    assert!(
        err.to_string().contains("vm.counters") || err.to_string().contains("connect"),
        "unexpected error: {err}"
    );
}
