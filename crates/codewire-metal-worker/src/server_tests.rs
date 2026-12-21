use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use tower::ServiceExt as _;

use super::*;
use crate::cgroup::InMemoryCgroupManager;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::netns::InMemoryNetnsManager;
use crate::vmm::InProcessVmmBackend;

fn test_state() -> (ServerState, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "test-node".to_owned(),
        state_root: dir.path().join("state"),
        snapshot_root: dir.path().join("snapshots"),
        kernel_path: dir.path().join("vmlinux"),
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
        .unwrap(),
    );
    let state = ServerState {
        manager,
        auth_token: Arc::new("test-bearer-token".to_owned()),
    };
    (state, dir)
}

#[tokio::test]
async fn mtls_router_matches_plain_router_routes_and_enforces_client_cert() {
    let (state, _dir) = test_state();
    let plain = build_router(state.clone());
    let mtls = build_mtls_router(state);

    // `/v1/healthz` stays accessible without a client cert.
    let health = mtls
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Every protected route (including connect and upload-r2) must be
    // registered on both routers and return 401 (never 404) on
    // `build_mtls_router` when no verified client certificate is present.
    let routes = [
        (Method::GET, "/metrics"),
        (Method::GET, "/v1/capacity"),
        (Method::GET, "/v1/vms"),
        (Method::GET, "/v1/vms/vm-missing/connect/daemon"),
        (Method::POST, "/v1/snapshots/snap-missing/upload-r2"),
    ];
    for (method, uri) in routes {
        let mtls_unauth = mtls
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            mtls_unauth.status(),
            StatusCode::UNAUTHORIZED,
            "mTLS router must register {method} {uri} and reject unauthenticated requests with 401"
        );

        let mut req_builder = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer test-bearer-token");
        let req = if method == Method::POST {
            req_builder = req_builder.header(header::CONTENT_TYPE, "application/json");
            req_builder.body(Body::from("{}")).unwrap()
        } else {
            req_builder.body(Body::empty()).unwrap()
        };
        let plain_resp = plain.clone().oneshot(req).await.unwrap();
        assert_ne!(
            plain_resp.status(),
            StatusCode::NOT_FOUND,
            "plain router must register {method} {uri}"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn open_hybrid_vsock_rejects_symlink_and_mismatched_peer_uid() {
    use std::os::unix::fs::symlink;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let vm_dir = dir.path().join("vm-a");
    let sibling_dir = dir.path().join("vm-b");
    std::fs::create_dir_all(&vm_dir).unwrap();
    std::fs::create_dir_all(&sibling_dir).unwrap();

    // 1. Symlinked vsock.sock pointing to a sibling socket must be rejected.
    let sibling_sock = sibling_dir.join("vsock.sock");
    let _sibling_listener = UnixListener::bind(&sibling_sock).unwrap();
    let sym_vsock = vm_dir.join("vsock.sock");
    symlink(&sibling_sock, &sym_vsock).unwrap();

    let my_uid = crate::fs_guard::current_euid();
    let sym_target = crate::manager::VmVsockTarget {
        root_dir: vm_dir.clone(),
        socket_path: sym_vsock,
        expected_uid: my_uid,
    };
    let err = open_hybrid_vsock(&sym_target, 7777).await.unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink rejection, got: {err}"
    );

    // 2. Real socket inside vm_dir with mismatched SO_PEERCRED UID must be rejected.
    let real_sock = vm_dir.join("real-vsock.sock");
    let listener = UnixListener::bind(&real_sock).unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"OK 1\n").await;
        }
    });
    let wrong_uid_target = crate::manager::VmVsockTarget {
        root_dir: vm_dir,
        socket_path: real_sock,
        expected_uid: my_uid.wrapping_add(1),
    };
    let err = open_hybrid_vsock(&wrong_uid_target, 7777)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("UID mismatch"),
        "expected SO_PEERCRED UID mismatch, got: {err}"
    );
    let _ = accept_task.await;
}

#[cfg(target_os = "linux")]
#[test]
fn scoped_credentials_wipe_refuses_symlink_without_touching_canary() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let vm_dir = dir.path().join("vm-state");
    std::fs::create_dir_all(&vm_dir).unwrap();
    let canary = dir.path().join("canary.secret");
    std::fs::write(&canary, b"must-not-be-zeroed").unwrap();

    let creds = crate::credentials::ScopedVmCredentials::materialize(
        &vm_dir,
        "daemon-secret",
        "egress-secret",
        200_001,
        200_001,
    )
    .unwrap();
    let daemon_path = vm_dir.join("credentials").join("daemon.token");
    std::fs::remove_file(&daemon_path).unwrap();
    symlink(&canary, &daemon_path).unwrap();

    creds.wipe();
    assert_eq!(
        std::fs::read(&canary).unwrap(),
        b"must-not-be-zeroed",
        "ScopedVmCredentials::wipe must never follow a symlink to overwrite canary"
    );
}
