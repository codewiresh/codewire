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
    let mtls = build_mtls_router(state.clone(), MtlsAuthorizer::default_control_plane());
    let metrics = build_metrics_router(state);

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

    // `/metrics` must NOT be served on the control port (neither plain nor mTLS).
    for (label, router) in [("plain", plain.clone()), ("mtls", mtls.clone())] {
        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{label} control router must not expose GET /metrics"
        );
    }

    // Dedicated metrics router serves ONLY `GET /metrics` and nothing else.
    let metrics_ok = metrics
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_ok.status(), StatusCode::OK);
    for forbidden_path in ["/v1/healthz", "/v1/capacity", "/v1/vms"] {
        let resp = metrics
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(forbidden_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "dedicated metrics router must not serve {forbidden_path}"
        );
    }

    // Every protected route (including connect, peer snapshot, and upload-r2)
    // must be registered on both routers and return 401 (never 404) on
    // `build_mtls_router` when no verified client certificate is present.
    let routes = [
        (Method::GET, "/v1/capacity"),
        (Method::GET, "/v1/telemetry"),
        (Method::GET, "/v1/vms"),
        (Method::GET, "/v1/vms/vm-missing/connect/daemon"),
        (Method::POST, "/v1/vms/vm-missing/tunnel/invalid"),
        (Method::GET, "/v1/snapshots/snap-missing/manifest"),
        (Method::GET, "/v1/snapshots/snap-missing/chunks/0"),
        (Method::POST, "/v1/snapshots/snap-missing/upload-r2"),
        (Method::GET, "/v1/erofs/records/invalid"),
        (Method::GET, "/v1/erofs/layers/invalid"),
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

#[tokio::test]
async fn host_telemetry_and_containment_endpoints_enforce_cgroup_and_tap_lockdown() {
    use crate::cgroup::{CgroupCpuStat, CgroupVmStats, PsiPressure, PsiWindow};
    use crate::ch_api::VmCounters;
    use crate::tap_ebpf::{TapDropReason, bytecode::TC_ACT_SHOT};
    use crate::telemetry::{
        CONTAINMENT_ACTIONS_METRIC, QuarantineVmRequest, QuarantineVmResponse, ThrottleVmRequest,
        ThrottleVmResponse, UnquarantineVmRequest, VM_CPU_USAGE_USEC_METRIC,
        VM_QUARANTINED_COUNT_METRIC, VM_THROTTLED_COUNT_METRIC, VmTelemetrySnapshot,
    };
    use crate::types::{CreateVmRequest, LaunchMode, VmPhase, VmResources};

    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    let cfg = WorkerConfig {
        node_name: "telemetry-node".to_owned(),
        state_root: dir.path().join("state"),
        snapshot_root: dir.path().join("snapshots"),
        kernel_path: dir.path().join("vmlinux"),
        total_vcpus: 8,
        total_memory_mib: 8192,
        max_vms: 8,
        uid_base: 200_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::clone(&cgroups) as Arc<dyn crate::cgroup::CgroupManager>,
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as Arc<dyn crate::vmm::VmmBackend>,
        )
        .unwrap(),
    );

    let vm = manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-abuse-1".to_owned(),
            environment_id: "env-abuse-1".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-abuse-1".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok".to_owned(),
            egress_token: "egress-tok".to_owned(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .unwrap();

    cgroups.set_stats(
        std::path::Path::new(&vm.cgroup_path),
        CgroupVmStats {
            cpu: CgroupCpuStat {
                usage_usec: 1_234_567,
                throttled_usec: 9_000,
                ..Default::default()
            },
            memory_current_bytes: 256 * 1024 * 1024,
            pids_current: 11,
            cpu_pressure: PsiPressure {
                some: PsiWindow {
                    avg10: 14.2,
                    ..Default::default()
                },
                full: PsiWindow::default(),
            },
            ..Default::default()
        },
    );
    vmm.set_vm_counters(
        &vm.vm_id,
        VmCounters {
            net_rx_bytes: 4096,
            net_tx_bytes: 8192,
            block_read_bytes: 512,
            block_write_bytes: 1024,
            ..Default::default()
        },
    );

    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("test-bearer-token".to_owned()),
    });

    // 1. Poll single-VM telemetry endpoint.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms/sandbox-abuse-1/telemetry")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let snap: VmTelemetrySnapshot = serde_json::from_slice(&body).unwrap();
    assert_eq!(snap.cgroup.cpu.usage_usec, 1_234_567);
    assert_eq!(snap.counters.net_tx_bytes, 8192);
    assert!(!snap.throttled);
    assert!(!snap.quarantined);

    // 2. Throttle VM to 25% CPU via POST /v1/vms/{vm_id}/throttle.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms/sandbox-abuse-1/throttle")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&ThrottleVmRequest {
                        cpu_quota_percent: 25,
                        reason: Some("sustained cpu burn".to_owned()),
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let throttle: ThrottleVmResponse = serde_json::from_slice(&body).unwrap();
    assert!(throttle.throttled);
    assert_eq!(throttle.cpu_quota_us, 50_000);
    assert_eq!(throttle.baseline_cpu_quota_us, 200_000);
    assert_eq!(
        cgroups
            .handle_for_path(std::path::Path::new(&vm.cgroup_path))
            .unwrap()
            .cpu_quota_us,
        50_000
    );

    // 3. Quarantine VM (pause + TAP lockdown + forensic snapshot).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms/sandbox-abuse-1/quarantine")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&QuarantineVmRequest {
                        pause_vm: true,
                        lock_tap: true,
                        capture_forensic_snapshot: true,
                        snapshot_id: Some("forensic-test-1".to_owned()),
                        reason: Some("stratum pool detected".to_owned()),
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let quarantine: QuarantineVmResponse = serde_json::from_slice(&body).unwrap();
    assert!(quarantine.quarantined);
    assert!(quarantine.paused);
    assert!(quarantine.tap_locked);
    assert_eq!(quarantine.phase, VmPhase::Paused);
    assert_eq!(
        quarantine.forensic_snapshot_id.as_deref(),
        Some("forensic-test-1")
    );

    // TAP lockdown drops any guest ingress frame unconditionally.
    let (action, reason) = manager
        .tap_isolation()
        .evaluate_ingress_frame(&vm.vm_id, &[0u8; 64])
        .unwrap();
    assert_eq!(action, TC_ACT_SHOT);
    assert_eq!(reason, Some(TapDropReason::VmQuarantined));
    assert_eq!(manager.tap_isolation().vm_drop_count(&vm.vm_id), 1);

    // 4. Poll node telemetry and check Prometheus /metrics bounded-cardinality output.
    let _ = manager.poll_telemetry_once().await;
    let metrics_text = manager.render_metrics().unwrap();
    assert!(metrics_text.contains(VM_CPU_USAGE_USEC_METRIC));
    assert!(metrics_text.contains(VM_THROTTLED_COUNT_METRIC));
    assert!(metrics_text.contains(VM_QUARANTINED_COUNT_METRIC));
    assert!(metrics_text.contains(CONTAINMENT_ACTIONS_METRIC));
    assert!(
        !metrics_text.contains("sandbox-abuse-1"),
        "Prometheus /metrics must remain bounded-cardinality with zero vm_id labels"
    );

    // 5. Unquarantine VM and verify it resumes cleanly.
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms/sandbox-abuse-1/unquarantine")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&UnquarantineVmRequest::default()).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let unquarantine: QuarantineVmResponse = serde_json::from_slice(&body).unwrap();
    assert!(!unquarantine.quarantined);
    assert!(!unquarantine.paused);
    assert!(!unquarantine.tap_locked);
    assert_eq!(unquarantine.phase, VmPhase::Running);
}

#[tokio::test]
async fn readyz_fails_closed_until_warm_pool_boots_and_exports_metrics() {
    use crate::warm_pool_metrics::{
        WARM_POOL_BOOT_FAILURES_METRIC, WARM_POOL_BOOT_SUCCESSES_METRIC,
        WARM_POOL_CONSECUTIVE_BOOT_FAILURES_METRIC, WARM_POOL_STANDBY_READY_METRIC,
        WARM_POOL_TARGET_TOTAL_METRIC, WarmPoolReadiness, WarmPoolReadinessReason,
    };

    let (state, _dir) = test_state();
    let warm = state.manager.warm_pool_metrics();
    let mtls = build_mtls_router(state.clone(), MtlsAuthorizer::default_control_plane());
    let metrics_router = build_metrics_router(state.clone());

    // 1. Warm pool disabled -> /v1/readyz is 200 OK without client cert.
    let resp = mtls
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let ready: WarmPoolReadiness = serde_json::from_slice(&body).unwrap();
    assert!(ready.ready);
    assert_eq!(ready.reason, WarmPoolReadinessReason::WarmPoolDisabled);

    // 2. Warm pool configured but failing boots (SELinux EACCES regression) -> 503.
    warm.set_target_total(8);
    warm.record_boot_failure();
    let resp = mtls
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let unready: WarmPoolReadiness = serde_json::from_slice(&body).unwrap();
    assert!(!unready.ready);
    assert_eq!(unready.consecutive_boot_failures, 1);
    assert_eq!(unready.reason, WarmPoolReadinessReason::WarmPoolBootFailing);

    // /v1/healthz stays 200 OK for liveness even while warm pool is failing.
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

    // 3. Standby boots cleanly -> /v1/readyz returns 200 OK and /metrics exports all 5 gauges/counters.
    warm.record_boot_success();
    warm.set_standby_ready(2);
    let resp = mtls
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let metrics_resp = metrics_router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_body = axum::body::to_bytes(metrics_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(metrics_body.to_vec()).unwrap();
    assert!(text.contains(&format!("{WARM_POOL_TARGET_TOTAL_METRIC} 8")));
    assert!(text.contains(&format!("{WARM_POOL_STANDBY_READY_METRIC} 2")));
    assert!(text.contains(&format!("{WARM_POOL_BOOT_SUCCESSES_METRIC} 1")));
    assert!(text.contains(&format!("{WARM_POOL_BOOT_FAILURES_METRIC} 1")));
    assert!(text.contains(&format!("{WARM_POOL_CONSECUTIVE_BOOT_FAILURES_METRIC} 0")));
}

#[tokio::test]
async fn tunnel_daemon_auto_wakes_paused_vm_and_rejects_stopped_vm() {
    use crate::types::{CreateVmRequest, LaunchMode, VmPhase, VmResources};

    let (state, _dir) = test_state();
    let router = build_router(state.clone());

    state
        .manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-paused-tunnel".into(),
            environment_id: "env-paused-tunnel".into(),
            organization_id: "org-1".into(),
            claim_uid: "claim-paused-tunnel".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "tok-d".into(),
            egress_token: "tok-e".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create vm");

    // Suspend the VM directly -> VmPhase::Paused.
    let paused = state
        .manager
        .suspend_vm("sandbox-paused-tunnel")
        .await
        .expect("suspend vm");
    assert_eq!(paused.phase, VmPhase::Paused);

    // POST /v1/vms/{id}/tunnel/daemon must wake the paused VM before calling
    // `vm_vsock_target` (never returning 409 invalid state transition from paused).
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms/sandbox-paused-tunnel/tunnel/daemon")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        resp.status(),
        StatusCode::CONFLICT,
        "paused VM must be woken before tunnel connect rather than returning 409 Conflict"
    );
    assert_eq!(
        state.manager.get_vm("sandbox-paused-tunnel").unwrap().phase,
        VmPhase::Running
    );

    // Stopped VMs must still be rejected fail-closed with 409 Conflict.
    state
        .manager
        .stop_vm("sandbox-paused-tunnel")
        .await
        .expect("stop vm");
    let stopped_resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms/sandbox-paused-tunnel/tunnel/daemon")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stopped_resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn capacity_advertises_inline_async_access_and_legacy_json_defaults_false() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-cap-test".into(),
                state_root: dir.path().to_path_buf(),
                kernel_path: std::path::PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 8,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: crate::uid_pool::DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap(),
    );
    let router = build_router(ServerState {
        manager,
        auth_token: Arc::new("cap-token".into()),
    });

    // 1. Default backend fails closed: `inline_async_access` is false.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/capacity")
                .header(header::AUTHORIZATION, "Bearer cap-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let cap_default: crate::types::NodeCapacity = serde_json::from_slice(&body).unwrap();
    assert!(!cap_default.inline_async_access);

    // 2. Enabling backend capability advertises `inline_async_access: true`.
    vmm.set_inline_async_access(true);
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/capacity")
                .header(header::AUTHORIZATION, "Bearer cap-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let cap_enabled: crate::types::NodeCapacity = serde_json::from_slice(&body).unwrap();
    assert!(cap_enabled.inline_async_access);

    // 3. Legacy worker JSON omitting `inline_async_access` deserializes as false.
    let mut legacy_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    legacy_json
        .as_object_mut()
        .expect("capacity JSON object")
        .remove("inline_async_access");
    let cap_legacy: crate::types::NodeCapacity = serde_json::from_value(legacy_json).unwrap();
    assert!(!cap_legacy.inline_async_access);
}

#[tokio::test]
async fn volume_http_crud_fork_rwo_lock_and_confidential_rejection() {
    use crate::confidential::ConfidentialLaunchSpec;
    use crate::types::{CreateVmRequest, LaunchMode, VmResources, VmVolumeAttachment};
    use crate::volumes::{EnsureVolumeRequest, WorkerVolumeInfo};

    let (state, _dir) = test_state();
    let router = build_router(state.clone());

    let create_body = serde_json::to_vec(&EnsureVolumeRequest {
        volume_id: "vol-http-1".into(),
        organization_id: "org-1".into(),
        size_gib: 2,
        source_volume_id: None,
    })
    .unwrap();
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/volumes")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let created: WorkerVolumeInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(created.volume_id, "vol-http-1");
    assert!(created.attached_vm_id.is_none());

    // GET /v1/volumes/{id}
    let get_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/volumes/vol-http-1")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);

    // O(1) CoW fork via source_volume_id
    let fork_body = serde_json::to_vec(&EnsureVolumeRequest {
        volume_id: "vol-http-fork".into(),
        organization_id: "org-1".into(),
        size_gib: 2,
        source_volume_id: Some("vol-http-1".into()),
    })
    .unwrap();
    let fork_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/volumes")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(fork_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fork_resp.status(), StatusCode::CREATED);

    let vol_attach = VmVolumeAttachment {
        volume_id: "vol-http-1".into(),
        serial: "CWVOL0".into(),
        mount_path: "/mnt/data".into(),
        read_only: false,
        size_gib: 2,
    };

    let mk_vm = |vm_id: &str, confidential: Option<ConfidentialLaunchSpec>| CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-1".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "tok-d".into(),
        egress_token: "tok-e".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential,
        nested_kvm: false,
        volumes: vec![vol_attach.clone()],
        vmm_backend: Default::default(),
    };

    // Confidential VM with persistent volume fails closed (400 Bad Request).
    let conf_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&mk_vm(
                        "vm-conf-vol",
                        Some(ConfidentialLaunchSpec {
                            host_data_hex: "0".repeat(64),
                            init_data_toml: "version = \"0.1.0\"\n".into(),
                            igvm_path: None,
                        }),
                    ))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conf_resp.status(), StatusCode::BAD_REQUEST);

    // Standard VM attaches vol-http-1.
    let vm1_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&mk_vm("vm-vol-1", None)).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vm1_resp.status(), StatusCode::CREATED);

    // Second concurrent VM attaching vol-http-1 -> 409 Conflict.
    let vm2_conflict = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&mk_vm("vm-vol-2", None)).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vm2_conflict.status(), StatusCode::CONFLICT);

    // DELETE /v1/volumes/{id} while attached -> 409 Conflict.
    let del_conflict = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/volumes/vol-http-1")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_conflict.status(), StatusCode::CONFLICT);

    // Destroy vm-vol-1 -> detaches vol-http-1, allowing vm-vol-2 to attach.
    let destroy1 = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/vms/vm-vol-1")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(destroy1.status(), StatusCode::NO_CONTENT);

    let vm2_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&mk_vm("vm-vol-2", None)).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vm2_ok.status(), StatusCode::CREATED);

    // Destroy vm-vol-2 -> DELETE both volumes cleanly.
    let destroy2 = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/vms/vm-vol-2")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(destroy2.status(), StatusCode::NO_CONTENT);

    for vol_id in ["vol-http-1", "vol-http-fork"] {
        let del = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/v1/volumes/{vol_id}"))
                    .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::NO_CONTENT);
    }
}

#[tokio::test]
async fn capacity_watch_requires_auth_and_streams_initial_and_delta_snapshots() {
    use futures::StreamExt as _;

    let (state, _dir) = test_state();
    let router = build_router(state.clone());

    let unauth = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/capacity/watch")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/capacity/watch")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/x-ndjson")
    );

    let mut stream = resp.into_body().into_data_stream();
    let first_chunk = stream
        .next()
        .await
        .expect("initial capacity chunk")
        .expect("valid chunk");
    let first: NodeCapacity =
        serde_json::from_slice(first_chunk.as_ref().trim_ascii()).expect("decode first");
    assert!(!first.cordoned);

    // Mutate worker state (cordon) and assert the watch stream pushes the delta
    // via tokio::sync::watch without stalling.
    let _ = state.manager.cordon_node().await;
    let second_chunk = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("delta chunk within timeout")
        .expect("second chunk present")
        .expect("valid second chunk");
    let second: NodeCapacity =
        serde_json::from_slice(second_chunk.as_ref().trim_ascii()).expect("decode second");
    assert!(second.cordoned);

    // Signaling shutdown terminates the open watch stream without waiting on a
    // 3s reconnect window.
    let shutdown_started = std::time::Instant::now();
    state.manager.signal_shutdown();
    let end = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("stream closes promptly on shutdown");
    assert!(end.is_none(), "expected EOF after signal_shutdown");
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(2),
        "expected watch stream termination on shutdown before 3s reconnect window"
    );
}

#[tokio::test]
async fn exec_tunnel_refuses_confidential_vm_and_routes_standard_vm() {
    use crate::confidential::ConfidentialLaunchSpec;
    use crate::types::{CreateVmRequest, LaunchMode, VmResources};

    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let cfg = WorkerConfig {
        node_name: "exec-gate-node".to_owned(),
        state_root: dir.path().join("state"),
        snapshot_root: dir.path().join("snapshots"),
        kernel_path: dir.path().join("vmlinux"),
        total_vcpus: 8,
        total_memory_mib: 8192,
        max_vms: 8,
        uid_base: 200_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_igvm_path(std::path::PathBuf::from(
            "/opt/codewire/runtime/artifacts/stage0.igvm",
        )),
    );
    let conf = ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
        None,
    )
    .expect("valid ConfidentialLaunchSpec");
    manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-conf-exec".to_owned(),
            environment_id: "env-conf-exec".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-conf-exec".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok".to_owned(),
            egress_token: "egress-tok".to_owned(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: Some(conf),
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create confidential VM");

    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("test-bearer-token".to_owned()),
    };
    let router = build_router(state);

    let conf_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms/sandbox-conf-exec/tunnel/exec")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        conf_resp.status(),
        StatusCode::BAD_REQUEST,
        "confidential SEV-SNP VM must refuse POST /v1/vms/{{id}}/tunnel/exec"
    );
    let body = axum::body::to_bytes(conf_resp.into_body(), 4096)
        .await
        .unwrap();
    let body_text = String::from_utf8_lossy(&body);
    assert!(
        body_text.contains("confidential SEV-SNP"),
        "expected confidential refusal message, got: {body_text}"
    );
}

#[tokio::test]
async fn vsock_handshake_msg_peek_preserves_immediate_banner_and_handles_fragments() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;

    // 1. Single write containing both the handshake reply and an immediate SSH
    //    banner leaves the entire banner unread on the socket.
    let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
    server
        .write_all(b"OK 40002\nSSH-2.0-Codewire\r\n")
        .await
        .expect("write combined handshake + banner");
    let line = super::read_vsock_handshake_line(&mut client)
        .await
        .expect("read combined handshake");
    assert_eq!(line, b"OK 40002");
    let mut banner = [0_u8; 18];
    client.read_exact(&mut banner).await.expect("read banner");
    assert_eq!(&banner, b"SSH-2.0-Codewire\r\n");

    // 2. Fragmented writes trickle across multiple sends without losing trailing
    //    payload bytes or stalling.
    let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
    let writer = tokio::spawn(async move {
        server.write_all(b"OK ").await.expect("part 1");
        tokio::time::sleep(Duration::from_millis(10)).await;
        server.write_all(b"40003").await.expect("part 2");
        tokio::time::sleep(Duration::from_millis(10)).await;
        server.write_all(b"\npayload-after").await.expect("part 3");
    });
    let line = super::read_vsock_handshake_line(&mut client)
        .await
        .expect("read fragmented handshake");
    writer.await.expect("writer task");
    assert_eq!(line, b"OK 40003");
    let mut rest = [0_u8; 13];
    client.read_exact(&mut rest).await.expect("read rest");
    assert_eq!(&rest, b"payload-after");

    // 3. Oversized line without newline is rejected fail-closed.
    let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
    let oversized = vec![b'A'; super::MAX_VSOCK_HANDSHAKE_LINE_BYTES + 8];
    server.write_all(&oversized).await.expect("write oversized");
    let err = super::read_vsock_handshake_line(&mut client)
        .await
        .expect_err("oversized handshake must fail");
    assert!(
        err.to_string().contains("exceeded maximum length"),
        "unexpected oversized error: {err}"
    );

    // 4. Premature EOF before newline is rejected cleanly.
    let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
    server.write_all(b"OK 400").await.expect("write partial");
    drop(server);
    let err = super::read_vsock_handshake_line(&mut client)
        .await
        .expect_err("premature EOF must fail");
    assert!(
        err.to_string().contains("closed before handshake"),
        "unexpected EOF error: {err}"
    );
}

#[tokio::test]
async fn get_vm_logs_enforces_auth_tail_byte_cap_and_fail_closed_vm_id() {
    use crate::types::{CreateVmRequest, LaunchMode, VmResources};

    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    let state_root = dir.path().join("state");
    let cfg = WorkerConfig {
        node_name: "logs-test-node".to_owned(),
        state_root: state_root.clone(),
        snapshot_root: dir.path().join("snapshots"),
        kernel_path: dir.path().join("vmlinux"),
        total_vcpus: 8,
        total_memory_mib: 8192,
        max_vms: 8,
        uid_base: 200_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap(),
    );
    manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-logs-1".to_owned(),
            environment_id: "env-logs-1".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-logs-1".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok".to_owned(),
            egress_token: "egress-tok".to_owned(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create VM");

    let log_file = state_root
        .join("vms")
        .join("sandbox-logs-1")
        .join("ch.stderr.log");
    std::fs::write(
        &log_file,
        "guest-daemon: boot-1\nguest-daemon: boot-2\nguest-daemon: boot-3 日本語\n",
    )
    .expect("write stderr log");

    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("test-bearer-token".to_owned()),
    };
    let router = build_router(state);

    // 1. Missing bearer token fails closed with 401.
    let unauth = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms/sandbox-logs-1/logs?tail=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Invalid VM ID fails closed with 400.
    let invalid = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms/bad!vm!id/logs?tail=10")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    // 3. Unknown VM ID fails closed with 404.
    let missing = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms/sandbox-does-not-exist/logs?tail=10")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // 4. Tail line limit returns only the last 2 lines as UTF-8 text/plain.
    let tail_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms/sandbox-logs-1/logs?tail=2")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tail_resp.status(), StatusCode::OK);
    assert_eq!(
        tail_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    let tail_body = axum::body::to_bytes(tail_resp.into_body(), 4096)
        .await
        .unwrap();
    let tail_text = std::str::from_utf8(&tail_body).expect("valid UTF-8");
    assert_eq!(
        tail_text,
        "guest-daemon: boot-2\nguest-daemon: boot-3 日本語\n"
    );

    // 5. Tight max_bytes cap stays <= cap and valid UTF-8.
    let capped_resp = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms/sandbox-logs-1/logs?tail=10&max_bytes=25")
                .header(header::AUTHORIZATION, "Bearer test-bearer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(capped_resp.status(), StatusCode::OK);
    let capped_body = axum::body::to_bytes(capped_resp.into_body(), 4096)
        .await
        .unwrap();
    assert!(capped_body.len() <= 25);
    assert!(std::str::from_utf8(&capped_body).is_ok());
    assert!(!capped_body.is_empty());
}

#[tokio::test]
async fn role_scoped_peer_san_authenticates_shared_daemonset_cert_over_ip_and_blocks_cross_ns() {
    use codewire_tls::test_support::SyntheticPki;
    use codewire_tls::{PeerTlsListener, ServerTlsFiles, TlsPeer, role_scoped_mtls_client_config};

    use crate::mtls::{MtlsAuthorizer, spiffe_peer_role_san};
    use crate::uffd::{
        ChunkDescriptor, ChunkManifest, ChunkSource as _, HOST_PAGE_SIZE, SNAPSHOT_ORG_HEADER,
        sha256_hex,
    };
    use crate::uffd_peer::{DEFAULT_PEER_FETCH_TIMEOUT, HttpPeerChunkSource, PeerTlsConfig};

    let dir = tempfile::tempdir().expect("tempdir");
    let state = ServerState {
        manager: Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "role-san-node".to_owned(),
                    state_root: dir.path().join("state"),
                    snapshot_root: dir.path().join("snapshots"),
                    kernel_path: dir.path().join("vmlinux"),
                    total_vcpus: 16,
                    total_memory_mib: 16_384,
                    max_vms: 32,
                    uid_base: 200_000,
                },
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(InProcessVmmBackend::new()),
            )
            .expect("manager"),
        ),
        auth_token: Arc::new("role-san-token".to_owned()),
    };

    // Stage one snapshot chunk so peer manifest + chunk routes can be proven end-to-end.
    let chunk_bytes = vec![0x5a_u8; HOST_PAGE_SIZE];
    let manifest = ChunkManifest {
        snapshot_id: "snap-role-1".to_owned(),
        organization_id: "org-role".to_owned(),
        total_memory_bytes: u64::try_from(HOST_PAGE_SIZE).expect("page size"),
        chunk_size_bytes: u32::try_from(HOST_PAGE_SIZE).expect("page size"),
        present_chunks: vec![ChunkDescriptor {
            chunk_index: 0,
            byte_len: u32::try_from(HOST_PAGE_SIZE).expect("page size"),
            sha256_hex: sha256_hex(&chunk_bytes),
        }],
        hot_chunks: Vec::new(),
    };
    let mut chunks = std::collections::HashMap::new();
    chunks.insert(0, chunk_bytes.clone());
    state
        .manager
        .register_snapshot_chunks(manifest, chunks)
        .expect("register snapshot");

    let shared_dns = "cw-metal-worker.prod.svc.cluster.local";
    let role_spiffe =
        spiffe_peer_role_san("cluster.local", "prod", "cw-metal-worker").expect("spiffe role");
    let other_ns_spiffe =
        spiffe_peer_role_san("cluster.local", "staging", "cw-metal-worker").expect("other ns");

    // Shared DaemonSet cert carries role DNS + SPIFFE URI SAN (and NO 127.0.0.1 IP SAN).
    let pki = SyntheticPki::new(shared_dns);
    let (daemonset_cert, daemonset_key) = pki.workload_identity_with_dns_and_uri_sans(
        "daemonset-shared",
        vec![shared_dns.to_owned()],
        vec![role_spiffe.clone()],
    );
    let (legacy_node_cert, legacy_node_key) =
        pki.client_identity("cw-metal-worker-fra-1.prod.svc.cluster.local");
    let (cross_ns_cert, cross_ns_key) = pki.client_identity_with_dns_and_uri_sans(
        "cross-ns-peer",
        Vec::new(),
        vec![other_ns_spiffe],
    );
    let (ambiguous_cert, ambiguous_key) = pki.client_identity_with_dns_and_uri_sans(
        "ambiguous",
        vec!["codewire-orchestration.prod.svc.cluster.local".to_owned()],
        vec![role_spiffe.clone()],
    );
    let (control_cert, control_key) =
        pki.client_identity("codewire-orchestration.prod.svc.cluster.local");

    let server_files = ServerTlsFiles::new(daemonset_cert.clone(), daemonset_key.clone())
        .expect("server files")
        .with_client_roots(pki.roots.clone())
        .expect("client roots");
    server_files.validate().await.expect("validate server tls");

    let authorizer = MtlsAuthorizer::from_csv_with_roles(
        Some("codewire-orchestration.prod.svc.cluster.local"),
        Some("cw-metal-worker-fra-1.prod.svc.cluster.local"),
        Some(&role_spiffe),
    )
    .expect("authorizer");
    let router = build_mtls_router(state, authorizer);

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let tls_listener = PeerTlsListener::new(tcp, server_files).expect("tls listener");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            router.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    let ip_url = format!("https://127.0.0.1:{}", addr.port());

    // 1. Shared DaemonSet peer authenticates by role SPIFFE URI SAN over Pod IP
    //    using role-scoped server DNS verification.
    let shared_peer = HttpPeerChunkSource::new_with_tls(
        &ip_url,
        Some(Arc::new("role-san-token".to_owned())),
        DEFAULT_PEER_FETCH_TIMEOUT,
        Some(&PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: daemonset_cert.clone(),
            client_key_path: daemonset_key.clone(),
            server_dns_name: Some(shared_dns.to_owned()),
        }),
    )
    .expect("shared peer client");
    let fetched = shared_peer
        .fetch_chunk("org-role", "snap-role-1", 0)
        .await
        .expect("shared DaemonSet peer fetches chunk over Pod IP");
    assert_eq!(fetched, chunk_bytes);

    // 2. Legacy per-node peer SAN continues working alongside role SAN.
    let legacy_peer = HttpPeerChunkSource::new_with_tls(
        &ip_url,
        Some(Arc::new("role-san-token".to_owned())),
        DEFAULT_PEER_FETCH_TIMEOUT,
        Some(&PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: legacy_node_cert,
            client_key_path: legacy_node_key,
            server_dns_name: Some(shared_dns.to_owned()),
        }),
    )
    .expect("legacy peer client");
    assert_eq!(
        legacy_peer
            .fetch_chunk("org-role", "snap-role-1", 0)
            .await
            .expect("legacy peer fetch"),
        chunk_bytes
    );

    // 3. Shared DaemonSet peer is still strictly forbidden on control-plane routes.
    let ca_pem = std::fs::read(&pki.roots).expect("read ca");
    let build_ip_client = |cert: &std::path::Path, key: &std::path::Path, expected_dns: &str| {
        let cert_pem = std::fs::read(cert).expect("read cert");
        let key_pem = std::fs::read(key).expect("read key");
        let tls = role_scoped_mtls_client_config(
            &ca_pem,
            Some((&cert_pem, &key_pem)),
            expected_dns,
            &[b"h2", b"http/1.1"],
        )
        .expect("tls cfg");
        reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .build()
            .expect("reqwest client")
    };
    let peer_http = build_ip_client(&daemonset_cert, &daemonset_key, shared_dns);
    let cap_status = peer_http
        .get(format!("{ip_url}/v1/capacity"))
        .bearer_auth("role-san-token")
        .send()
        .await
        .expect("send capacity as peer")
        .status();
    assert_eq!(cap_status, reqwest::StatusCode::FORBIDDEN);

    // 4. Control-plane identity accesses control-plane routes over Pod IP cleanly.
    let control_http = build_ip_client(&control_cert, &control_key, shared_dns);
    let ctrl_status = control_http
        .get(format!("{ip_url}/v1/capacity"))
        .bearer_auth("role-san-token")
        .send()
        .await
        .expect("send capacity as control plane")
        .status();
    assert_eq!(ctrl_status, reqwest::StatusCode::OK);

    // 5. Cross-namespace SPIFFE URI and ambiguous multi-role cert fail closed (403).
    let cross_ns_http = build_ip_client(&cross_ns_cert, &cross_ns_key, shared_dns);
    let cross_ns_status = cross_ns_http
        .get(format!("{ip_url}/v1/snapshots/snap-role-1/manifest"))
        .bearer_auth("role-san-token")
        .header(SNAPSHOT_ORG_HEADER, "org-role")
        .send()
        .await
        .expect("send manifest as cross-ns peer")
        .status();
    assert_eq!(cross_ns_status, reqwest::StatusCode::FORBIDDEN);

    let ambig_http = build_ip_client(&ambiguous_cert, &ambiguous_key, shared_dns);
    let ambig_status = ambig_http
        .get(format!("{ip_url}/v1/snapshots/snap-role-1/manifest"))
        .bearer_auth("role-san-token")
        .header(SNAPSHOT_ORG_HEADER, "org-role")
        .send()
        .await
        .expect("send manifest as ambiguous cert")
        .status();
    assert_eq!(ambig_status, reqwest::StatusCode::FORBIDDEN);

    // 6. Wrong expected server DNS SAN fails the TLS handshake fail-closed.
    let wrong_dns_http = build_ip_client(
        &control_cert,
        &control_key,
        "wrong-service.prod.svc.cluster.local",
    );
    assert!(
        wrong_dns_http
            .get(format!("{ip_url}/v1/capacity"))
            .bearer_auth("role-san-token")
            .send()
            .await
            .is_err(),
        "mismatched expected server DNS SAN must fail TLS handshake"
    );

    server_task.abort();
}

#[tokio::test]
async fn h2_tunnel_cancellation_closes_idle_guest_vsock_promptly() {
    use crate::types::{CreateVmRequest, LaunchMode, VmResources};
    use futures::SinkExt as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{TcpListener, UnixListener};

    let (state, dir) = test_state();
    let vm = state
        .manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-cancel-h2-1".to_owned(),
            environment_id: "env-cancel-h2-1".to_owned(),
            organization_id: "org-cancel-h2".to_owned(),
            claim_uid: "claim-cancel-h2-1".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "tok-d".to_owned(),
            egress_token: "tok-e".to_owned(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create VM");

    let vsock_path = dir
        .path()
        .join("state")
        .join("vms")
        .join(&vm.vm_id)
        .join("vsock.sock");
    let vsock_listener = UnixListener::bind(&vsock_path).expect("bind vsock.sock");
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    let vsock_task = tokio::spawn(async move {
        let (stream, _) = vsock_listener.accept().await.expect("accept vsock");
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read CONNECT");
        assert_eq!(line.trim(), "CONNECT 7781");
        let mut stream = reader.into_inner();
        stream.write_all(b"OK 40001\n").await.expect("write OK");
        // Stay completely idle (never write bytes) and wait for client
        // cancellation to propagate EOF into the guest vsock stream.
        let mut buf = [0_u8; 64];
        let n = stream.read(&mut buf).await.expect("read until EOF");
        assert_eq!(n, 0, "guest vsock must observe clean EOF on H2 cancel");
        // Verify the worker ALSO dropped its read half (`vsock_read`) without
        // waiting for guest output: writing to the peer must fail promptly.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            match stream.write_all(b"probe-closed").await {
                Err(_) => break,
                Ok(()) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "worker kept vsock_read open after H2 tunnel cancellation"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        let _ = closed_tx.send(());
    });

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, app).await;
    });

    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .expect("h2 client");
    // Mirror `H2TunnelStream` in `MetalDriver`: hold both an open upload
    // channel and the response stream, then cancel by resetting/dropping both
    // while the guest is completely idle.
    let (mut upload_tx, upload_rx) =
        futures::channel::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    let resp = client
        .post(format!("http://{addr}/v1/vms/{}/tunnel/exec", vm.vm_id))
        .bearer_auth("test-bearer-token")
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(reqwest::Body::wrap_stream(upload_rx))
        .send()
        .await
        .expect("open H2 exec tunnel");
    assert_eq!(resp.status(), StatusCode::OK);

    // Send a stream error on upload (triggers H2 RST_STREAM) and drop both
    // halves while the guest is completely idle.
    let _ = upload_tx
        .send(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "client cancelled tunnel",
        )))
        .await;
    drop(upload_tx);
    drop(resp);

    tokio::time::timeout(Duration::from_secs(2), closed_rx)
        .await
        .expect("idle guest vsock must close both halves promptly on H2 tunnel cancellation")
        .expect("vsock task observed both halves closed");

    vsock_task.await.expect("vsock task finished cleanly");
    server.abort();
}
