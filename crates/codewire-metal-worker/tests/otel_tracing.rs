//! Integration tests for `cw-metal-worker` OpenTelemetry initialization,
//! W3C `traceparent` extraction/propagation, low-cardinality route names,
//! lifecycle child spans, and zero secret leakage (#8109).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use codewire_server_core::obs::test_support::{SpanCapture, assert_no_secret_in_spans};
use tower::ServiceExt as _;

const SYNTHETIC_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const SYNTHETIC_PARENT_SPAN_ID: &str = "00f067aa0ba902b7";
const SYNTHETIC_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const SYNTHETIC_BEARER: &str = "metal-worker-secret-bearer-token-999";
const SYNTHETIC_DAEMON_TOKEN: &str = "cwmv2.daemon.vm-otel-1.supersecretdaemon";
const SYNTHETIC_EGRESS_TOKEN: &str = "cwmv2.egress.vm-otel-1.supersecretegress";

// Serialize tests in this binary because `init_with_traces_for_service` and
// `TracingGuard::shutdown` mutate the process-wide `EXPORT_ACTIVE` flag read
// concurrently by `SpanCapture`-backed HTTP traceparent tests.
static OTEL_GLOBAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_state() -> (ServerState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-otel-test-node".to_owned(),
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
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("build MetalVmManager"),
    );
    let state = ServerState {
        manager,
        auth_token: Arc::new(SYNTHETIC_BEARER.to_owned()),
    };
    (state, dir)
}

#[tokio::test]
async fn http_server_continues_traceparent_into_lifecycle_spans_and_leaks_no_secrets() {
    let _otel_lock = OTEL_GLOBAL_LOCK.lock().await;
    let capture = SpanCapture::install("codewire-metal-worker").await;
    let (state, _dir) = test_state();
    let app = build_router(state);

    // Health and readiness probes never emit spans even when traceparent is sent.
    for probe_path in ["/v1/healthz", "/v1/readyz"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(probe_path)
                    .header("traceparent", SYNTHETIC_TRACEPARENT)
                    .body(Body::empty())
                    .expect("probe request"),
            )
            .await
            .expect("probe response");
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert!(
        capture.spans().is_empty(),
        "probes must not emit exported spans: {:?}",
        capture.spans()
    );

    // POST /v1/vms continues the caller's traceparent into metal_worker.create_vm.
    let create_req = CreateVmRequest {
        vm_id: "vm-otel-1".to_owned(),
        environment_id: "env-otel-1".to_owned(),
        organization_id: "org-otel-1".to_owned(),
        claim_uid: "claim-uid-otel-1".to_owned(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: SYNTHETIC_DAEMON_TOKEN.to_owned(),
        egress_token: SYNTHETIC_EGRESS_TOKEN.to_owned(),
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
    };
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {SYNTHETIC_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("traceparent", SYNTHETIC_TRACEPARENT)
                .header("tracestate", "cw=1")
                .body(Body::from(
                    serde_json::to_vec(&create_req).expect("serialize create"),
                ))
                .expect("create request"),
        )
        .await
        .expect("create response");
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // DELETE /v1/vms/{vm_id} uses low-cardinality matched route name (not raw VM ID).
    let delete_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/vms/vm-otel-1")
                .header(header::AUTHORIZATION, format!("Bearer {SYNTHETIC_BEARER}"))
                .header("traceparent", SYNTHETIC_TRACEPARENT)
                .body(Body::empty())
                .expect("delete request"),
        )
        .await
        .expect("delete response");
    assert!(
        delete_resp.status().is_success(),
        "DELETE /v1/vms/vm-otel-1 failed: {}",
        delete_resp.status()
    );

    let spans = capture.spans();
    let create_http = spans
        .iter()
        .find(|s| s.name == "POST /v1/vms")
        .unwrap_or_else(|| panic!("missing POST /v1/vms server span in {spans:?}"));
    assert_eq!(create_http.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(create_http.parent_span_id, SYNTHETIC_PARENT_SPAN_ID);
    assert_eq!(create_http.kind, "Server");
    assert_eq!(create_http.attr("http.route"), Some("/v1/vms"));
    assert_eq!(create_http.attr("http.response.status_code"), Some("201"));

    let create_vm_span = spans
        .iter()
        .find(|s| s.name == "metal_worker.create_vm")
        .unwrap_or_else(|| panic!("missing metal_worker.create_vm child span in {spans:?}"));
    assert_eq!(create_vm_span.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(create_vm_span.parent_span_id, create_http.span_id);
    assert_eq!(create_vm_span.attr("vm_id"), Some("vm-otel-1"));

    let delete_http = spans
        .iter()
        .find(|s| s.name == "DELETE /v1/vms/{vm_id}")
        .unwrap_or_else(|| panic!("missing low-cardinality DELETE route span in {spans:?}"));
    assert_eq!(delete_http.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(delete_http.parent_span_id, SYNTHETIC_PARENT_SPAN_ID);
    assert_eq!(delete_http.attr("http.route"), Some("/v1/vms/{vm_id}"));

    let destroy_span = spans
        .iter()
        .find(|s| s.name == "metal_worker.destroy_vm" || s.name == "metal_worker.destroy_vm_async")
        .unwrap_or_else(|| panic!("missing destroy child span in {spans:?}"));
    assert_eq!(destroy_span.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(destroy_span.parent_span_id, delete_http.span_id);

    assert_no_secret_in_spans(
        &spans,
        &[
            SYNTHETIC_BEARER,
            SYNTHETIC_DAEMON_TOKEN,
            SYNTHETIC_EGRESS_TOKEN,
        ],
    );
}

#[tokio::test]
async fn init_without_otlp_endpoint_is_graceful_noop() {
    let _otel_lock = OTEL_GLOBAL_LOCK.lock().await;
    for raw in [None, Some(""), Some("none"), Some("off"), Some("not-a-url")] {
        let guard = codewire_server_core::obs::init_with_traces_for_service(
            "codewire-metal-worker",
            raw,
            "info",
        )
        .expect("init with disabled or invalid endpoint must no-op cleanly");
        assert!(
            !guard.exporting(),
            "endpoint {raw:?} must not start an exporter"
        );
        guard.shutdown().await;
    }
}

#[tokio::test]
async fn init_with_otlp_endpoint_builds_and_shuts_down_cleanly() {
    let _otel_lock = OTEL_GLOBAL_LOCK.lock().await;
    // Runs on a multi-thread runtime (or current-thread with spawn_blocking
    // shutdown) against an unreachable local endpoint: OTLP exporter builds
    // lazily without blocking startup, and shutdown flushes cleanly within the
    // bounded timeout.
    let start = std::time::Instant::now();
    let guard = codewire_server_core::obs::init_with_traces_for_service(
        "codewire-metal-worker",
        Some("http://127.0.0.1:4317"),
        "info",
    )
    .expect("init with endpoint must succeed");
    // In a shared test process a prior test may have already installed a
    // global subscriber; either way init + shutdown must succeed cleanly.
    guard.shutdown().await;
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "init + shutdown against unreachable endpoint must stay bounded, took {:?}",
        start.elapsed()
    );
}
