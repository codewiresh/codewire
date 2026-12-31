//! Axum HTTP/2 internal control API for `cw-metal-worker` (#8109).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use codewire_tls::TlsPeer;
use futures::StreamExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

use crate::admission::PROMETHEUS_CONTENT_TYPE;
use crate::credentials::constant_time_token_eq;
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, VmVsockTarget};
use crate::migration::{
    AbortMigrationRequest, CommitMigrationRequest, CommitMigrationResponse, GcFencedSourceRequest,
    OverlayRoutesResponse, PrepareMigrationRequest, PrepareMigrationResponse,
    QuiesceAndFenceRequest, RemoveOverlayRouteRequest, SourceFenceReceipt, SyncOverlayRouteRequest,
    TransferMigrationRequest, TransferMigrationResponse,
};
use crate::mtls::{AuthorizedMtlsPeer, MtlsAuthorizer, MtlsCallerRole};
use crate::overlay::OverlayRouteEntry;
use crate::telemetry::{
    QuarantineVmRequest, QuarantineVmResponse, ThrottleVmRequest, ThrottleVmResponse,
    UnquarantineVmRequest, VmTelemetrySnapshot,
};
use crate::types::{
    AttestRequest, AttestResponse, CaptureRecord, ClearCaptureRequest, CreateCaptureRequest,
    CreateVmRequest, GrowDiskRequest, GrowDiskResponse, HOSTED_DAEMON_INGRESS_VSOCK_PORT,
    HOSTED_SSH_INGRESS_VSOCK_PORT, METAL_TUNNEL_PROTOCOL, NodeCapacity, ReplaceVmRequest,
    ReplaceVmResponse, ResizeVmRequest, SetDesiredSizeRequest, SetRestoreGenerationRequest,
    SnapshotVmRequest, SnapshotVmResponse, StartVmRequest, VmRecord,
};
use crate::uffd::{CHUNK_SHA256_HEADER, ChunkManifest, SNAPSHOT_ORG_HEADER, UffdPagerStats};
use crate::uffd_peer::{DemandFaultRequest, DemandFaultResponse};
use crate::uffd_r2::{UploadSnapshotR2Request, UploadSnapshotR2Response};

/// Default TCP port for the `cw-metal-worker` internal control API.
pub const DEFAULT_CONTROL_API_PORT: u16 = 9_443;

/// Resolve the control API listener address, ensuring `cw-metal-worker` binds
/// strictly to the Pod IP and never exposes the control API on `127.0.0.1` or
/// `0.0.0.0` / `::`.
///
/// When `explicit_listen_addr` has an unspecified IP (`0.0.0.0` / `::`) and a
/// routable `pod_ip` is present, upgrades the bind IP to `pod_ip` so existing
/// manifests transition safely off loopback. Fails closed if the resolved
/// address is unspecified or (unless `allow_loopback` is explicitly set for
/// local tests) loopback.
pub fn resolve_control_listen_addr(
    explicit_listen_addr: Option<SocketAddr>,
    pod_ip: Option<IpAddr>,
    allow_loopback: bool,
) -> Result<SocketAddr, WorkerError> {
    let valid_pod_ip = pod_ip.filter(|ip| !ip.is_unspecified() && !ip.is_loopback());

    match explicit_listen_addr {
        Some(addr) if addr.ip().is_unspecified() => {
            if let Some(ip) = valid_pod_ip {
                Ok(SocketAddr::new(ip, addr.port()))
            } else {
                Err(WorkerError::InvalidRequest(format!(
                    "refusing to bind cw-metal-worker control API on unspecified address {addr}; set CW_METAL_LISTEN_ADDR or POD_IP to the Pod IP"
                )))
            }
        }
        Some(addr) if addr.ip().is_loopback() => {
            if allow_loopback {
                Ok(addr)
            } else {
                Err(WorkerError::InvalidRequest(format!(
                    "refusing to bind cw-metal-worker control API on loopback address {addr}; bind to the Pod IP via CW_METAL_LISTEN_ADDR or POD_IP"
                )))
            }
        }
        Some(addr) => Ok(addr),
        None => {
            if let Some(ip) = valid_pod_ip {
                Ok(SocketAddr::new(ip, DEFAULT_CONTROL_API_PORT))
            } else {
                Err(WorkerError::InvalidRequest(
                    "CW_METAL_LISTEN_ADDR or POD_IP must be set to a non-loopback, non-unspecified Pod IP"
                        .into(),
                ))
            }
        }
    }
}

#[derive(Clone)]
pub struct ServerState {
    pub manager: Arc<MetalVmManager>,
    pub auth_token: Arc<String>,
}

fn build_control_plane_routes() -> Router<ServerState> {
    Router::new()
        .route("/v1/capacity", get(capacity))
        .route("/v1/capacity/watch", get(watch_capacity))
        .route("/v1/node/cordon", post(cordon_node))
        .route("/v1/node/uncordon", post(uncordon_node))
        .route("/v1/telemetry", get(list_telemetry))
        .route("/v1/vms", get(list_vms).post(create_vm))
        .route("/v1/vms/{vm_id}", get(get_vm).delete(destroy_vm))
        .route("/v1/vms/{vm_id}/telemetry", get(get_vm_telemetry))
        .route("/v1/vms/{vm_id}/throttle", post(throttle_vm))
        .route("/v1/vms/{vm_id}/quarantine", post(quarantine_vm))
        .route("/v1/vms/{vm_id}/unquarantine", post(unquarantine_vm))
        .route("/v1/vms/{vm_id}/stop", post(stop_vm))
        .route("/v1/vms/{vm_id}/start", post(start_vm))
        .route("/v1/vms/{vm_id}/suspend", post(suspend_vm))
        .route("/v1/vms/{vm_id}/resume", post(resume_vm))
        .route("/v1/vms/{vm_id}/desired-size", post(set_desired_size))
        .route("/v1/vms/{vm_id}/resize", post(resize_vm))
        .route("/v1/vms/{vm_id}/grow-disk", post(grow_disk))
        .route("/v1/vms/{vm_id}/replace", post(replace_vm))
        .route(
            "/v1/vms/{vm_id}/restore-generation",
            post(set_restore_generation),
        )
        .route("/v1/vms/{vm_id}/logs", get(get_vm_logs))
        .route("/v1/vms/{vm_id}/runtime-logs", get(get_runtime_logs))
        .route("/v1/vms/{vm_id}/snapshot", post(snapshot_vm))
        .route("/v1/vms/{vm_id}/connect/{target}", get(connect_vm_tunnel))
        .route("/v1/vms/{vm_id}/tunnel/{target}", post(tunnel_vm_h2))
        .route("/v1/vms/{vm_id}/uffd/stats", get(get_vm_uffd_stats))
        .route("/v1/vms/{vm_id}/uffd/fault", post(post_vm_uffd_fault))
        .route("/v1/vms/{vm_id}/migrate/prepare", post(prepare_migration))
        .route("/v1/vms/{vm_id}/migrate/transfer", post(transfer_migration))
        .route(
            "/v1/vms/{vm_id}/migrate/quiesce-and-fence",
            post(quiesce_and_fence_migration),
        )
        .route("/v1/vms/{vm_id}/migrate/fence", get(get_migration_fence))
        .route("/v1/vms/{vm_id}/migrate/gc", post(gc_migration_source))
        .route("/v1/vms/{vm_id}/migrate/commit", post(commit_migration))
        .route("/v1/vms/{vm_id}/migrate/abort", post(abort_migration))
        .route(
            "/v1/overlay/routes",
            get(list_overlay_routes).post(sync_overlay_route),
        )
        .route("/v1/overlay/routes/remove", post(remove_overlay_route))
        .route("/v1/snapshots/{snapshot_id}", delete(delete_snapshot))
        .route(
            "/v1/snapshots/{snapshot_id}/upload-r2",
            post(upload_snapshot_r2),
        )
        .route("/v1/captures", post(create_capture))
        .route(
            "/v1/captures/{capture_name}",
            get(get_capture).delete(delete_capture),
        )
        .route("/v1/captures/{capture_name}/clear", post(clear_capture))
        .route(
            "/v1/captures/{capture_name}/stop-clearing",
            post(stop_capture_clearing),
        )
        .route("/v1/captures/{capture_name}/promote", post(promote_capture))
        .route(
            "/v1/captures/{capture_name}/upload-r2",
            post(upload_capture_disk_r2),
        )
        .route(
            "/v1/captures/{capture_name}/hydrate-r2",
            post(hydrate_capture_disk_r2),
        )
        .route("/v1/volumes", post(ensure_volume))
        .route(
            "/v1/volumes/{volume_id}",
            get(get_volume).delete(delete_volume),
        )
        .route("/v1/attest", post(attest_vm))
}

fn build_peer_snapshot_routes() -> Router<ServerState> {
    Router::new()
        .route(
            "/v1/snapshots/{snapshot_id}/manifest",
            get(get_snapshot_manifest),
        )
        .route(
            "/v1/snapshots/{snapshot_id}/chunks/{chunk_index}",
            get(get_snapshot_chunk),
        )
        .route("/v1/erofs/records/{image_key}", get(get_peer_erofs_record))
        .route("/v1/erofs/layers/{digest}", get(get_peer_erofs_layer))
}

/// Paths that never start a trace: liveness/readiness probes, Prometheus
/// scrapes, long-lived capacity watch streams, and background telemetry polls.
fn is_untraced_metal_path(path: &str) -> bool {
    codewire_server_core::obs::untraced_path(path)
        || matches!(
            path,
            "/v1/healthz" | "/v1/readyz" | "/v1/capacity/watch" | "/v1/telemetry"
        )
}

/// Per-request OpenTelemetry server span middleware for `cw-metal-worker`.
///
/// Uses Axum's [`MatchedPath`] for low-cardinality `otel.name` / `http.route`
/// attributes (never raw paths containing VM IDs or query strings) and
/// continues an incoming W3C `traceparent`/`tracestate` when trace export is
/// active.
async fn trace_http_request(req: Request, next: Next) -> Response {
    use tracing::Instrument as _;

    let path = req.uri().path();
    if is_untraced_metal_path(path) {
        return next.run(req).await;
    }
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| path.to_owned());
    let method = req.method().clone();
    let span = tracing::debug_span!(
        "metal_worker.http",
        http.request.method = %method,
        http.route = %route,
        http.response.status_code = tracing::field::Empty,
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
    );
    codewire_server_core::obs::attach_http_parent(&span, req.headers());
    let response = next.run(req).instrument(span.clone()).await;
    let status = response.status();
    span.record("http.response.status_code", i64::from(status.as_u16()));
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    response
}

/// Build the `cw-metal-worker` HTTP router with mandatory mTLS client
/// certificate verification and caller SAN role authorization on every control
/// endpoint except `GET /v1/healthz` (which kubelet probes without a client
/// certificate). `GET /metrics` is served separately via [`build_metrics_router`].
pub fn build_mtls_router(state: ServerState, authorizer: MtlsAuthorizer) -> Router {
    let authorizer = Arc::new(authorizer);
    let control_plane = build_control_plane_routes()
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&authorizer),
            require_control_plane_mtls,
        ))
        .route_layer(middleware::from_fn(trace_http_request))
        .with_state(state.clone());
    let peer_snapshot = build_peer_snapshot_routes()
        .route_layer(middleware::from_fn_with_state(
            authorizer,
            require_peer_or_control_mtls,
        ))
        .route_layer(middleware::from_fn(trace_http_request))
        .with_state(state.clone());

    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/readyz", get(readyz).with_state(state))
        .merge(control_plane)
        .merge(peer_snapshot)
}

fn resolve_mtls_role(
    authorizer: &MtlsAuthorizer,
    req: &Request,
) -> Result<MtlsCallerRole, WorkerError> {
    if let Some(ConnectInfo(cached)) = req.extensions().get::<ConnectInfo<AuthorizedMtlsPeer>>() {
        return cached
            .role
            .clone()
            .map_err(crate::mtls::AuthorizedMtlsError::into_worker_error);
    }
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<TlsPeer>>() else {
        return Err(WorkerError::Unauthorized);
    };
    authorizer.authorize_peer(peer)
}

async fn require_control_plane_mtls(
    State(authorizer): State<Arc<MtlsAuthorizer>>,
    req: Request,
    next: Next,
) -> Response {
    match resolve_mtls_role(&authorizer, &req) {
        Ok(MtlsCallerRole::ControlPlane) => next.run(req).await,
        Ok(MtlsCallerRole::PeerWorker) => WorkerError::Forbidden(
            "peer worker mTLS identity is not permitted on control-plane routes".to_owned(),
        )
        .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn require_peer_or_control_mtls(
    State(authorizer): State<Arc<MtlsAuthorizer>>,
    req: Request,
    next: Next,
) -> Response {
    match resolve_mtls_role(&authorizer, &req) {
        Ok(MtlsCallerRole::ControlPlane | MtlsCallerRole::PeerWorker) => next.run(req).await,
        Err(err) => err.into_response(),
    }
}

/// Build the dedicated Prometheus metrics router serving only `GET /metrics`
/// on its own listener port (off the control API port).
pub fn build_metrics_router(state: ServerState) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .with_state(state)
}

/// Build the `cw-metal-worker` plaintext control API router (dev/test only).
/// `GET /metrics` is served separately via [`build_metrics_router`].
pub fn build_router(state: ServerState) -> Router {
    let readyz_state = state.clone();
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/readyz", get(readyz).with_state(readyz_state))
        .merge(
            build_control_plane_routes()
                .merge(build_peer_snapshot_routes())
                .route_layer(middleware::from_fn(trace_http_request))
                .with_state(state),
        )
}

fn require_auth(headers: &HeaderMap, expected: &str) -> Result<(), WorkerError> {
    let header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(WorkerError::Unauthorized)?;
    let presented = header
        .strip_prefix("Bearer ")
        .ok_or(WorkerError::Unauthorized)?;
    if !constant_time_token_eq(expected, presented) {
        return Err(WorkerError::Unauthorized);
    }
    Ok(())
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn readyz(State(state): State<ServerState>) -> Response {
    let readiness = state.manager.warm_pool_readiness();
    let status = if readiness.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(readiness)).into_response()
}

async fn metrics(State(state): State<ServerState>) -> Result<Response, WorkerError> {
    let body = state.manager.render_metrics()?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
        .into_response())
}

async fn capacity(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<NodeCapacity>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.capacity_async().await))
}

const CAPACITY_WATCH_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

/// Event-driven NDJSON stream of [`NodeCapacity`] snapshots over the persistent
/// H2 control connection (#8837, #9048). Emits an immediate snapshot on
/// connect, pushes immediately via `tokio::sync::watch` whenever worker
/// capacity/cordon state changes (zero 200 ms polling and zero 3 s stream
/// reconnect churn), and sends a lightweight 1 s keepalive heartbeat until the
/// client disconnects or worker shutdown is signaled.
async fn watch_capacity(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Response, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let mut change_rx = state.manager.subscribe_capacity_changes();
    let mut shutdown_rx = state.manager.subscribe_shutdown();
    let initial = state.manager.capacity_async().await;
    let initial_line = encode_capacity_ndjson(&initial)?;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(8);
    // Channel has capacity 8 and was just created; send cannot fail unless rx dropped.
    let _ = tx.try_send(Ok(initial_line));

    let manager = Arc::clone(&state.manager);
    tokio::spawn(async move {
        let mut last = initial;
        let mut heartbeat = tokio::time::interval(CAPACITY_WATCH_HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first tick (we already sent the initial snapshot).
        heartbeat.tick().await;
        loop {
            let force_heartbeat = tokio::select! {
                () = tx.closed() => break,
                _ = shutdown_rx.changed() => break,
                changed = change_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    false
                }
                _ = heartbeat.tick() => true,
            };
            let current = manager.capacity();
            if force_heartbeat || current != last {
                let Ok(line) = encode_capacity_ndjson(&current) else {
                    break;
                };
                if tx.send(Ok(line)).await.is_err() {
                    break;
                }
                last = current;
                heartbeat.reset();
            }
        }
    });

    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok((
        StatusCode::OK,
        resp_headers,
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}

fn encode_capacity_ndjson(cap: &NodeCapacity) -> Result<axum::body::Bytes, WorkerError> {
    let mut buf = serde_json::to_vec(cap).map_err(|err| {
        WorkerError::Io(std::io::Error::other(format!(
            "encode capacity watch snapshot: {err}"
        )))
    })?;
    buf.push(b'\n');
    Ok(axum::body::Bytes::from(buf))
}

async fn cordon_node(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<crate::types::NodeCordonResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.cordon_node().await))
}

async fn uncordon_node(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<crate::types::NodeCordonResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.uncordon_node()))
}

async fn list_telemetry(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<Vec<VmTelemetrySnapshot>>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.poll_telemetry_once().await))
}

async fn get_vm_telemetry(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<VmTelemetrySnapshot>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.vm_telemetry(&vm_id).await?))
}

async fn throttle_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<ThrottleVmRequest>,
) -> Result<Json<ThrottleVmResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.throttle_vm(&vm_id, req)?))
}

async fn quarantine_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<QuarantineVmRequest>,
) -> Result<Json<QuarantineVmResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.quarantine_vm(&vm_id, req).await?))
}

async fn unquarantine_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<UnquarantineVmRequest>,
) -> Result<Json<QuarantineVmResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.unquarantine_vm(&vm_id, req).await?))
}

async fn list_vms(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<Vec<VmRecord>>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.list_vms()))
}

#[derive(Debug, Default, serde::Deserialize)]
struct CreateVmQuery {
    #[serde(default)]
    sync_live_restore: bool,
}

async fn create_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(query): Query<CreateVmQuery>,
    Json(req): Json<CreateVmRequest>,
) -> Result<(StatusCode, Json<VmRecord>), WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let record = state
        .manager
        .create_vm_for_http_with_sync(req, query.sync_live_restore)
        .await?;
    Ok((StatusCode::CREATED, Json(record)))
}

async fn get_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.get_vm(&vm_id)?))
}

#[derive(Debug, Default, serde::Deserialize)]
struct AsyncActionQuery {
    #[serde(default, rename = "async")]
    async_mode: bool,
}

async fn stop_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Query(query): Query<AsyncActionQuery>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    if query.async_mode {
        Ok(Json(state.manager.start_stop_vm_async(&vm_id)?))
    } else {
        Ok(Json(state.manager.stop_vm(&vm_id).await?))
    }
}

async fn start_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Query(query): Query<AsyncActionQuery>,
    body: axum::body::Bytes,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let req: StartVmRequest = if body.is_empty() {
        StartVmRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| WorkerError::InvalidRequest(format!("invalid start_vm JSON: {err}")))?
    };
    if query.async_mode {
        Ok(Json(state.manager.start_vm_async_with_confidential(
            &vm_id,
            req.confidential,
        )?))
    } else {
        Ok(Json(
            state
                .manager
                .start_vm_with_confidential(&vm_id, req.confidential)
                .await?,
        ))
    }
}

async fn suspend_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.suspend_vm(&vm_id).await?))
}

async fn resume_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.resume_vm(&vm_id).await?))
}

async fn set_desired_size(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<SetDesiredSizeRequest>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.set_desired_size(&vm_id, req)?))
}

async fn resize_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<ResizeVmRequest>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.resize_vm(&vm_id, req).await?))
}

async fn grow_disk(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<GrowDiskRequest>,
) -> Result<Json<GrowDiskResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.grow_disk(&vm_id, req).await?))
}

async fn replace_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Query(query): Query<AsyncActionQuery>,
    Json(req): Json<ReplaceVmRequest>,
) -> Result<Json<ReplaceVmResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    if query.async_mode {
        Ok(Json(state.manager.replace_vm_async(&vm_id, req)?))
    } else {
        Ok(Json(state.manager.replace_vm(&vm_id, req).await?))
    }
}

async fn set_restore_generation(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<SetRestoreGenerationRequest>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state
        .manager
        .set_restore_generation(&vm_id, req.restore_generation)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
struct VmLogsQuery {
    #[serde(default = "default_vm_logs_tail")]
    tail: usize,
    #[serde(default = "default_vm_logs_max_bytes")]
    max_bytes: usize,
}

fn default_vm_logs_tail() -> usize {
    crate::vm_logs::DEFAULT_VM_LOG_TAIL_LINES
}

fn default_vm_logs_max_bytes() -> usize {
    crate::vm_logs::MAX_VM_LOG_BYTES
}

async fn get_vm_logs(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Query(query): Query<VmLogsQuery>,
) -> Result<Response, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let bytes = state.manager.vm_logs(
        &vm_id,
        query.tail.min(crate::vm_logs::MAX_VM_LOG_TAIL_LINES),
        query.max_bytes.min(crate::vm_logs::MAX_VM_LOG_BYTES),
    )?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    Ok((StatusCode::OK, resp_headers, bytes).into_response())
}

#[derive(serde::Deserialize)]
struct RuntimeLogsQuery {
    #[serde(default = "default_runtime_logs_since_secs")]
    since_secs: u64,
    #[serde(default = "default_runtime_logs_limit_bytes")]
    limit_bytes: usize,
}

fn default_runtime_logs_since_secs() -> u64 {
    120
}

fn default_runtime_logs_limit_bytes() -> usize {
    8 * 1024 * 1024
}

async fn get_runtime_logs(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Query(query): Query<RuntimeLogsQuery>,
) -> Result<Response, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let bytes = state.manager.runtime_logs_since(
        &vm_id,
        Duration::from_secs(query.since_secs.min(86_400)),
        query.limit_bytes.min(8 * 1024 * 1024),
    )?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    Ok((StatusCode::OK, resp_headers, bytes).into_response())
}

async fn snapshot_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<SnapshotVmRequest>,
) -> Result<(StatusCode, Json<SnapshotVmResponse>), WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let resp = state.manager.snapshot_vm(&vm_id, req).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn delete_snapshot(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state.manager.delete_snapshot(&snapshot_id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, serde::Deserialize)]
struct DeleteCaptureQuery {
    #[serde(default)]
    keep_kept: bool,
}

async fn create_capture(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateCaptureRequest>,
) -> Result<(StatusCode, Json<CaptureRecord>), WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let record = state.manager.create_capture(req).await?;
    let status = if record.already_exists {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(record)))
}

async fn get_capture(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
) -> Result<Json<CaptureRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.get_capture(&capture_name)?))
}

async fn clear_capture(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
    Json(req): Json<ClearCaptureRequest>,
) -> Result<Json<CaptureRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state.manager.start_capture_clearing(&capture_name, req)?,
    ))
}

async fn stop_capture_clearing(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state.manager.stop_capture_clearing(&capture_name).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn promote_capture(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
) -> Result<Json<CaptureRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.promote_capture(&capture_name)?))
}

async fn upload_capture_disk_r2(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
    Json(req): Json<crate::types::UploadCaptureDiskR2Request>,
) -> Result<Json<crate::types::UploadCaptureDiskR2Response>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state
            .manager
            .upload_capture_disk_to_r2(&capture_name, &req)
            .await?,
    ))
}

async fn hydrate_capture_disk_r2(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
    Json(req): Json<crate::types::HydrateCaptureDiskR2Request>,
) -> Result<Json<CaptureRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state
            .manager
            .hydrate_capture_disk_from_r2(&capture_name, &req)
            .await?,
    ))
}

async fn delete_capture(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(capture_name): Path<String>,
    Query(query): Query<DeleteCaptureQuery>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state
        .manager
        .delete_capture(&capture_name, query.keep_kept)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_vm_uffd_stats(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<UffdPagerStats>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.vm_uffd_stats(&vm_id)?))
}

async fn post_vm_uffd_fault(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<DemandFaultRequest>,
) -> Result<Json<DemandFaultResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state
            .manager
            .handle_vm_uffd_fault(&vm_id, req.guest_offset)
            .await?,
    ))
}

#[derive(serde::Deserialize, Default)]
struct DestroyVmQuery {
    #[serde(default, rename = "async")]
    async_teardown: bool,
}

async fn destroy_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Query(query): Query<DestroyVmQuery>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    if query.async_teardown {
        if state.manager.destroy_vm_async(&vm_id).await? {
            return Ok(StatusCode::ACCEPTED);
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    state.manager.destroy_vm(&vm_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn attest_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<AttestRequest>,
) -> Result<Json<AttestResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.attest_vm(&req)?))
}

async fn prepare_migration(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(mut req): Json<PrepareMigrationRequest>,
) -> Result<(StatusCode, Json<PrepareMigrationResponse>), WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    if req.vm_id != vm_id {
        return Err(WorkerError::InvalidRequest(format!(
            "path vm_id {vm_id:?} does not match body vm_id {:?}",
            req.vm_id
        )));
    }
    req.vm_id = vm_id;
    let resp = state.manager.prepare_migration_target(req).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn transfer_migration(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<TransferMigrationRequest>,
) -> Result<Json<TransferMigrationResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state.manager.transfer_migration_source(&vm_id, req).await?,
    ))
}

async fn quiesce_and_fence_migration(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<QuiesceAndFenceRequest>,
) -> Result<Json<SourceFenceReceipt>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state.manager.quiesce_and_fence_source(&vm_id, req).await?,
    ))
}

async fn get_migration_fence(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<SourceFenceReceipt>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    match state.manager.get_fence_receipt(&vm_id)? {
        Some(receipt) => Ok(Json(receipt)),
        None => Err(WorkerError::NotFound(vm_id)),
    }
}

async fn gc_migration_source(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<GcFencedSourceRequest>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state.manager.gc_fenced_source(&vm_id, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn commit_migration(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<CommitMigrationRequest>,
) -> Result<Json<CommitMigrationResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(
        state.manager.commit_migration_target(&vm_id, req).await?,
    ))
}

async fn abort_migration(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
    Json(req): Json<AbortMigrationRequest>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state.manager.abort_migration_target(&vm_id, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_overlay_routes(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<OverlayRoutesResponse>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.list_overlay_routes()))
}

async fn sync_overlay_route(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<SyncOverlayRouteRequest>,
) -> Result<Json<OverlayRouteEntry>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.sync_overlay_route(req)?))
}

async fn remove_overlay_route(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<RemoveOverlayRouteRequest>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state.manager.remove_overlay_route(req)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ensure_volume(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<crate::volumes::EnsureVolumeRequest>,
) -> Result<(StatusCode, Json<crate::volumes::WorkerVolumeInfo>), WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let info = state.manager.ensure_volume(&req)?;
    Ok((StatusCode::CREATED, Json(info)))
}

async fn get_volume(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(volume_id): Path<String>,
) -> Result<Json<crate::volumes::WorkerVolumeInfo>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let info = state.manager.get_volume(&volume_id)?;
    Ok(Json(info))
}

async fn delete_volume(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(volume_id): Path<String>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    state.manager.delete_volume(&volume_id)?;
    Ok(StatusCode::NO_CONTENT)
}

fn require_org_header(headers: &HeaderMap) -> Result<&str, WorkerError> {
    let org = headers
        .get(SNAPSHOT_ORG_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            WorkerError::InvalidRequest(format!("missing required {SNAPSHOT_ORG_HEADER} header"))
        })?;
    Ok(org)
}

async fn get_snapshot_manifest(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
) -> Result<Json<ChunkManifest>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let org_id = require_org_header(&headers)?;
    Ok(Json(
        state.manager.get_snapshot_manifest(org_id, &snapshot_id)?,
    ))
}

async fn get_snapshot_chunk(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((snapshot_id, chunk_index)): Path<(String, u32)>,
) -> Result<Response, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let org_id = require_org_header(&headers)?;
    let (bytes, sha256_hex) =
        state
            .manager
            .fetch_snapshot_chunk(org_id, &snapshot_id, chunk_index)?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(val) = HeaderValue::from_str(&sha256_hex) {
        resp_headers.insert(HeaderName::from_static(CHUNK_SHA256_HEADER), val);
    }
    let wants_cwufd02 = headers
        .get(crate::uffd_peer::CHUNK_ENCODING_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case(crate::uffd_peer::CHUNK_ENCODING_CWUFD02));
    let payload = if wants_cwufd02 {
        resp_headers.insert(
            HeaderName::from_static(crate::uffd_peer::CHUNK_ENCODING_HEADER),
            HeaderValue::from_static(crate::uffd_peer::CHUNK_ENCODING_CWUFD02),
        );
        tokio::task::spawn_blocking(move || crate::uffd_peer::encode_peer_chunk_cwufd02(&bytes))
            .await
            .map_err(|err| {
                WorkerError::Uffd(format!("encode CWUFD02 peer chunk task failed: {err}"))
            })??
    } else {
        bytes
    };
    Ok((StatusCode::OK, resp_headers, payload).into_response())
}

async fn get_peer_erofs_record(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(image_key): Path<String>,
) -> Result<Response, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let manager = Arc::clone(&state.manager);
    let (body, sha256_hex) =
        tokio::task::spawn_blocking(move || manager.load_peer_erofs_record(&image_key))
            .await
            .map_err(|err| {
                WorkerError::Vmm(format!("load peer EROFS record task failed: {err}"))
            })??;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(val) = HeaderValue::from_str(&sha256_hex) {
        resp_headers.insert(
            HeaderName::from_static(crate::erofs_peer::EROFS_SHA256_HEADER),
            val,
        );
    }
    Ok((StatusCode::OK, resp_headers, body).into_response())
}

async fn get_peer_erofs_layer(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(digest): Path<String>,
) -> Result<Response, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let manager = Arc::clone(&state.manager);
    let digest_for_open = digest.clone();
    let verified =
        tokio::task::spawn_blocking(move || manager.open_peer_erofs_layer(&digest_for_open))
            .await
            .map_err(|err| {
                WorkerError::Vmm(format!("open peer EROFS layer task failed: {err}"))
            })??;
    crate::erofs_peer::build_streaming_layer_response(&digest, verified)
}

const VSOCK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_VSOCK_HANDSHAKE_LINE_BYTES: usize = 128;

pub(crate) async fn open_hybrid_vsock(
    target: &VmVsockTarget,
    port: u32,
) -> Result<UnixStream, WorkerError> {
    #[cfg(target_os = "linux")]
    crate::fs_guard::verify_path_within_root_no_symlinks(&target.root_dir, &target.socket_path)?;

    let connect_fut = async {
        let mut stream = UnixStream::connect(&target.socket_path)
            .await
            .map_err(|err| {
                WorkerError::Vmm(format!(
                    "connect VM vsock socket {}: {err}",
                    target.socket_path.display()
                ))
            })?;
        #[cfg(target_os = "linux")]
        crate::fs_guard::verify_unix_stream_peer_uid(&stream, target.expected_uid)?;

        let req = format!("CONNECT {port}\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|err| WorkerError::Vmm(format!("write vsock CONNECT {port}: {err}")))?;
        let line = read_vsock_handshake_line(&mut stream).await?;
        let reply = String::from_utf8_lossy(&line);
        if !reply.starts_with("OK ") {
            return Err(WorkerError::Vmm(format!(
                "VM vsock rejected CONNECT {port}: {reply}"
            )));
        }
        Ok(stream)
    };
    tokio::time::timeout(VSOCK_HANDSHAKE_TIMEOUT, connect_fut)
        .await
        .map_err(|_| WorkerError::Vmm(format!("timed out connecting VM vsock port {port}")))?
}

/// Read the hybrid-vsock `"OK <port>\n"` handshake line without consuming any
/// subsequent guest banner bytes (e.g. `SSH-2.0-...`) that may already be
/// queued in the socket buffer.
///
/// On Linux, peeks with `MSG_PEEK | MSG_DONTWAIT` and drains exact byte counts
/// via `read_exact` (2 syscalls in the common case instead of 1 `read()` per
/// byte). Any pre-newline fragment is drained immediately so `readable().await`
/// never busy-spins on fragmented writes.
#[cfg(target_os = "linux")]
async fn read_vsock_handshake_line(stream: &mut UnixStream) -> Result<Vec<u8>, WorkerError> {
    let mut line = Vec::with_capacity(32);
    let mut peek_buf = [0_u8; MAX_VSOCK_HANDSHAKE_LINE_BYTES + 1];
    loop {
        stream
            .readable()
            .await
            .map_err(|err| WorkerError::Vmm(format!("wait vsock handshake readable: {err}")))?;
        let peeked = match stream.try_io(tokio::io::Interest::READABLE, || {
            crate::fs_guard::peek_unix_stream_nonblocking(stream, &mut peek_buf)
        }) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => {
                return Err(WorkerError::Vmm(format!("peek vsock handshake: {err}")));
            }
        };
        if peeked == 0 {
            return Err(WorkerError::Vmm(
                "VM vsock socket closed before handshake completed".into(),
            ));
        }

        let remaining_budget = MAX_VSOCK_HANDSHAKE_LINE_BYTES - line.len();
        if let Some(nl_pos) = peek_buf[..peeked].iter().position(|&b| b == b'\n') {
            if nl_pos > remaining_budget {
                return Err(WorkerError::Vmm(
                    "VM vsock handshake response exceeded maximum length".into(),
                ));
            }
            line.extend_from_slice(&peek_buf[..nl_pos]);
            let consume_len = nl_pos + 1;
            stream
                .read_exact(&mut peek_buf[..consume_len])
                .await
                .map_err(|err| WorkerError::Vmm(format!("read vsock handshake: {err}")))?;
            return Ok(line);
        }

        if peeked > remaining_budget {
            return Err(WorkerError::Vmm(
                "VM vsock handshake response exceeded maximum length".into(),
            ));
        }
        // Drain the pre-newline fragment so epoll sleeps until more bytes arrive.
        stream
            .read_exact(&mut peek_buf[..peeked])
            .await
            .map_err(|err| WorkerError::Vmm(format!("read vsock handshake: {err}")))?;
        line.extend_from_slice(&peek_buf[..peeked]);
    }
}

#[cfg(not(target_os = "linux"))]
async fn read_vsock_handshake_line(stream: &mut UnixStream) -> Result<Vec<u8>, WorkerError> {
    let mut line = Vec::with_capacity(32);
    let mut byte = [0_u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|err| WorkerError::Vmm(format!("read vsock handshake: {err}")))?;
        if n == 0 {
            return Err(WorkerError::Vmm(
                "VM vsock socket closed before handshake completed".into(),
            ));
        }
        if byte[0] == b'\n' {
            return Ok(line);
        }
        if line.len() >= MAX_VSOCK_HANDSHAKE_LINE_BYTES {
            return Err(WorkerError::Vmm(
                "VM vsock handshake response exceeded maximum length".into(),
            ));
        }
        line.push(byte[0]);
    }
}

async fn resolve_and_open_vm_vsock(
    state: &ServerState,
    vm_id: &str,
    target: &str,
) -> Result<UnixStream, WorkerError> {
    let vsock_port = match target {
        "daemon" => HOSTED_DAEMON_INGRESS_VSOCK_PORT,
        "exec" => {
            if state.manager.is_vm_confidential(vm_id)? {
                return Err(WorkerError::InvalidRequest(
                    "direct host exec tunnel is disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"
                        .into(),
                ));
            }
            HOSTED_DAEMON_INGRESS_VSOCK_PORT
        }
        "ssh" => {
            if state.manager.is_vm_confidential(vm_id)? {
                return Err(WorkerError::InvalidRequest(
                    "direct host SSH tunnel is disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"
                        .into(),
                ));
            }
            HOSTED_SSH_INGRESS_VSOCK_PORT
        }
        other => {
            return Err(WorkerError::InvalidRequest(format!(
                "unsupported tunnel target {other:?}; expected \"daemon\", \"exec\", or \"ssh\""
            )));
        }
    };
    // Wake a directly-paused (non-confidential, non-migrating) VM BEFORE
    // checking `vm_vsock_target`, which requires `VmPhase::Running`.
    state.manager.wake_vm_if_paused(vm_id).await?;
    let vsock_target = state.manager.vm_vsock_target(vm_id)?;
    match open_hybrid_vsock(&vsock_target, vsock_port).await {
        Ok(stream) => Ok(stream),
        Err(first_err) => {
            if state.manager.wake_vm_force(vm_id).await.is_ok() {
                open_hybrid_vsock(&vsock_target, vsock_port)
                    .await
                    .map_err(|_| first_err)
            } else {
                Err(first_err)
            }
        }
    }
}

async fn connect_vm_tunnel(
    State(state): State<ServerState>,
    Path((vm_id, target)): Path<(String, String)>,
    req: Request,
) -> Result<Response, WorkerError> {
    require_auth(req.headers(), &state.auth_token)?;
    let upgrade_proto = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or_default();
    if !upgrade_proto.eq_ignore_ascii_case(METAL_TUNNEL_PROTOCOL) {
        return Err(WorkerError::InvalidRequest(format!(
            "missing required Upgrade: {METAL_TUNNEL_PROTOCOL} header"
        )));
    }
    let mut vsock_stream = resolve_and_open_vm_vsock(&state, &vm_id, &target).await?;

    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut client = TokioIo::new(upgraded);
                if let Err(err) = tokio::io::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut vsock_stream,
                    256 * 1024,
                    256 * 1024,
                )
                .await
                {
                    tracing::debug!(
                        vm_id = %vm_id,
                        target = %target,
                        error = %err,
                        "metal VM tunnel ended with IO error"
                    );
                }
            }
            Err(err) => {
                tracing::debug!(
                    vm_id = %vm_id,
                    target = %target,
                    error = %err,
                    "metal VM tunnel HTTP upgrade failed"
                );
            }
        }
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    resp_headers.insert(
        header::UPGRADE,
        HeaderValue::from_static(METAL_TUNNEL_PROTOCOL),
    );
    Ok((StatusCode::SWITCHING_PROTOCOLS, resp_headers).into_response())
}

/// Full-duplex HTTP/2 multiplexed guest vsock tunnel (`POST /v1/vms/{vm_id}/tunnel/{target}`).
///
/// Shares the worker's persistent mTLS HTTP/2 connection across concurrent
/// daemon and SSH streams instead of consuming a fresh TCP+mTLS handshake per
/// HTTP/1.1 Upgrade (#8109).
async fn tunnel_vm_h2(
    State(state): State<ServerState>,
    Path((vm_id, target)): Path<(String, String)>,
    req: Request,
) -> Result<Response, WorkerError> {
    require_auth(req.headers(), &state.auth_token)?;
    let vsock_stream = resolve_and_open_vm_vsock(&state, &vm_id, &target).await?;
    let (vsock_read, mut vsock_write) = vsock_stream.into_split();

    let mut body_stream = req.into_body().into_data_stream();
    let vm_id_log = vm_id.clone();
    let target_log = target.clone();
    tokio::spawn(async move {
        while let Some(chunk) = body_stream.next().await {
            match chunk {
                Ok(bytes) => {
                    if !bytes.is_empty()
                        && let Err(err) = vsock_write.write_all(&bytes).await
                    {
                        tracing::debug!(
                            vm_id = %vm_id_log,
                            target = %target_log,
                            error = %err,
                            "metal VM H2 tunnel upload ended with vsock write error"
                        );
                        return;
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        vm_id = %vm_id_log,
                        target = %target_log,
                        error = %err,
                        "metal VM H2 tunnel upload body stream error"
                    );
                    return;
                }
            }
        }
        // Best-effort half-close to propagate client EOF to guest; peer may already have closed.
        let _ = vsock_write.shutdown().await;
    });

    // Pump guest -> orchestration reads concurrently through a reusable
    // adaptive BytesMut slab (8 KiB -> 256 KiB) and a compact bounded channel
    // so idle/interactive tunnels stay under 128 KiB while bulk downloads ramp
    // up without per-read heap allocations.
    const H2_TUNNEL_DOWNLOAD_CHANNEL_CAPACITY: usize = 4;
    let (download_tx, download_rx) = tokio::sync::mpsc::channel::<
        Result<axum::body::Bytes, std::io::Error>,
    >(H2_TUNNEL_DOWNLOAD_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        let mut reader = vsock_read;
        let mut slab = crate::tunnel_slab::AdaptiveBytesSlab::new();
        loop {
            let buf = slab.prepare_read_buf();
            match reader.read_buf(buf).await {
                Ok(0) => break,
                Ok(_) => {
                    let chunk = slab.finish_read();
                    if download_tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    // Best-effort error delivery; receiver may already have dropped.
                    let _ = download_tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });
    let download_stream = futures::stream::unfold(download_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok((
        StatusCode::OK,
        resp_headers,
        axum::body::Body::from_stream(download_stream),
    )
        .into_response())
}

async fn upload_snapshot_r2(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
    Json(req): Json<UploadSnapshotR2Request>,
) -> Result<Json<UploadSnapshotR2Response>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let org_id = require_org_header(&headers)?;
    let receipt = state
        .manager
        .upload_snapshot_to_r2(org_id, &snapshot_id, req)
        .await?;
    Ok(Json(receipt))
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
