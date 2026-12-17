//! Axum HTTP/2 internal control API for `cw-metal-worker` (#8109).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::credentials::constant_time_token_eq;
use crate::error::WorkerError;
use crate::manager::MetalVmManager;
use crate::types::{AttestRequest, AttestResponse, CreateVmRequest, NodeCapacity, VmRecord};

#[derive(Clone)]
pub struct ServerState {
    pub manager: Arc<MetalVmManager>,
    pub auth_token: Arc<String>,
}

/// Build the `cw-metal-worker` HTTP router.
pub fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/capacity", get(capacity))
        .route("/v1/vms", get(list_vms).post(create_vm))
        .route("/v1/vms/{vm_id}", get(get_vm).delete(destroy_vm))
        .route("/v1/vms/{vm_id}/stop", post(stop_vm))
        .route("/v1/vms/{vm_id}/start", post(start_vm))
        .route("/v1/vms/{vm_id}/suspend", post(suspend_vm))
        .route("/v1/vms/{vm_id}/resume", post(resume_vm))
        .route("/v1/attest", post(attest_vm))
        .with_state(state)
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

async fn capacity(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<NodeCapacity>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.capacity()))
}

async fn list_vms(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Json<Vec<VmRecord>>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.list_vms()))
}

async fn create_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateVmRequest>,
) -> Result<(StatusCode, Json<VmRecord>), WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    let record = state.manager.create_vm(req).await?;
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

async fn stop_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.stop_vm(&vm_id).await?))
}

async fn start_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<Json<VmRecord>, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
    Ok(Json(state.manager.start_vm(&vm_id).await?))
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

async fn destroy_vm(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(vm_id): Path<String>,
) -> Result<StatusCode, WorkerError> {
    require_auth(&headers, &state.auth_token)?;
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
