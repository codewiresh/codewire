//! Typed error enum for `codewire-metal-worker`.

use std::io;

#[cfg(feature = "axum")]
use axum::http::StatusCode;
#[cfg(feature = "axum")]
use axum::response::{IntoResponse, Response};
#[cfg(feature = "axum")]
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("unauthorized request")]
    Unauthorized,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("VM {0} not found")]
    NotFound(String),

    #[error("VM {0} already exists")]
    AlreadyExists(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("insufficient node capacity: {0}")]
    CapacityExhausted(String),

    #[error("invalid VM state transition from {from} for {action}")]
    InvalidStateTransition {
        from: &'static str,
        action: &'static str,
    },

    #[error("UID/GID pool exhausted")]
    UidPoolExhausted,

    #[error("cgroup operation failed: {0}")]
    Cgroup(String),

    #[error("network namespace operation failed: {0}")]
    Netns(String),

    #[error("credential scoping failed: {0}")]
    Credentials(String),

    #[error("VMM confinement or launch failed: {0}")]
    Vmm(String),

    #[error("VM admission denied ({reason}): {detail}")]
    AdmissionDenied {
        reason: &'static str,
        detail: String,
    },

    #[error(
        "stale migration epoch for VM {vm_id}: active epoch {active_epoch}, presented {presented_epoch}"
    )]
    StaleEpoch {
        vm_id: String,
        active_epoch: u64,
        presented_epoch: u64,
    },

    #[error("epoch fencing violation: {0}")]
    EpochFencingViolation(String),

    #[error("overlay dataplane operation failed: {0}")]
    Overlay(String),

    #[error("live migration failed: {0}")]
    Migration(String),

    #[error("userfaultfd lazy paging failed: {0}")]
    Uffd(String),

    #[error("filesystem I/O failed: {0}")]
    Io(#[from] io::Error),
}

#[cfg(feature = "axum")]
impl WorkerError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::EpochFencingViolation(_) | Self::AdmissionDenied { .. } => {
                StatusCode::FORBIDDEN
            }
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::AlreadyExists(_)
            | Self::Conflict(_)
            | Self::InvalidStateTransition { .. }
            | Self::StaleEpoch { .. }
            | Self::Migration(_) => StatusCode::CONFLICT,
            Self::CapacityExhausted(_) | Self::UidPoolExhausted => StatusCode::SERVICE_UNAVAILABLE,
            Self::Cgroup(_)
            | Self::Netns(_)
            | Self::Credentials(_)
            | Self::Vmm(_)
            | Self::Overlay(_)
            | Self::Uffd(_)
            | Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[cfg(feature = "axum")]
#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[cfg(feature = "axum")]
impl IntoResponse for WorkerError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        if status.is_server_error() {
            tracing::error!(status = %status, error = %self, "cw-metal-worker request failed");
        }
        let body = axum::Json(ErrorBody {
            error: self.to_string(),
        });
        (status, body).into_response()
    }
}
