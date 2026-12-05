//! Coded HTTP/RPC error helpers shared across orchestration modules.

use std::borrow::Cow;

use axum::http::StatusCode;
use codewire_server_core::AppError;

pub fn coded(status: StatusCode, code: &'static str, detail: &'static str) -> AppError {
    AppError::Coded {
        status,
        code,
        detail: Cow::Borrowed(detail),
    }
}

pub fn coded_owned(status: StatusCode, code: &'static str, detail: String) -> AppError {
    AppError::Coded {
        status,
        code,
        detail: Cow::Owned(detail),
    }
}

/// Why an environment on a host can't select a platform network policy, at
/// create or after.
pub fn host_network_policy_unsupported() -> AppError {
    coded(
        StatusCode::BAD_REQUEST,
        "host_network_policy_unsupported",
        "environments on a host can't select a network policy yet; the host's own network applies",
    )
}
