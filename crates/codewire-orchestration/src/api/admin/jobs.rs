//! Admin read model for `public.orchestration_jobs` (D3B, #8840 —
//! observability replacement for Temporal UI).

use axum::http::StatusCode;
use codewire_server_core::{AppError, AppResult};
use serde::{Deserialize, Serialize};

use crate::api::ApiState;
use crate::api::environments::coded;
use crate::worker::jobs::{JobKind, JobListFilter, JobState, OrchestrationJobRow, store};

/// Query parameters accepted by [`list_admin_jobs_core`].
#[derive(Debug, Default, Deserialize)]
pub struct AdminJobsQuery {
    pub kind: Option<String>,
    pub state: Option<String>,
    pub environment_id: Option<String>,
    pub subject_id: Option<String>,
    pub limit: Option<i64>,
}

/// Admin inspection payload listing durable orchestration jobs.
#[derive(Debug, Serialize)]
pub struct AdminJobsResponse {
    pub jobs: Vec<OrchestrationJobRow>,
}

/// Admin-only inspection query over durable orchestration jobs, supporting
/// filtering by `kind`, `state`, `environment_id`, `subject_id`, and `limit`
/// (clamped to `1..=200`, default `50`).
pub async fn list_admin_jobs_core(
    state: &ApiState,
    query: AdminJobsQuery,
) -> AppResult<AdminJobsResponse> {
    let kind = match query.kind.as_deref() {
        Some(raw) if !raw.is_empty() => Some(JobKind::parse(raw).ok_or_else(|| {
            coded(
                StatusCode::BAD_REQUEST,
                "invalid_job_kind",
                "unknown orchestration job kind",
            )
        })?),
        _ => None,
    };
    let job_state = match query.state.as_deref() {
        Some(raw) if !raw.is_empty() => Some(JobState::parse(raw).ok_or_else(|| {
            coded(
                StatusCode::BAD_REQUEST,
                "invalid_job_state",
                "unknown orchestration job state",
            )
        })?),
        _ => None,
    };
    let filter = JobListFilter {
        kind,
        state: job_state,
        environment_id: query.environment_id.filter(|s| !s.is_empty()),
        subject_id: query.subject_id.filter(|s| !s.is_empty()),
        limit: query.limit.unwrap_or(50),
    };
    let jobs = store::list_jobs(&state.pool, &filter)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "admin: list orchestration_jobs failed");
            AppError::InternalMsg("failed to list orchestration jobs".into())
        })?;
    Ok(AdminJobsResponse { jobs })
}
