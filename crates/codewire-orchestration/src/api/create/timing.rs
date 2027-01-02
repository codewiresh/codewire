//! Structured millisecond phase timing and parallel pre-insert prefetching for
//! `CreateEnvironment`.
//!
//! Keeps every orchestration phase observable in structured logs and W3C
//! `Server-Timing` headers so clients (`cw create`) can distinguish true
//! control-plane/scheduling overhead from host VM boot/claim and connection
//! latency without mislabeling orchestration work as `Creating VM`.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use codewire_orchestration_worker::worker::create::InlineCreateTiming;
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use sqlx::PgPool;

use super::rate_limits::{CreateOrgAdmissionContext, load_create_org_admission_context};
use super::{
    CreateEnvironmentBody, Preset, created_by_request_for_caller, get_preset, get_preset_by_slug,
    validate_preset_scope,
};
use crate::api::environments::{Environment, coded};

/// End-to-end millisecond breakdown of a single `CreateEnvironment` RPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CreatePhaseTimings {
    pub(crate) org_resolve_ms: u64,
    pub(crate) admission_ms: u64,
    pub(crate) rate_limit_ms: u64,
    pub(crate) defaults_ms: u64,
    pub(crate) insert_tx_ms: u64,
    pub(crate) scheduling_ms: u64,
    pub(crate) vm_create_ms: Option<u64>,
    pub(crate) overlay_ms: u64,
    pub(crate) workspace_bind_ms: u64,
    pub(crate) connect_ms: Option<u64>,
    pub(crate) post_create_db_ms: u64,
    pub(crate) total_ms: u64,
    pub(crate) inline_outcome: &'static str,
}

impl CreatePhaseTimings {
    /// Total orchestration control-plane time outside host VM creation and
    /// guest connection/readiness proving.
    pub(crate) fn control_plane_ms(&self) -> u64 {
        self.org_resolve_ms
            .saturating_add(self.admission_ms)
            .saturating_add(self.rate_limit_ms)
            .saturating_add(self.defaults_ms)
            .saturating_add(self.insert_tx_ms)
            .saturating_add(self.scheduling_ms)
            .saturating_add(self.overlay_ms)
            .saturating_add(self.workspace_bind_ms)
            .saturating_add(self.post_create_db_ms)
    }

    pub(crate) fn pre_inline_control_plane_ms(&self) -> u64 {
        self.org_resolve_ms
            .saturating_add(self.admission_ms)
            .saturating_add(self.rate_limit_ms)
            .saturating_add(self.defaults_ms)
            .saturating_add(self.insert_tx_ms)
    }

    pub(crate) fn apply_inline_timing(&mut self, timing: InlineCreateTiming) {
        self.scheduling_ms = timing.scheduling_ms;
        self.vm_create_ms = Some(timing.vm_create_ms);
        self.overlay_ms = timing.overlay_ms;
        self.workspace_bind_ms = timing.workspace_bind_ms;
        self.connect_ms = Some(timing.connect_ms);
        self.post_create_db_ms = self
            .post_create_db_ms
            .saturating_add(timing.post_create_db_ms);
    }

    /// Formats a standard W3C `Server-Timing` header value exposing honest
    /// phase durations (`control-plane`, `vm-create`, `connect`, `total`) with
    /// zero sensitive identifiers or internal details.
    pub(crate) fn server_timing_header(&self) -> String {
        let mut parts = Vec::with_capacity(4);
        parts.push(format!("control-plane;dur={}", self.control_plane_ms()));
        if let Some(vm_ms) = self.vm_create_ms {
            parts.push(format!("vm-create;dur={vm_ms}"));
        }
        if let Some(connect_ms) = self.connect_ms {
            parts.push(format!("connect;dur={connect_ms}"));
        }
        parts.push(format!("total;dur={}", self.total_ms));
        parts.join(", ")
    }

    /// Emits one structured millisecond breakdown log entry for the completed
    /// `CreateEnvironment` call.
    pub(crate) fn emit_log(&self, org_id: &str, user_id: &str, environment_id: &str) {
        tracing::info!(
            org_id,
            user_id,
            environment_id,
            inline_outcome = self.inline_outcome,
            org_resolve_ms = self.org_resolve_ms,
            admission_ms = self.admission_ms,
            rate_limit_ms = self.rate_limit_ms,
            defaults_ms = self.defaults_ms,
            insert_tx_ms = self.insert_tx_ms,
            scheduling_ms = self.scheduling_ms,
            vm_create_ms = self.vm_create_ms,
            overlay_ms = self.overlay_ms,
            workspace_bind_ms = self.workspace_bind_ms,
            connect_ms = self.connect_ms,
            post_create_db_ms = self.post_create_db_ms,
            control_plane_ms = self.control_plane_ms(),
            total_ms = self.total_ms,
            "create_environment phase timings"
        );
    }
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    duration_to_ms(started.elapsed())
}

pub(crate) fn duration_to_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Independent pre-insert read results fetched concurrently before rate limits
/// and `TX1`.
pub(super) struct PrefetchedCreateInputs {
    pub(super) org_admission: CreateOrgAdmissionContext,
    pub(super) existing_request: Option<Environment>,
    pub(super) preset: Option<Preset>,
}

/// Runs the independent pre-insert read queries in parallel:
/// 1. `load_create_org_admission_context` (org membership, plan, quota, rate policy),
/// 2. `created_by_request_for_caller` (when `request_id` is present and syntactically valid),
/// 3. read-only preset lookup by `preset_id` or `project_spec.preset` (when unambiguously named).
///
/// Security invariant: `org_admission` is ALWAYS checked first before inspecting
/// `existing_request` or `preset`, so non-members fail closed with `org_not_found`
/// without leaking `request_id` or preset existence.
pub(super) async fn prefetch_create_inputs(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    body: &CreateEnvironmentBody,
) -> AppResult<PrefetchedCreateInputs> {
    let request_id = match body.request_id.as_deref() {
        Some(id) if super::super::host_placement::valid_request_id(id) => Some(id),
        Some(_) => {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_request_id",
                "request_id must be 16 to 64 letters, digits, '-' or '_'",
            ));
        }
        None => None,
    };

    let org_permitted = user.permits_organization(org_id);
    let preset_id = body
        .preset_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let preset_slug = (!body.project_spec.preset.is_empty())
        .then_some(body.project_spec.preset.as_str())
        .filter(|_| preset_id.is_none());

    let org_fut = load_create_org_admission_context(pool, user, org_id);
    let dedup_fut = async {
        match (org_permitted, request_id) {
            (true, Some(id)) => {
                created_by_request_for_caller(
                    pool,
                    user,
                    org_id,
                    id,
                    body.spawn.parent_environment_id.as_deref(),
                )
                .await
            }
            _ => Ok(None),
        }
    };
    let preset_fut = async {
        if !org_permitted {
            return None;
        }
        if let Some(id) = preset_id {
            match get_preset(pool, id).await {
                Ok(preset) if validate_preset_scope(&preset, org_id).is_ok() => Some(preset),
                _ => None,
            }
        } else if let Some(slug) = preset_slug {
            get_preset_by_slug(pool, org_id, slug).await.ok()
        } else {
            None
        }
    };

    let (org_res, dedup_res, prefetched_preset) = tokio::join!(org_fut, dedup_fut, preset_fut);
    // Always enforce org membership before inspecting dedup or preset results.
    let org_admission = org_res?;
    let existing_request = dedup_res?;
    Ok(PrefetchedCreateInputs {
        org_admission,
        existing_request,
        preset: prefetched_preset,
    })
}

/// Dispatches a newly inserted environment to either the native
/// `orchestration_jobs` queue or Temporal when inline creation did not settle
/// setup, marking `dispatch_ambiguous` on enqueue/signal failure.
pub(super) async fn dispatch_create_lifecycle(
    state: &crate::api::ApiState,
    env: &Environment,
    is_local_cell: bool,
    inline_needs_setup: bool,
    dispatch_ambiguous: &std::sync::atomic::AtomicBool,
) -> AppResult<Option<String>> {
    let local_boot_job_kind = super::select_local_create_job_kind(
        is_local_cell,
        inline_needs_setup,
        &env.isolation_tier,
        crate::worker::jobs::temporal_disabled(),
        crate::worker::jobs::cold_oci_pull_jobs_enabled(),
        crate::worker::jobs::sev_snp_boot_jobs_enabled(),
    );
    if let Some(kind) = local_boot_job_kind {
        let req =
            crate::worker::jobs::EnqueueJobRequest::new(kind, &env.id).with_environment_id(&env.id);
        match crate::worker::jobs::store::enqueue_job_returning_id(&state.pool, &req).await {
            Ok(op_id) => Ok(Some(op_id)),
            Err(_) => {
                dispatch_ambiguous.store(true, std::sync::atomic::Ordering::Release);
                Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to start environment lifecycle",
                ))
            }
        }
    } else {
        match crate::api::environments::trigger_environment_for_cell_returning_id(
            state,
            &env.id,
            &env.cell_id,
            "create",
        )
        .await
        {
            Ok(op_id) => Ok(op_id),
            Err(_) => {
                dispatch_ambiguous.store(true, std::sync::atomic::Ordering::Release);
                Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to start environment lifecycle",
                ))
            }
        }
    }
}

/// Maps `AppError` unchanged; kept here to assert error-precedence unit tests.
#[cfg(test)]
pub(super) fn check_org_then_dedup<T>(
    org_res: AppResult<T>,
    dedup_res: AppResult<Option<Environment>>,
) -> AppResult<(T, Option<Environment>)> {
    let org = org_res?;
    let existing = dedup_res?;
    Ok((org, existing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_server_core::AppError;

    #[test]
    fn server_timing_header_separates_control_plane_vm_create_and_connect() {
        let mut timings = CreatePhaseTimings {
            org_resolve_ms: 12,
            admission_ms: 25,
            rate_limit_ms: 8,
            defaults_ms: 5,
            insert_tx_ms: 40,
            total_ms: 510,
            inline_outcome: "completed",
            ..Default::default()
        };
        timings.apply_inline_timing(InlineCreateTiming {
            scheduling_ms: 10,
            vm_create_ms: 387,
            overlay_ms: 4,
            workspace_bind_ms: 3,
            connect_ms: 11,
            post_create_db_ms: 5,
        });

        // control_plane_ms = 12 + 25 + 8 + 5 + 40 + 10 + 4 + 3 + 5 = 112ms
        assert_eq!(timings.control_plane_ms(), 112);
        assert_eq!(timings.pre_inline_control_plane_ms(), 90);
        assert_eq!(
            timings.server_timing_header(),
            "control-plane;dur=112, vm-create;dur=387, connect;dur=11, total;dur=510"
        );
    }

    #[test]
    fn server_timing_header_omits_vm_and_connect_when_async_dispatched() {
        let timings = CreatePhaseTimings {
            org_resolve_ms: 5,
            admission_ms: 18,
            rate_limit_ms: 4,
            defaults_ms: 3,
            insert_tx_ms: 22,
            post_create_db_ms: 9,
            total_ms: 61,
            inline_outcome: "not_candidate",
            ..Default::default()
        };

        assert_eq!(timings.control_plane_ms(), 61);
        assert_eq!(
            timings.server_timing_header(),
            "control-plane;dur=61, total;dur=61"
        );
    }

    #[test]
    fn org_error_always_precedes_dedup_result() {
        let err = check_org_then_dedup::<()>(
            Err(coded(
                StatusCode::NOT_FOUND,
                "org_not_found",
                "organization not found",
            )),
            Err(coded(
                StatusCode::CONFLICT,
                "request_id_in_use",
                "another create used this request_id",
            )),
        )
        .expect_err("org error must win");
        match err {
            AppError::Coded { code, .. } => assert_eq!(code, "org_not_found"),
            other => panic!("expected org_not_found, got {other:?}"),
        }
    }
}
