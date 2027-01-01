//! Environments read surface (#38 slice 1).
//!
//! Wire parity notes:
//! - Timestamps are Go `formatTime`: RFC3339 UTC, seconds precision.
//! - The list endpoint returns a JSON array (huma adds no `$schema`);
//!   the get endpoint's `$schema` is the documented accepted drift.
//! - Error envelopes are huma `CodedError` shapes via
//!   `AppError::Coded` (org_not_found / env_not_found / access_denied
//!   / internal_error with their CLI hints).

use codewire_server_core::rate_limit;
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
    run_organization_database_mutation,
};
use codewire_server_core::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};

use super::ApiState;
use crate::confidential_storage::require_confidential_access;

/// The host an environment runs on.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EnvironmentHost {
    pub id: String,
    pub name: String,
}

/// Mirrors `api.Environment` field-for-field (JSON tags included).
#[derive(Debug, Clone, Serialize)]
pub struct Environment {
    pub id: String,
    pub org_id: String,
    pub created_by: String,
    pub visibility: EnvironmentVisibility,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(rename = "type")]
    pub env_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub state: String,
    pub desired_state: String,
    /// Live provisioning stage while the environment is `pending`, `creating`,
    /// or `starting`. Absent once running, stopped, or terminal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_stage: Option<String>,
    /// Short user-facing explanation paired with `wait_stage`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    pub error_code: Option<String>,
    /// Why a stopped environment was stopped: user, credit or idle (#3384).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// Seconds with no activity after which it stops itself, 0 for off
    /// (#3384).
    pub idle_stop_seconds: i32,
    /// Projected UTC timestamp when an idle Sandbox will stop if no activity
    /// arrives; set once it enters its pre-stop warning window (#6109).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_stop_at: Option<String>,
    /// Seconds with no activity after which a `standard` Sandbox's VM
    /// pauses, 0 for off (#5529).
    pub idle_suspend_seconds: i32,
    /// When its daemon acknowledged a suspend; its state stays running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<String>,
    /// Seconds with no activity after which a `standard` Sandbox hibernates
    /// to its encrypted volume, 0 for off (#6647).
    pub idle_hibernate_seconds: i32,
    /// When a `standard` Sandbox finished hibernating; its state is stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hibernated_at: Option<String>,
    /// Why it hibernated: idle or user (#6647).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hibernate_reason: Option<String>,
    /// Set when a start of a hibernated Sandbox fell back to a cold disk boot;
    /// cleared on the next start or stop (#6647).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hibernate_fallback_reason: Option<String>,
    /// When a running Sandbox was running again after a restart nobody
    /// asked for, and why (#5997); cleared by the next start or stop.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restarted_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart_cause: Option<String>,
    /// The enrolled host it runs on (#3609); absent when the platform runs
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<EnvironmentHost>,
    pub recoverable: bool,
    pub state_changed_at: String,
    pub retry_count: i32,
    pub setup_phase: i32,
    pub setup_complete: bool,
    pub operation_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_selection: Option<super::environment_sources::EnvironmentSourceSelection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shutdown_at: Option<String>,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
    pub isolation_tier: String,
    pub dedicated_cpu: bool,
    pub nested_kvm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cost_nano_usd: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_action: Option<String>,
    pub cumulative_cost_nano_usd: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_exceeded_at: Option<String>,
    pub desktop_wallpaper: EnvironmentDesktopWallpaper,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<super::volumes::EnvironmentVolumeMountInput>,
    pub total_running_seconds: i32,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destroyed_at: Option<String>,
    pub protected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_requested_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_grace_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// `pending`, `attached`, `failed` or `revoked` when `network` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_state: Option<String>,
    /// Why joining `network` failed, with `network_state` `failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_failure: Option<String>,
    /// Optional per-environment peer-access cap (`ports`, `managed`, `commands`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_access: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ports: Vec<EnvironmentPort>,
    /// The network policy it selects (#4000). Only the Connect API shows it,
    /// and only while the deployment's platform network policies are on.
    #[serde(skip)]
    pub network_policy: Option<super::network_policies::EnvironmentPolicyView>,
    /// Managed userspace Tailscale state (#5741). Only the Connect API shows it.
    #[serde(skip)]
    pub tailscale: Option<super::tailscale_connections::EnvironmentTailscaleView>,
    /// Only the Connect API shows them (SPEC.md, "Environments").
    #[serde(skip)]
    pub labels: super::environment_labels::Labels,
    /// Phase 2 opt-in `sandbox:spawn` ancestry and bounds (#7192).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_environment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_environment_id: Option<String>,
    #[serde(default)]
    pub spawn_depth: i32,
    #[serde(default)]
    pub spawn_max_depth: i32,
    #[serde(default)]
    pub spawn_max_children: i32,
    /// Immutable execution region (`eu`, `us`, ...) (#7668).
    #[serde(default)]
    pub region: String,
    /// Immutable execution cell (`eu-1`, `us-1`, ...); internal.
    #[serde(skip)]
    pub cell_id: String,
}

/// Mirrors `api.EnvironmentPort`.
#[derive(Debug, Clone, Serialize)]
pub struct EnvironmentPort {
    pub id: String,
    pub environment_id: String,
    pub port: i32,
    pub label: String,
    pub access: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview_url: String,
    pub created_at: String,
}

pub(crate) use crate::errors::{coded, coded_owned};

/// Mirrors `formatTime`: RFC3339 UTC at seconds precision.
pub(crate) fn format_time(t: time::PrimitiveDateTime) -> String {
    codewire_orchestration_core::time_util::format_primitive_utc_rfc3339_secs(t)
}

fn format_time_opt(t: Option<time::PrimitiveDateTime>) -> Option<String> {
    t.map(format_time)
}

/// A deletion deadline is a source value, not a seconds-rounded event label.
/// Keep RFC3339 UTC compatibility while preserving its database precision.
pub(crate) fn shutdown_deadline_string(t: Option<time::PrimitiveDateTime>) -> Option<String> {
    t.map(codewire_orchestration_core::time_util::format_primitive_utc_rfc3339)
}

/// Mirrors `computePreviewURL`.
pub(crate) fn compute_preview_url(
    label: &str,
    env_id: &str,
    org_slug: &str,
    base_domain: &str,
) -> String {
    if base_domain.is_empty() || org_slug.is_empty() {
        return String::new();
    }
    let prefix = if env_id.len() > 5 {
        &env_id[..5]
    } else {
        env_id
    };
    format!("https://{label}-{prefix}-{org_slug}.{base_domain}")
}

/// Mirrors `envSelectCols` (environment_db.go) — columns only, so the
/// create handler's `WITH ins AS (...)` CTE can reuse them. An environment on
/// a host has no Sandbox row and nothing to set up, so its setup reads
/// complete (#6397).
pub(crate) const ENV_SELECT_COLS: &str = concat!(
    r#"e.id, e.org_id, e.created_by, e.visibility,
    CASE WHEN t.auto_image_ref IS NULL THEN e.preset_id ELSE NULL END AS preset_id,
    e.type, e.name,
    e.state, e.desired_state, e.error_reason, e.error_code, e.stop_reason,
    e.restarted_at, e.restart_cause, e.recoverable, e.state_changed_at, e.retry_count,
    e.host_id, h.name AS host_name,
    e.environment_operation_generation,
    jsonb_build_object('secrets',COALESCE(e.project_spec->'secrets','{}'::jsonb),
                       'credentials',e.project_spec->'credentials') AS source_spec,
    ab.profile_id AS source_profile_id, ab.profile_revision AS source_profile_revision,
    COALESCE(b.setup_phase, 0) AS setup_phase,
    COALESCE(b.setup_complete, e.runtime_backend = 'host') AS setup_complete,
    COALESCE(b.setup_error, '') AS setup_error,
    e.ttl_seconds, e.shutdown_at, e.idle_stop_seconds, e.idle_stop_at, e.idle_suspend_seconds, e.suspended_at,
    e.idle_hibernate_seconds, e.hibernated_at, e.hibernate_reason, e.hibernate_fallback_reason,
    e.labels,
    e.parent_environment_id, e.root_environment_id,
    e.spawn_depth, e.spawn_max_depth, e.spawn_max_children,
    e.region, e.cell_id,
    e.cpu_millicores, e.memory_mb, e.disk_gb, e.isolation_tier,
    (e.dedicated_cpu OR e.isolation_tier = 'confidential') AS dedicated_cpu,
    e.nested_kvm,
    e.max_cost_nano_usd, e.budget_action, e.cumulative_cost_nano_usd, e.budget_exceeded_at,
    e.desktop_wallpaper,
    e.cache_scope,
    e.project_spec->>'vmm' AS vmm,
    e.total_running_seconds,
    e.created_at, e.started_at, e.stopped_at, e.destroyed_at,
    e.protected, e.deletion_requested_at, e.deletion_grace_until,
    CASE WHEN t.auto_image_ref IS NULL THEN t.name ELSE NULL END AS preset_name,
    ma.network_id AS mesh_network_id,
    CASE WHEN ma.environment_id IS NULL THEN NULL
         WHEN ma.status = 'pending'
           OR ma.status_pod_uid IS DISTINCT FROM COALESCE(b.pod_uid, he.local_environment_id::text)
         THEN 'pending'
         ELSE ma.status END AS mesh_network_state,
    CASE WHEN ma.status = 'failed'
          AND ma.status_pod_uid IS NOT DISTINCT FROM COALESCE(b.pod_uid, he.local_environment_id::text)
         THEN ma.failure END AS mesh_network_failure,
    ma.network_access AS mesh_network_access,
    latest_log.phase AS wait_log_phase,
    latest_log.status AS wait_log_status,
    latest_log.message AS wait_log_message,
    latest_log.metadata AS wait_log_metadata,
    "#,
    super::network_policies::environment_policy_cols!(),
    ",\n    ",
    super::tailscale_connections::environment_tailscale_cols!()
);

pub(crate) const ENV_SELECT_JOINS: &str = concat!(
    r#"LEFT JOIN environment_presets t ON e.preset_id = t.id
    LEFT JOIN hosts h ON h.id = e.host_id
    LEFT JOIN host_environments he ON he.host_id = e.host_id AND he.environment_id = e.id
    LEFT JOIN sandbox_environment_backend b ON b.environment_id = e.id
    LEFT JOIN platform_environment_access_bindings ab ON ab.environment_id = e.id
    LEFT JOIN environment_mesh_attachments ma ON ma.environment_id = e.id
    LEFT JOIN LATERAL (
        SELECT l.phase, l.status, l.message, l.metadata
        FROM environment_logs l
        WHERE e.state IN ('pending', 'creating', 'starting')
          AND l.environment_id = e.id
        ORDER BY l.created_at DESC, l.id DESC
        LIMIT 1
    ) latest_log ON TRUE
    "#,
    super::network_policies::environment_policy_joins!(),
    "\n    ",
    super::tailscale_connections::environment_tailscale_joins!()
);

/// Derives a live `(wait_stage, wait_reason)` pair from the latest
/// `environment_logs` row while an environment is `pending`, `creating`, or
/// `starting`. Returns `(None, None)` for all other states.
pub(crate) fn derive_wait_stage(
    state: &str,
    phase: Option<&str>,
    status: Option<&str>,
    message: Option<&str>,
    metadata: Option<&serde_json::Value>,
) -> (Option<String>, Option<String>) {
    if !matches!(state, "pending" | "creating" | "starting") {
        return (None, None);
    }

    let meta_stage = metadata
        .and_then(|m| m.get("stage"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cold_reason = metadata
        .and_then(|m| m.get("cold_reason"))
        .and_then(|v| v.as_str())
        .map(str::trim);
    let msg = message.map(str::trim).filter(|s| !s.is_empty());

    if let Some(stage) = meta_stage {
        let reason = msg.unwrap_or_else(|| default_wait_reason_for_stage(stage));
        return (Some(stage.to_owned()), Some(reason.to_owned()));
    }

    let Some(phase) = phase.map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            Some("queued".to_owned()),
            Some("Queued for provisioning".to_owned()),
        );
    };

    let (stage, default_reason) = match phase {
        "ensure_namespace" => ("initializing", "Initializing environment"),
        "network_policy" | "egress" => ("configuring_network", "Configuring network policy"),
        "snapshot_restore" => ("restoring_snapshot", "Restoring workspace from snapshot"),
        "create_claim" => {
            if cold_reason == Some("source_snapshot") {
                ("restoring_snapshot", "Restoring workspace from snapshot")
            } else {
                ("provisioning", "Provisioning workspace")
            }
        }
        "wait_for_ready" => {
            if cold_reason == Some("source_snapshot") {
                ("restoring_snapshot", "Restoring workspace from snapshot")
            } else if status == Some("completed") {
                ("booting_vm", "Booting VM")
            } else {
                ("waiting_for_scheduling", "Waiting for cluster scheduling")
            }
        }
        "access_ready" => ("connecting", "Waiting for sandbox access"),
        other => (other, "Provisioning workspace"),
    };

    let reason = msg.unwrap_or(default_reason);
    (Some(stage.to_owned()), Some(reason.to_owned()))
}

fn default_wait_reason_for_stage(stage: &str) -> &'static str {
    match stage {
        "waiting_for_capacity" => "Waiting for compute capacity",
        "node_maintenance" => "Waiting for runtime node maintenance",
        "restoring_snapshot" => "Restoring workspace from snapshot",
        "waiting_for_scheduling" => "Waiting for cluster scheduling",
        "pulling_image" => "Pulling workspace image",
        "configuring_network" => "Configuring network policy",
        "pod_scheduled" => "Scheduled on runtime node",
        "booting_vm" => "Booting VM",
        "connecting" => "Waiting for sandbox access",
        _ => "Provisioning workspace",
    }
}

pub(crate) fn scan_environment(row: &PgRow) -> Result<Environment, sqlx::Error> {
    let setup_error: String = row.try_get("setup_error")?;
    // Read only canonical selections, not the ordinary environment configuration
    // or resolved values. This shares the row's MVCC statement with the profile
    // pin and operation fence so clients can submit an exact replacement CAS.
    let source_spec = row.try_get("source_spec")?;
    let profile_id: Option<String> = row.try_get("source_profile_id")?;
    let revision: Option<i64> = row.try_get("source_profile_revision")?;
    // Terminal cleanup releases the profile pin while retaining saved intent.
    // Inconsistent/missing metadata is explicitly unavailable, never an inferred
    // empty selection that a caller could use to overwrite unseen sources.
    let source_selection = source_selection_metadata(source_spec, profile_id, revision);
    let operation_generation =
        u64::try_from(row.try_get::<i64, _>("environment_operation_generation")?)
            .map_err(|_| invalid_source_metadata())?;
    let visibility_raw: String = row.try_get("visibility")?;
    let visibility = EnvironmentVisibility::parse(&visibility_raw).ok_or_else(|| {
        sqlx::Error::Decode(std::io::Error::other("invalid stored environment visibility").into())
    })?;
    let desktop_wallpaper_raw: String = row.try_get("desktop_wallpaper")?;
    let desktop_wallpaper =
        EnvironmentDesktopWallpaper::parse(&desktop_wallpaper_raw).ok_or_else(|| {
            sqlx::Error::Decode(
                std::io::Error::other("invalid stored environment desktop_wallpaper").into(),
            )
        })?;
    let state: String = row.try_get("state")?;
    let wait_log_phase: Option<String> = row.try_get("wait_log_phase")?;
    let wait_log_status: Option<String> = row.try_get("wait_log_status")?;
    let wait_log_message: Option<String> = row.try_get("wait_log_message")?;
    let wait_log_metadata: Option<serde_json::Value> = row.try_get("wait_log_metadata")?;
    let (wait_stage, wait_reason) = derive_wait_stage(
        &state,
        wait_log_phase.as_deref(),
        wait_log_status.as_deref(),
        wait_log_message.as_deref(),
        wait_log_metadata.as_ref(),
    );
    Ok(Environment {
        id: row.try_get("id")?,
        org_id: row.try_get("org_id")?,
        created_by: row.try_get("created_by")?,
        visibility,
        preset_id: row.try_get("preset_id")?,
        env_type: row.try_get("type")?,
        name: row.try_get("name")?,
        state,
        desired_state: row.try_get("desired_state")?,
        wait_stage,
        wait_reason,
        error_reason: row.try_get("error_reason")?,
        error_code: row.try_get("error_code")?,
        stop_reason: row.try_get("stop_reason")?,
        idle_stop_seconds: row.try_get("idle_stop_seconds")?,
        idle_stop_at: format_time_opt(
            row.try_get::<Option<time::OffsetDateTime>, _>("idle_stop_at")?
                .map(codewire_orchestration_core::time_util::to_primitive_utc),
        ),
        labels: row
            .try_get::<sqlx::types::Json<super::environment_labels::Labels>, _>("labels")?
            .0,
        idle_suspend_seconds: row.try_get("idle_suspend_seconds")?,
        suspended_at: format_time_opt(
            row.try_get::<Option<time::OffsetDateTime>, _>("suspended_at")?
                .map(codewire_orchestration_core::time_util::to_primitive_utc),
        ),
        idle_hibernate_seconds: row.try_get("idle_hibernate_seconds")?,
        hibernated_at: format_time_opt(
            row.try_get::<Option<time::OffsetDateTime>, _>("hibernated_at")?
                .map(codewire_orchestration_core::time_util::to_primitive_utc),
        ),
        hibernate_reason: row.try_get("hibernate_reason")?,
        hibernate_fallback_reason: row.try_get("hibernate_fallback_reason")?,
        // TIMESTAMPTZ, unlike the older timestamps.
        restarted_at: format_time_opt(
            row.try_get::<Option<time::OffsetDateTime>, _>("restarted_at")?
                .map(codewire_orchestration_core::time_util::to_primitive_utc),
        ),
        restart_cause: row.try_get("restart_cause")?,
        host: match (
            row.try_get::<Option<String>, _>("host_id")?,
            row.try_get::<Option<String>, _>("host_name")?,
        ) {
            (Some(id), Some(name)) => Some(EnvironmentHost { id, name }),
            _ => None,
        },
        recoverable: row.try_get("recoverable")?,
        state_changed_at: format_time(row.try_get("state_changed_at")?),
        retry_count: row.try_get("retry_count")?,
        setup_phase: row.try_get("setup_phase")?,
        setup_complete: row.try_get("setup_complete")?,
        operation_generation,
        source_selection,
        setup_error: if setup_error.trim().is_empty() {
            None
        } else {
            Some(setup_error)
        },
        ttl_seconds: row.try_get("ttl_seconds")?,
        shutdown_at: shutdown_deadline_string(row.try_get("shutdown_at")?),
        cpu_millicores: row.try_get("cpu_millicores")?,
        memory_mb: row.try_get("memory_mb")?,
        disk_gb: row.try_get("disk_gb")?,
        isolation_tier: row.try_get("isolation_tier")?,
        dedicated_cpu: row.try_get("dedicated_cpu")?,
        nested_kvm: row.try_get("nested_kvm")?,
        max_cost_nano_usd: row.try_get("max_cost_nano_usd")?,
        budget_action: {
            let max_cost: Option<i64> = row.try_get("max_cost_nano_usd")?;
            let action: String = row.try_get("budget_action")?;
            max_cost.map(|_| action)
        },
        cumulative_cost_nano_usd: row.try_get("cumulative_cost_nano_usd")?,
        budget_exceeded_at: format_time_opt(
            row.try_get::<Option<time::OffsetDateTime>, _>("budget_exceeded_at")?
                .map(codewire_orchestration_core::time_util::to_primitive_utc),
        ),
        desktop_wallpaper,
        cache_scope: row.try_get("cache_scope")?,
        vmm: row.try_get("vmm").ok().flatten(),
        volumes: Vec::new(),
        total_running_seconds: row.try_get("total_running_seconds")?,
        created_at: format_time(row.try_get("created_at")?),
        started_at: format_time_opt(row.try_get("started_at")?),
        stopped_at: format_time_opt(row.try_get("stopped_at")?),
        destroyed_at: format_time_opt(row.try_get("destroyed_at")?),
        protected: row.try_get("protected")?,
        deletion_requested_at: format_time_opt(row.try_get("deletion_requested_at")?),
        deletion_grace_until: format_time_opt(row.try_get("deletion_grace_until")?),
        preset_name: row.try_get("preset_name")?,
        // Only the recorded attachment names a network; workload environment
        // values are never control input. A report for an earlier Pod reads
        // as pending.
        network: row.try_get("mesh_network_id")?,
        network_state: row.try_get("mesh_network_state")?,
        network_failure: row.try_get("mesh_network_failure")?,
        network_access: row.try_get("mesh_network_access")?,
        ports: Vec::new(),
        // A selection that does not decode never fails the environment read:
        // it is logged and left out, not reported as the default (#4000).
        network_policy: match super::network_policies::environment_policy_from_row(row) {
            Ok(policy) => Some(policy),
            Err(error) => {
                tracing::error!(%error, "environment network policy selection does not decode");
                None
            }
        },
        tailscale: match super::tailscale_connections::environment_tailscale_from_row(row) {
            Ok(tailscale) => tailscale,
            Err(error) => {
                tracing::error!(%error, "environment tailscale state does not decode");
                None
            }
        },
        parent_environment_id: row.try_get("parent_environment_id")?,
        root_environment_id: row.try_get("root_environment_id")?,
        spawn_depth: row.try_get("spawn_depth")?,
        spawn_max_depth: row.try_get("spawn_max_depth")?,
        spawn_max_children: row.try_get("spawn_max_children")?,
        region: row.try_get("region")?,
        cell_id: row.try_get("cell_id")?,
    })
}

fn invalid_source_metadata() -> sqlx::Error {
    sqlx::Error::Decode(std::io::Error::other("invalid stored environment source metadata").into())
}

fn source_selection_metadata(
    source_spec: serde_json::Value,
    profile_id: Option<String>,
    revision: Option<i64>,
) -> Option<super::environment_sources::EnvironmentSourceSelection> {
    // The SQL projection intentionally contains only selector metadata, not a
    // whole ProjectSpec (or its required schema/work-directory fields). Decode
    // only those selected fields without reading ordinary application values.
    #[derive(Deserialize)]
    struct SourceMetadata {
        #[serde(default)]
        secrets: codewire_project::SecretBindings,
        #[serde(default)]
        credentials: Option<codewire_project::CredentialBinding>,
    }
    let selected = serde_json::from_value::<SourceMetadata>(source_spec).ok()?;
    let spec = codewire_project::ProjectSpec {
        secrets: selected.secrets,
        credentials: selected.credentials,
        ..Default::default()
    };
    let binding = match (profile_id, revision) {
        (None, None) => None,
        (Some(id), Some(revision)) => Some((id, revision)),
        _ => return None,
    };
    super::environment_sources::selection_from_spec(&spec, binding.as_ref()).ok()
}

/// Enforces environment access under Sandbox visibility (`private` vs
/// `organization`), permission hierarchy (`viewer < operator < owner`),
/// current organization membership, and explicit `environment_access` grants.
/// Denials are audit-logged with severity warning.
pub(crate) async fn require_environment_access(
    pool: &PgPool,
    user: &AuthUser,
    env_id: &str,
    org_id: &str,
    min_permission: &str,
    denied: &'static str,
) -> Result<(), AppError> {
    // The creator shortcut below is user-based, but an API key delegates
    // authority for exactly one organization. Reject a mismatched key before
    // any user-level shortcut can widen that delegated authority.
    if !user.permits_organization(org_id) {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    }

    let environment: Option<visibility::EnvironmentAccessRow> =
        sqlx::query_as("SELECT org_id, created_by, visibility FROM environments WHERE id = $1")
            .bind(env_id)
            .fetch_optional(pool)
            .await?;
    let Some(environment) = environment else {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    };
    // Every shortcut below is scoped to the environment's actual tenant.
    // Without this comparison, a caller can put an organization they own in
    // the path and authorize access to an environment from another tenant.
    if environment.org_id != org_id {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    }
    // Every shortcut below requires current membership. Removing a member
    // deletes only their membership row, so without this check the creator
    // shortcut and any old grant would outlive the removal (#3254).
    let Some(role) = user_org_role(pool, user, org_id).await? else {
        log_audit_event(
            pool,
            "environment.access.denied",
            &user.user_id,
            serde_json::json!({
                "environment_id": env_id, "org_id": org_id,
                "required": min_permission, "reason": "not a member",
            }),
        )
        .await;
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    };
    let visibility = EnvironmentVisibility::parse(&environment.visibility)
        .unwrap_or(EnvironmentVisibility::Private);
    let is_creator = environment.created_by.as_deref() == Some(user.user_id.as_str());
    if visibility::implicit_access_allowed(is_creator, &role, visibility, min_permission) {
        return Ok(());
    }

    let grant: Option<(String,)> = sqlx::query_as(
        "SELECT permission FROM environment_access WHERE environment_id = $1 AND user_id = $2",
    )
    .bind(env_id)
    .bind(&user.user_id)
    .fetch_optional(pool)
    .await?;

    evaluate_explicit_environment_grant(
        pool,
        user,
        env_id,
        org_id,
        min_permission,
        denied,
        grant.as_ref().map(|(permission,)| permission.as_str()),
    )
    .await
}

/// Evaluates the exact same environment access policy as
/// [`require_environment_access`] from fields already fetched in a single
/// consolidated query (saving 3 redundant DB queries per `Exec`/`StreamExec`/
/// `File`/`Session` call while keeping identical denial audit logging).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_environment_access_from_loaded(
    pool: &PgPool,
    user: &AuthUser,
    env_id: &str,
    org_id: &str,
    min_permission: &str,
    denied: &'static str,
    role: &str,
    created_by: Option<&str>,
    visibility: &str,
    explicit_permission: Option<&str>,
) -> Result<(), AppError> {
    if !user.permits_organization(org_id) {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    }
    let visibility =
        EnvironmentVisibility::parse(visibility).unwrap_or(EnvironmentVisibility::Private);
    let is_creator = created_by == Some(user.user_id.as_str());
    if visibility::implicit_access_allowed(is_creator, role, visibility, min_permission) {
        return Ok(());
    }
    evaluate_explicit_environment_grant(
        pool,
        user,
        env_id,
        org_id,
        min_permission,
        denied,
        explicit_permission,
    )
    .await
}

async fn evaluate_explicit_environment_grant(
    pool: &PgPool,
    user: &AuthUser,
    env_id: &str,
    org_id: &str,
    min_permission: &str,
    denied: &'static str,
    grant: Option<&str>,
) -> Result<(), AppError> {
    match grant {
        None => {
            log_audit_event(
                pool,
                "environment.access.denied",
                &user.user_id,
                serde_json::json!({
                    "environment_id": env_id, "org_id": org_id,
                    "required": min_permission, "reason": "no grant",
                }),
            )
            .await;
            Err(coded(StatusCode::FORBIDDEN, "access_denied", denied))
        }
        Some(permission)
            if visibility::permission_level(permission)
                < visibility::permission_level(min_permission) =>
        {
            log_audit_event(
                pool,
                "environment.access.denied",
                &user.user_id,
                serde_json::json!({
                    "environment_id": env_id, "org_id": org_id,
                    "required": min_permission, "actual": permission,
                }),
            )
            .await;
            Err(coded(StatusCode::FORBIDDEN, "access_denied", denied))
        }
        Some(_) => Ok(()),
    }
}

#[derive(sqlx::FromRow)]
struct CwRuntimeOperatorEnvironmentRow {
    org_id: String,
    created_by: Option<String>,
    isolation_tier: String,
    visibility: String,
}

/// Current operator fence for the additive cw-runtime journal. Existing pool
/// callers retain their behavior. The journal retains these row locks through
/// its admission/Issued commit; bearer authentication remains the transport
/// middleware's responsibility, not a claim made by this principal-only seam.
/// Lock order: enabled user, active organization, environment, membership,
/// grant. Membership is required even for the creator or a global admin.
pub(crate) async fn lock_cw_runtime_operator_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    flags: crate::confidential_storage::FeatureFlags,
) -> AppResult<()> {
    codewire_server_core::org_deletion::bound_environment_runtime_transaction(tx).await?;
    let denied = || coded(StatusCode::FORBIDDEN, "access_denied", "access denied");
    let current: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM users WHERE id=$1 FOR SHARE")
            .bind(&user.user_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(true) = current else {
        return Err(denied());
    };
    if !user.permits_organization(org_id) {
        return Err(denied());
    }
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT deletion_state='active' FROM organizations WHERE id=$1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_optional(&mut **tx)
    .await?;
    if active != Some(true) {
        return Err(denied());
    }
    let environment: Option<CwRuntimeOperatorEnvironmentRow> = sqlx::query_as(
        "SELECT org_id, created_by, isolation_tier, visibility FROM environments WHERE id=$1 FOR UPDATE",
    )
    .bind(env_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(environment) = environment else {
        return Err(denied());
    };
    if environment.org_id != org_id {
        return Err(denied());
    }
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2 FOR SHARE")
            .bind(org_id)
            .bind(&user.user_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(role) = role else {
        return Err(denied());
    };
    let grant: Option<String> = sqlx::query_scalar(
        "SELECT permission FROM environment_access WHERE environment_id=$1 AND user_id=$2 FOR SHARE",
    )
    .bind(env_id)
    .bind(&user.user_id)
    .fetch_optional(&mut **tx)
    .await?;
    let visibility = EnvironmentVisibility::parse(&environment.visibility)
        .unwrap_or(EnvironmentVisibility::Private);
    let is_creator = environment.created_by.as_deref() == Some(user.user_id.as_str());
    if !visibility::implicit_access_allowed(is_creator, &role, visibility, "operator")
        && !matches!(grant.as_deref(), Some("operator" | "owner"))
    {
        return Err(denied());
    }
    require_confidential_access(&mut **tx, flags, user, org_id, &environment.isolation_tier).await
}

/// Mirrors `auth.LogAuditEvent` (warn-only, severity "warning").
async fn log_audit_event(pool: &PgPool, action: &str, user_id: &str, metadata: serde_json::Value) {
    let id = uuid::Uuid::new_v4().simple().to_string();
    if let Err(e) = sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity)
           VALUES ($1, NOW(), $2, $3, '', '', $4, 'warning')"#,
    )
    .bind(&id)
    .bind(action)
    .bind(user_id)
    .bind(&metadata)
    .execute(pool)
    .await
    {
        tracing::error!(action, error = %e, "failed to log audit event");
    }
}

#[derive(Debug, Deserialize)]
pub struct ListEnvironmentsQuery {
    #[serde(default, rename = "type")]
    pub env_type: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub include_destroyed: bool,
    /// Also list creates the platform ended, for [`FAILED_CREATE_LISTED_HOURS`]
    /// after it destroyed them (#4482).
    #[serde(default)]
    pub include_failed_creates: bool,
    /// List only environments that have every one of these labels.
    #[serde(skip)]
    pub labels: super::environment_labels::Labels,
    /// When set (for `SandboxPrincipal` callers with `SandboxCapability::Spawn`,
    /// #7192), list only strict descendants of this environment ID.
    #[serde(skip)]
    pub descendant_of: Option<String>,
    /// Optional execution region filter (#7668). Empty filters nothing.
    #[serde(default)]
    pub region: String,
}

/// How long a create the platform ended stays listed for a caller that asks
/// for failed creates. It is destroyed at once and holds nothing; the row is
/// what tells its user why it failed.
pub(crate) const FAILED_CREATE_LISTED_HOURS: i32 = 24;

/// The condition that makes a destroyed environment a recently failed create.
/// It never ran, so the only thing that set these codes was the create's end.
fn failed_create_filter() -> String {
    format!(
        "(e.error_code IN ('{}', '{}', '{}', '{}', '{}', '{}', '{}') AND e.started_at IS NULL \
          AND e.stopped_at IS NULL \
          AND COALESCE(e.destroyed_at, e.state_changed_at) > NOW() - make_interval(hours => {}))",
        crate::lifecycle::NO_CAPACITY_ERROR_CODE,
        crate::lifecycle::NODE_MAINTENANCE_ERROR_CODE,
        crate::lifecycle::CONTAINER_START_FAILED_ERROR_CODE,
        crate::lifecycle::FRONT_DOOR_HOSTS_UNSERVED_ERROR_CODE,
        crate::lifecycle::BOUND_HOST_RESERVED_ERROR_CODE,
        crate::lifecycle::BOUND_HOST_CONFLICT_ERROR_CODE,
        crate::lifecycle::TOO_MANY_BOUND_HOSTS_ERROR_CODE,
        FAILED_CREATE_LISTED_HOURS,
    )
}

pub(crate) async fn list_environments_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    q: ListEnvironmentsQuery,
) -> AppResult<Vec<Environment>> {
    let Some(role) = user_org_role(&state.pool, user, org_id).await? else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    };
    let visible_to_user =
        (!matches!(role.as_str(), "owner" | "admin")).then_some(user.user_id.as_str());
    list_environment_rows(&state.pool, org_id, visible_to_user, &q).await
}

/// The organization's environments visible to the caller, newest first.
/// Organization owners and admins see every Sandbox in the organization;
/// regular members see `organization` Sandboxes, Sandboxes they created, and
/// Sandboxes with an explicit `environment_access` grant.
async fn list_environment_rows(
    pool: &PgPool,
    org_id: &str,
    visible_to_user: Option<&str>,
    q: &ListEnvironmentsQuery,
) -> AppResult<Vec<Environment>> {
    // Mirrors listEnvironments' dynamic filters (strPtrOrNil: empty
    // query values mean "no filter").
    let mut sql = format!(
        "SELECT {ENV_SELECT_COLS} FROM environments e {ENV_SELECT_JOINS} WHERE e.org_id = $1"
    );
    let env_type = (!q.env_type.is_empty()).then_some(q.env_type.as_str());
    let st = (!q.state.is_empty()).then_some(q.state.as_str());
    let region_filter = super::regions::validate_region_filter(&q.region)?;
    let mut idx = 2;
    if visible_to_user.is_some() {
        sql.push_str(&format!(
            " AND (e.visibility = 'organization' OR e.created_by = ${idx} \
               OR EXISTS (SELECT 1 FROM environment_access a \
                          WHERE a.environment_id = e.id AND a.user_id = ${idx}))"
        ));
        idx += 1;
    }
    if env_type.is_some() {
        sql.push_str(&format!(" AND e.type = ${idx}"));
        idx += 1;
    }
    if st.is_some() {
        sql.push_str(&format!(" AND e.state = ${idx}"));
        idx += 1;
    }
    if !q.labels.is_empty() {
        sql.push_str(&format!(" AND e.labels @> ${idx}::jsonb"));
        idx += 1;
    }
    if region_filter.is_some() {
        sql.push_str(&format!(" AND e.region = ${idx}"));
        idx += 1;
    }
    if q.descendant_of.is_some() {
        sql.push_str(&format!(
            " AND e.id IN (\
                WITH RECURSIVE descendants(id, depth) AS (\
                    SELECT d.id, 1 FROM environments d \
                     WHERE d.org_id = $1 AND d.parent_environment_id = ${idx} \
                    UNION ALL \
                    SELECT c.id, r.depth + 1 FROM environments c \
                      JOIN descendants r ON c.parent_environment_id = r.id \
                     WHERE c.org_id = $1 AND r.depth < {}\
                ) SELECT id FROM descendants)",
            codewire_server_core::sandbox_api_token::MAX_SPAWN_MAX_DEPTH + 1
        ));
    }
    if !q.include_destroyed && st.is_none() {
        if q.include_failed_creates {
            sql.push_str(&format!(
                " AND (e.state NOT IN ('destroyed', 'destroying') OR {})",
                failed_create_filter()
            ));
        } else {
            sql.push_str(" AND e.state NOT IN ('destroyed', 'destroying')");
        }
    }
    sql.push_str(" ORDER BY e.created_at DESC");

    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(org_id);
    if let Some(user_id) = visible_to_user {
        query = query.bind(user_id);
    }
    if let Some(t) = env_type {
        query = query.bind(t.to_string());
    }
    if let Some(s) = st {
        query = query.bind(s.to_string());
    }
    if !q.labels.is_empty() {
        query = query.bind(sqlx::types::Json(&q.labels));
    }
    if let Some(region) = region_filter.as_deref() {
        query = query.bind(region);
    }
    if let Some(ancestor_id) = q.descendant_of.as_deref() {
        query = query.bind(ancestor_id);
    }

    let rows = query.fetch_all(pool).await.map_err(|e| {
        tracing::error!(error = %e, "list environments query failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to list environments",
        )
    })?;
    let envs = rows
        .iter()
        .map(scan_environment)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            tracing::error!(error = %e, "scan environment failed");
            coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to list environments",
            )
        })?;
    Ok(envs)
}

pub(crate) async fn get_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<Environment> {
    if user_org_role(&state.pool, user, org_id).await?.is_none() {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    }

    require_environment_access(&state.pool, user, env_id, org_id, "viewer", "access denied")
        .await?;

    let sql = format!(
        "SELECT {ENV_SELECT_COLS} FROM environments e {ENV_SELECT_JOINS} WHERE e.id = $1 AND e.org_id = $2"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(env_id)
        .bind(org_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| {
            coded(
                StatusCode::NOT_FOUND,
                "env_not_found",
                "environment not found",
            )
        })?;
    let mut env = scan_environment(&row).map_err(|_| {
        coded(
            StatusCode::NOT_FOUND,
            "env_not_found",
            "environment not found",
        )
    })?;
    env.volumes = super::volumes::list_environment_volumes(&state.pool, &env.id)
        .await
        .unwrap_or_default();

    // Mirrors the get handler: ports with computed preview URLs.
    let port_rows = sqlx::query(
        r#"SELECT id, environment_id, port, label, access, created_at
           FROM environment_ports
           WHERE environment_id = $1 AND deletion_requested_at IS NULL
           ORDER BY created_at"#,
    )
    .bind(&env.id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    if !port_rows.is_empty() {
        let org_slug: String = sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        env.ports = port_rows
            .iter()
            .map(|r| -> Result<EnvironmentPort, sqlx::Error> {
                Ok(EnvironmentPort {
                    id: r.try_get("id")?,
                    environment_id: r.try_get("environment_id")?,
                    port: r.try_get("port")?,
                    label: r.try_get::<String, _>("label")?,
                    access: r.try_get("access")?,
                    preview_url: String::new(),
                    created_at: format_time(r.try_get("created_at")?),
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_default();
        let preview_base = state.regions.preview_base_domain_for(
            &env.region,
            &env.cell_id,
            &state.preview_base_domain,
        );
        for p in &mut env.ports {
            p.preview_url = compute_preview_url(&p.label, &env.id, &org_slug, preview_base);
        }
    }

    Ok(env)
}

// ── Lifecycle intent endpoints (#38 slice 2) ───────────────────────────
//
// Port of the delete/stop/start/protect/unprotect/cancel-deletion/
// extend-ttl handlers in environment_routes.go. All writes go through
// the shared lifecycle service (same environment_logs + journal
// entries as Go), and lifecycle triggers go through the Temporal
// SignalWithStart path — the same `environment/{id}` workflow the Go
// API signals in temporal-primary mode.
//
// The protect/unprotect/cancel-deletion/extend-ttl "events" are NOT
// ported as triggers: Go routes them through events.EmitEnvironment,
// where environmentActionToJobType returns "" for these actions, so
// they have always been warn-level no-ops on the wire.

/// Mirrors `api.StatusResponse`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartOutcomeCore {
    Started,
    Retried,
}

#[derive(Debug, Clone)]
pub(crate) struct StartEnvironmentResult {
    pub(crate) status: &'static str,
    pub(crate) outcome: StartOutcomeCore,
    pub(crate) operation_id: Option<String>,
}

async fn trigger_environment_local_returning_id(
    state: &ApiState,
    env_id: &str,
    action: &str,
) -> anyhow::Result<Option<String>> {
    if let Some(trigger) = state.temporal_trigger.as_deref() {
        trigger.trigger_environment(env_id, action).await?;
        return Ok(None);
    }
    crate::worker::jobs::dispatch::enqueue_environment_action_job_returning_id(
        &state.pool,
        env_id,
        action,
    )
    .await
}

async fn trigger_environment_local(
    state: &ApiState,
    env_id: &str,
    action: &str,
) -> anyhow::Result<()> {
    trigger_environment_local_returning_id(state, env_id, action)
        .await
        .map(|_| ())
}

/// Lifecycle trigger returning the enqueued `orchestration_jobs` `op_...` ID
/// when dispatched locally without Temporal (#9012).
pub(crate) async fn trigger_environment_for_cell_returning_id(
    state: &ApiState,
    env_id: &str,
    cell_id: &str,
    action: &str,
) -> anyhow::Result<Option<String>> {
    let trimmed_cell = cell_id.trim();
    if trimmed_cell.is_empty() || trimmed_cell == state.local_cell_id.as_str() {
        return trigger_environment_local_returning_id(state, env_id, action).await;
    }
    trigger_environment_for_cell(state, env_id, cell_id, action).await?;
    Ok(None)
}

/// Lifecycle trigger via local Temporal SignalWithStart (or native
/// `orchestration_jobs` when Temporal is disabled) for `state.local_cell_id`,
/// or mTLS remote-cell dispatch for a remote execution cell such as `us-1` (#7669).
pub(crate) async fn trigger_environment_for_cell(
    state: &ApiState,
    env_id: &str,
    cell_id: &str,
    action: &str,
) -> anyhow::Result<()> {
    let trimmed_cell = cell_id.trim();
    if trimmed_cell.is_empty() || trimmed_cell == state.local_cell_id.as_str() {
        return trigger_environment_local(state, env_id, action).await;
    }

    let target_cell = codewire_orchestration_core::cell_control::CellId::parse(trimmed_cell)
        .map_err(|error| anyhow::anyhow!("invalid target cell_id '{trimmed_cell}': {error}"))?;
    let Some(dispatcher) = state.cell_dispatcher.as_deref() else {
        anyhow::bail!(
            "cannot dispatch '{action}' for environment '{env_id}' to remote cell '{}': \
             no remote cell dispatcher is configured",
            target_cell.as_str()
        );
    };
    dispatcher
        .dispatch_environment_command(&target_cell, env_id, action)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "remote cell '{}' dispatch failed for environment '{env_id}' ({action}): {error}",
                target_cell.as_str()
            )
        })
}

/// Lifecycle trigger via local Temporal SignalWithStart (or native
/// `orchestration_jobs` when Temporal is disabled), automatically routing
/// remote-cell environments over mTLS when multi-cell dispatch or multiple
/// regions are configured.
pub(crate) async fn trigger_environment(
    state: &ApiState,
    env_id: &str,
    action: &str,
) -> anyhow::Result<()> {
    trigger_environment_returning_id(state, env_id, action)
        .await
        .map(|_| ())
}

/// Like [`trigger_environment`], returning the `op_...` operation ID when
/// dispatched locally into `public.orchestration_jobs` (#9012).
pub(crate) async fn trigger_environment_returning_id(
    state: &ApiState,
    env_id: &str,
    action: &str,
) -> anyhow::Result<Option<String>> {
    if state.cell_dispatcher.is_some() || state.regions.options().len() > 1 {
        let cell_id: Option<String> =
            sqlx::query_scalar("SELECT cell_id FROM environments WHERE id = $1")
                .bind(env_id)
                .fetch_optional(&state.pool)
                .await?;
        if let Some(cell_id) = cell_id {
            return trigger_environment_for_cell_returning_id(state, env_id, &cell_id, action)
                .await;
        }
    }
    trigger_environment_local_returning_id(state, env_id, action).await
}

/// The slice of `getEnvironment` the write handlers consume.
pub(crate) struct EnvSummary {
    pub(crate) id: String,
    pub(crate) state: String,
    pub(crate) protected: bool,
    pub(crate) env_type: String,
    pub(crate) cpu_millicores: i32,
    pub(crate) memory_mb: i32,
    pub(crate) isolation_tier: String,
    /// Recorded at create (docs/dev/SYSTEMD-WORKSPACE.md), with the
    /// profile the environment was created on (#5602).
    pub(crate) systemd_workspace: bool,
    pub(crate) runtime_profile: String,
    pub(crate) image: String,
    pub(crate) region: String,
    pub(crate) cell_id: String,
}

/// The systemd workspace checks an operation that brings up `env`'s Pod
/// makes, after its ordinary ones (docs/dev/SYSTEMD-WORKSPACE.md, "Where it
/// is checked"). Nothing for any other environment.
pub(crate) async fn require_systemd_bring_up(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env: &EnvSummary,
) -> AppResult<()> {
    let environment = crate::sandbox::systemd_workspace::BringUp {
        systemd_workspace: env.systemd_workspace,
        image: &env.image,
        isolation_tier: &env.isolation_tier,
        runtime_profile: &env.runtime_profile,
    };
    crate::sandbox::systemd_workspace::require_bring_up(&state.pool, user, org_id, environment)
        .await
}

/// A Pod bring-up's confidential and systemd workspace checks, after its
/// ordinary ones. A tier held while hosted egress is on is refused first,
/// from the environment's own row ([`crate::egress::confidential_hold`]).
pub(crate) async fn require_bring_up_access(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env: &EnvSummary,
) -> AppResult<()> {
    crate::egress::confidential_hold::check_tier(&state.sandbox_cfg, &env.isolation_tier)?;
    require_confidential_access(
        &state.pool,
        state.confidential_storage_flags,
        user,
        org_id,
        &env.isolation_tier,
    )
    .await?;
    require_systemd_bring_up(state, user, org_id, env).await
}

pub(crate) async fn fetch_env_summary(
    pool: &PgPool,
    org_id: &str,
    env_id: &str,
) -> Result<EnvSummary, AppError> {
    let row = sqlx::query(
        r#"SELECT id, state, protected, type, cpu_millicores, memory_mb, isolation_tier,
                  systemd_workspace, runtime_profile, region, cell_id,
                  COALESCE(project_spec->>'image', '') AS image
           FROM environments WHERE id = $1 AND org_id = $2"#,
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "env_not_found",
            "environment not found",
        )
    })?;
    Ok(EnvSummary {
        id: row.try_get("id")?,
        state: row.try_get("state")?,
        protected: row.try_get("protected")?,
        env_type: row.try_get("type")?,
        cpu_millicores: row.try_get("cpu_millicores")?,
        memory_mb: row.try_get("memory_mb")?,
        isolation_tier: row.try_get("isolation_tier")?,
        systemd_workspace: row.try_get("systemd_workspace")?,
        runtime_profile: row.try_get("runtime_profile")?,
        image: row.try_get("image")?,
        region: row.try_get("region")?,
        cell_id: row.try_get("cell_id")?,
    })
}

pub(crate) async fn require_org_member(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> Result<(), AppError> {
    if user_org_role(pool, user, org_id).await?.is_none() {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    }
    Ok(())
}

// ── Quota (re-exported from crate::quota) ──────────────────────────────

pub(crate) use crate::quota::{
    FALLBACK_QUOTA_DEFAULTS, OrgQuota, QuotaRequest, admission_quota, check_credit_in,
    check_not_suspended_in, check_plan_vm_size_in, check_quota_in, count_active_environments,
    get_org_quota,
};
#[cfg(test)]
pub(crate) use crate::quota::{NO_QUOTA, OrgEnvironmentUsage, UNLIMITED_RATE_CARD, admission};
#[cfg(test)]
use crate::quota::{evaluate_credit, evaluate_quota};

/// Mirrors `billing.ResolveEffectiveOrgEnvironmentPlan` (the plan-name
/// slice; the Stripe subscription id is irrelevant for quotas).
pub(crate) async fn resolve_effective_plan(pool: &PgPool, org_id: &str) -> String {
    if let Ok(Some((plan,))) = sqlx::query_as::<_, (String,)>(
        r#"SELECT plan FROM environment_subscriptions
           WHERE org_id = $1 AND status IN ('active', 'trialing', 'past_due')
           ORDER BY updated_at DESC LIMIT 1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
        && !plan.is_empty()
    {
        return plan;
    }
    if let Ok(Some((plan,))) = sqlx::query_as::<_, (String,)>(
        r#"SELECT os.plan FROM org_subscriptions os
           WHERE os.org_id = $1 AND os.status IN ('active', 'trialing', 'past_due')
           ORDER BY os.updated_at DESC LIMIT 1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
        && !plan.is_empty()
    {
        return plan;
    }
    if let Ok(Some((plan,))) = sqlx::query_as::<_, (String,)>(
        r#"SELECT billing_plan FROM organizations
           WHERE id = $1 AND billing_plan NOT IN ('', 'none')
             AND billing_status IN ('active', 'trialing', 'past_due')"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    {
        return plan;
    }
    String::new()
}

/// Whether a `rate_card` value represents the unlimited card.
pub(crate) fn is_unlimited_rate_card(rate_card: Option<&str>) -> bool {
    rate_card.is_some_and(|card| card.trim() == crate::quota::UNLIMITED_RATE_CARD)
}

/// Returns `true` when `org_id` is an active organization on
/// `rate_card = 'unlimited'`.
pub(crate) async fn is_org_unlimited_rate_card(pool: &PgPool, org_id: &str) -> AppResult<bool> {
    let rate_card: Option<String> = sqlx::query_scalar(
        "SELECT rate_card FROM organizations WHERE id = $1 AND deletion_state = 'active'",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, org_id, "organization rate_card lookup unavailable");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limit_unavailable",
            "request limits are temporarily unavailable; try again shortly",
        )
    })?;
    Ok(is_unlimited_rate_card(rate_card.as_deref()))
}

/// Counts one request by `user_id` against `limit` (#3297) and refuses past
/// the count in force, with a message that names it and when it resets. A
/// database error refuses too, never lets the request through (#3256).
pub(crate) async fn take_user_rate_limit(
    pool: &PgPool,
    limit: &rate_limit::Limit,
    user_id: &str,
    what: &str,
) -> AppResult<()> {
    take_user_rate_limit_for_tier(pool, limit, user_id, rate_limit::DefaultTier::Free, what).await
}

/// As [`take_user_rate_limit`], bypassing completely for active organizations
/// on `rate_card = 'unlimited'`, and enforcing per-org limits alongside
/// per-user limits for org-scoped limits (`limit.per_org`).
pub(crate) async fn take_org_user_rate_limit(
    pool: &PgPool,
    org_id: &str,
    limit: &rate_limit::Limit,
    user_id: &str,
    what: &str,
) -> AppResult<()> {
    if is_org_unlimited_rate_card(pool, org_id).await? {
        return Ok(());
    }
    if !limit.per_org {
        return take_user_rate_limit(pool, limit, user_id, what).await;
    }
    let (user_decision, org_decision) = tokio::try_join!(
        rate_limit::take_for_user_in_org_batched_with_default(
            pool,
            limit,
            user_id,
            org_id,
            limit.default_max,
        ),
        rate_limit::take_for_org_batched_with_default(pool, limit, org_id, limit.default_max),
    )
    .map_err(|error| {
        tracing::error!(%error, limit = limit.name, "rate limit unavailable");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limit_unavailable",
            "request limits are temporarily unavailable; try again shortly",
        )
    })?;
    enforce_rate_limit_decision(user_decision, limit, user_id, what)?;
    let org_what = format!("organization {what}");
    enforce_rate_limit_decision(org_decision, limit, org_id, &org_what)
}

/// As [`take_user_rate_limit`], selecting the fallback default cap from `tier`
/// when neither a per-user override nor a global admin setting applies (#7338).
pub(crate) async fn take_user_rate_limit_for_tier(
    pool: &PgPool,
    limit: &rate_limit::Limit,
    user_id: &str,
    tier: rate_limit::DefaultTier,
    what: &str,
) -> AppResult<()> {
    take_user_rate_limit_with_default(pool, limit, user_id, limit.default_max_for_tier(tier), what)
        .await
}

/// As [`take_user_rate_limit`], using an explicit fallback `default_max`
/// (such as a per-plan cap from `billing_plan_definitions`, #7536) when
/// neither a per-user override nor a global admin setting applies.
///
/// Non-hot-path callers (`org_create`, `snapshot_create`, `audit_grouped_read`,
/// `environment_restore`) do not pre-resolve `rate_limit_overrides` or
/// `rate_limit_settings`, so they always evaluate in Postgres where those
/// overrides are folded atomically.
pub(crate) async fn take_user_rate_limit_with_default(
    pool: &PgPool,
    limit: &rate_limit::Limit,
    user_id: &str,
    default_max: i32,
    what: &str,
) -> AppResult<()> {
    let decision =
        rate_limit::take_for_user_batched_with_default(pool, limit, user_id, default_max)
            .await
            .map_err(|error| {
                tracing::error!(%error, limit = limit.name, "rate limit unavailable");
                coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "rate_limit_unavailable",
                    "request limits are temporarily unavailable; try again shortly",
                )
            })?;
    enforce_rate_limit_decision(decision, limit, user_id, what)
}

/// Counts one hot-path operation against both per-user and per-org buckets
/// for `limit` atomically in Valkey when configured, falling back to
/// concurrent Postgres counters when Valkey is unconfigured or unavailable.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn take_user_and_org_rate_limit_with_valkey_or_default(
    valkey: Option<&rate_limit::ValkeyRateLimiter>,
    pool: &PgPool,
    limit: &rate_limit::Limit,
    user_id: &str,
    org_id: &str,
    user_effective_max: i32,
    org_effective_max: i32,
    tier_default_max: i32,
    what: &str,
    org_what: &str,
) -> AppResult<()> {
    let (user_decision, org_decision) = rate_limit::take_for_user_and_org_with_valkey_fallback(
        valkey,
        pool,
        limit,
        user_id,
        org_id,
        user_effective_max,
        org_effective_max,
        tier_default_max,
    )
    .await
    .map_err(|error| {
        tracing::error!(%error, limit = limit.name, "rate limit unavailable");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limit_unavailable",
            "request limits are temporarily unavailable; try again shortly",
        )
    })?;
    enforce_rate_limit_decision(user_decision, limit, user_id, what)?;
    enforce_rate_limit_decision(org_decision, limit, org_id, org_what)
}

/// Counts one hot-path operation against two limits for both per-user and
/// per-org buckets (4 counters) atomically in Valkey when configured, falling
/// back to concurrent Postgres counters when Valkey is unconfigured or
/// unavailable.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn take_user_and_org_rate_limit_pair_with_valkey_or_default(
    valkey: Option<&rate_limit::ValkeyRateLimiter>,
    pool: &PgPool,
    first: (&rate_limit::Limit, i32, i32, i32),
    second: (&rate_limit::Limit, i32, i32, i32),
    user_id: &str,
    org_id: &str,
    what: &str,
    org_what: &str,
) -> AppResult<()> {
    let ((first_user, second_user), (first_org, second_org)) =
        rate_limit::take_pair_for_user_and_org_with_valkey_fallback(
            valkey, pool, first, second, user_id, org_id,
        )
        .await
        .map_err(|error| {
            tracing::error!(
                %error,
                first_limit = first.0.name,
                second_limit = second.0.name,
                "rate limit unavailable"
            );
            coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "rate_limit_unavailable",
                "request limits are temporarily unavailable; try again shortly",
            )
        })?;
    enforce_rate_limit_decision(first_user, first.0, user_id, what)?;
    enforce_rate_limit_decision(second_user, second.0, user_id, what)?;
    enforce_rate_limit_decision(first_org, first.0, org_id, org_what)?;
    enforce_rate_limit_decision(second_org, second.0, org_id, org_what)
}

fn enforce_rate_limit_decision(
    decision: rate_limit::Decision,
    limit: &rate_limit::Limit,
    user_id: &str,
    what: &str,
) -> AppResult<()> {
    if decision.allowed {
        Ok(())
    } else {
        tracing::warn!(
            %user_id,
            limit = limit.name,
            count = decision.count,
            max = decision.max,
            "request refused by its rate limit"
        );
        Err(coded_owned(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            decision.refusal(what, limit),
        ))
    }
}

#[tracing::instrument(level = "debug", name = "delete_environment", skip_all, fields(environment_id = %env_id))]
pub(crate) async fn delete_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<()> {
    let (org_member, lifecycle_access, env_summary) = tokio::join!(
        require_org_member(&state.pool, user, org_id),
        require_environment_lifecycle_access(
            &state.pool,
            user,
            env_id,
            org_id,
            "only environment owners can delete environments",
        ),
        fetch_env_summary(&state.pool, org_id, env_id),
    );
    org_member?;
    lifecycle_access?;
    let env = env_summary?;

    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_state = state.clone();
    let cascade_org_id = org_id.to_owned();
    let ids_to_trigger =
        run_environment_runtime_mutation(&state.pool, org_id, env_id, async move {
            let state = &owned_state;
            let result: AppResult<Vec<String>> = async {
                if env.state == "destroyed" || env.state == "destroying" {
                    return Err(coded(
                        StatusCode::BAD_REQUEST,
                        "invalid_state",
                        "environment is already destroyed or destroying",
                    ));
                }
                if env.protected {
                    return Err(coded(
                        StatusCode::BAD_REQUEST,
                        "environment_protected",
                        "environment is protected from deletion",
                    ));
                }

                // Explicit user deletes are immediate: atomically clear pending
                // grace-period metadata, transition to destroying, set
                // desired_state = destroyed, and close open billing sessions in one
                // transaction. When D3B destroy_gc jobs are enabled, the same
                // transaction enqueues `JobKind::DestroyGc` + `pg_notify`
                // atomically (zero Temporal, no dispatch_ambiguous); otherwise
                // Temporal is signaled asynchronously below.
                let use_destroy_gc_jobs = crate::worker::jobs::destroy_gc_jobs_enabled();
                let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
                let (destroy_res, browser_res, descendants_res) = tokio::join!(
                    async {
                        if use_destroy_gc_jobs {
                            lifecycle
                                .request_destroy_with_outbox(&env.id, &env.state)
                                .await
                        } else {
                            lifecycle.request_destroy(&env.id, &env.state).await
                        }
                    },
                    sqlx::query(
                        "UPDATE browser_sessions \
                        SET ended_at = COALESCE(ended_at, NOW()), \
                            end_reason = COALESCE(end_reason, 'destroyed') \
                      WHERE environment_id = $1",
                    )
                    .bind(&env.id)
                    .execute(&state.pool),
                    super::spawn::list_descendants_for_cascade(
                        &state.pool,
                        &cascade_org_id,
                        &env.id,
                        false,
                    ),
                );
                match destroy_res {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(coded(
                            StatusCode::BAD_REQUEST,
                            "invalid_state",
                            "environment is already destroyed, destroying, or protected",
                        ));
                    }
                    Err(error) => {
                        tracing::error!(
                            environment_id = %env.id,
                            %error,
                            "failed to mark environment for deletion"
                        );
                        return Err(coded(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            "failed to mark environment for deletion",
                        ));
                    }
                }
                if let Err(error) = browser_res {
                    tracing::warn!(
                        environment_id = %env.id,
                        %error,
                        "failed to mark browser session destroyed during environment delete"
                    );
                }
                if let Some(runtime) = state.runtime.as_deref() {
                    runtime.invalidate_environment_attestation(None, &env.id);
                }
                crate::daemon_rpc::invalidate_daemon_channels_for_environment(&env.id);

                let mut trigger_ids = if use_destroy_gc_jobs {
                    Vec::new()
                } else {
                    vec![env.id.clone()]
                };
                // Parent-bound auto-cleanup (#7192): cascade deletion to any
                // non-destroyed descendants so no orphaned children remain.
                if let Ok(descendants) = descendants_res {
                    for child_id in descendants {
                        if use_destroy_gc_jobs {
                            let _ = lifecycle.request_destroy_with_outbox(&child_id, "").await;
                        } else {
                            let _ = lifecycle.clear_deletion_grace(&child_id).await;
                            let child_snap = crate::lifecycle::Snapshot {
                                id: child_id.clone(),
                                state: String::new(),
                                ..Default::default()
                            };
                            let _ = lifecycle.prepare_destroy(&child_snap).await;
                            let _ = lifecycle.set_desired_state(&child_id, "destroyed").await;
                            trigger_ids.push(child_id.clone());
                        }
                        if let Some(runtime) = state.runtime.as_deref() {
                            runtime.invalidate_environment_attestation(None, &child_id);
                        }
                        crate::daemon_rpc::invalidate_daemon_channels_for_environment(&child_id);
                    }
                }
                Ok(trigger_ids)
            }
            .await;
            result.map_err(Into::into)
        })
        .await?;

    // Dispatch Temporal destroy signals off the HTTP critical path when D3B
    // destroy_gc jobs are disabled (otherwise `request_destroy_with_outbox`
    // already committed the durable `orchestration_jobs` row + `pg_notify`).
    if !ids_to_trigger.is_empty() {
        let bg_state = state.clone();
        tokio::spawn(async move {
            for target_id in ids_to_trigger {
                if let Err(error) = trigger_environment(&bg_state, &target_id, "destroy").await {
                    tracing::warn!(
                        environment_id = %target_id,
                        error = %error,
                        "async destroy trigger failed; reconciler will drive teardown"
                    );
                }
            }
        });
    }

    Ok(())
}

/// Refusal message when `stop_environment_core` cannot accept `state`.
/// Any non-stopped, non-terminal state (including `error`, `pending`,
/// `creating`, `starting`, `resizing`, `restoring`) is stoppable so resources
/// held by a failed or in-flight Sandbox are released.
fn stop_state_refusal(state: &str) -> Option<&'static str> {
    match state {
        "stopped" => Some("environment is already stopped"),
        "stopping" => Some("environment is already stopping"),
        "destroying" | "destroyed" => Some("environment is already destroyed or destroying"),
        "archiving" | "archived" => Some("environment is archived"),
        _ => None,
    }
}

#[tracing::instrument(level = "debug", name = "stop_environment", skip_all, fields(environment_id = %env_id))]
pub(crate) async fn stop_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_lifecycle_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "only environment owners can stop environments",
    )
    .await?;
    let env = fetch_env_summary(&state.pool, org_id, env_id).await?;

    let dispatch_ambiguous = AtomicBool::new(false);
    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_state = state.clone();
    let cascade_org_id = org_id.to_owned();
    run_environment_runtime_mutation(&state.pool, org_id, env_id, async move {
        let state = &owned_state;
        let result: AppResult<StatusResponse> = async {
            let env = fetch_env_summary(&state.pool, &cascade_org_id, &env.id).await?;
            let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
            if env.state == "stopped" {
                let cleared = lifecycle.clear_hibernate(&env.id).await.map_err(|_| {
                    coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to clear hibernated state",
                    )
                })?;
                if cleared {
                    return Ok(StatusResponse { status: "stopped" });
                }
            }
            if let Some(message) = stop_state_refusal(&env.state) {
                return Err(coded(StatusCode::BAD_REQUEST, "invalid_state", message));
            }

            if lifecycle
                .request_stop(&env.id, crate::lifecycle::StopReason::User)
                .await
                .is_err()
            {
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to stop environment",
                ));
            }
            // Transition into `stopping` before returning so callers polling
            // after `StopEnvironment` (including `cw stop` on an `error`
            // Sandbox) observe `stopping` rather than the prior state, and a
            // concurrent second stop sees `stopping` immediately.
            let snap = crate::lifecycle::Snapshot {
                id: env.id.clone(),
                state: env.state.clone(),
                desired_state: "stopped".to_owned(),
                external_cleanup_complete: false,
            };
            if let Err(error) = lifecycle.prepare_stop(&snap).await
                && !error
                    .to_string()
                    .contains(crate::lifecycle::STATE_NOT_TRANSITIONED)
            {
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to stop environment",
                ));
            }
            if let Some(runtime) = state.runtime.as_deref() {
                runtime.invalidate_environment_attestation(None, &env.id);
            }
            crate::daemon_rpc::invalidate_daemon_channels_for_environment(&env.id);
            let trimmed_cell = env.cell_id.trim();
            let is_local_cell =
                trimmed_cell.is_empty() || trimmed_cell == state.local_cell_id.as_str();
            let use_native_stop_jobs =
                is_local_cell && crate::worker::jobs::r2_hibernate_jobs_enabled();
            let stop_dispatched = if use_native_stop_jobs {
                let req = crate::worker::jobs::EnqueueJobRequest::new(
                    crate::worker::jobs::JobKind::R2Hibernate,
                    &env.id,
                )
                .with_environment_id(&env.id)
                .with_payload_field("stop_reason", serde_json::json!("user"));
                crate::worker::jobs::store::enqueue_job(&state.pool, &req)
                    .await
                    .is_ok()
            } else {
                trigger_environment(state, &env.id, "stop").await.is_ok()
            };
            if !stop_dispatched {
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to request environment stop",
                ));
            }
            // Parent-bound auto-cleanup (#7192): stop running descendants when
            // their parent is stopped so no orphaned children keep running.
            if let Ok(descendants) = super::spawn::list_descendants_for_cascade(
                &state.pool,
                &cascade_org_id,
                &env.id,
                true,
            )
            .await
            {
                for child_id in descendants {
                    let _ = lifecycle
                        .request_stop(&child_id, crate::lifecycle::StopReason::User)
                        .await;
                    if let Some(runtime) = state.runtime.as_deref() {
                        runtime.invalidate_environment_attestation(None, &child_id);
                    }
                    crate::daemon_rpc::invalidate_daemon_channels_for_environment(&child_id);
                    let child_err = if use_native_stop_jobs {
                        let req = crate::worker::jobs::EnqueueJobRequest::new(
                            crate::worker::jobs::JobKind::R2Hibernate,
                            &child_id,
                        )
                        .with_environment_id(&child_id)
                        .with_payload_field("stop_reason", serde_json::json!("user"));
                        crate::worker::jobs::store::enqueue_job(&state.pool, &req)
                            .await
                            .err()
                            .map(anyhow::Error::from)
                    } else {
                        trigger_environment(state, &child_id, "stop").await.err()
                    };
                    if let Some(error) = child_err {
                        tracing::warn!(
                            parent_id = %env.id,
                            child_id = %child_id,
                            error = %error,
                            "failed to trigger cascade stop for spawned descendant"
                        );
                    }
                }
            }
            Ok(StatusResponse {
                status: "stop requested",
            })
        }
        .await;
        match result {
            Ok(response) => Ok(response),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

pub(crate) async fn protect_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "owner",
        "only environment owners can protect environments",
    )
    .await?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
        if lifecycle.protect(env_id).await.is_err() {
            return Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to protect environment",
            ));
        }
        Ok(StatusResponse {
            status: "protected",
        })
    })
    .await
}

pub(crate) async fn unprotect_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "owner",
        "only environment owners can unprotect environments",
    )
    .await?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
        if lifecycle.unprotect(env_id).await.is_err() {
            return Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to unprotect environment",
            ));
        }
        Ok(StatusResponse {
            status: "unprotected",
        })
    })
    .await
}

pub(crate) async fn cancel_environment_deletion_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(&state.pool, user, env_id, org_id, "owner", "access denied").await?;
    let env = fetch_env_summary(&state.pool, org_id, env_id).await?;
    require_confidential_access(
        &state.pool,
        state.confidential_storage_flags,
        user,
        org_id,
        &env.isolation_tier,
    )
    .await?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
        match lifecycle.cancel_deletion(env_id).await {
            Err(_) => Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to cancel deletion",
            )),
            Ok(false) => Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "no pending deletion to cancel",
            )),
            Ok(true) => Ok(StatusResponse {
                status: "deletion_cancelled",
            }),
        }
    })
    .await
}

pub(crate) async fn extend_environment_ttl_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    additional_seconds: i32,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(&state.pool, user, env_id, org_id, "owner", "access denied").await?;

    let secs = additional_seconds;
    if !(60..=86400).contains(&secs) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "additional_seconds must be between 60 and 86400",
        ));
    }

    run_organization_database_mutation(&state.pool, org_id, async {
        let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
        match lifecycle.extend_ttl(env_id, secs).await {
            Err(_) => Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to extend TTL",
            )),
            Ok(false) => Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment is already destroyed or not found",
            )),
            Ok(true) => Ok(StatusResponse {
                status: "ttl_extended",
            }),
        }
    })
    .await
}

mod idle_hibernate;
mod idle_suspend;
mod start;
#[cfg(test)]
pub(crate) use start::require_selected_secret_project_environment;
mod desktop_wallpaper;
mod suspend;
mod visibility;

pub use desktop_wallpaper::EnvironmentDesktopWallpaper;
pub(crate) use desktop_wallpaper::set_environment_desktop_wallpaper_core;
pub use visibility::EnvironmentVisibility;
pub(crate) use visibility::{
    require_environment_lifecycle_access, set_environment_visibility_core,
};

pub(crate) use idle_hibernate::{
    hibernate_environment_core, require_standard_for_idle_hibernate,
    set_environment_idle_hibernate_core, validate_idle_hibernate_after_suspend,
    validate_idle_hibernate_seconds,
};
pub(crate) use idle_suspend::{
    require_standard_for_idle_suspend, set_environment_idle_suspend_core,
    validate_idle_suspend_seconds,
};

pub(crate) use start::start_environment_core;
pub(crate) use suspend::{resume_environment_core, suspend_environment_core};
/// An idle stop the platform accepts: 0 (off), or five minutes to seven days.
pub(crate) fn validate_idle_stop_seconds(seconds: i32) -> AppResult<()> {
    codewire_project::validate_idle_stop_seconds(seconds).map_err(|error| AppError::Validation {
        errors: vec![codewire_server_core::ValidationIssue {
            path: Cow::Borrowed("/idle_stop_seconds"),
            message: Cow::Owned(error.to_string()),
        }],
    })
}

/// Sets how long the environment may have no activity before it is stopped.
/// It only records the setting: the environment keeps running, or stays
/// stopped, as it was.
pub(crate) async fn set_environment_idle_stop_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    idle_stop_seconds: i32,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(&state.pool, user, env_id, org_id, "owner", "access denied").await?;
    validate_idle_stop_seconds(idle_stop_seconds)?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
        match lifecycle.set_idle_stop(env_id, idle_stop_seconds).await {
            Err(_) => Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to set the idle stop",
            )),
            Ok(false) => Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment is already destroyed or not found",
            )),
            Ok(true) => Ok(StatusResponse {
                status: "idle_stop_set",
            }),
        }
    })
    .await
}

#[cfg(test)]
mod access_database_tests;

#[cfg(test)]
mod plan_admission_database_tests;

#[cfg(test)]
mod rate_limit_database_tests;

#[cfg(test)]
mod failed_create_listing_database_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether a stopped environment of `tier` may be brought up. The pool is
    /// closed, so a check that read the database would fail.
    async fn bring_up(hosted_egress: bool, tier: &str) -> &'static str {
        let pool = PgPool::connect_lazy("postgres://synthetic@127.0.0.1:1/none").unwrap();
        pool.close().await;
        let mut state = crate::api::test_state::offline(pool).await;
        state.sandbox_cfg = crate::egress::confidential_hold::test_cfg(hosted_egress);
        let user = AuthUser {
            user_id: "user-1".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let env = EnvSummary {
            id: "env-1".into(),
            state: "stopped".into(),
            protected: false,
            env_type: "sandbox".into(),
            cpu_millicores: 2000,
            memory_mb: 8192,
            isolation_tier: tier.into(),
            systemd_workspace: false,
            runtime_profile: "commodity".into(),
            image: String::new(),
            region: "eu".into(),
            cell_id: "eu-1".into(),
        };
        let checked = require_bring_up_access(&state, &user, "org-1", &env);
        match tokio::time::timeout(std::time::Duration::from_secs(10), checked)
            .await
            .expect("the bring-up check reads nothing that can wait")
        {
            Ok(()) => "ok",
            Err(AppError::Coded { code, .. }) => code,
            Err(_) => "other",
        }
    }

    /// #4000: with hosted egress on, a stopped confidential environment's
    /// start, like any bring-up of its Pod, is refused from its own row
    /// before any other check, so before anything changes. With it off the
    /// start goes on to confidential access, which this deployment, with
    /// confidential storage disabled, then refuses for its own reason. A
    /// standard environment is never held.
    #[tokio::test]
    async fn with_hosted_egress_on_a_confidential_start_is_refused_from_its_row() {
        let held = crate::egress::confidential_hold::CODE;
        assert_eq!(bring_up(true, "confidential").await, held);
        assert_eq!(
            bring_up(false, "confidential").await,
            "CONFIDENTIAL_STORAGE_DISABLED"
        );
        assert_eq!(bring_up(true, "standard").await, "ok");
        assert_eq!(bring_up(false, "standard").await, "ok");
    }

    #[test]
    fn credit_refuses_charging_cards_at_zero_and_never_unlimited() {
        for card in ["regular", "discounted"] {
            assert!(evaluate_credit(card, 1).is_ok());
            for balance in [0, -1, i64::MIN] {
                let error = evaluate_credit(card, balance).unwrap_err();
                assert!(
                    matches!(
                        error,
                        AppError::Coded {
                            status: StatusCode::PAYMENT_REQUIRED,
                            code: "credit_exhausted",
                            ..
                        }
                    ),
                    "{card} {balance}: {error:?}"
                );
            }
        }
        for balance in [i64::MIN, -1, 0, 1] {
            assert!(evaluate_credit(UNLIMITED_RATE_CARD, balance).is_ok());
        }
    }

    #[test]
    fn shutdown_deadline_preserves_source_precision_and_legacy_absence() {
        assert_eq!(shutdown_deadline_string(None), None);
        for expected in ["2026-09-17T00:43:17Z", "2026-09-17T00:43:17.753549Z"] {
            let source = codewire_orchestration_core::time_util::to_primitive_utc(
                codewire_orchestration_core::time_util::parse_rfc3339_utc(expected).unwrap(),
            );
            assert_eq!(
                shutdown_deadline_string(Some(source)).as_deref(),
                Some(expected)
            );
            // Other timestamp labels deliberately retain their old contract.
            assert_eq!(format_time(source), "2026-09-17T00:43:17Z");
        }
    }

    #[test]
    fn preview_url_mirrors_go() {
        assert_eq!(
            compute_preview_url("web", "env_12345678", "acme", "preview.dev"),
            "https://web-env_1-acme.preview.dev"
        );
        assert_eq!(
            compute_preview_url("web", "abc", "acme", "preview.dev"),
            "https://web-abc-acme.preview.dev"
        );
        assert_eq!(compute_preview_url("web", "abc", "", "preview.dev"), "");
        assert_eq!(compute_preview_url("web", "abc", "acme", ""), "");
    }

    #[test]
    fn quota_evaluation_mirrors_go() {
        const K8S: crate::runtime::RuntimeBackend = crate::runtime::RuntimeBackend::Kubernetes;
        let usage = |total, sandbox, cpu, mem| OrgEnvironmentUsage {
            active_total: total,
            active_sandbox: sandbox,
            total_cpu: cpu,
            total_memory_mb: mem,
        };
        let quota = OrgQuota {
            max_concurrent_environments: 10,
            max_concurrent_sandbox: 5,
            max_cpu_millicores: 32000,
            max_memory_mb: 65536,
        };

        // Within limits.
        assert!(
            evaluate_quota(quota, usage(3, 2, 8000, 16384), "sandbox", K8S, 2000, 4096).is_ok()
        );

        // Sandbox concurrency cap (sandbox type only).
        let err = evaluate_quota(quota, usage(5, 5, 0, 0), "sandbox", K8S, 0, 0).unwrap_err();
        assert!(
            format!("{err}").contains("sandbox environment limit reached (5/5)"),
            "{err}"
        );
        assert!(evaluate_quota(quota, usage(5, 5, 0, 0), "custom", K8S, 0, 0).is_ok());

        // Total concurrency cap.
        let err = evaluate_quota(quota, usage(10, 2, 0, 0), "custom", K8S, 0, 0).unwrap_err();
        assert!(
            format!("{err}").contains("environment limit reached (10/10)"),
            "{err}"
        );

        // CPU and memory additive checks.
        let err = evaluate_quota(quota, usage(1, 1, 31000, 0), "custom", K8S, 2000, 0).unwrap_err();
        assert!(
            format!("{err}")
                .contains("CPU limit would be exceeded (31000+2000 > 32000 millicores)"),
            "{err}"
        );
        let err = evaluate_quota(quota, usage(1, 1, 0, 65000), "custom", K8S, 0, 4096).unwrap_err();
        assert!(
            format!("{err}").contains("memory limit would be exceeded (65000+4096 > 65536 MB)"),
            "{err}"
        );

        // A host environment counts as an environment, but its compute is its
        // owner's: no CPU or memory limit applies to it.
        let host = crate::runtime::RuntimeBackend::Host;
        assert!(
            evaluate_quota(
                quota,
                usage(1, 1, 31000, 65000),
                "sandbox",
                host,
                2000,
                4096
            )
            .is_ok()
        );
        let err = evaluate_quota(quota, usage(5, 5, 0, 0), "sandbox", host, 0, 0).unwrap_err();
        assert!(
            format!("{err}").contains("sandbox environment limit reached (5/5)"),
            "{err}"
        );
        let err = evaluate_quota(quota, usage(10, 2, 0, 0), "sandbox", host, 0, 0).unwrap_err();
        assert!(
            format!("{err}").contains("environment limit reached (10/10)"),
            "{err}"
        );

        // -1 disables a limit.
        let unlimited = OrgQuota {
            max_concurrent_environments: -1,
            max_concurrent_sandbox: -1,
            max_cpu_millicores: -1,
            max_memory_mb: -1,
        };
        assert!(
            evaluate_quota(
                unlimited,
                usage(1000, 1000, 1 << 30, 1 << 30),
                "sandbox",
                K8S,
                9999,
                9999
            )
            .is_ok()
        );
    }

    #[test]
    fn environment_serializes_with_go_omitempty_semantics() {
        let env = Environment {
            id: "e1".into(),
            org_id: "o1".into(),
            created_by: "u1".into(),
            visibility: EnvironmentVisibility::Private,
            preset_id: None,
            env_type: "sandbox".into(),
            name: Some("n".into()),
            state: "running".into(),
            desired_state: "started".into(),
            wait_stage: None,
            wait_reason: None,
            isolation_tier: "standard".into(),
            error_reason: None,
            error_code: None,
            stop_reason: None,
            idle_stop_seconds: 0,
            idle_stop_at: None,
            idle_suspend_seconds: 0,
            suspended_at: None,
            idle_hibernate_seconds: 0,
            hibernated_at: None,
            hibernate_reason: None,
            hibernate_fallback_reason: None,
            restarted_at: None,
            restart_cause: None,
            host: None,
            recoverable: true,
            state_changed_at: "2026-06-12T00:00:00Z".into(),
            retry_count: 0,
            setup_phase: 0,
            setup_complete: false,
            operation_generation: 7,
            source_selection: Some(Default::default()),
            setup_error: None,
            ttl_seconds: None,
            shutdown_at: None,
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 10,
            dedicated_cpu: false,
            nested_kvm: false,
            max_cost_nano_usd: None,
            budget_action: None,
            cumulative_cost_nano_usd: 0,
            budget_exceeded_at: None,
            desktop_wallpaper: EnvironmentDesktopWallpaper::Anime,
            cache_scope: None,
            vmm: None,
            volumes: Vec::new(),
            total_running_seconds: 0,
            created_at: "2026-06-12T00:00:00Z".into(),
            started_at: None,
            stopped_at: None,
            destroyed_at: None,
            protected: false,
            deletion_requested_at: None,
            deletion_grace_until: None,
            preset_name: None,
            network: None,
            network_state: None,
            network_failure: None,
            network_access: None,
            ports: Vec::new(),
            network_policy: None,
            tailscale: None,
            labels: Default::default(),
            parent_environment_id: None,
            root_environment_id: None,
            spawn_depth: 0,
            spawn_max_depth: 0,
            spawn_max_children: 0,
            region: "eu".into(),
            cell_id: "eu-1".into(),
        };
        let v: serde_json::Value = serde_json::to_value(&env).unwrap();
        // Omitted optionals + empty ports, exactly like Go omitempty.
        for absent in [
            "preset_id",
            "error_reason",
            "setup_error",
            "ttl_seconds",
            "shutdown_at",
            "started_at",
            "ports",
            "network",
            "network_state",
            "network_failure",
            "network_access",
            "preset_name",
        ] {
            assert!(v.get(absent).is_none(), "{absent} should be omitted");
        }
        assert_eq!(v["type"], "sandbox");
        assert_eq!(v["state_changed_at"], "2026-06-12T00:00:00Z");
    }

    #[test]
    fn source_read_metadata_is_canonical_value_free_and_unavailable_on_inconsistent_pin() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let spec = serde_json::json!({
            "environment": {"SYNTHETIC_CANARY": "never-return-this-value"},
            "secrets": {"user": "platform", "project": format!("platform:id:{id}")},
            "credentials": {"profile": format!("platform:id:{id}")}
        });
        let selected = source_selection_metadata(spec.clone(), Some(id.into()), Some(3)).unwrap();
        assert_eq!(selected.profile_revision, Some(3));
        assert!(
            !serde_json::to_string(&selected)
                .unwrap()
                .contains("never-return-this-value")
        );
        assert!(source_selection_metadata(spec.clone(), None, None).is_none());
        assert!(source_selection_metadata(spec.clone(), Some("other".into()), Some(3)).is_none());
        assert!(source_selection_metadata(spec, Some(id.into()), None).is_none());
        assert!(
            source_selection_metadata(serde_json::json!({}), Some(id.into()), Some(3)).is_none()
        );
        assert_eq!(
            source_selection_metadata(serde_json::json!({}), None, None),
            Some(Default::default())
        );
        assert!(ENV_SELECT_COLS.contains("e.project_spec->'secrets'"));
        assert!(ENV_SELECT_COLS.contains("e.project_spec->'credentials'"));
        assert!(!ENV_SELECT_COLS.contains("e.project_spec->'environment'"));
    }

    #[test]
    fn stop_state_refusal_accepts_error_and_non_stopped_states_and_refuses_stopped_or_stopping() {
        for accepted in [
            "running",
            "error",
            "pending",
            "pending_build",
            "building",
            "build_failed",
            "pulling_snapshot",
            "creating",
            "starting",
            "resizing",
            "restoring",
            "unknown",
        ] {
            assert_eq!(
                stop_state_refusal(accepted),
                None,
                "stop should accept {accepted}"
            );
        }
        assert_eq!(
            stop_state_refusal("stopped"),
            Some("environment is already stopped")
        );
        assert_eq!(
            stop_state_refusal("stopping"),
            Some("environment is already stopping")
        );
        assert_eq!(
            stop_state_refusal("destroying"),
            Some("environment is already destroyed or destroying")
        );
        assert_eq!(
            stop_state_refusal("destroyed"),
            Some("environment is already destroyed or destroying")
        );
        assert_eq!(
            stop_state_refusal("archiving"),
            Some("environment is archived")
        );
        assert_eq!(
            stop_state_refusal("archived"),
            Some("environment is archived")
        );
    }

    #[test]
    fn derive_wait_stage_only_populates_for_in_flight_states_and_maps_live_stages() {
        assert_eq!(
            derive_wait_stage(
                "running",
                Some("wait_for_ready"),
                Some("progress"),
                None,
                None
            ),
            (None, None)
        );
        assert_eq!(
            derive_wait_stage(
                "stopped",
                Some("wait_for_ready"),
                Some("progress"),
                None,
                None
            ),
            (None, None)
        );
        assert_eq!(
            derive_wait_stage("creating", None, None, None, None),
            (
                Some("queued".to_owned()),
                Some("Queued for provisioning".to_owned()),
            )
        );
        assert_eq!(
            derive_wait_stage(
                "creating",
                Some("wait_for_ready"),
                Some("progress"),
                Some("Waiting for compute capacity"),
                Some(&serde_json::json!({
                    "stage": "waiting_for_capacity",
                    "cold_reason": "source_snapshot",
                })),
            ),
            (
                Some("waiting_for_capacity".to_owned()),
                Some("Waiting for compute capacity".to_owned()),
            )
        );
        assert_eq!(
            derive_wait_stage(
                "creating",
                Some("wait_for_ready"),
                Some("started"),
                Some(""),
                Some(&serde_json::json!({
                    "start_path": "cold",
                    "cold_reason": "source_snapshot",
                })),
            ),
            (
                Some("restoring_snapshot".to_owned()),
                Some("Restoring workspace from snapshot".to_owned()),
            )
        );
        assert_eq!(
            derive_wait_stage(
                "starting",
                Some("access_ready"),
                Some("started"),
                None,
                None,
            ),
            (
                Some("connecting".to_owned()),
                Some("Waiting for sandbox access".to_owned()),
            )
        );
        assert_eq!(
            derive_wait_stage(
                "creating",
                Some("network_policy"),
                Some("started"),
                None,
                None,
            ),
            (
                Some("configuring_network".to_owned()),
                Some("Configuring network policy".to_owned()),
            )
        );
    }
}
