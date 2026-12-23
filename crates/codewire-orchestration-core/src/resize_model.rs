//! Pure environment-resize model types, execution-mode classifier, and row
//! scanner shared between the API handlers, resize worker, and metrics.

use axum::http::StatusCode;
use codewire_server_core::AppResult;
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::PrimitiveDateTime;

use crate::errors::coded_owned;
use crate::runtime::ResizeState;
use crate::sandbox::template::{
    RUNTIME_CLASS_COMMODITY, RUNTIME_CLASS_COMMODITY_32G, RUNTIME_CLASS_RUNC,
    RUNTIME_PROFILE_METAL_V2,
};

pub const ACTIVE_OPERATION_STATES: [&str; 3] = ["pending", "applying", "restarting"];

/// Runtime classes whose Kata VM is sized once, when the Pod sandbox starts.
///
/// `commodity` runs the `kata-clh` handler: Kata runtime-rs with the upstream
/// Cloud Hypervisor configuration, which sets
/// `static_sandbox_resource_mgmt = true`. Kata derives the VM's vCPUs and
/// memory from the Pod's container limits at sandbox creation. A later Pod
/// `/resize` changes only the in-guest cgroup limits, so a larger memory limit
/// is not backed by guest RAM, and CPU above the boot vCPU count is not backed
/// by vCPUs (#2266).
///
/// The boot vCPU count also depends on the node's Kata defaults and sizing
/// formula, which orchestration cannot read, and a Pod resized in place before
/// #2266 no longer shows its boot limits. Codewire therefore cannot prove CPU
/// headroom from the Pod spec: every CPU or memory increase replaces the Pod,
/// and only CPU decreases stay live.
pub const STATIC_VM_RUNTIME_CLASSES: [&str; 3] = [
    RUNTIME_CLASS_COMMODITY,
    RUNTIME_CLASS_COMMODITY_32G,
    "kata-clh",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EnvironmentResources {
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentResizeDisruptionPolicy {
    LiveOnly,
    AllowRestart,
}

impl EnvironmentResizeDisruptionPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LiveOnly => "live_only",
            Self::AllowRestart => "allow_restart",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentResizeExecutionMode {
    Noop,
    ApplyOnStart,
    InPlace,
    Restart,
}

impl EnvironmentResizeExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Noop => "noop",
            Self::ApplyOnStart => "apply_on_start",
            Self::InPlace => "in_place",
            Self::Restart => "restart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvironmentResizePlan {
    pub previous_resources: EnvironmentResources,
    pub desired_resources: EnvironmentResources,
    pub execution_mode: EnvironmentResizeExecutionMode,
    pub active_session_count: i32,
    pub active_sessions_will_be_terminated: bool,
    pub reason: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvironmentResizeFailure {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvironmentResizeOperation {
    pub id: String,
    pub org_id: String,
    pub environment_id: String,
    pub request_id: String,
    pub previous_resources: EnvironmentResources,
    pub desired_resources: EnvironmentResources,
    pub last_applied_resources: EnvironmentResources,
    pub previous_state: String,
    pub previous_desired_state: String,
    pub state: String,
    pub force: bool,
    pub disruption_policy: EnvironmentResizeDisruptionPolicy,
    pub planned_mode: EnvironmentResizeExecutionMode,
    pub applied_mode: Option<EnvironmentResizeExecutionMode>,
    pub pod_replaced: bool,
    pub reserved_cpu_millicores: i32,
    pub reserved_memory_mb: i32,
    pub failure: Option<EnvironmentResizeFailure>,
    pub previous_pod_uid: Option<String>,
    #[serde(serialize_with = "crate::time_util::serialize_primitive_iso")]
    pub created_at: PrimitiveDateTime,
    #[serde(serialize_with = "crate::time_util::serialize_primitive_iso")]
    pub updated_at: PrimitiveDateTime,
    #[serde(serialize_with = "crate::time_util::serialize_primitive_iso_option")]
    pub completed_at: Option<PrimitiveDateTime>,
}

impl EnvironmentResizeOperation {
    pub fn is_active(&self) -> bool {
        ACTIVE_OPERATION_STATES.contains(&self.state.as_str())
    }
}

pub fn classify_execution_mode(
    environment_state: &str,
    previous: EnvironmentResources,
    desired: EnvironmentResources,
    pod: Option<&ResizeState>,
) -> AppResult<(EnvironmentResizeExecutionMode, String)> {
    if desired == previous {
        return Ok((
            EnvironmentResizeExecutionMode::Noop,
            "resources are unchanged".into(),
        ));
    }
    if environment_state == "stopped" {
        return Ok((
            EnvironmentResizeExecutionMode::ApplyOnStart,
            "resources will be applied when the environment next starts".into(),
        ));
    }

    let compute_changed = desired.cpu_millicores != previous.cpu_millicores
        || desired.memory_mb != previous.memory_mb;
    if !compute_changed {
        // A VM runtime attaches the workspace disk when the guest boots, so
        // its filesystem grows only in a replacement Pod (#3616). Deciding
        // that here asks for restart consent before anything is changed.
        if let Some(runtime_class) = pod.map(|pod| pod.runtime_class_name.as_str())
            && desired.disk_gb > previous.disk_gb
            && !matches!(runtime_class, "" | RUNTIME_CLASS_RUNC)
        {
            return Ok((
                EnvironmentResizeExecutionMode::Restart,
                format!(
                    "runtime class {runtime_class} attaches the workspace disk when the VM boots; \
                     its filesystem grows only in a replacement Pod"
                ),
            ));
        }
        return Ok((
            EnvironmentResizeExecutionMode::InPlace,
            "persistent storage will be expanded without replacing the workspace Pod".into(),
        ));
    }
    if desired.memory_mb < previous.memory_mb {
        return Ok((
            EnvironmentResizeExecutionMode::Restart,
            "memory shrink requires replacement so guest memory is actually reclaimed".into(),
        ));
    }

    let pod = pod.ok_or_else(|| {
        coded_owned(
            StatusCode::SERVICE_UNAVAILABLE,
            "runtime_unavailable",
            "workspace Pod is unavailable for a running environment".into(),
        )
    })?;
    if !pod.live_resize_compatible {
        return Ok((
            EnvironmentResizeExecutionMode::Restart,
            pod.incompatibility_reason
                .clone()
                .unwrap_or_else(|| "workspace container resize policy requires restart".into()),
        ));
    }
    let runtime_class = pod.runtime_class_name.as_str();
    if runtime_class == RUNTIME_PROFILE_METAL_V2 {
        if desired.disk_gb > previous.disk_gb {
            return Ok((
                EnvironmentResizeExecutionMode::Restart,
                format!(
                    "runtime class {runtime_class} attaches the workspace disk when the VM boots; \
                     its filesystem grows only in a replacement VM"
                ),
            ));
        }
        return Ok((
            EnvironmentResizeExecutionMode::InPlace,
            "CPU and memory will be applied live via Cloud Hypervisor vm.resize".into(),
        ));
    }
    if STATIC_VM_RUNTIME_CLASSES.contains(&runtime_class) {
        // Memory shrink already returned above, so memory is equal or larger.
        if desired.memory_mb > previous.memory_mb {
            return Ok((
                EnvironmentResizeExecutionMode::Restart,
                format!(
                    "runtime class {runtime_class} sizes the workspace VM when the Pod starts; \
                     memory growth needs a replacement Pod to reach the guest"
                ),
            ));
        }
        if desired.cpu_millicores > previous.cpu_millicores {
            return Ok((
                EnvironmentResizeExecutionMode::Restart,
                format!(
                    "runtime class {runtime_class} fixes the workspace VM's vCPUs when the Pod \
                     starts; a CPU increase needs a replacement Pod to reach the guest"
                ),
            ));
        }
        return Ok((
            EnvironmentResizeExecutionMode::InPlace,
            "the CPU reduction will be applied through the Kubernetes Pod /resize subresource"
                .into(),
        ));
    }
    if !matches!(runtime_class, "" | RUNTIME_CLASS_RUNC) {
        return Ok((
            EnvironmentResizeExecutionMode::Restart,
            format!("runtime class {runtime_class} does not provide verified live compute resize"),
        ));
    }
    Ok((
        EnvironmentResizeExecutionMode::InPlace,
        "CPU and memory will be applied through the Kubernetes Pod /resize subresource".into(),
    ))
}

pub fn scan_operation(row: &PgRow) -> AppResult<EnvironmentResizeOperation> {
    let failure_code: Option<String> = row.try_get("failure_code")?;
    let failure_message: Option<String> = row.try_get("failure_message")?;
    Ok(EnvironmentResizeOperation {
        id: row.try_get("id")?,
        org_id: row.try_get("org_id")?,
        environment_id: row.try_get("environment_id")?,
        request_id: row.try_get("request_id")?,
        previous_resources: EnvironmentResources {
            cpu_millicores: row.try_get("previous_cpu_millicores")?,
            memory_mb: row.try_get("previous_memory_mb")?,
            disk_gb: row.try_get("previous_disk_gb")?,
        },
        desired_resources: EnvironmentResources {
            cpu_millicores: row.try_get("desired_cpu_millicores")?,
            memory_mb: row.try_get("desired_memory_mb")?,
            disk_gb: row.try_get("desired_disk_gb")?,
        },
        last_applied_resources: EnvironmentResources {
            cpu_millicores: row.try_get("last_applied_cpu_millicores")?,
            memory_mb: row.try_get("last_applied_memory_mb")?,
            disk_gb: row.try_get("last_applied_disk_gb")?,
        },
        previous_state: row.try_get("previous_state")?,
        previous_desired_state: row.try_get("previous_desired_state")?,
        state: row.try_get("state")?,
        force: row.try_get("force")?,
        disruption_policy: parse_disruption_policy(
            &row.try_get::<String, _>("disruption_policy")?,
        )?,
        planned_mode: parse_execution_mode(&row.try_get::<String, _>("planned_mode")?)?,
        applied_mode: row
            .try_get::<Option<String>, _>("applied_mode")?
            .as_deref()
            .map(parse_execution_mode)
            .transpose()?,
        pod_replaced: row.try_get("pod_replaced")?,
        reserved_cpu_millicores: row.try_get("reserved_cpu_millicores")?,
        reserved_memory_mb: row.try_get("reserved_memory_mb")?,
        failure: match (failure_code, failure_message) {
            (Some(code), Some(message)) => Some(EnvironmentResizeFailure { code, message }),
            _ => None,
        },
        previous_pod_uid: row.try_get("previous_pod_uid")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        completed_at: row.try_get("completed_at")?,
    })
}

fn parse_disruption_policy(value: &str) -> AppResult<EnvironmentResizeDisruptionPolicy> {
    match value {
        "live_only" => Ok(EnvironmentResizeDisruptionPolicy::LiveOnly),
        "allow_restart" => Ok(EnvironmentResizeDisruptionPolicy::AllowRestart),
        unexpected => Err(coded_owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_stored_value",
            format!("invalid environment resize disruption policy {unexpected:?}"),
        )),
    }
}

fn parse_execution_mode(value: &str) -> AppResult<EnvironmentResizeExecutionMode> {
    match value {
        "noop" => Ok(EnvironmentResizeExecutionMode::Noop),
        "apply_on_start" => Ok(EnvironmentResizeExecutionMode::ApplyOnStart),
        "in_place" => Ok(EnvironmentResizeExecutionMode::InPlace),
        "restart" => Ok(EnvironmentResizeExecutionMode::Restart),
        unexpected => Err(coded_owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_stored_value",
            format!("invalid environment resize execution mode {unexpected:?}"),
        )),
    }
}
