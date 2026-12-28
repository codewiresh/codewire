//! Node-maintenance evacuation, hibernation, and post-reboot auto-resume for
//! `standard` Sandboxes (`docs/dev/SANDBOX-SLEEP.md`,
//! `docs/journeys/cross-node-migration.md`).
//!
//! Before rebooting a metal Sandbox node, an operator calls
//! [`prepare_node_maintenance_core`], which discovers live Sandbox Pods on the
//! node, inspects healthy same-region peer runtime nodes for CPU/memory
//! headroom, and records a maintenance batch. Running `standard`
//! (non-`confidential`) Sandboxes that fit on a peer node are assigned
//! `action = "migrate"` and evacuated via `MigrateEnvironmentWorkflow`;
//! Sandboxes with no peer headroom fall back to `action = "hibernate"`
//! (`hibernate_maintenance`) with pre-maintenance owner emails queued via
//! `node_maintenance_emails`. Operations advance with bounded per-node
//! concurrency ([`MAX_CONCURRENT_OPERATIONS`]) so concurrent DRBD syncs or
//! multi-GiB memory writes do not saturate the node's LINSTOR storage pool.
//! After the node reboots and uncordons, [`complete_node_maintenance_core`]
//! auto-starts only the `hibernate` Sandboxes from that batch still hibernated
//! with reason `maintenance`, leaving evacuated Sandboxes running on their peer
//! nodes and pre-existing user- or idle-hibernated Sandboxes untouched.

pub(crate) mod evacuation;

use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;

use codewire_server_core::{AppError, AppResult, ValidationIssue};
use k8s_openapi::api::core::v1::Pod;
use kube::Api;
use kube::api::ListParams;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use self::evacuation::{
    EvacuationPlanner, PeerClusterSnapshot, PeerNodeCapacity, inspect_metal_peer_capacities,
    inspect_peer_nodes,
};
use crate::api::ApiState;
use crate::api::environments::trigger_environment;
use crate::runtime::metal::{MetalVmPhase, PER_VM_MEMORY_OVERHEAD_MIB};
use crate::sandbox::template::{RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD};
use crate::sandbox::warm_pool::MEMBER_POOL_LABEL;
use crate::temporal::{LiveMigrateEnvironmentCommand, MigrateEnvironmentCommand};
use crate::worker::migrate::SANDBOX_MIGRATED_AUDIT_ACTION;

const KUBERNETES_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_ESTIMATED_MINUTES: i32 = 5;
const MAX_ESTIMATED_MINUTES: i32 = 1_440;
/// Advance at most one Kubernetes LINSTOR/DRBD Sandbox migration or
/// hibernation per draining node at a time so simultaneous DRBD syncs or
/// multi-GiB memory writes do not saturate the storage pool.
const MAX_CONCURRENT_OPERATIONS: usize = 1;
/// Bounded parallelism for Metal V2 (`metal-v2`) live migrations off a
/// draining node (#8109 M2).
const METAL_V2_MAX_CONCURRENT_OPERATIONS: usize = 2;
const LABEL_ENVIRONMENT_ID: &str = "codewire.sh/environment-id";
const LABEL_TYPE: &str = "codewire.sh/type";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceRunState {
    Preparing,
    Ready,
    Failed,
    Resuming,
    Completed,
    Cancelled,
}

impl MaintenanceRunState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Resuming => "resuming",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "ready" => Self::Ready,
            "failed" => Self::Failed,
            "resuming" => Self::Resuming,
            "completed" => Self::Completed,
            "cancelled" => Self::Cancelled,
            _ => Self::Preparing,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceAction {
    Migrate,
    Hibernate,
    Unsupported,
}

impl MaintenanceAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Migrate => "migrate",
            Self::Hibernate => "hibernate",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "migrate" => Self::Migrate,
            "hibernate" => Self::Hibernate,
            _ => Self::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceSandboxPhase {
    Pending,
    Migrating,
    Migrated,
    Hibernating,
    Hibernated,
    Resuming,
    Resumed,
    Fallback,
    Failed,
}

impl MaintenanceSandboxPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Migrating => "migrating",
            Self::Migrated => "migrated",
            Self::Hibernating => "hibernating",
            Self::Hibernated => "hibernated",
            Self::Resuming => "resuming",
            Self::Resumed => "resumed",
            Self::Fallback => "fallback",
            Self::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "migrating" => Self::Migrating,
            "migrated" => Self::Migrated,
            "hibernating" => Self::Hibernating,
            "hibernated" => Self::Hibernated,
            "resuming" => Self::Resuming,
            "resumed" => Self::Resumed,
            "fallback" => Self::Fallback,
            "failed" => Self::Failed,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeMaintenanceSandboxView {
    pub environment_id: String,
    pub organization_id: String,
    pub environment_name: String,
    pub runtime_profile: String,
    pub action: MaintenanceAction,
    pub phase: MaintenanceSandboxPhase,
    pub error_message: String,
    pub target_node: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NodeMaintenanceRunView {
    pub run_id: Uuid,
    pub node_name: String,
    pub state: MaintenanceRunState,
    pub estimated_minutes: i32,
    pub created_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
    pub sandboxes: Vec<NodeMaintenanceSandboxView>,
    pub remaining_node_pods: i64,
    pub remaining_warm_pool_pods: i64,
}

#[derive(Debug, FromRow)]
struct RunRow {
    id: Uuid,
    node_name: String,
    state: String,
    estimated_minutes: i32,
    started_by: String,
    created_at: OffsetDateTime,
    completed_at: Option<OffsetDateTime>,
}

#[derive(Debug, FromRow)]
struct SandboxRow {
    environment_id: String,
    org_id: String,
    environment_name: String,
    owner_email: String,
    runtime_profile: String,
    action: String,
    phase: String,
    post_notified_at: Option<OffsetDateTime>,
    error_message: Option<String>,
    target_node: Option<String>,
}

#[derive(Debug, FromRow)]
struct DiscoveredEnvRow {
    id: String,
    org_id: String,
    name: String,
    state: String,
    runtime_profile: String,
    isolation_tier: String,
    cpu_millicores: i32,
    memory_mb: i32,
    owner_email: String,
}

#[derive(Debug, FromRow)]
struct MigrationAuditRow {
    outcome: Option<String>,
    fallback_reason: Option<String>,
}

#[derive(Debug, FromRow)]
struct EnvProgressRow {
    state: String,
    hibernated_at: Option<OffsetDateTime>,
    hibernate_fallback_reason: Option<String>,
}

#[derive(Debug, Default)]
struct NodePodSnapshot {
    claimed_env_ids: Vec<String>,
    total_node_pods: i64,
    warm_pool_pods: i64,
}

fn validate_node_name(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/node_name".into(),
                message: "node_name must be a valid Kubernetes node name".into(),
            }],
        });
    }
    Ok(trimmed.to_owned())
}

fn normalize_estimated_minutes(raw: i32) -> AppResult<i32> {
    if raw == 0 {
        return Ok(DEFAULT_ESTIMATED_MINUTES);
    }
    if !(1..=MAX_ESTIMATED_MINUTES).contains(&raw) {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/estimated_minutes".into(),
                message: format!("estimated_minutes must be between 1 and {MAX_ESTIMATED_MINUTES}")
                    .into(),
            }],
        });
    }
    Ok(raw)
}

fn parse_run_id(raw: &str) -> AppResult<Uuid> {
    Uuid::parse_str(raw.trim()).map_err(|_| AppError::Validation {
        errors: vec![ValidationIssue {
            path: "/run_id".into(),
            message: "run_id must be a valid UUID".into(),
        }],
    })
}

async fn inspect_node_pods(state: &ApiState, node_name: &str) -> AppResult<NodePodSnapshot> {
    let Some(kube) = state.kube.as_ref() else {
        return Err(AppError::ServiceUnavailable(
            "Kubernetes client is not configured".into(),
        ));
    };
    let namespace = state.sandbox_cfg.sandbox_namespace.as_str();
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), namespace);
    let params = ListParams::default().fields(&format!("spec.nodeName={node_name}"));
    let pod_list = tokio::time::timeout(KUBERNETES_TIMEOUT, pods_api.list(&params))
        .await
        .map_err(|_| {
            AppError::ServiceUnavailable(
                format!("timed out listing Pods on node {node_name}").into(),
            )
        })?
        .map_err(|error| {
            tracing::error!(node = node_name, error = %error, "node_maintenance: list pods failed");
            AppError::InternalMsg("failed to list Pods on node".into())
        })?;

    let mut seen_envs = HashSet::new();
    let mut snapshot = NodePodSnapshot::default();
    for pod in pod_list.items {
        let phase = pod
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .unwrap_or("");
        if phase != "Running" && phase != "Pending" {
            continue;
        }
        let Some(labels) = pod.metadata.labels.as_ref() else {
            continue;
        };
        let is_workspace = labels.get(LABEL_TYPE).map(String::as_str) == Some("workspace");
        let is_warm_pool = labels.contains_key(MEMBER_POOL_LABEL);
        if let Some(env_id) = labels.get(LABEL_ENVIRONMENT_ID).filter(|s| !s.is_empty()) {
            if is_workspace {
                snapshot.total_node_pods += 1;
                if seen_envs.insert(env_id.clone()) {
                    snapshot.claimed_env_ids.push(env_id.clone());
                }
            }
        } else if is_warm_pool {
            snapshot.total_node_pods += 1;
            snapshot.warm_pool_pods += 1;
        }
    }
    Ok(snapshot)
}

async fn inspect_node_workloads(state: &ApiState, node_name: &str) -> AppResult<NodePodSnapshot> {
    let metal_runtime = state
        .runtime
        .as_ref()
        .filter(|rt| rt.has_metal_node(node_name));
    let mut snapshot = if state.kube.is_some() {
        inspect_node_pods(state, node_name).await?
    } else if metal_runtime.is_some() {
        NodePodSnapshot::default()
    } else {
        return Err(AppError::ServiceUnavailable(
            "Kubernetes client is not configured".into(),
        ));
    };

    if let Some(runtime) = metal_runtime {
        let vms = runtime
            .list_metal_node_vms(node_name)
            .await
            .map_err(|error| {
                tracing::error!(
                    node = node_name,
                    error = %error,
                    "node_maintenance: failed to list metal-v2 VMs on node"
                );
                AppError::ServiceUnavailable(
                    format!("failed to list metal-v2 VMs on node {node_name}").into(),
                )
            })?;
        let mut seen: HashSet<String> = snapshot.claimed_env_ids.iter().cloned().collect();
        for vm in vms {
            if !matches!(
                vm.phase,
                MetalVmPhase::Creating
                    | MetalVmPhase::Running
                    | MetalVmPhase::Paused
                    | MetalVmPhase::Migrating
            ) {
                continue;
            }
            snapshot.total_node_pods += 1;
            if !vm.environment_id.trim().is_empty() && seen.insert(vm.environment_id.clone()) {
                snapshot.claimed_env_ids.push(vm.environment_id);
            }
        }
        if let Ok(caps) = runtime.list_metal_capacities().await
            && let Some(cap) = caps.iter().find(|c| c.node_name == node_name)
        {
            let metal_warm_standbys: i64 = cap
                .warm_pool
                .iter()
                .map(|hint| i64::from(hint.ready_count))
                .sum();
            snapshot.warm_pool_pods += metal_warm_standbys;
            snapshot.total_node_pods += metal_warm_standbys;
        }
    }

    Ok(snapshot)
}

struct MaintenanceEmailNotice<'a> {
    run_id: Uuid,
    env_id: &'a str,
    recipient_email: &'a str,
    kind: &'a str,
    env_name: &'a str,
    estimated_minutes: i32,
    fallback_reason: Option<&'a str>,
}

async fn queue_maintenance_email(
    pool: &PgPool,
    notice: MaintenanceEmailNotice<'_>,
) -> Result<(), sqlx::Error> {
    let trimmed = notice.recipient_email.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"INSERT INTO node_maintenance_emails
           (id, run_id, environment_id, recipient_email, kind, environment_name,
            estimated_minutes, fallback_reason)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
    )
    .bind(Uuid::new_v4())
    .bind(notice.run_id)
    .bind(notice.env_id)
    .bind(trimmed)
    .bind(notice.kind)
    .bind(notice.env_name)
    .bind(notice.estimated_minutes)
    .bind(notice.fallback_reason)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
struct ClaimedOperation {
    environment_id: String,
    org_id: String,
    runtime_profile: String,
    action: String,
    target_node: Option<String>,
}

fn effective_run_state(
    db_state: MaintenanceRunState,
    sandboxes: &[NodeMaintenanceSandboxView],
    remaining_node_pods: i64,
    remaining_warm_pool_pods: i64,
) -> MaintenanceRunState {
    if db_state != MaintenanceRunState::Preparing {
        return db_state;
    }
    let any_in_progress = sandboxes.iter().any(|s| {
        (s.action == MaintenanceAction::Hibernate
            && matches!(
                s.phase,
                MaintenanceSandboxPhase::Pending | MaintenanceSandboxPhase::Hibernating
            ))
            || (s.action == MaintenanceAction::Migrate
                && matches!(
                    s.phase,
                    MaintenanceSandboxPhase::Pending | MaintenanceSandboxPhase::Migrating
                ))
    });
    let any_unsupported = sandboxes
        .iter()
        .any(|s| s.action == MaintenanceAction::Unsupported);
    let any_failed = sandboxes
        .iter()
        .any(|s| s.phase == MaintenanceSandboxPhase::Failed);

    if any_in_progress || any_unsupported {
        return MaintenanceRunState::Preparing;
    }
    if any_failed {
        return if remaining_warm_pool_pods == 0 {
            MaintenanceRunState::Failed
        } else {
            MaintenanceRunState::Preparing
        };
    }
    if remaining_node_pods == 0 {
        MaintenanceRunState::Ready
    } else {
        MaintenanceRunState::Preparing
    }
}

async fn claim_next_pending_operation(
    pool: &PgPool,
    run_id: Uuid,
    max_concurrent: usize,
) -> Result<Option<ClaimedOperation>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let run_state: Option<String> =
        sqlx::query_scalar("SELECT state FROM node_maintenance_runs WHERE id = $1 FOR UPDATE")
            .bind(run_id)
            .fetch_optional(&mut *tx)
            .await?;
    if run_state.as_deref() != Some(MaintenanceRunState::Preparing.as_str()) {
        tx.commit().await?;
        return Ok(None);
    }
    let in_flight: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
             FROM node_maintenance_sandboxes
            WHERE run_id = $1
              AND action IN ('hibernate', 'migrate')
              AND phase IN ('hibernating', 'migrating')"#,
    )
    .bind(run_id)
    .fetch_one(&mut *tx)
    .await?;
    let limit = i64::try_from(max_concurrent).unwrap_or(i64::MAX);
    if in_flight >= limit {
        tx.commit().await?;
        return Ok(None);
    }
    let next: Option<ClaimedOperation> = sqlx::query_as(
        r#"SELECT environment_id, org_id, runtime_profile, action, target_node
             FROM node_maintenance_sandboxes
            WHERE run_id = $1
              AND action IN ('hibernate', 'migrate')
              AND phase = 'pending'
            ORDER BY created_at, environment_id
            LIMIT 1"#,
    )
    .bind(run_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(claimed) = next else {
        tx.commit().await?;
        return Ok(None);
    };
    let next_phase = if MaintenanceAction::parse(&claimed.action) == MaintenanceAction::Migrate {
        MaintenanceSandboxPhase::Migrating
    } else {
        MaintenanceSandboxPhase::Hibernating
    };
    let updated = sqlx::query(
        r#"UPDATE node_maintenance_sandboxes
              SET phase = $3,
                  updated_at = NOW()
            WHERE run_id = $1
              AND environment_id = $2
              AND phase = 'pending'"#,
    )
    .bind(run_id)
    .bind(&claimed.environment_id)
    .bind(next_phase.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if updated.rows_affected() == 1 {
        Ok(Some(claimed))
    } else {
        Ok(None)
    }
}

async fn advance_pending_operations_with<FStop, FutStop, FMigrate, FutMigrate>(
    pool: &PgPool,
    run_id: Uuid,
    max_concurrent: usize,
    mut trigger_stop: FStop,
    mut trigger_migrate: FMigrate,
) -> AppResult<()>
where
    FStop: FnMut(String) -> FutStop,
    FutStop: Future<Output = Result<(), String>>,
    FMigrate: FnMut(String, String, String) -> FutMigrate,
    FutMigrate: Future<Output = Result<(), String>>,
{
    let lifecycle = crate::lifecycle::Service::for_pool(pool.clone());
    while let Some(claimed) = claim_next_pending_operation(pool, run_id, max_concurrent).await? {
        match MaintenanceAction::parse(&claimed.action) {
            MaintenanceAction::Migrate => {
                let Some(target_node) = claimed
                    .target_node
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                else {
                    update_sandbox_phase(
                        pool,
                        run_id,
                        &claimed.environment_id,
                        MaintenanceSandboxPhase::Failed,
                        false,
                        Some("missing target peer node for migration"),
                    )
                    .await?;
                    continue;
                };
                if let Err(error) = trigger_migrate(
                    claimed.environment_id.clone(),
                    claimed.runtime_profile.clone(),
                    target_node.clone(),
                )
                .await
                {
                    tracing::error!(
                        environment_id = claimed.environment_id,
                        target_node = target_node,
                        error = %error,
                        "node_maintenance: failed to trigger cross-node migration"
                    );
                    update_sandbox_phase(
                        pool,
                        run_id,
                        &claimed.environment_id,
                        MaintenanceSandboxPhase::Failed,
                        false,
                        Some("failed to trigger cross-node migration"),
                    )
                    .await?;
                }
            }
            MaintenanceAction::Hibernate => {
                match lifecycle
                    .request_hibernate(
                        &claimed.environment_id,
                        &claimed.org_id,
                        "hibernate_maintenance",
                    )
                    .await
                {
                    Ok(true) => match trigger_stop(claimed.environment_id.clone()).await {
                        Ok(()) => {}
                        Err(error) => {
                            tracing::error!(
                                environment_id = claimed.environment_id,
                                error = %error,
                                "node_maintenance: failed to trigger hibernate stop"
                            );
                            update_sandbox_phase(
                                pool,
                                run_id,
                                &claimed.environment_id,
                                MaintenanceSandboxPhase::Failed,
                                false,
                                Some("failed to trigger hibernate stop"),
                            )
                            .await?;
                        }
                    },
                    Ok(false) => {
                        update_sandbox_phase(
                            pool,
                            run_id,
                            &claimed.environment_id,
                            MaintenanceSandboxPhase::Failed,
                            false,
                            Some("environment state changed before hibernate could start"),
                        )
                        .await?;
                    }
                    Err(error) => {
                        tracing::error!(
                            environment_id = claimed.environment_id,
                            error = %error,
                            "node_maintenance: request_hibernate failed"
                        );
                        update_sandbox_phase(
                            pool,
                            run_id,
                            &claimed.environment_id,
                            MaintenanceSandboxPhase::Failed,
                            false,
                            Some("failed to request hibernate"),
                        )
                        .await?;
                    }
                }
            }
            MaintenanceAction::Unsupported => {}
        }
    }
    Ok(())
}

async fn dispatch_maintenance_migration(
    state: &ApiState,
    actor_user_id: &str,
    environment_id: String,
    runtime_profile: String,
    target_node: String,
) -> Result<(), String> {
    if crate::worker::jobs::migration_jobs_enabled() {
        let mode = if runtime_profile == RUNTIME_PROFILE_METAL_V2 {
            "live"
        } else {
            "phase1"
        };
        let req = crate::worker::jobs::EnqueueJobRequest::new(
            crate::worker::jobs::JobKind::NodeDrain,
            &environment_id,
        )
        .with_environment_id(&environment_id)
        .with_payload_field("target_node", serde_json::json!(target_node))
        .with_payload_field("actor_user_id", serde_json::json!(actor_user_id))
        .with_payload_field("mode", serde_json::json!(mode));
        return crate::worker::jobs::store::enqueue_job(&state.pool, &req)
            .await
            .map(|_| ())
            .map_err(|error| format!("{error:#}"));
    }

    let Some(temporal_trigger) = state.temporal_trigger.as_deref() else {
        return Err("Temporal is disabled and migration jobs are not enabled".to_owned());
    };
    if runtime_profile == RUNTIME_PROFILE_METAL_V2 {
        return temporal_trigger
            .trigger_live_migrate_environment(LiveMigrateEnvironmentCommand {
                environment_id,
                target_node,
                actor_user_id: Some(actor_user_id.to_owned()),
                sync_timeout_secs: None,
                dual_primary_ttl_secs: None,
                trace_context: Default::default(),
            })
            .await
            .map(|_| ())
            .map_err(|error| format!("{error:#}"));
    }
    temporal_trigger
        .trigger_migrate_environment(MigrateEnvironmentCommand {
            environment_id,
            target_node,
            actor_user_id: Some(actor_user_id.to_owned()),
            sync_timeout_secs: None,
            trace_context: Default::default(),
        })
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:#}"))
}

fn max_concurrent_operations_for_profiles(has_metal_v2_only: bool) -> usize {
    if has_metal_v2_only {
        METAL_V2_MAX_CONCURRENT_OPERATIONS
    } else {
        MAX_CONCURRENT_OPERATIONS
    }
}

pub(crate) async fn prepare_node_maintenance_core(
    state: &ApiState,
    admin_user_id: &str,
    node_name: &str,
    estimated_minutes: i32,
) -> AppResult<NodeMaintenanceRunView> {
    let node_name = validate_node_name(node_name)?;
    let estimated_minutes = normalize_estimated_minutes(estimated_minutes)?;
    if let Some(runtime) = state
        .runtime
        .as_ref()
        .filter(|rt| rt.has_metal_node(&node_name))
    {
        runtime
            .cordon_metal_node(&node_name)
            .await
            .map_err(|error| {
                tracing::error!(
                    node = %node_name,
                    error = %error,
                    "node_maintenance: failed to cordon metal-v2 worker"
                );
                AppError::ServiceUnavailable(
                    format!("failed to cordon metal-v2 worker on node {node_name}").into(),
                )
            })?;
    }
    let pods = inspect_node_workloads(state, &node_name).await?;
    let peer_snapshot = inspect_peer_nodes(state, &node_name).await;
    let metal_peers = inspect_metal_peer_capacities(state, &node_name).await;
    prepare_node_maintenance_with_metal(
        &state.pool,
        admin_user_id,
        &node_name,
        estimated_minutes,
        &pods,
        &peer_snapshot,
        &metal_peers,
        |env_id| async move {
            trigger_environment(state, &env_id, "stop")
                .await
                .map_err(|error| error.to_string())
        },
        |env_id, runtime_profile, target_node| async move {
            dispatch_maintenance_migration(
                state,
                admin_user_id,
                env_id,
                runtime_profile,
                target_node,
            )
            .await
        },
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn prepare_node_maintenance_with<FStop, FutStop, FMigrate, FutMigrate>(
    pool: &PgPool,
    admin_user_id: &str,
    node_name: &str,
    estimated_minutes: i32,
    pods: &NodePodSnapshot,
    peer_snapshot: &PeerClusterSnapshot,
    trigger_stop: FStop,
    mut trigger_migrate: FMigrate,
) -> AppResult<NodeMaintenanceRunView>
where
    FStop: FnMut(String) -> FutStop,
    FutStop: Future<Output = Result<(), String>>,
    FMigrate: FnMut(String, String) -> FutMigrate,
    FutMigrate: Future<Output = Result<(), String>>,
{
    prepare_node_maintenance_with_metal(
        pool,
        admin_user_id,
        node_name,
        estimated_minutes,
        pods,
        peer_snapshot,
        &[],
        trigger_stop,
        move |env_id, _runtime_profile, target_node| trigger_migrate(env_id, target_node),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn prepare_node_maintenance_with_metal<FStop, FutStop, FMigrate, FutMigrate>(
    pool: &PgPool,
    admin_user_id: &str,
    node_name: &str,
    estimated_minutes: i32,
    pods: &NodePodSnapshot,
    peer_snapshot: &PeerClusterSnapshot,
    metal_peers: &[PeerNodeCapacity],
    trigger_stop: FStop,
    trigger_migrate: FMigrate,
) -> AppResult<NodeMaintenanceRunView>
where
    FStop: FnMut(String) -> FutStop,
    FutStop: Future<Output = Result<(), String>>,
    FMigrate: FnMut(String, String, String) -> FutMigrate,
    FutMigrate: Future<Output = Result<(), String>>,
{
    let envs: Vec<DiscoveredEnvRow> = if pods.claimed_env_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            r#"SELECT e.id,
                      e.org_id,
                      COALESCE(NULLIF(btrim(e.name), ''), e.id) AS name,
                      e.state,
                      e.runtime_profile,
                      e.isolation_tier,
                      e.cpu_millicores,
                      e.memory_mb,
                      CASE WHEN u.email_verified THEN COALESCE(u.email, '') ELSE '' END AS owner_email
                 FROM environments e
                 LEFT JOIN users u ON u.id = e.created_by
                WHERE e.id = ANY($1)
                  AND e.state IN ('running', 'starting', 'stopping')
                ORDER BY e.id"#,
        )
        .bind(&pods.claimed_env_ids)
        .fetch_all(pool)
        .await?
    };

    let run_id = Uuid::new_v4();
    let is_migratable_or_hibernatable_running = |e: &DiscoveredEnvRow| {
        matches!(
            e.runtime_profile.as_str(),
            RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
        ) && e.isolation_tier != "confidential"
            && e.state == "running"
    };
    let has_actionable = envs.iter().any(is_migratable_or_hibernatable_running);
    let has_unsupported = envs
        .iter()
        .any(|e| !is_migratable_or_hibernatable_running(e));
    let initial_state = if !has_actionable && !has_unsupported && pods.total_node_pods == 0 {
        MaintenanceRunState::Ready
    } else {
        MaintenanceRunState::Preparing
    };

    sqlx::query(
        r#"INSERT INTO node_maintenance_runs (id, node_name, state, estimated_minutes, started_by)
           VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind(run_id)
    .bind(node_name)
    .bind(initial_state.as_str())
    .bind(estimated_minutes)
    .bind(admin_user_id)
    .execute(pool)
    .await?;

    let mut planner = EvacuationPlanner::new(
        node_name,
        peer_snapshot.source_region.as_deref(),
        &peer_snapshot.peers,
    );
    let mut metal_planner = EvacuationPlanner::new(node_name, None, metal_peers);

    for env in &envs {
        let (action, target_node) = if is_migratable_or_hibernatable_running(env) {
            let assigned = if env.runtime_profile == RUNTIME_PROFILE_METAL_V2 {
                let need_mem =
                    i64::from(env.memory_mb).saturating_add(i64::from(PER_VM_MEMORY_OVERHEAD_MIB));
                metal_planner.assign(i64::from(env.cpu_millicores), need_mem)
            } else {
                planner.assign(i64::from(env.cpu_millicores), i64::from(env.memory_mb))
            };
            if let Some(peer) = assigned {
                (MaintenanceAction::Migrate, Some(peer))
            } else {
                (MaintenanceAction::Hibernate, None)
            }
        } else {
            (MaintenanceAction::Unsupported, None)
        };
        let mut pre_notified = false;

        if action == MaintenanceAction::Hibernate {
            if let Err(error) = queue_maintenance_email(
                pool,
                MaintenanceEmailNotice {
                    run_id,
                    env_id: &env.id,
                    recipient_email: &env.owner_email,
                    kind: "starting",
                    env_name: &env.name,
                    estimated_minutes,
                    fallback_reason: None,
                },
            )
            .await
            {
                tracing::warn!(
                    environment_id = env.id,
                    error = %error,
                    "node_maintenance: failed to queue pre-maintenance email"
                );
            } else if !env.owner_email.trim().is_empty() {
                pre_notified = true;
            }
        }

        sqlx::query(
            r#"INSERT INTO node_maintenance_sandboxes
               (run_id, environment_id, org_id, environment_name, owner_email,
                runtime_profile, action, phase, pre_notified_at, error_message, target_node)
               VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending',
                       CASE WHEN $8 THEN NOW() ELSE NULL END, NULL, $9)"#,
        )
        .bind(run_id)
        .bind(&env.id)
        .bind(&env.org_id)
        .bind(&env.name)
        .bind(&env.owner_email)
        .bind(&env.runtime_profile)
        .bind(action.as_str())
        .bind(pre_notified)
        .bind(target_node.as_deref())
        .execute(pool)
        .await?;
    }

    let has_metal_v2_only = !envs.is_empty()
        && envs
            .iter()
            .filter(|e| is_migratable_or_hibernatable_running(e))
            .all(|e| e.runtime_profile == RUNTIME_PROFILE_METAL_V2);
    if initial_state == MaintenanceRunState::Preparing {
        advance_pending_operations_with(
            pool,
            run_id,
            max_concurrent_operations_for_profiles(has_metal_v2_only),
            trigger_stop,
            trigger_migrate,
        )
        .await?;
    }

    load_run_view(pool, run_id, pods.total_node_pods, pods.warm_pool_pods).await
}

pub(crate) async fn get_node_maintenance_status_core(
    state: &ApiState,
    run_id_raw: &str,
) -> AppResult<NodeMaintenanceRunView> {
    let run_id = parse_run_id(run_id_raw)?;
    let run = load_run_row(&state.pool, run_id).await?;
    let pods = inspect_node_workloads(state, &run.node_name).await?;
    let actor = run.started_by.clone();
    get_node_maintenance_status_with_profiles(
        &state.pool,
        run,
        &pods,
        |env_id| async move {
            trigger_environment(state, &env_id, "stop")
                .await
                .map_err(|error| error.to_string())
        },
        move |env_id, runtime_profile, target_node| {
            let actor = actor.clone();
            async move {
                dispatch_maintenance_migration(state, &actor, env_id, runtime_profile, target_node)
                    .await
            }
        },
    )
    .await
}

async fn load_run_row(pool: &PgPool, run_id: Uuid) -> AppResult<RunRow> {
    let run: Option<RunRow> = sqlx::query_as(
        "SELECT id, node_name, state, estimated_minutes, started_by, created_at, completed_at \
         FROM node_maintenance_runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_optional(pool)
    .await?;
    run.ok_or_else(|| AppError::NotFound("node maintenance run not found".into()))
}

async fn reconcile_migrating_sandbox(
    pool: &PgPool,
    run: &RunRow,
    row: &SandboxRow,
    env: &EnvProgressRow,
    pods: &NodePodSnapshot,
) -> Result<(), sqlx::Error> {
    let audit: Option<MigrationAuditRow> = sqlx::query_as(
        r#"SELECT metadata->>'outcome' AS outcome,
                  metadata->>'fallback_reason' AS fallback_reason
             FROM audit_logs
            WHERE action = $1
              AND metadata->>'environment_id' = $2
              AND metadata->>'source_node' = $3
              AND timestamp >= $4
            ORDER BY timestamp DESC
            LIMIT 1"#,
    )
    .bind(SANDBOX_MIGRATED_AUDIT_ACTION)
    .bind(&row.environment_id)
    .bind(&run.node_name)
    .bind(run.created_at)
    .fetch_optional(pool)
    .await?;

    if let Some(audit) = audit {
        match audit.outcome.as_deref() {
            Some("succeeded") => {
                let still_on_source = pods
                    .claimed_env_ids
                    .iter()
                    .any(|id| id == &row.environment_id);
                if env.state == "running" && !still_on_source {
                    update_sandbox_phase(
                        pool,
                        run.id,
                        &row.environment_id,
                        MaintenanceSandboxPhase::Migrated,
                        false,
                        None,
                    )
                    .await?;
                }
                return Ok(());
            }
            Some(outcome @ ("rolled_back" | "aborted")) => {
                let detail = audit
                    .fallback_reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || format!("cross-node migration {outcome}"),
                        |reason| format!("cross-node migration {outcome}: {reason}"),
                    );
                update_sandbox_phase(
                    pool,
                    run.id,
                    &row.environment_id,
                    MaintenanceSandboxPhase::Failed,
                    false,
                    Some(&detail),
                )
                .await?;
                return Ok(());
            }
            _ => {}
        }
    }

    if env.state == "error" {
        update_sandbox_phase(
            pool,
            run.id,
            &row.environment_id,
            MaintenanceSandboxPhase::Failed,
            false,
            Some("sandbox entered error state during cross-node migration"),
        )
        .await?;
    }
    Ok(())
}

async fn reconcile_active_sandboxes(
    pool: &PgPool,
    run: &RunRow,
    sandboxes: &[SandboxRow],
    pods: &NodePodSnapshot,
) -> AppResult<bool> {
    let mut any_resuming = false;

    for row in sandboxes {
        let phase = MaintenanceSandboxPhase::parse(&row.phase);
        if !matches!(
            phase,
            MaintenanceSandboxPhase::Migrating
                | MaintenanceSandboxPhase::Hibernating
                | MaintenanceSandboxPhase::Resuming
        ) {
            continue;
        }
        let env: Option<EnvProgressRow> = sqlx::query_as(
            "SELECT state, hibernated_at, hibernate_fallback_reason FROM environments WHERE id = $1",
        )
        .bind(&row.environment_id)
        .fetch_optional(pool)
        .await?;
        let Some(env) = env else {
            update_sandbox_phase(
                pool,
                run.id,
                &row.environment_id,
                MaintenanceSandboxPhase::Failed,
                false,
                Some("environment no longer exists"),
            )
            .await?;
            continue;
        };

        match phase {
            MaintenanceSandboxPhase::Migrating => {
                reconcile_migrating_sandbox(pool, run, row, &env, pods).await?;
            }
            MaintenanceSandboxPhase::Hibernating => {
                if env.state == "stopped" && env.hibernated_at.is_some() {
                    update_sandbox_phase(
                        pool,
                        run.id,
                        &row.environment_id,
                        MaintenanceSandboxPhase::Hibernated,
                        false,
                        None,
                    )
                    .await?;
                } else if env.state == "stopped" || env.state == "error" {
                    update_sandbox_phase(
                        pool,
                        run.id,
                        &row.environment_id,
                        MaintenanceSandboxPhase::Failed,
                        false,
                        Some("sandbox stopped without a restorable hibernate record"),
                    )
                    .await?;
                }
            }
            MaintenanceSandboxPhase::Resuming => {
                if env.state == "running" {
                    reconcile_resumed_sandbox(pool, run, row, &env).await?;
                } else if env.state == "error" {
                    update_sandbox_phase(
                        pool,
                        run.id,
                        &row.environment_id,
                        MaintenanceSandboxPhase::Failed,
                        false,
                        Some("sandbox entered error state during resume"),
                    )
                    .await?;
                } else {
                    any_resuming = true;
                }
            }
            _ => {}
        }
    }
    Ok(any_resuming)
}

async fn reconcile_resumed_sandbox(
    pool: &PgPool,
    run: &RunRow,
    row: &SandboxRow,
    env: &EnvProgressRow,
) -> Result<(), sqlx::Error> {
    let fallback = env
        .hibernate_fallback_reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let next_phase = if fallback.is_some() {
        MaintenanceSandboxPhase::Fallback
    } else {
        MaintenanceSandboxPhase::Resumed
    };
    let mut post_notified = row.post_notified_at.is_some();
    if !post_notified {
        let kind = if fallback.is_some() {
            "fallback"
        } else {
            "resumed"
        };
        if let Err(error) = queue_maintenance_email(
            pool,
            MaintenanceEmailNotice {
                run_id: run.id,
                env_id: &row.environment_id,
                recipient_email: &row.owner_email,
                kind,
                env_name: &row.environment_name,
                estimated_minutes: run.estimated_minutes,
                fallback_reason: fallback,
            },
        )
        .await
        {
            tracing::warn!(
                environment_id = row.environment_id,
                error = %error,
                "node_maintenance: failed to queue post-maintenance email"
            );
        } else if !row.owner_email.trim().is_empty() {
            post_notified = true;
        }
    }
    update_sandbox_phase(
        pool,
        run.id,
        &row.environment_id,
        next_phase,
        post_notified,
        fallback,
    )
    .await
}

#[cfg(test)]
async fn get_node_maintenance_status_with<FStop, FutStop, FMigrate, FutMigrate>(
    pool: &PgPool,
    run: RunRow,
    pods: &NodePodSnapshot,
    trigger_stop: FStop,
    mut trigger_migrate: FMigrate,
) -> AppResult<NodeMaintenanceRunView>
where
    FStop: FnMut(String) -> FutStop,
    FutStop: Future<Output = Result<(), String>>,
    FMigrate: FnMut(String, String) -> FutMigrate,
    FutMigrate: Future<Output = Result<(), String>>,
{
    get_node_maintenance_status_with_profiles(
        pool,
        run,
        pods,
        trigger_stop,
        move |env_id, _runtime_profile, target_node| trigger_migrate(env_id, target_node),
    )
    .await
}

async fn get_node_maintenance_status_with_profiles<FStop, FutStop, FMigrate, FutMigrate>(
    pool: &PgPool,
    run: RunRow,
    pods: &NodePodSnapshot,
    trigger_stop: FStop,
    trigger_migrate: FMigrate,
) -> AppResult<NodeMaintenanceRunView>
where
    FStop: FnMut(String) -> FutStop,
    FutStop: Future<Output = Result<(), String>>,
    FMigrate: FnMut(String, String, String) -> FutMigrate,
    FutMigrate: Future<Output = Result<(), String>>,
{
    let sandboxes: Vec<SandboxRow> = sqlx::query_as(
        r#"SELECT environment_id, org_id, environment_name, owner_email,
                  runtime_profile, action, phase, post_notified_at, error_message, target_node
             FROM node_maintenance_sandboxes
            WHERE run_id = $1
            ORDER BY created_at, environment_id"#,
    )
    .bind(run.id)
    .fetch_all(pool)
    .await?;

    let any_resuming = reconcile_active_sandboxes(pool, &run, &sandboxes, pods).await?;
    let current_state = MaintenanceRunState::parse(&run.state);
    if current_state == MaintenanceRunState::Preparing {
        let has_metal_v2_only = !sandboxes.is_empty()
            && sandboxes
                .iter()
                .filter(|s| {
                    matches!(
                        MaintenanceAction::parse(&s.action),
                        MaintenanceAction::Migrate | MaintenanceAction::Hibernate
                    )
                })
                .all(|s| s.runtime_profile == RUNTIME_PROFILE_METAL_V2);
        advance_pending_operations_with(
            pool,
            run.id,
            max_concurrent_operations_for_profiles(has_metal_v2_only),
            trigger_stop,
            trigger_migrate,
        )
        .await?;
    }

    let view = load_run_view(pool, run.id, pods.total_node_pods, pods.warm_pool_pods).await?;
    if current_state == MaintenanceRunState::Preparing && view.state == MaintenanceRunState::Ready {
        sqlx::query("UPDATE node_maintenance_runs SET state = 'ready' WHERE id = $1")
            .bind(run.id)
            .execute(pool)
            .await?;
    } else if current_state == MaintenanceRunState::Resuming && !any_resuming {
        sqlx::query(
            "UPDATE node_maintenance_runs SET state = 'completed', completed_at = NOW() WHERE id = $1",
        )
        .bind(run.id)
        .execute(pool)
        .await?;
        return load_run_view(pool, run.id, pods.total_node_pods, pods.warm_pool_pods).await;
    }

    Ok(view)
}

pub(crate) async fn complete_node_maintenance_core(
    state: &ApiState,
    run_id_raw: &str,
) -> AppResult<NodeMaintenanceRunView> {
    let run_id = parse_run_id(run_id_raw)?;
    let run = load_run_row(&state.pool, run_id).await?;
    if let Some(runtime) = state
        .runtime
        .as_ref()
        .filter(|rt| rt.has_metal_node(&run.node_name))
    {
        runtime
            .uncordon_metal_node(&run.node_name)
            .await
            .map_err(|error| {
                tracing::error!(
                    node = %run.node_name,
                    error = %error,
                    "node_maintenance: failed to uncordon metal-v2 worker"
                );
                AppError::ServiceUnavailable(
                    format!(
                        "failed to uncordon metal-v2 worker on node {}",
                        run.node_name
                    )
                    .into(),
                )
            })?;
    }
    let pods = inspect_node_workloads(state, &run.node_name).await?;
    complete_node_maintenance_with(&state.pool, run, &pods, |env_id| async move {
        trigger_environment(state, &env_id, "start")
            .await
            .map_err(|error| error.to_string())
    })
    .await
}

async fn complete_node_maintenance_with<F, Fut>(
    pool: &PgPool,
    run: RunRow,
    pods: &NodePodSnapshot,
    mut trigger_start: F,
) -> AppResult<NodeMaintenanceRunView>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let current_state = MaintenanceRunState::parse(&run.state);
    if matches!(
        current_state,
        MaintenanceRunState::Completed | MaintenanceRunState::Cancelled
    ) {
        return load_run_view(pool, run.id, pods.total_node_pods, pods.warm_pool_pods).await;
    }

    let sandboxes: Vec<SandboxRow> = sqlx::query_as(
        r#"SELECT environment_id, org_id, environment_name, owner_email,
                  runtime_profile, action, phase, post_notified_at, error_message, target_node
             FROM node_maintenance_sandboxes
            WHERE run_id = $1 AND action = 'hibernate'
            ORDER BY created_at, environment_id"#,
    )
    .bind(run.id)
    .fetch_all(pool)
    .await?;

    let mut any_resuming = false;
    let mut any_failed = false;
    for row in &sandboxes {
        let phase = MaintenanceSandboxPhase::parse(&row.phase);
        if matches!(
            phase,
            MaintenanceSandboxPhase::Resumed | MaintenanceSandboxPhase::Fallback
        ) {
            continue;
        }
        if phase == MaintenanceSandboxPhase::Resuming {
            any_resuming = true;
            continue;
        }
        let allow_retry = phase == MaintenanceSandboxPhase::Failed;
        // Atomically start ONLY Sandboxes still hibernated with reason 'maintenance'.
        // Sandboxes already started, stopped, or user-hibernated are untouched.
        // Retrying after an earlier trigger failure also picks up a row whose
        // desired_state was already flipped to 'started'.
        let updated = sqlx::query(
            r#"UPDATE environments
                  SET desired_state = 'started',
                      error_reason = CASE WHEN error_code IN ('no_capacity', 'node_maintenance') THEN NULL ELSE error_reason END,
                      error_code = CASE WHEN error_code IN ('no_capacity', 'node_maintenance') THEN NULL ELSE error_code END,
                      state_changed_at = NOW()
                WHERE id = $1
                  AND state = 'stopped'
                  AND hibernated_at IS NOT NULL
                  AND hibernate_reason = 'maintenance'
                  AND (desired_state = 'stopped' OR $2)"#,
        )
        .bind(&row.environment_id)
        .bind(allow_retry)
        .execute(pool)
        .await?;

        if updated.rows_affected() == 0 {
            continue;
        }
        match trigger_start(row.environment_id.clone()).await {
            Ok(()) => {
                any_resuming = true;
                update_sandbox_phase(
                    pool,
                    run.id,
                    &row.environment_id,
                    MaintenanceSandboxPhase::Resuming,
                    false,
                    Some(""),
                )
                .await?;
            }
            Err(error) => {
                any_failed = true;
                tracing::error!(
                    environment_id = row.environment_id,
                    error = %error,
                    "node_maintenance: failed to trigger resume start"
                );
                // Best-effort revert desired_state so a subsequent retry sees a clean
                // stopped row even before the retry fallback guard runs.
                if let Err(revert_error) = sqlx::query(
                    r#"UPDATE environments
                          SET desired_state = 'stopped',
                              state_changed_at = NOW()
                        WHERE id = $1
                          AND state = 'stopped'
                          AND desired_state = 'started'
                          AND hibernated_at IS NOT NULL
                          AND hibernate_reason = 'maintenance'"#,
                )
                .bind(&row.environment_id)
                .execute(pool)
                .await
                {
                    tracing::warn!(
                        environment_id = row.environment_id,
                        error = %revert_error,
                        "node_maintenance: failed to revert desired_state after trigger error"
                    );
                }
                update_sandbox_phase(
                    pool,
                    run.id,
                    &row.environment_id,
                    MaintenanceSandboxPhase::Failed,
                    false,
                    Some("failed to trigger resume start"),
                )
                .await?;
            }
        }
    }

    if any_resuming {
        sqlx::query("UPDATE node_maintenance_runs SET state = 'resuming' WHERE id = $1")
            .bind(run.id)
            .execute(pool)
            .await?;
    } else if !any_failed {
        sqlx::query(
            "UPDATE node_maintenance_runs SET state = 'completed', completed_at = NOW() WHERE id = $1",
        )
        .bind(run.id)
        .execute(pool)
        .await?;
    }

    load_run_view(pool, run.id, pods.total_node_pods, pods.warm_pool_pods).await
}

async fn update_sandbox_phase(
    pool: &PgPool,
    run_id: Uuid,
    env_id: &str,
    phase: MaintenanceSandboxPhase,
    set_post_notified: bool,
    error_message: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"UPDATE node_maintenance_sandboxes
              SET phase = $3,
                  post_notified_at = CASE WHEN $4 AND post_notified_at IS NULL THEN NOW() ELSE post_notified_at END,
                  error_message = CASE
                      WHEN $5 IS NULL THEN error_message
                      WHEN $5 = '' THEN NULL
                      ELSE $5
                  END,
                  updated_at = NOW()
            WHERE run_id = $1 AND environment_id = $2"#,
    )
    .bind(run_id)
    .bind(env_id)
    .bind(phase.as_str())
    .bind(set_post_notified)
    .bind(error_message)
    .execute(pool)
    .await?;
    Ok(())
}

async fn load_run_view(
    pool: &PgPool,
    run_id: Uuid,
    remaining_node_pods: i64,
    remaining_warm_pool_pods: i64,
) -> AppResult<NodeMaintenanceRunView> {
    let run: RunRow = sqlx::query_as(
        "SELECT id, node_name, state, estimated_minutes, started_by, created_at, completed_at \
         FROM node_maintenance_runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_one(pool)
    .await?;
    let rows: Vec<SandboxRow> = sqlx::query_as(
        r#"SELECT environment_id, org_id, environment_name, owner_email,
                  runtime_profile, action, phase, post_notified_at, error_message, target_node
             FROM node_maintenance_sandboxes
            WHERE run_id = $1
            ORDER BY created_at, environment_id"#,
    )
    .bind(run_id)
    .fetch_all(pool)
    .await?;
    let sandboxes: Vec<NodeMaintenanceSandboxView> = rows
        .into_iter()
        .map(|r| NodeMaintenanceSandboxView {
            environment_id: r.environment_id,
            organization_id: r.org_id,
            environment_name: r.environment_name,
            runtime_profile: r.runtime_profile,
            action: MaintenanceAction::parse(&r.action),
            phase: MaintenanceSandboxPhase::parse(&r.phase),
            error_message: r.error_message.unwrap_or_default(),
            target_node: r.target_node,
        })
        .collect();
    let state = effective_run_state(
        MaintenanceRunState::parse(&run.state),
        &sandboxes,
        remaining_node_pods,
        remaining_warm_pool_pods,
    );
    Ok(NodeMaintenanceRunView {
        run_id: run.id,
        node_name: run.node_name,
        state,
        estimated_minutes: run.estimated_minutes,
        created_at: run.created_at,
        completed_at: run.completed_at,
        sandboxes,
        remaining_node_pods,
        remaining_warm_pool_pods,
    })
}

#[cfg(test)]
mod database_tests;
#[cfg(test)]
mod tests;
