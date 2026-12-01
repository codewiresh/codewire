//! Node-maintenance hibernation and post-reboot auto-resume for `standard`
//! Sandboxes (`docs/dev/SANDBOX-SLEEP.md`, "Node maintenance hibernate and
//! auto-resume").
//!
//! Before rebooting a metal Sandbox node, an operator calls
//! [`prepare_node_maintenance_core`], which discovers live Sandbox Pods on the
//! node, records a maintenance batch, queues pre-maintenance owner emails via
//! `node_maintenance_emails` (delivered by `codewire-idp`), and requests
//! `hibernate_maintenance` for every running `standard` Sandbox. After the
//! node reboots and uncordons, [`complete_node_maintenance_core`] auto-starts
//! only the Sandboxes from that batch that are still hibernated with reason
//! `maintenance`, leaving pre-existing user- or idle-hibernated Sandboxes
//! untouched, and [`get_node_maintenance_status_core`] tracks progress and
//! queues post-maintenance `resumed` / `fallback` emails.

use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use k8s_openapi::api::core::v1::Pod;
use kube::Api;
use kube::api::ListParams;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::api::ApiState;
use crate::api::environments::trigger_environment;
use crate::sandbox::template::RUNTIME_PROFILE_STANDARD;
use crate::sandbox::warm_pool::MEMBER_POOL_LABEL;

const KUBERNETES_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_ESTIMATED_MINUTES: i32 = 5;
const MAX_ESTIMATED_MINUTES: i32 = 1_440;
const LABEL_ENVIRONMENT_ID: &str = "codewire.sh/environment-id";
const LABEL_TYPE: &str = "codewire.sh/type";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceRunState {
    Preparing,
    Ready,
    Resuming,
    Completed,
    Cancelled,
}

impl MaintenanceRunState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Ready => "ready",
            Self::Resuming => "resuming",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "ready" => Self::Ready,
            "resuming" => Self::Resuming,
            "completed" => Self::Completed,
            "cancelled" => Self::Cancelled,
            _ => Self::Preparing,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceAction {
    Hibernate,
    Unsupported,
}

impl MaintenanceAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hibernate => "hibernate",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "hibernate" => Self::Hibernate,
            _ => Self::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceSandboxPhase {
    Pending,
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
}

#[derive(Debug, Clone)]
pub struct NodeMaintenanceRunView {
    pub run_id: Uuid,
    pub node_name: String,
    pub state: MaintenanceRunState,
    pub estimated_minutes: i32,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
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
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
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
    post_notified_at: Option<DateTime<Utc>>,
    error_message: Option<String>,
}

#[derive(Debug, FromRow)]
struct DiscoveredEnvRow {
    id: String,
    org_id: String,
    name: String,
    state: String,
    runtime_profile: String,
    owner_email: String,
}

#[derive(Debug, FromRow)]
struct EnvProgressRow {
    state: String,
    hibernated_at: Option<DateTime<Utc>>,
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

pub(crate) async fn prepare_node_maintenance_core(
    state: &ApiState,
    admin_user_id: &str,
    node_name: &str,
    estimated_minutes: i32,
) -> AppResult<NodeMaintenanceRunView> {
    let node_name = validate_node_name(node_name)?;
    let estimated_minutes = normalize_estimated_minutes(estimated_minutes)?;
    let pods = inspect_node_pods(state, &node_name).await?;

    let envs: Vec<DiscoveredEnvRow> = if pods.claimed_env_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            r#"SELECT e.id,
                      e.org_id,
                      COALESCE(NULLIF(btrim(e.name), ''), e.id) AS name,
                      e.state,
                      e.runtime_profile,
                      CASE WHEN u.email_verified THEN COALESCE(u.email, '') ELSE '' END AS owner_email
                 FROM environments e
                 LEFT JOIN users u ON u.id = e.created_by
                WHERE e.id = ANY($1)
                  AND e.state IN ('running', 'starting', 'stopping')"#,
        )
        .bind(&pods.claimed_env_ids)
        .fetch_all(&state.pool)
        .await?
    };

    let run_id = Uuid::new_v4();
    let has_hibernatable = envs
        .iter()
        .any(|e| e.runtime_profile == RUNTIME_PROFILE_STANDARD && e.state == "running");
    let initial_state = if !has_hibernatable && pods.total_node_pods == 0 {
        MaintenanceRunState::Ready
    } else {
        MaintenanceRunState::Preparing
    };

    sqlx::query(
        r#"INSERT INTO node_maintenance_runs (id, node_name, state, estimated_minutes, started_by)
           VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind(run_id)
    .bind(&node_name)
    .bind(initial_state.as_str())
    .bind(estimated_minutes)
    .bind(admin_user_id)
    .execute(&state.pool)
    .await?;

    let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
    for env in &envs {
        let is_standard_running =
            env.runtime_profile == RUNTIME_PROFILE_STANDARD && env.state == "running";
        let action = if is_standard_running {
            MaintenanceAction::Hibernate
        } else {
            MaintenanceAction::Unsupported
        };
        let mut phase = MaintenanceSandboxPhase::Pending;
        let mut error_message: Option<String> = None;
        let mut pre_notified = false;

        if is_standard_running {
            if let Err(error) = queue_maintenance_email(
                &state.pool,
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

            match lifecycle
                .request_hibernate(&env.id, &env.org_id, "hibernate_maintenance")
                .await
            {
                Ok(true) => match trigger_environment(state, &env.id, "stop").await {
                    Ok(()) => {
                        phase = MaintenanceSandboxPhase::Hibernating;
                    }
                    Err(error) => {
                        tracing::error!(
                            environment_id = env.id,
                            error = %error,
                            "node_maintenance: failed to trigger hibernate stop"
                        );
                        phase = MaintenanceSandboxPhase::Failed;
                        error_message = Some("failed to trigger hibernate stop".to_owned());
                    }
                },
                Ok(false) => {
                    phase = MaintenanceSandboxPhase::Failed;
                    error_message =
                        Some("environment state changed before hibernate could start".to_owned());
                }
                Err(error) => {
                    tracing::error!(
                        environment_id = env.id,
                        error = %error,
                        "node_maintenance: request_hibernate failed"
                    );
                    phase = MaintenanceSandboxPhase::Failed;
                    error_message = Some("failed to request hibernate".to_owned());
                }
            }
        }

        sqlx::query(
            r#"INSERT INTO node_maintenance_sandboxes
               (run_id, environment_id, org_id, environment_name, owner_email,
                runtime_profile, action, phase, pre_notified_at, error_message)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                       CASE WHEN $9 THEN NOW() ELSE NULL END, $10)"#,
        )
        .bind(run_id)
        .bind(&env.id)
        .bind(&env.org_id)
        .bind(&env.name)
        .bind(&env.owner_email)
        .bind(&env.runtime_profile)
        .bind(action.as_str())
        .bind(phase.as_str())
        .bind(pre_notified)
        .bind(error_message.as_deref())
        .execute(&state.pool)
        .await?;
    }

    load_run_view(
        &state.pool,
        run_id,
        pods.total_node_pods,
        pods.warm_pool_pods,
    )
    .await
}

pub(crate) async fn get_node_maintenance_status_core(
    state: &ApiState,
    run_id_raw: &str,
) -> AppResult<NodeMaintenanceRunView> {
    let run_id = parse_run_id(run_id_raw)?;
    let run: Option<RunRow> = sqlx::query_as(
        "SELECT id, node_name, state, estimated_minutes, created_at, completed_at \
         FROM node_maintenance_runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(run) = run else {
        return Err(AppError::NotFound("node maintenance run not found".into()));
    };

    let sandboxes: Vec<SandboxRow> = sqlx::query_as(
        r#"SELECT environment_id, org_id, environment_name, owner_email,
                  runtime_profile, action, phase, post_notified_at, error_message
             FROM node_maintenance_sandboxes
            WHERE run_id = $1
            ORDER BY created_at, environment_id"#,
    )
    .bind(run_id)
    .fetch_all(&state.pool)
    .await?;

    let mut any_hibernating = false;
    let mut any_resuming = false;

    for row in &sandboxes {
        let phase = MaintenanceSandboxPhase::parse(&row.phase);
        if phase != MaintenanceSandboxPhase::Hibernating
            && phase != MaintenanceSandboxPhase::Resuming
        {
            continue;
        }
        let env: Option<EnvProgressRow> = sqlx::query_as(
            "SELECT state, hibernated_at, hibernate_fallback_reason FROM environments WHERE id = $1",
        )
        .bind(&row.environment_id)
        .fetch_optional(&state.pool)
        .await?;
        let Some(env) = env else {
            update_sandbox_phase(
                &state.pool,
                run_id,
                &row.environment_id,
                MaintenanceSandboxPhase::Failed,
                false,
                Some("environment no longer exists"),
            )
            .await?;
            continue;
        };

        match phase {
            MaintenanceSandboxPhase::Hibernating => {
                if env.state == "stopped" && env.hibernated_at.is_some() {
                    update_sandbox_phase(
                        &state.pool,
                        run_id,
                        &row.environment_id,
                        MaintenanceSandboxPhase::Hibernated,
                        false,
                        None,
                    )
                    .await?;
                } else if env.state == "stopped" || env.state == "error" {
                    update_sandbox_phase(
                        &state.pool,
                        run_id,
                        &row.environment_id,
                        MaintenanceSandboxPhase::Failed,
                        false,
                        Some("sandbox stopped without a restorable hibernate record"),
                    )
                    .await?;
                } else {
                    any_hibernating = true;
                }
            }
            MaintenanceSandboxPhase::Resuming => {
                if env.state == "running" {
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
                            &state.pool,
                            MaintenanceEmailNotice {
                                run_id,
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
                        &state.pool,
                        run_id,
                        &row.environment_id,
                        next_phase,
                        post_notified,
                        fallback,
                    )
                    .await?;
                } else if env.state == "error" {
                    update_sandbox_phase(
                        &state.pool,
                        run_id,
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

    let pods = inspect_node_pods(state, &run.node_name).await?;
    let current_state = MaintenanceRunState::parse(&run.state);
    if current_state == MaintenanceRunState::Preparing
        && !any_hibernating
        && pods.total_node_pods == 0
    {
        sqlx::query("UPDATE node_maintenance_runs SET state = 'ready' WHERE id = $1")
            .bind(run_id)
            .execute(&state.pool)
            .await?;
    } else if current_state == MaintenanceRunState::Resuming && !any_resuming {
        sqlx::query(
            "UPDATE node_maintenance_runs SET state = 'completed', completed_at = NOW() WHERE id = $1",
        )
        .bind(run_id)
        .execute(&state.pool)
        .await?;
    }

    load_run_view(
        &state.pool,
        run_id,
        pods.total_node_pods,
        pods.warm_pool_pods,
    )
    .await
}

pub(crate) async fn complete_node_maintenance_core(
    state: &ApiState,
    run_id_raw: &str,
) -> AppResult<NodeMaintenanceRunView> {
    let run_id = parse_run_id(run_id_raw)?;
    let run: Option<RunRow> = sqlx::query_as(
        "SELECT id, node_name, state, estimated_minutes, created_at, completed_at \
         FROM node_maintenance_runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(run) = run else {
        return Err(AppError::NotFound("node maintenance run not found".into()));
    };

    let current_state = MaintenanceRunState::parse(&run.state);
    if matches!(
        current_state,
        MaintenanceRunState::Completed | MaintenanceRunState::Cancelled
    ) {
        let pods = inspect_node_pods(state, &run.node_name).await?;
        return load_run_view(
            &state.pool,
            run_id,
            pods.total_node_pods,
            pods.warm_pool_pods,
        )
        .await;
    }

    let sandboxes: Vec<SandboxRow> = sqlx::query_as(
        r#"SELECT environment_id, org_id, environment_name, owner_email,
                  runtime_profile, action, phase, post_notified_at, error_message
             FROM node_maintenance_sandboxes
            WHERE run_id = $1 AND action = 'hibernate'
            ORDER BY created_at, environment_id"#,
    )
    .bind(run_id)
    .fetch_all(&state.pool)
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
                      state_changed_at = NOW()
                WHERE id = $1
                  AND state = 'stopped'
                  AND hibernated_at IS NOT NULL
                  AND hibernate_reason = 'maintenance'
                  AND (desired_state = 'stopped' OR $2)"#,
        )
        .bind(&row.environment_id)
        .bind(allow_retry)
        .execute(&state.pool)
        .await?;

        if updated.rows_affected() == 0 {
            continue;
        }
        match trigger_environment(state, &row.environment_id, "start").await {
            Ok(()) => {
                any_resuming = true;
                update_sandbox_phase(
                    &state.pool,
                    run_id,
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
                .execute(&state.pool)
                .await
                {
                    tracing::warn!(
                        environment_id = row.environment_id,
                        error = %revert_error,
                        "node_maintenance: failed to revert desired_state after trigger error"
                    );
                }
                update_sandbox_phase(
                    &state.pool,
                    run_id,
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
            .bind(run_id)
            .execute(&state.pool)
            .await?;
    } else if !any_failed {
        sqlx::query(
            "UPDATE node_maintenance_runs SET state = 'completed', completed_at = NOW() WHERE id = $1",
        )
        .bind(run_id)
        .execute(&state.pool)
        .await?;
    }

    let pods = inspect_node_pods(state, &run.node_name).await?;
    load_run_view(
        &state.pool,
        run_id,
        pods.total_node_pods,
        pods.warm_pool_pods,
    )
    .await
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
        "SELECT id, node_name, state, estimated_minutes, created_at, completed_at \
         FROM node_maintenance_runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_one(pool)
    .await?;
    let rows: Vec<SandboxRow> = sqlx::query_as(
        r#"SELECT environment_id, org_id, environment_name, owner_email,
                  runtime_profile, action, phase, post_notified_at, error_message
             FROM node_maintenance_sandboxes
            WHERE run_id = $1
            ORDER BY created_at, environment_id"#,
    )
    .bind(run_id)
    .fetch_all(pool)
    .await?;
    let sandboxes = rows
        .into_iter()
        .map(|r| NodeMaintenanceSandboxView {
            environment_id: r.environment_id,
            organization_id: r.org_id,
            environment_name: r.environment_name,
            runtime_profile: r.runtime_profile,
            action: MaintenanceAction::parse(&r.action),
            phase: MaintenanceSandboxPhase::parse(&r.phase),
            error_message: r.error_message.unwrap_or_default(),
        })
        .collect();
    Ok(NodeMaintenanceRunView {
        run_id: run.id,
        node_name: run.node_name,
        state: MaintenanceRunState::parse(&run.state),
        estimated_minutes: run.estimated_minutes,
        created_at: run.created_at,
        completed_at: run.completed_at,
        sandboxes,
        remaining_node_pods,
        remaining_warm_pool_pods,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_node_names_and_minutes() {
        assert_eq!(
            validate_node_name("runtime-worker-1").unwrap(),
            "runtime-worker-1"
        );
        assert!(validate_node_name("").is_err());
        assert!(validate_node_name("INVALID_NODE").is_err());
        assert_eq!(normalize_estimated_minutes(0).unwrap(), 5);
        assert_eq!(normalize_estimated_minutes(10).unwrap(), 10);
        assert!(normalize_estimated_minutes(-1).is_err());
        assert!(normalize_estimated_minutes(1441).is_err());
    }
}
