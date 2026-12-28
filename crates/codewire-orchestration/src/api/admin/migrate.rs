//! Global-administrator entrypoint for Phase 1 cross-node Sandbox migration
//! (`AdminService.MigrateEnvironment`, #8021).

use codewire_orchestration_core::sandbox::direct_pool::is_valid_target_node_name;
use codewire_orchestration_core::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD,
};
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use sqlx::FromRow;

use crate::api::ApiState;
use crate::temporal::{LiveMigrateEnvironmentCommand, MigrateEnvironmentCommand};
use crate::worker::migrate::MAX_REPLICA_SYNC_TIMEOUT;

/// Response returned after dispatching [`crate::temporal::MigrateEnvironmentWorkflow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateEnvironmentView {
    pub workflow_id: String,
    pub environment_id: String,
    pub target_node: String,
    pub status: &'static str,
}

#[derive(Debug, FromRow)]
struct EnvMigratePreflightRow {
    id: String,
    organization_id: String,
    runtime_profile: String,
    isolation_tier: String,
    storage_layout: String,
    state: String,
    desired_state: String,
    deletion_requested_at: Option<time::OffsetDateTime>,
}

fn should_use_live_migration(row: &EnvMigratePreflightRow) -> bool {
    if row.isolation_tier == "confidential"
        || row.state != "running"
        || row.desired_state != "running"
    {
        return false;
    }
    row.runtime_profile == RUNTIME_PROFILE_METAL_V2
        || (row.runtime_profile == RUNTIME_PROFILE_STANDARD && row.storage_layout == "block")
}

fn validate_request(
    environment_id: &str,
    target_node: &str,
    sync_timeout_seconds: i32,
) -> AppResult<(String, String, Option<u64>)> {
    let env_id = environment_id.trim();
    if env_id.is_empty() {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/environment_id".into(),
                message: "environment_id is required".into(),
            }],
        });
    }
    let node = target_node.trim();
    if !is_valid_target_node_name(node) {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/target_node".into(),
                message: "target_node must be a valid Kubernetes node name".into(),
            }],
        });
    }
    let max_secs = i32::try_from(MAX_REPLICA_SYNC_TIMEOUT.as_secs()).unwrap_or(1800);
    if sync_timeout_seconds < 0 || sync_timeout_seconds > max_secs {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/sync_timeout_seconds".into(),
                message: format!("sync_timeout_seconds must be between 0 and {max_secs}").into(),
            }],
        });
    }
    let timeout = u64::try_from(sync_timeout_seconds).ok().filter(|&s| s > 0);
    Ok((env_id.to_owned(), node.to_owned(), timeout))
}

fn check_env_migratable(
    row: &EnvMigratePreflightRow,
    has_metal_driver: bool,
    metal_org_allowed: bool,
) -> AppResult<()> {
    if row.isolation_tier == "confidential" {
        return Err(AppError::Conflict(
            "confidential Sandboxes do not support cross-node migration".into(),
        ));
    }
    if row.deletion_requested_at.is_some() {
        return Err(AppError::Conflict(
            "cannot migrate a Sandbox with a pending deletion".into(),
        ));
    }
    if row.runtime_profile == RUNTIME_PROFILE_METAL_V2 {
        if !has_metal_driver {
            return Err(AppError::Conflict(
                "metal-v2 live migration requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)".into(),
            ));
        }
        if !metal_org_allowed {
            return Err(AppError::Conflict(
                "organization is not opted into metal-v2 live migration".into(),
            ));
        }
        if row.state != "running" || row.desired_state != "running" {
            return Err(AppError::Conflict(
                format!(
                    "metal-v2 live migration requires a running Sandbox (state '{}', desired '{}')",
                    row.state, row.desired_state
                )
                .into(),
            ));
        }
        return Ok(());
    }
    if row.runtime_profile != RUNTIME_PROFILE_STANDARD {
        return Err(AppError::Conflict(
            format!(
                "runtime profile '{}' does not support cross-node migration (only '{}' or '{}' is supported)",
                row.runtime_profile, RUNTIME_PROFILE_STANDARD, RUNTIME_PROFILE_METAL_V2
            )
            .into(),
        ));
    }
    let state_ok = matches!(row.state.as_str(), "running" | "suspended")
        && (row.desired_state == row.state
            || (row.state == "suspended" && row.desired_state == "stopped"));
    if !state_ok {
        return Err(AppError::Conflict(
            format!(
                "Sandbox state '{}' (desired '{}') cannot be migrated",
                row.state, row.desired_state
            )
            .into(),
        ));
    }
    Ok(())
}

/// Validate fast-path preconditions and start `MigrateEnvironmentWorkflow` for
/// `environment_id` targeting `target_node`.
pub async fn migrate_environment_core(
    state: &ApiState,
    actor_user_id: &str,
    environment_id: &str,
    target_node: &str,
    sync_timeout_seconds: i32,
) -> AppResult<MigrateEnvironmentView> {
    let (env_id, target_node, sync_timeout_secs) =
        validate_request(environment_id, target_node, sync_timeout_seconds)?;

    let row: Option<EnvMigratePreflightRow> = sqlx::query_as(
        r#"SELECT id, organization_id, runtime_profile, isolation_tier, storage_layout, state, desired_state, deletion_requested_at
             FROM environments
            WHERE id = $1"#,
    )
    .bind(&env_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!("load environment for migration: {e}")))?;

    let Some(row) = row else {
        return Err(AppError::NotFound(
            format!("environment '{env_id}' not found").into(),
        ));
    };
    let has_metal_driver = state
        .runtime
        .as_ref()
        .is_some_and(|rt| rt.has_metal_driver());
    let metal_org_allowed = state
        .runtime
        .as_ref()
        .is_some_and(|rt| rt.metal_v2_allowed_for_org(&row.organization_id));
    check_env_migratable(&row, has_metal_driver, metal_org_allowed)?;

    let use_live = should_use_live_migration(&row);
    if crate::worker::jobs::migration_jobs_enabled() {
        let mut req = crate::worker::jobs::EnqueueJobRequest::new(
            crate::worker::jobs::JobKind::LiveMigration,
            &row.id,
        )
        .with_environment_id(&row.id)
        .with_payload_field("target_node", serde_json::json!(target_node))
        .with_payload_field("actor_user_id", serde_json::json!(actor_user_id))
        .with_payload_field(
            "mode",
            serde_json::json!(if use_live { "live" } else { "phase1" }),
        );
        if let Some(secs) = sync_timeout_secs {
            req = req.with_payload_field("sync_timeout_secs", serde_json::json!(secs));
        }
        let outcome = crate::worker::jobs::store::enqueue_job(&state.pool, &req)
            .await
            .map_err(|err| {
                AppError::Internal(anyhow::anyhow!(
                    "enqueue migration orchestration job: {err}"
                ))
            })?;
        return match outcome {
            crate::worker::jobs::EnqueueOutcome::Enqueued { job_id } => {
                Ok(MigrateEnvironmentView {
                    workflow_id: format!("job:{job_id}"),
                    environment_id: row.id,
                    target_node,
                    status: "started",
                })
            }
            crate::worker::jobs::EnqueueOutcome::AlreadyActive => Err(AppError::Conflict(
                format!("migration is already running for environment '{}'", row.id).into(),
            )),
        };
    }

    let Some(temporal_trigger) = state.temporal_trigger.as_deref() else {
        return Err(AppError::Internal(anyhow::anyhow!(
            "Temporal is disabled and migration jobs are not enabled"
        )));
    };
    let start_result = if use_live {
        temporal_trigger
            .trigger_live_migrate_environment(LiveMigrateEnvironmentCommand {
                environment_id: row.id.clone(),
                target_node: target_node.clone(),
                actor_user_id: Some(actor_user_id.to_owned()),
                sync_timeout_secs,
                dual_primary_ttl_secs: None,
                trace_context: Default::default(),
            })
            .await
    } else {
        temporal_trigger
            .trigger_migrate_environment(MigrateEnvironmentCommand {
                environment_id: row.id.clone(),
                target_node: target_node.clone(),
                actor_user_id: Some(actor_user_id.to_owned()),
                sync_timeout_secs,
                trace_context: Default::default(),
            })
            .await
    };
    let workflow_id = start_result.map_err(|err| {
        let msg = format!("{err:#}");
        if msg.contains("already") || msg.contains("AlreadyExists") {
            AppError::Conflict(
                format!("migration is already running for environment '{}'", row.id).into(),
            )
        } else {
            AppError::Internal(anyhow::anyhow!("start migration workflow: {msg}"))
        }
    })?;

    Ok(MigrateEnvironmentView {
        workflow_id,
        environment_id: row.id,
        target_node,
        status: "started",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(profile: &str, tier: &str, state: &str, desired: &str) -> EnvMigratePreflightRow {
        EnvMigratePreflightRow {
            id: "env-1".to_owned(),
            organization_id: "org-1".to_owned(),
            runtime_profile: profile.to_owned(),
            isolation_tier: tier.to_owned(),
            storage_layout: "filesystem".to_owned(),
            state: state.to_owned(),
            desired_state: desired.to_owned(),
            deletion_requested_at: None,
        }
    }

    #[test]
    fn live_migration_routing_selects_running_standard_block_and_metal_v2_sandboxes() {
        let mut block_running = row("standard", "default", "running", "running");
        block_running.storage_layout = "block".to_owned();
        assert!(should_use_live_migration(&block_running));

        let metal_running = row("metal-v2", "standard", "running", "running");
        assert!(should_use_live_migration(&metal_running));

        let metal_suspended = row("metal-v2", "standard", "suspended", "stopped");
        assert!(!should_use_live_migration(&metal_suspended));

        let mut block_suspended = row("standard", "default", "suspended", "stopped");
        block_suspended.storage_layout = "block".to_owned();
        assert!(!should_use_live_migration(&block_suspended));

        let fs_running = row("standard", "default", "running", "running");
        assert!(!should_use_live_migration(&fs_running));

        let mut conf_block = row("standard", "confidential", "running", "running");
        conf_block.storage_layout = "block".to_owned();
        assert!(!should_use_live_migration(&conf_block));
    }

    #[test]
    fn request_validation_enforces_env_id_node_name_and_timeout_bounds() {
        assert!(validate_request("", "node-2", 0).is_err());
        assert!(validate_request("env-1", "", 0).is_err());
        assert!(validate_request("env-1", "BAD_NODE", 0).is_err());
        assert!(validate_request("env-1", "node-2", -1).is_err());
        assert!(validate_request("env-1", "node-2", 9999).is_err());
        assert_eq!(
            validate_request("env-1", "node-2", 0).unwrap(),
            ("env-1".to_owned(), "node-2".to_owned(), None)
        );
        assert_eq!(
            validate_request("env-1", "node-2", 300).unwrap(),
            ("env-1".to_owned(), "node-2".to_owned(), Some(300))
        );
    }

    #[test]
    fn fast_preflight_refuses_non_standard_confidential_and_invalid_states() {
        assert!(
            check_env_migratable(
                &row("standard", "default", "running", "running"),
                false,
                false
            )
            .is_ok()
        );
        assert!(
            check_env_migratable(
                &row("standard", "default", "suspended", "stopped"),
                false,
                false
            )
            .is_ok()
        );
        assert!(
            check_env_migratable(
                &row("metal-v2", "standard", "running", "running"),
                true,
                true
            )
            .is_ok()
        );
        // metal-v2 fails closed when MetalDriver is absent, org is not opted in, or not running.
        assert!(
            check_env_migratable(
                &row("metal-v2", "standard", "running", "running"),
                false,
                true
            )
            .is_err()
        );
        assert!(
            check_env_migratable(
                &row("metal-v2", "standard", "running", "running"),
                true,
                false
            )
            .is_err()
        );
        assert!(
            check_env_migratable(
                &row("metal-v2", "standard", "suspended", "stopped"),
                true,
                true
            )
            .is_err()
        );
        assert!(
            check_env_migratable(&row("gvisor", "default", "running", "running"), true, true)
                .is_err()
        );
        assert!(
            check_env_migratable(&row("runc", "default", "running", "running"), true, true)
                .is_err()
        );
        assert!(
            check_env_migratable(
                &row("standard", "confidential", "running", "running"),
                true,
                true
            )
            .is_err()
        );
        assert!(
            check_env_migratable(
                &row("standard", "default", "stopping", "stopped"),
                true,
                true
            )
            .is_err()
        );
        assert!(
            check_env_migratable(
                &row("standard", "default", "running", "stopped"),
                true,
                true
            )
            .is_err()
        );
        let mut deleting = row("standard", "default", "running", "running");
        deleting.deletion_requested_at = Some(time::OffsetDateTime::now_utc());
        assert!(check_env_migratable(&deleting, true, true).is_err());
    }
}
