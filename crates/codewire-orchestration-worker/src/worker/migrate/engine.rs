//! Phase 1 cross-node Sandbox migration state machine with fail-closed rollback
//! at every stage (#8021).
//!
//! Execution flow:
//! 1. **Preflight:** refuse non-`standard` runtimes (e.g. `confidential`,
//!    `gvisor`), require `running` or `suspended` with no conflicting lifecycle
//!    op, validate target node health/region/headroom, resolve workspace volume.
//! 2. **Background replica sync:** add target DRBD replica and poll `UpToDate`
//!    with bounded timeout. Failure cleans up target replica; source Sandbox is
//!    untouched.
//! 3. **Hibernate & clean unmount (pause begins):** hibernate source Pod with
//!    `hibernate_reason = 'migrate'` and wait for Pod deletion. Failure cleans
//!    up target replica; source replica stays `UpToDate`.
//! 4. **Restore on target node (pause ends):** start replacement direct Pod on
//!    target node via VAP-admitted `nodeAffinity` (never `pod.spec.nodeName`),
//!    attest security + node placement + SSH/daemon readiness, update backend.
//!    Failure deletes failed target Pod, removes target replica, and rolls back
//!    onto the untouched `UpToDate` source replica.
//! 5. **Cleanup source replica:** ONLY after Stage 4 proves target healthy,
//!    remove the old source DRBD replica returning to `placementCount: 1`.

use std::time::{Duration, Instant};

use codewire_orchestration_core::sandbox::direct_pool::is_valid_target_node_name;
use codewire_orchestration_core::sandbox::template::RUNTIME_PROFILE_STANDARD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::audit::{MigrationOutcome, SandboxMigratedAuditEvent};
use super::storage_sync::{
    BoxFuture, StorageReplicaSyncClient, StorageSyncError, wait_for_replica_up_to_date,
};

/// Preflight snapshot of the Sandbox being migrated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationEnvironmentSnapshot {
    pub environment_id: String,
    pub runtime_profile: String,
    pub isolation_tier: String,
    pub state: String,
    pub desired_state: String,
    pub deletion_requested: bool,
    pub active_lifecycle_op: bool,
    pub source_node: String,
    pub source_region: Option<String>,
    pub namespace: String,
    pub pvc_name: String,
    pub required_cpu_millicores: i64,
    pub required_memory_mib: i64,
}

/// Preflight snapshot of the candidate target runtime node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetNodePreflight {
    pub node_name: String,
    pub ready: bool,
    pub schedulable: bool,
    pub region: Option<String>,
    pub available_cpu_millicores: i64,
    pub available_memory_mib: i64,
}

/// Outcome of Stage 3 (hibernating the source Pod).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HibernateStageOutcome {
    /// Restore generation to pass to the target Start Pod (`Some` when a
    /// host-observed hibernate record was captured; `None` for already-suspended
    /// cold start).
    pub vm_restore_generation: Option<u64>,
}

/// Result returned when Phase 1 migration completes cleanly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationResult {
    pub environment_id: String,
    pub source_node: String,
    pub target_node: String,
    pub pause_duration_ms: u64,
    pub cleanup_warning: Option<String>,
}

/// Typed, fail-closed errors for Phase 1 cross-node Sandbox migration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MigrationError {
    #[error("invalid target node name: {0}")]
    InvalidTargetNode(String),
    #[error("environment {0} not found")]
    EnvironmentNotFound(String),
    #[error(
        "unsupported runtime profile for cross-node migration: {profile} (only standard is supported)"
    )]
    UnsupportedRuntimeProfile { profile: String },
    #[error("environment state {state:?} (desired {desired_state:?}) cannot be migrated")]
    InvalidEnvironmentState {
        state: String,
        desired_state: String,
    },
    #[error("environment has a conflicting lifecycle operation or pending deletion")]
    ConflictingLifecycleOp,
    #[error("source node and target node are identical ({0})")]
    SameSourceAndTargetNode(String),
    #[error("target node {node} is not healthy or schedulable")]
    TargetNodeUnhealthy { node: String },
    #[error("target node {node} is in region {target_region:?}, expected {source_region:?}")]
    RegionMismatch {
        node: String,
        source_region: Option<String>,
        target_region: Option<String>,
    },
    #[error(
        "target node {node} lacks capacity headroom (need {need_cpu}m CPU / {need_mem_mib}Mi RAM, have {have_cpu}m / {have_mem_mib}Mi)"
    )]
    InsufficientTargetHeadroom {
        node: String,
        need_cpu: i64,
        need_mem_mib: i64,
        have_cpu: i64,
        have_mem_mib: i64,
    },
    #[error("workspace volume is missing or unbound for environment {0}")]
    MissingWorkspaceVolume(String),
    #[error("background replica sync failed: {0}")]
    ReplicaSyncFailed(#[from] StorageSyncError),
    #[error("source hibernate failed: {0}")]
    HibernateFailed(String),
    #[error("target restore failed (rolled back to source node {source_node}): {detail}")]
    TargetRestoreFailed {
        source_node: String,
        detail: String,
        rollback_error: Option<String>,
    },
    #[error("migration preflight failed: {0}")]
    PreflightInternal(String),
}

impl MigrationError {
    /// Stable, low-cardinality reason string recorded in `sandbox.migrated`
    /// audit events.
    pub fn audit_reason(&self) -> String {
        match self {
            Self::InvalidTargetNode(_) => "invalid_target_node".to_owned(),
            Self::EnvironmentNotFound(_) => "environment_not_found".to_owned(),
            Self::UnsupportedRuntimeProfile { profile } => {
                format!("unsupported_runtime_profile:{profile}")
            }
            Self::InvalidEnvironmentState { state, .. } => {
                format!("invalid_environment_state:{state}")
            }
            Self::ConflictingLifecycleOp => "conflicting_lifecycle_op".to_owned(),
            Self::SameSourceAndTargetNode(_) => "same_source_and_target_node".to_owned(),
            Self::TargetNodeUnhealthy { .. } => "target_node_unhealthy".to_owned(),
            Self::RegionMismatch { .. } => "target_region_mismatch".to_owned(),
            Self::InsufficientTargetHeadroom { .. } => "insufficient_target_headroom".to_owned(),
            Self::MissingWorkspaceVolume(_) => "missing_workspace_volume".to_owned(),
            Self::ReplicaSyncFailed(StorageSyncError::NotConfigured) => {
                "storage_replica_sync_not_configured".to_owned()
            }
            Self::ReplicaSyncFailed(StorageSyncError::Timeout { .. }) => {
                "replica_sync_timeout".to_owned()
            }
            Self::ReplicaSyncFailed(StorageSyncError::Degraded { .. }) => {
                "replica_sync_degraded".to_owned()
            }
            Self::ReplicaSyncFailed(_) => "replica_sync_failed".to_owned(),
            Self::HibernateFailed(_) => "hibernate_failed".to_owned(),
            Self::TargetRestoreFailed {
                rollback_error: Some(_),
                ..
            } => "target_restore_failed_rollback_degraded".to_owned(),
            Self::TargetRestoreFailed {
                rollback_error: None,
                ..
            } => "target_restore_failed_rolled_back".to_owned(),
            Self::PreflightInternal(_) => "preflight_failed".to_owned(),
        }
    }
}

/// Pure fail-closed preflight validator for Phase 1 cross-node migration.
pub fn validate_preflight(
    env: &MigrationEnvironmentSnapshot,
    target: &TargetNodePreflight,
) -> Result<(), MigrationError> {
    if !is_valid_target_node_name(&target.node_name) {
        return Err(MigrationError::InvalidTargetNode(target.node_name.clone()));
    }
    if env.isolation_tier == "confidential" {
        return Err(MigrationError::UnsupportedRuntimeProfile {
            profile: "confidential".to_owned(),
        });
    }
    if env.runtime_profile != RUNTIME_PROFILE_STANDARD {
        return Err(MigrationError::UnsupportedRuntimeProfile {
            profile: env.runtime_profile.clone(),
        });
    }
    if env.deletion_requested || env.active_lifecycle_op {
        return Err(MigrationError::ConflictingLifecycleOp);
    }
    let state_ok = matches!(env.state.as_str(), "running" | "suspended")
        && (env.desired_state == env.state
            || (env.state == "suspended" && env.desired_state == "stopped"));
    if !state_ok {
        return Err(MigrationError::InvalidEnvironmentState {
            state: env.state.clone(),
            desired_state: env.desired_state.clone(),
        });
    }
    if env.namespace.trim().is_empty() || env.pvc_name.trim().is_empty() {
        return Err(MigrationError::MissingWorkspaceVolume(
            env.environment_id.clone(),
        ));
    }
    if env.source_node.trim() == target.node_name.trim() {
        return Err(MigrationError::SameSourceAndTargetNode(
            target.node_name.clone(),
        ));
    }
    if !target.ready || !target.schedulable {
        return Err(MigrationError::TargetNodeUnhealthy {
            node: target.node_name.clone(),
        });
    }
    if env.source_region != target.region {
        return Err(MigrationError::RegionMismatch {
            node: target.node_name.clone(),
            source_region: env.source_region.clone(),
            target_region: target.region.clone(),
        });
    }
    if target.available_cpu_millicores < env.required_cpu_millicores
        || target.available_memory_mib < env.required_memory_mib
    {
        return Err(MigrationError::InsufficientTargetHeadroom {
            node: target.node_name.clone(),
            need_cpu: env.required_cpu_millicores,
            need_mem_mib: env.required_memory_mib,
            have_cpu: target.available_cpu_millicores,
            have_mem_mib: target.available_memory_mib,
        });
    }
    Ok(())
}

/// Abstract backend operations invoked by [`run_phase1_migration`], allowing
/// deterministic unit testing of every failure and rollback stage.
pub trait MigrationBackend: Send + Sync {
    /// Load environment and target node state for preflight validation.
    fn load_preflight<'a>(
        &'a self,
        environment_id: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<(MigrationEnvironmentSnapshot, TargetNodePreflight), MigrationError>>;

    /// Stage 3: Hibernate the running source Pod with `hibernate_reason = 'migrate'`
    /// and wait for source Pod deletion (clean ext4 unmount). For an already
    /// suspended environment, verify no Pod is running on source.
    fn hibernate_source<'a>(
        &'a self,
        env: &'a MigrationEnvironmentSnapshot,
    ) -> BoxFuture<'a, Result<HibernateStageOutcome, String>>;

    /// Stage 4: Launch direct Start Pod on `target_node` via VAP-admitted
    /// `nodeAffinity` (never `pod.spec.nodeName`), verify attestation + SSH/daemon
    /// readiness, and update `sandbox_environment_backend`.
    fn restore_on_target<'a>(
        &'a self,
        env: &'a MigrationEnvironmentSnapshot,
        target_node: &'a str,
        vm_restore_generation: Option<u64>,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Stage 4 rollback: Delete any failed target Pod, wait absent, and recover
    /// the Sandbox on `source_node` using its untouched `UpToDate` source replica.
    fn rollback_failed_target<'a>(
        &'a self,
        env: &'a MigrationEnvironmentSnapshot,
        target_node: &'a str,
        vm_restore_generation: Option<u64>,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Record the `sandbox.migrated` audit event.
    fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()>;
}

/// Parameters controlling a Phase 1 cross-node migration execution.
#[derive(Debug, Clone)]
pub struct Phase1MigrationParams {
    pub environment_id: String,
    pub target_node: String,
    pub actor_user_id: Option<String>,
    pub sync_timeout: Duration,
    pub sync_poll_interval: Duration,
}

/// Execute the full Phase 1 cross-node DRBD-sync + hibernate-move migration
/// with fail-closed rollback at every step and guaranteed `sandbox.migrated`
/// audit recording.
pub async fn run_phase1_migration(
    backend: &dyn MigrationBackend,
    storage_sync: &dyn StorageReplicaSyncClient,
    params: &Phase1MigrationParams,
) -> Result<MigrationResult, MigrationError> {
    if !is_valid_target_node_name(&params.target_node) {
        let err = MigrationError::InvalidTargetNode(params.target_node.clone());
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: params.environment_id.clone(),
                source_node: String::new(),
                target_node: params.target_node.clone(),
                pause_duration_ms: 0,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    // Stage 1: Preflight
    let (env, target) = match backend
        .load_preflight(&params.environment_id, &params.target_node)
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            backend
                .record_audit(&SandboxMigratedAuditEvent {
                    environment_id: params.environment_id.clone(),
                    source_node: String::new(),
                    target_node: params.target_node.clone(),
                    pause_duration_ms: 0,
                    outcome: MigrationOutcome::Aborted,
                    fallback_reason: Some(err.audit_reason()),
                    actor_user_id: params.actor_user_id.clone(),
                })
                .await;
            return Err(err);
        }
    };

    if let Err(err) = validate_preflight(&env, &target) {
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: env.environment_id.clone(),
                source_node: env.source_node.clone(),
                target_node: params.target_node.clone(),
                pause_duration_ms: 0,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    // Stage 2: Background DRBD replica sync (zero downtime on source)
    if let Err(sync_err) = storage_sync
        .add_replica(&env.namespace, &env.pvc_name, &params.target_node)
        .await
    {
        let err = MigrationError::ReplicaSyncFailed(sync_err);
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: env.environment_id.clone(),
                source_node: env.source_node.clone(),
                target_node: params.target_node.clone(),
                pause_duration_ms: 0,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    if let Err(sync_err) = wait_for_replica_up_to_date(
        storage_sync,
        &env.namespace,
        &env.pvc_name,
        &params.target_node,
        params.sync_timeout,
        params.sync_poll_interval,
    )
    .await
    {
        // Fail-closed rollback: clean up target replica; source Sandbox is untouched.
        if let Err(rm_err) = storage_sync
            .remove_replica(&env.namespace, &env.pvc_name, &params.target_node)
            .await
        {
            tracing::warn!(
                environment_id = %env.environment_id,
                target_node = %params.target_node,
                error = %rm_err,
                "migration rollback: failed to remove incomplete target replica"
            );
        }
        let err = MigrationError::ReplicaSyncFailed(sync_err);
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: env.environment_id.clone(),
                source_node: env.source_node.clone(),
                target_node: params.target_node.clone(),
                pause_duration_ms: 0,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    // Stage 3: Hibernate & clean unmount on source node (pause begins)
    let pause_started = Instant::now();
    let hibernate_outcome = match backend.hibernate_source(&env).await {
        Ok(outcome) => outcome,
        Err(detail) => {
            let pause_ms = u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            // Fail-closed rollback: remove target replica; source replica stays UpToDate.
            if let Err(rm_err) = storage_sync
                .remove_replica(&env.namespace, &env.pvc_name, &params.target_node)
                .await
            {
                tracing::warn!(
                    environment_id = %env.environment_id,
                    target_node = %params.target_node,
                    error = %rm_err,
                    "migration rollback: failed to remove target replica after hibernate failure"
                );
            }
            let err = MigrationError::HibernateFailed(detail);
            backend
                .record_audit(&SandboxMigratedAuditEvent {
                    environment_id: env.environment_id.clone(),
                    source_node: env.source_node.clone(),
                    target_node: params.target_node.clone(),
                    pause_duration_ms: pause_ms,
                    outcome: MigrationOutcome::Aborted,
                    fallback_reason: Some(err.audit_reason()),
                    actor_user_id: params.actor_user_id.clone(),
                })
                .await;
            return Err(err);
        }
    };

    // Stage 4: Restore on target node (pause ends once target proves healthy).
    // Source replica MUST remain UpToDate until this stage succeeds!
    if let Err(detail) = backend
        .restore_on_target(
            &env,
            &params.target_node,
            hibernate_outcome.vm_restore_generation,
        )
        .await
    {
        let pause_ms = u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Fail-closed rollback: delete failed target Pod, remove target replica,
        // and recover on source node using the still-UpToDate source replica.
        let rollback_err = backend
            .rollback_failed_target(
                &env,
                &params.target_node,
                hibernate_outcome.vm_restore_generation,
            )
            .await
            .err();
        if let Err(rm_err) = storage_sync
            .remove_replica(&env.namespace, &env.pvc_name, &params.target_node)
            .await
        {
            tracing::warn!(
                environment_id = %env.environment_id,
                target_node = %params.target_node,
                error = %rm_err,
                "migration rollback: failed to remove target replica after target restore failure"
            );
        }
        let err = MigrationError::TargetRestoreFailed {
            source_node: env.source_node.clone(),
            detail,
            rollback_error: rollback_err,
        };
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: env.environment_id.clone(),
                source_node: env.source_node.clone(),
                target_node: params.target_node.clone(),
                pause_duration_ms: pause_ms,
                outcome: MigrationOutcome::RolledBack,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    let pause_duration_ms = u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // Stage 5: Cleanup source replica (ONLY after target proved healthy).
    let cleanup_warning = match storage_sync
        .remove_replica(&env.namespace, &env.pvc_name, &env.source_node)
        .await
    {
        Ok(()) => None,
        Err(rm_err) => {
            tracing::warn!(
                environment_id = %env.environment_id,
                source_node = %env.source_node,
                error = %rm_err,
                "migration succeeded on target node, but removing old source replica failed"
            );
            Some(format!("source_replica_cleanup_failed:{rm_err}"))
        }
    };

    backend
        .record_audit(&SandboxMigratedAuditEvent {
            environment_id: env.environment_id.clone(),
            source_node: env.source_node.clone(),
            target_node: params.target_node.clone(),
            pause_duration_ms,
            outcome: MigrationOutcome::Succeeded,
            fallback_reason: cleanup_warning.clone(),
            actor_user_id: params.actor_user_id.clone(),
        })
        .await;

    Ok(MigrationResult {
        environment_id: env.environment_id,
        source_node: env.source_node,
        target_node: params.target_node.clone(),
        pause_duration_ms,
        cleanup_warning,
    })
}
