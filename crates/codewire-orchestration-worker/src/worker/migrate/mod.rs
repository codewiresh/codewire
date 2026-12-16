//! Phase 1 cross-node Sandbox migration orchestration (#8021).
//!
//! Combines background DRBD replica sync ([`StorageReplicaSyncClient`]) with
//! existing `standard` hibernate-move ([`crate::worker::lifecycle::hibernate`])
//! and direct Pod recreation ([`crate::worker::lifecycle::direct`]) using
//! VAP-admitted target-node `nodeAffinity` (never `pod.spec.nodeName`).

pub mod audit;
pub mod engine;
pub mod storage_sync;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use chrono::Utc;
use k8s_openapi::api::core::v1::{Node, PersistentVolume, PersistentVolumeClaim, Pod};
use kube::Api;
use sqlx::FromRow;

use crate::lifecycle::Service;
use crate::runtime::Placement;
use crate::runtime::kubernetes::warm_pools::quantity_millis;
use crate::worker::WorkerContext;
use crate::worker::activity_authority::ActivityAuthority;
use crate::worker::env_data::{load_backend_row, load_environment};
use crate::worker::lifecycle::{DELETED_TIMEOUT, START_MUTATION_STATES, direct, hibernate};

pub use audit::{
    MigrationOutcome, SANDBOX_MIGRATED_AUDIT_ACTION, SandboxMigratedAuditEvent,
    record_sandbox_migrated_audit,
};
pub use engine::{
    HibernateStageOutcome, MigrationBackend, MigrationEnvironmentSnapshot, MigrationError,
    MigrationResult, Phase1MigrationParams, TargetNodePreflight, run_phase1_migration,
    validate_preflight,
};
pub use storage_sync::{
    DEFAULT_REPLICA_SYNC_POLL_INTERVAL, DEFAULT_REPLICA_SYNC_TIMEOUT, MAX_REPLICA_SYNC_TIMEOUT,
    ReplicaSyncState, StorageReplicaSyncClient, StorageSyncError,
    UnconfiguredStorageReplicaSyncClient, clamp_sync_timeout, wait_for_replica_up_to_date,
};

const STOP_REASON_HIBERNATE_MIGRATE: &str = "hibernate_migrate";
const MIGRATION_RESTORE_STATES: &[&str] = &["starting", "stopped", "running"];
const REGION_LABEL_PRIMARY: &str = "codewire.sh/runtime-region";
const REGION_LABEL_TOPOLOGY: &str = "topology.kubernetes.io/region";

#[derive(Debug, FromRow)]
struct PreflightEnvRow {
    id: String,
    runtime_profile: String,
    isolation_tier: String,
    state: String,
    desired_state: String,
    deletion_requested_at: Option<chrono::DateTime<Utc>>,
    cpu_millicores: i32,
    memory_mb: i32,
}

/// Execute Phase 1 cross-node migration against live Kubernetes, PostgreSQL,
/// and the configured [`StorageReplicaSyncClient`].
pub async fn execute_phase1_migration(
    ctx: &WorkerContext,
    params: &Phase1MigrationParams,
) -> Result<MigrationResult, MigrationError> {
    let backend = LiveMigrationBackend { ctx };
    let unconfigured = UnconfiguredStorageReplicaSyncClient;
    let storage_sync: &dyn StorageReplicaSyncClient = match ctx.storage_replica_sync.as_deref() {
        Some(client) => client,
        None => &unconfigured,
    };
    run_phase1_migration(&backend, storage_sync, params).await
}

struct LiveMigrationBackend<'a> {
    ctx: &'a WorkerContext,
}

fn node_region(node: &Node) -> Option<String> {
    let labels = node.metadata.labels.as_ref()?;
    labels
        .get(REGION_LABEL_PRIMARY)
        .or_else(|| labels.get(REGION_LABEL_TOPOLOGY))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn node_is_ready_and_schedulable(node: &Node) -> (bool, bool) {
    let schedulable = !node
        .spec
        .as_ref()
        .and_then(|s| s.unschedulable)
        .unwrap_or(false);
    let ready = node
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|conds| {
            conds
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True")
        });
    (ready, schedulable)
}

fn parse_allocatable_mib(node: &Node) -> i64 {
    let Some(qty) = node
        .status
        .as_ref()
        .and_then(|s| s.allocatable.as_ref())
        .and_then(|a| a.get("memory"))
    else {
        return 0;
    };
    let bytes = quantity_millis(&qty.0).unwrap_or(0) / 1000;
    i64::try_from(bytes / (1024 * 1024)).unwrap_or(i64::MAX)
}

fn parse_allocatable_cpu_millicores(node: &Node) -> i64 {
    let millis = node
        .status
        .as_ref()
        .and_then(|s| s.allocatable.as_ref())
        .and_then(|a| a.get("cpu"))
        .and_then(|qty| quantity_millis(&qty.0))
        .unwrap_or(0);
    i64::try_from(millis).unwrap_or(i64::MAX)
}

impl<'a> LiveMigrationBackend<'a> {
    async fn load_preflight_inner(
        &self,
        environment_id: &str,
        target_node_name: &str,
    ) -> Result<(MigrationEnvironmentSnapshot, TargetNodePreflight), MigrationError> {
        let env_row: Option<PreflightEnvRow> = sqlx::query_as(
            r#"SELECT id, runtime_profile, isolation_tier, state, desired_state,
                      deletion_requested_at, cpu_millicores, memory_mb
                 FROM environments
                WHERE id = $1"#,
        )
        .bind(environment_id)
        .fetch_optional(&self.ctx.pool)
        .await
        .map_err(|e| MigrationError::PreflightInternal(format!("load environment: {e}")))?;

        let Some(env_row) = env_row else {
            return Err(MigrationError::EnvironmentNotFound(
                environment_id.to_owned(),
            ));
        };

        let kube = self.ctx.kube.as_ref().ok_or_else(|| {
            MigrationError::PreflightInternal("Kubernetes client is unavailable".to_owned())
        })?;

        let backend = load_backend_row(&self.ctx.pool, environment_id)
            .await
            .map_err(|e| MigrationError::PreflightInternal(format!("load backend: {e}")))?;

        let pvc_name = backend
            .workspace_pvc_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MigrationError::MissingWorkspaceVolume(environment_id.to_owned()))?;

        let pvcs_api: Api<PersistentVolumeClaim> =
            Api::namespaced(kube.clone(), &backend.namespace);
        let pvc = pvcs_api
            .get_opt(pvc_name)
            .await
            .map_err(|e| MigrationError::PreflightInternal(format!("get PVC {pvc_name}: {e}")))?
            .ok_or_else(|| MigrationError::MissingWorkspaceVolume(environment_id.to_owned()))?;

        let pv_name = pvc
            .spec
            .as_ref()
            .and_then(|s| s.volume_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MigrationError::MissingWorkspaceVolume(environment_id.to_owned()))?;

        let pvs_api: Api<PersistentVolume> = Api::all(kube.clone());
        let pv = pvs_api
            .get_opt(pv_name)
            .await
            .map_err(|e| MigrationError::PreflightInternal(format!("get PV {pv_name}: {e}")))?
            .ok_or_else(|| MigrationError::MissingWorkspaceVolume(environment_id.to_owned()))?;

        // Resolve source node from the live Pod (if running) or PV nodeAffinity.
        let pods_api: Api<Pod> = Api::namespaced(kube.clone(), &backend.namespace);
        let pod_node = if !backend.pod_name.trim().is_empty() {
            pods_api
                .get_opt(&backend.pod_name)
                .await
                .map_err(|e| MigrationError::PreflightInternal(format!("get source Pod: {e}")))?
                .and_then(|p| p.spec?.node_name)
        } else {
            None
        };
        let source_node = pod_node
            .or_else(|| {
                codewire_orchestration_core::sandbox::direct_pool::snapshot_prebind::extract_pv_storage_node(&pv)
            })
            .ok_or_else(|| {
                MigrationError::PreflightInternal(format!(
                    "could not determine source runtime node for environment {environment_id}"
                ))
            })?;

        let nodes_api: Api<Node> = Api::all(kube.clone());
        let source_node_obj = nodes_api.get_opt(&source_node).await.map_err(|e| {
            MigrationError::PreflightInternal(format!("get source Node {source_node}: {e}"))
        })?;
        let source_region = source_node_obj.as_ref().and_then(node_region);

        let target_node_obj = nodes_api
            .get_opt(target_node_name)
            .await
            .map_err(|e| {
                MigrationError::PreflightInternal(format!(
                    "get target Node {target_node_name}: {e}"
                ))
            })?
            .ok_or_else(|| MigrationError::TargetNodeUnhealthy {
                node: target_node_name.to_owned(),
            })?;
        let (ready, schedulable) = node_is_ready_and_schedulable(&target_node_obj);
        let target_region = node_region(&target_node_obj);
        let available_cpu_millicores = parse_allocatable_cpu_millicores(&target_node_obj);
        let available_memory_mib = parse_allocatable_mib(&target_node_obj);

        let env_snapshot = MigrationEnvironmentSnapshot {
            environment_id: env_row.id,
            runtime_profile: env_row.runtime_profile,
            isolation_tier: env_row.isolation_tier,
            state: env_row.state,
            desired_state: env_row.desired_state,
            deletion_requested: env_row.deletion_requested_at.is_some(),
            active_lifecycle_op: false,
            source_node,
            source_region,
            namespace: backend.namespace.clone(),
            pvc_name: pvc_name.to_owned(),
            required_cpu_millicores: i64::from(env_row.cpu_millicores),
            required_memory_mib: i64::from(env_row.memory_mb),
        };
        let target_preflight = TargetNodePreflight {
            node_name: target_node_name.to_owned(),
            ready,
            schedulable,
            region: target_region,
            available_cpu_millicores,
            available_memory_mib,
        };
        Ok((env_snapshot, target_preflight))
    }

    async fn hibernate_source_inner(
        &self,
        env_snap: &MigrationEnvironmentSnapshot,
    ) -> Result<HibernateStageOutcome, String> {
        let env_id = env_snap.environment_id.as_str();
        if env_snap.state == "suspended" {
            let stored = hibernate::load_hibernate_state(&self.ctx.pool, env_id)
                .await
                .map_err(|e| format!("load hibernate state for suspended env: {e}"))?;
            let plan = hibernate::plan_start_restore(
                &env_snap.runtime_profile,
                &stored,
                self.ctx
                    .sandbox_cfg
                    .standard_runtime
                    .as_ref()
                    .and_then(|rt| rt.runtime_image_digest()),
                Utc::now(),
            );
            let vm_restore_generation = match plan {
                hibernate::StartRestorePlan::Restore { restore_generation } => {
                    Some(restore_generation)
                }
                _ => None,
            };
            return Ok(HibernateStageOutcome {
                vm_restore_generation,
            });
        }

        // Transition running -> stopping with stop_reason = 'hibernate_migrate'
        // so `direct::stop_direct_environment` arms hibernate with
        // `hibernate_reason = 'migrate'` and preserves parked interception CA (#7009).
        sqlx::query(
            r#"UPDATE environments
                  SET state = 'stopping',
                      desired_state = 'stopped',
                      stop_reason = $2,
                      updated_at = NOW()
                WHERE id = $1 AND state = 'running'"#,
        )
        .bind(env_id)
        .bind(STOP_REASON_HIBERNATE_MIGRATE)
        .execute(&self.ctx.pool)
        .await
        .map_err(|e| format!("mark environment stopping for migrate hibernate: {e}"))?;

        let env = load_environment(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load environment: {e}"))?;
        let backend = load_backend_row(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load backend: {e}"))?;
        let authority =
            ActivityAuthority::capture(&self.ctx.pool, env_id, env.operation_generation)
                .await
                .map_err(|e| format!("capture stop authority: {e}"))?;
        let svc = Service::for_activity(self.ctx.pool.clone(), authority.clone());

        direct::stop_direct_environment(self.ctx, &env, &backend, &authority, &svc)
            .await
            .map_err(|e| format!("stop_direct_environment (migrate hibernate): {e:#}"))?;

        let stored = hibernate::load_hibernate_state(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load hibernate state after stop: {e}"))?;
        let plan = hibernate::plan_start_restore(
            &env.runtime_profile,
            &stored,
            self.ctx
                .sandbox_cfg
                .standard_runtime
                .as_ref()
                .and_then(|rt| rt.runtime_image_digest()),
            Utc::now(),
        );
        match plan {
            hibernate::StartRestorePlan::Restore { restore_generation } => {
                Ok(HibernateStageOutcome {
                    vm_restore_generation: Some(restore_generation),
                })
            }
            hibernate::StartRestorePlan::ExpiredFallback { reason } => Err(format!(
                "source hibernate fell back ({reason}); aborting cross-node migration"
            )),
            hibernate::StartRestorePlan::ColdStart => Err(
                "source Pod stopped without host-observed vm-hibernate-record; aborting cross-node migration".to_owned(),
            ),
        }
    }

    async fn restore_on_node_inner(
        &self,
        env_snap: &MigrationEnvironmentSnapshot,
        node_name: &str,
        vm_restore_generation: Option<u64>,
    ) -> Result<(), String> {
        let env_id = env_snap.environment_id.as_str();
        sqlx::query(
            r#"UPDATE environments
                  SET state = 'starting',
                      desired_state = 'running',
                      updated_at = NOW()
                WHERE id = $1"#,
        )
        .bind(env_id)
        .execute(&self.ctx.pool)
        .await
        .map_err(|e| format!("mark environment starting on {node_name}: {e}"))?;

        let env = load_environment(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load environment: {e}"))?;
        let backend = load_backend_row(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load backend: {e}"))?;
        let authority =
            ActivityAuthority::capture(&self.ctx.pool, env_id, env.operation_generation)
                .await
                .map_err(|e| format!("capture start authority: {e}"))?;

        let recreated = direct::recreate_direct_pod_and_bind(
            self.ctx,
            &env,
            &backend,
            &authority,
            START_MUTATION_STATES,
            None,
            true,
            vm_restore_generation,
            Some(node_name),
        )
        .await
        .map_err(|e| format!("recreate direct Pod on {node_name}: {e:#}"))?;

        let svc = Service::for_activity(self.ctx.pool.clone(), authority.clone());
        svc.complete_start(env_id)
            .await
            .map_err(|e| format!("complete_start on {node_name}: {e:#}"))?;
        if let Err(err) = svc.mark_started(env_id).await {
            tracing::warn!(
                environment_id = env_id,
                node = node_name,
                error = %err,
                "migrate: mark_started failed after complete_start"
            );
        }

        if let Some(runtime) = self.ctx.runtime.as_deref() {
            let plan = match vm_restore_generation {
                Some(restore_generation) => {
                    hibernate::StartRestorePlan::Restore { restore_generation }
                }
                None => hibernate::StartRestorePlan::ColdStart,
            };
            hibernate::finalize_start_restore_direct(
                runtime,
                &authority,
                MIGRATION_RESTORE_STATES,
                &Placement::new(&backend.namespace),
                env_id,
                &recreated.slot_name,
                &plan,
            )
            .await;
        }
        Ok(())
    }

    async fn rollback_failed_target_inner(
        &self,
        env_snap: &MigrationEnvironmentSnapshot,
        _target_node: &str,
        vm_restore_generation: Option<u64>,
    ) -> Result<(), String> {
        let env_id = env_snap.environment_id.as_str();
        let kube = self.ctx.kube.as_ref().ok_or_else(|| {
            "Kubernetes client unavailable during target migration rollback".to_owned()
        })?;
        let env = load_environment(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load environment for rollback: {e}"))?;
        let backend = load_backend_row(&self.ctx.pool, env_id)
            .await
            .map_err(|e| format!("load backend for rollback: {e}"))?;
        let authority =
            ActivityAuthority::capture(&self.ctx.pool, env_id, env.operation_generation)
                .await
                .map_err(|e| format!("capture rollback authority: {e}"))?;

        // Delete any failed target Pod before recovering on the source node.
        if !backend.pod_name.trim().is_empty() {
            direct::delete_direct_pod_and_wait_absent(
                kube,
                &backend.namespace,
                &backend.pod_name,
                None,
                env_id,
                &authority,
                MIGRATION_RESTORE_STATES,
                DELETED_TIMEOUT,
            )
            .await
            .map_err(|e| format!("delete failed target Pod: {e:#}"))?;
        }

        // Recover on the untouched UpToDate source replica.
        self.restore_on_node_inner(env_snap, &env_snap.source_node, vm_restore_generation)
            .await
    }
}

impl MigrationBackend for LiveMigrationBackend<'_> {
    fn load_preflight<'a>(
        &'a self,
        environment_id: &'a str,
        target_node: &'a str,
    ) -> storage_sync::BoxFuture<
        'a,
        Result<(MigrationEnvironmentSnapshot, TargetNodePreflight), MigrationError>,
    > {
        Box::pin(self.load_preflight_inner(environment_id, target_node))
    }

    fn hibernate_source<'a>(
        &'a self,
        env: &'a MigrationEnvironmentSnapshot,
    ) -> storage_sync::BoxFuture<'a, Result<HibernateStageOutcome, String>> {
        Box::pin(self.hibernate_source_inner(env))
    }

    fn restore_on_target<'a>(
        &'a self,
        env: &'a MigrationEnvironmentSnapshot,
        target_node: &'a str,
        vm_restore_generation: Option<u64>,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(self.restore_on_node_inner(env, target_node, vm_restore_generation))
    }

    fn rollback_failed_target<'a>(
        &'a self,
        env: &'a MigrationEnvironmentSnapshot,
        target_node: &'a str,
        vm_restore_generation: Option<u64>,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(self.rollback_failed_target_inner(env, target_node, vm_restore_generation))
    }

    fn record_audit<'a>(
        &'a self,
        event: &'a SandboxMigratedAuditEvent,
    ) -> storage_sync::BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = record_sandbox_migrated_audit(&self.ctx.pool, event).await {
                tracing::warn!(
                    environment_id = %event.environment_id,
                    error = %err,
                    "failed to record sandbox.migrated audit event"
                );
            }
        })
    }
}

/// Optional shared storage replica-sync client handle stored in [`WorkerContext`].
pub type SharedStorageReplicaSyncClient = Arc<dyn StorageReplicaSyncClient>;
