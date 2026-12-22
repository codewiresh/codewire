//! Phase 1 cross-node Sandbox migration orchestration (#8021).
//!
//! Combines background DRBD replica sync ([`StorageReplicaSyncClient`]) with
//! existing `standard` hibernate-move ([`crate::worker::lifecycle::hibernate`])
//! and direct Pod recreation ([`crate::worker::lifecycle::direct`]) using
//! VAP-admitted target-node `nodeAffinity` (never `pod.spec.nodeName`).

pub mod audit;
pub mod engine;
pub mod http_storage_sync;
pub mod live;
#[cfg(test)]
mod live_tests;
pub mod metal;
pub mod storage_sync;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use k8s_openapi::api::core::v1::{Node, PersistentVolume, PersistentVolumeClaim, Pod};
use kube::Api;
use sqlx::FromRow;
use time::OffsetDateTime;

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
pub use http_storage_sync::{
    HttpStorageReplicaSyncClient, HttpStorageReplicaSyncConfig, STORAGE_REPLICA_SYNC_CA_FILE_ENV,
    STORAGE_REPLICA_SYNC_TOKEN_FILE_ENV, STORAGE_REPLICA_SYNC_URL_ENV, StorageSyncConfigError,
};
pub use live::{
    LiveMigrationBackend, LiveMigrationEnvironmentSnapshot, LiveMigrationParams,
    LiveMigrationWorkflowError, SourceSendOutcome, TargetReceivePodReady, VM_MIGRATE_RECORD_MARKER,
    VmMigrateRecord, parse_migrate_record_lines, run_live_migration, validate_live_preflight,
};
pub use metal::{
    MetalLiveMigrationBackend, MetalLiveMigrationEnvSnapshot, execute_metal_v2_live_migration,
    run_metal_v2_live_migration, validate_metal_v2_live_preflight,
};
pub use storage_sync::{
    DEFAULT_DUAL_PRIMARY_TTL, DEFAULT_REPLICA_SYNC_POLL_INTERVAL, DEFAULT_REPLICA_SYNC_TIMEOUT,
    DualPrimaryLease, DualPrimaryLeaseTracker, MAX_DUAL_PRIMARY_TTL, MAX_REPLICA_SYNC_TIMEOUT,
    ReplicaSyncState, StorageReplicaSyncClient, StorageSyncError,
    UnconfiguredStorageReplicaSyncClient, clamp_dual_primary_ttl, clamp_sync_timeout,
    validate_dual_primary_ttl, wait_for_replica_up_to_date,
};

const STOP_REASON_HIBERNATE_MIGRATE: &str = "hibernate_migrate";
const MIGRATION_RESTORE_STATES: &[&str] = &["starting", "stopped", "running"];
const REGION_LABEL_NODE_PRIMARY: &str = "node.codewire.sh/runtime-region";
const REGION_LABEL_PRIMARY: &str = "codewire.sh/runtime-region";
const REGION_LABEL_TOPOLOGY: &str = "topology.kubernetes.io/region";

#[derive(Debug, FromRow)]
struct PreflightEnvRow {
    id: String,
    runtime_profile: String,
    isolation_tier: String,
    state: String,
    desired_state: String,
    deletion_requested_at: Option<time::OffsetDateTime>,
    cpu_millicores: i32,
    memory_mb: i32,
    operation_generation: i64,
}

/// Execute Phase 1 cross-node migration against live Kubernetes, PostgreSQL,
/// and the configured [`StorageReplicaSyncClient`].
pub async fn execute_phase1_migration(
    ctx: &WorkerContext,
    params: &Phase1MigrationParams,
) -> Result<MigrationResult, MigrationError> {
    let backend = Phase1MigrationBackend {
        ctx,
        fenced_generation: std::sync::atomic::AtomicI64::new(0),
    };
    let unconfigured = UnconfiguredStorageReplicaSyncClient;
    let storage_sync: &dyn StorageReplicaSyncClient = match ctx.storage_replica_sync.as_deref() {
        Some(client) => client,
        None => &unconfigured,
    };
    run_phase1_migration(&backend, storage_sync, params).await
}

struct Phase1MigrationBackend<'a> {
    ctx: &'a WorkerContext,
    fenced_generation: std::sync::atomic::AtomicI64,
}

pub(crate) async fn has_active_lifecycle_op(
    pool: &sqlx::PgPool,
    environment_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        r#"SELECT EXISTS(
               SELECT 1 FROM environment_restore_operations
                WHERE environment_id = $1
                  AND state IN ('pending', 'stopping', 'staging', 'restoring')
           )
           OR EXISTS(
               SELECT 1 FROM environment_checkpoints
                WHERE environment_id = $1
                  AND state IN ('capturing', 'deleting')
           )
           OR EXISTS(
               SELECT 1 FROM hosted_snapshots
                WHERE source_environment_id = $1
                  AND state = 'capturing'
           )"#,
    )
    .bind(environment_id)
    .fetch_one(pool)
    .await
}

pub(crate) async fn fence_hibernate_transition(
    pool: &sqlx::PgPool,
    env_id: &str,
    expected_state: &str,
    expected_generation: i64,
) -> Result<i64, String> {
    let next_gen: Option<i64> = if expected_state == "suspended" {
        sqlx::query_scalar(
            r#"UPDATE environments
                  SET environment_operation_generation = environment_operation_generation + 1
                WHERE id = $1
                  AND state = 'suspended'
                  AND deletion_requested_at IS NULL
                  AND environment_operation_generation = $2
            RETURNING environment_operation_generation"#,
        )
        .bind(env_id)
        .bind(expected_generation)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("fence suspended migration generation: {e}"))?
    } else {
        sqlx::query_scalar(
            r#"UPDATE environments
                  SET state = 'stopping',
                      desired_state = 'stopped',
                      stop_reason = $2,
                      environment_operation_generation = environment_operation_generation + 1
                WHERE id = $1
                  AND state = 'running'
                  AND deletion_requested_at IS NULL
                  AND environment_operation_generation = $3
            RETURNING environment_operation_generation"#,
        )
        .bind(env_id)
        .bind(STOP_REASON_HIBERNATE_MIGRATE)
        .bind(expected_generation)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("mark environment stopping for migrate hibernate: {e}"))?
    };
    next_gen.ok_or_else(|| {
        format!(
            "environment {env_id} state or generation changed concurrently (expected state={expected_state}, gen={expected_generation}); aborting migration"
        )
    })
}

pub(crate) async fn fence_restore_transition(
    pool: &sqlx::PgPool,
    env_id: &str,
    allowed_states: &[&str],
    expected_generation: i64,
) -> Result<i64, String> {
    let next_gen: Option<i64> = sqlx::query_scalar(
        r#"UPDATE environments
              SET state = 'starting',
                  desired_state = 'started',
                  environment_operation_generation = environment_operation_generation + 1
            WHERE id = $1
              AND state = ANY($2)
              AND deletion_requested_at IS NULL
              AND environment_operation_generation = $3
        RETURNING environment_operation_generation"#,
    )
    .bind(env_id)
    .bind(allowed_states)
    .bind(expected_generation)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("mark environment starting for migrate restore: {e}"))?;
    next_gen.ok_or_else(|| {
        format!(
            "environment {env_id} is no longer restorable (state/generation changed or deletion requested; expected gen={expected_generation}); refusing to resurrect"
        )
    })
}

fn node_region(node: &Node) -> Option<String> {
    let labels = node.metadata.labels.as_ref()?;
    labels
        .get(REGION_LABEL_NODE_PRIMARY)
        .or_else(|| labels.get(REGION_LABEL_PRIMARY))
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

impl<'a> Phase1MigrationBackend<'a> {
    async fn load_preflight_inner(
        &self,
        environment_id: &str,
        target_node_name: &str,
    ) -> Result<(MigrationEnvironmentSnapshot, TargetNodePreflight), MigrationError> {
        let env_row: Option<PreflightEnvRow> = sqlx::query_as(
            r#"SELECT id, runtime_profile, isolation_tier, state, desired_state,
                      deletion_requested_at, cpu_millicores, memory_mb,
                      environment_operation_generation AS operation_generation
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

        let active_lifecycle_op = has_active_lifecycle_op(&self.ctx.pool, environment_id)
            .await
            .map_err(|e| {
                MigrationError::PreflightInternal(format!("check active lifecycle ops: {e}"))
            })?;
        self.fenced_generation.store(
            env_row.operation_generation,
            std::sync::atomic::Ordering::SeqCst,
        );

        let env_snapshot = MigrationEnvironmentSnapshot {
            environment_id: env_row.id,
            runtime_profile: env_row.runtime_profile,
            isolation_tier: env_row.isolation_tier,
            state: env_row.state,
            desired_state: env_row.desired_state,
            deletion_requested: env_row.deletion_requested_at.is_some(),
            active_lifecycle_op,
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
        let expected_gen = self
            .fenced_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        let next_gen =
            fence_hibernate_transition(&self.ctx.pool, env_id, &env_snap.state, expected_gen)
                .await?;
        self.fenced_generation
            .store(next_gen, std::sync::atomic::Ordering::SeqCst);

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
                OffsetDateTime::now_utc(),
            );
            let vm_restore_generation = match plan {
                hibernate::StartRestorePlan::Restore {
                    restore_generation, ..
                } => Some(restore_generation),
                _ => None,
            };
            return Ok(HibernateStageOutcome {
                vm_restore_generation,
            });
        }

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
            OffsetDateTime::now_utc(),
        );
        match plan {
            hibernate::StartRestorePlan::Restore {
                restore_generation, ..
            } => Ok(HibernateStageOutcome {
                vm_restore_generation: Some(restore_generation),
            }),
            hibernate::StartRestorePlan::ExpiredFallback { reason } => {
                if let Err(restart_err) = self
                    .restore_on_node_inner(
                        env_snap,
                        &env_snap.source_node,
                        None,
                        &["stopped", "suspended"],
                    )
                    .await
                {
                    tracing::warn!(
                        environment_id = env_id,
                        source_node = %env_snap.source_node,
                        error = %restart_err,
                        "failed to restart source Sandbox after hibernate fallback during migration"
                    );
                }
                Err(format!(
                    "source hibernate fell back ({reason}); aborting cross-node migration"
                ))
            }
            hibernate::StartRestorePlan::ColdStart => {
                if let Err(restart_err) = self
                    .restore_on_node_inner(
                        env_snap,
                        &env_snap.source_node,
                        None,
                        &["stopped", "suspended"],
                    )
                    .await
                {
                    tracing::warn!(
                        environment_id = env_id,
                        source_node = %env_snap.source_node,
                        error = %restart_err,
                        "failed to restart source Sandbox after cold-start hibernate fallback during migration"
                    );
                }
                Err(
                    "source Pod stopped without host-observed vm-hibernate-record; aborting cross-node migration".to_owned(),
                )
            }
        }
    }

    async fn restore_on_node_inner(
        &self,
        env_snap: &MigrationEnvironmentSnapshot,
        node_name: &str,
        vm_restore_generation: Option<u64>,
        allowed_states: &[&str],
    ) -> Result<(), String> {
        let env_id = env_snap.environment_id.as_str();
        let expected_gen = self
            .fenced_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        let next_gen =
            fence_restore_transition(&self.ctx.pool, env_id, allowed_states, expected_gen).await?;
        self.fenced_generation
            .store(next_gen, std::sync::atomic::Ordering::SeqCst);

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

        let stored_ram_blob = if vm_restore_generation.is_some() {
            hibernate::load_hibernate_state(&self.ctx.pool, env_id)
                .await
                .ok()
                .and_then(|s| s.hibernate_record)
                .and_then(|v| crate::hibernate_records::HibernatedRecord::from_metadata_json(&v))
                .and_then(|r| r.ram_blob)
        } else {
            None
        };
        let requested_plan = match vm_restore_generation {
            Some(restore_generation) => hibernate::StartRestorePlan::Restore {
                restore_generation,
                ram_blob: stored_ram_blob,
            },
            None => hibernate::StartRestorePlan::ColdStart,
        };
        let (effective_restore_gen, ram_blob_download, effective_plan) =
            hibernate::prepare_start_restore_for_direct(self.ctx, &env, requested_plan).await;

        let recreated = direct::recreate_direct_pod_and_bind(
            self.ctx,
            &env,
            &backend,
            &authority,
            START_MUTATION_STATES,
            None,
            true,
            effective_restore_gen,
            ram_blob_download.as_ref(),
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
            hibernate::finalize_start_restore_direct(
                &self.ctx.pool,
                runtime,
                &authority,
                MIGRATION_RESTORE_STATES,
                &Placement::new(&backend.namespace),
                env_id,
                &recreated.slot_name,
                &effective_plan,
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
        self.restore_on_node_inner(
            env_snap,
            &env_snap.source_node,
            vm_restore_generation,
            &["starting", "stopped", "suspended"],
        )
        .await
    }
}

impl MigrationBackend for Phase1MigrationBackend<'_> {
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
        Box::pin(self.restore_on_node_inner(
            env,
            target_node,
            vm_restore_generation,
            &["stopped", "suspended"],
        ))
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

/// Execute live migration against either `MetalDriver` (`metal-v2`, #8109 M2)
/// or Kubernetes + `StorageReplicaSyncClient` (`standard` raw Block, #8023).
pub async fn execute_live_migration(
    ctx: &WorkerContext,
    params: &LiveMigrationParams,
) -> Result<MigrationResult, LiveMigrationWorkflowError> {
    let runtime_profile: Option<String> =
        sqlx::query_scalar("SELECT runtime_profile FROM environments WHERE id = $1")
            .bind(&params.environment_id)
            .fetch_optional(&ctx.pool)
            .await
            .map_err(|e| {
                LiveMigrationWorkflowError::Preflight(MigrationError::PreflightInternal(format!(
                    "load runtime_profile for live migration: {e}"
                )))
            })?;
    if runtime_profile.as_deref()
        == Some(codewire_orchestration_core::sandbox::template::RUNTIME_PROFILE_METAL_V2)
    {
        return execute_metal_v2_live_migration(ctx, params).await;
    }

    let backend = LiveMigrationWorkerBackend { ctx };
    let unconfigured = UnconfiguredStorageReplicaSyncClient;
    let storage_sync: &dyn StorageReplicaSyncClient = match ctx.storage_replica_sync.as_deref() {
        Some(client) => client,
        None => &unconfigured,
    };
    run_live_migration(&backend, storage_sync, params).await
}

struct LiveMigrationWorkerBackend<'a> {
    ctx: &'a WorkerContext,
}

#[derive(Debug, FromRow)]
struct LiveLayoutGenRow {
    storage_layout: String,
    operation_generation: i64,
}

impl LiveMigrationWorkerBackend<'_> {
    async fn load_live_preflight_inner(
        &self,
        environment_id: &str,
        target_node_name: &str,
    ) -> Result<(LiveMigrationEnvironmentSnapshot, TargetNodePreflight), LiveMigrationWorkflowError>
    {
        let base_backend = Phase1MigrationBackend {
            ctx: self.ctx,
            fenced_generation: std::sync::atomic::AtomicI64::new(0),
        };
        let (base, target) = base_backend
            .load_preflight_inner(environment_id, target_node_name)
            .await?;
        let extra: LiveLayoutGenRow = sqlx::query_as(
            r#"SELECT storage_layout, environment_operation_generation AS operation_generation
                 FROM environments
                WHERE id = $1"#,
        )
        .bind(environment_id)
        .fetch_one(&self.ctx.pool)
        .await
        .map_err(|e| {
            LiveMigrationWorkflowError::Preflight(MigrationError::PreflightInternal(format!(
                "load live migration layout/generation: {e}"
            )))
        })?;
        let storage_layout =
            codewire_orchestration_core::sandbox::template::StandardStorageLayout::parse(
                &extra.storage_layout,
            )
            .map_err(|e| {
                LiveMigrationWorkflowError::Preflight(MigrationError::PreflightInternal(e))
            })?;
        let operation_generation = u64::try_from(extra.operation_generation)
            .ok()
            .filter(|&g| g >= 1)
            .ok_or(LiveMigrationWorkflowError::InvalidOperationGeneration)?;
        let backend_row = load_backend_row(&self.ctx.pool, environment_id)
            .await
            .map_err(|e| {
                LiveMigrationWorkflowError::Preflight(MigrationError::PreflightInternal(format!(
                    "load backend row for live migration: {e}"
                )))
            })?;
        Ok((
            LiveMigrationEnvironmentSnapshot {
                base,
                storage_layout,
                operation_generation,
                source_pod_name: backend_row.pod_name,
                source_pod_ip: backend_row.pod_ip,
            },
            target,
        ))
    }

    async fn commit_atomic_cutover_inner(
        &self,
        env: &LiveMigrationEnvironmentSnapshot,
        target: &TargetReceivePodReady,
    ) -> Result<(), String> {
        let mut tx = self
            .ctx
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin atomic cutover tx: {e}"))?;
        let updated = sqlx::query(
            r#"UPDATE sandbox_environment_backend
                  SET sandbox_claim_uid = $1,
                      pod_ip = $2,
                      pod_name = $3
                WHERE environment_id = $4
                  AND pod_name = $5"#,
        )
        .bind(&target.pod_uid)
        .bind(&target.pod_ip)
        .bind(&target.pod_name)
        .bind(&env.base.environment_id)
        .bind(&env.source_pod_name)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("update sandbox_environment_backend during cutover: {e}"))?;
        if updated.rows_affected() != 1 {
            return Err(format!(
                "atomic cutover CAS failed for environment {} (expected source pod {})",
                env.base.environment_id, env.source_pod_name
            ));
        }
        tx.commit()
            .await
            .map_err(|e| format!("commit atomic cutover tx: {e}"))?;
        Ok(())
    }

    async fn delete_pod_inner(
        &self,
        env: &LiveMigrationEnvironmentSnapshot,
        pod_name: &str,
    ) -> Result<(), String> {
        let kube = self
            .ctx
            .kube
            .as_ref()
            .ok_or_else(|| "Kubernetes client unavailable".to_owned())?;
        let env_row = load_environment(&self.ctx.pool, &env.base.environment_id)
            .await
            .map_err(|e| format!("load environment for pod delete: {e}"))?;
        let authority = ActivityAuthority::capture(
            &self.ctx.pool,
            &env.base.environment_id,
            env_row.operation_generation,
        )
        .await
        .map_err(|e| format!("capture authority for pod delete: {e}"))?;
        direct::delete_direct_pod_and_wait_absent(
            kube,
            &env.base.namespace,
            pod_name,
            None,
            &env.base.environment_id,
            &authority,
            MIGRATION_RESTORE_STATES,
            DELETED_TIMEOUT,
        )
        .await
        .map_err(|e| format!("delete Pod {pod_name}: {e:#}"))
    }
}

impl LiveMigrationBackend for LiveMigrationWorkerBackend<'_> {
    fn load_live_preflight<'a>(
        &'a self,
        environment_id: &'a str,
        target_node: &'a str,
    ) -> storage_sync::BoxFuture<
        'a,
        Result<(LiveMigrationEnvironmentSnapshot, TargetNodePreflight), LiveMigrationWorkflowError>,
    > {
        Box::pin(self.load_live_preflight_inner(environment_id, target_node))
    }

    fn create_target_receive_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target_node: &'a str,
    ) -> storage_sync::BoxFuture<'a, Result<TargetReceivePodReady, String>> {
        Box::pin(async move {
            Err(format!(
                "target receive-migration Pod provisioning for {} on {target_node} requires live migration mTLS transport configuration",
                env.base.environment_id
            ))
        })
    }

    fn invoke_source_send_migration<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> storage_sync::BoxFuture<'a, Result<SourceSendOutcome, String>> {
        Box::pin(async move {
            Err(format!(
                "source SendMigration RPC from {} to {}:{} is not yet connected to live pod-runtime control plane",
                env.source_pod_name, target.pod_ip, target.migration_port
            ))
        })
    }

    fn wait_for_target_received_and_rebound<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let kube = self
                .ctx
                .kube
                .as_ref()
                .ok_or_else(|| "Kubernetes client unavailable".to_owned())?;
            let pods: Api<Pod> = Api::namespaced(kube.clone(), &env.base.namespace);
            let log = pods
                .logs(&target.pod_name, &Default::default())
                .await
                .map_err(|e| format!("read target Pod {} logs: {e}", target.pod_name))?;
            let records = parse_migrate_record_lines(&log, env.operation_generation);
            if records
                .iter()
                .any(|r| matches!(r, VmMigrateRecord::Received { .. }))
            {
                Ok(())
            } else if let Some(VmMigrateRecord::ReceiveFailed { reason, .. }) = records
                .iter()
                .find(|r| matches!(r, VmMigrateRecord::ReceiveFailed { .. }))
            {
                Err(format!("target Pod reported receive-failed: {reason}"))
            } else {
                Err(format!(
                    "target Pod {} has not emitted vm-migrate-record received for generation {}",
                    target.pod_name, env.operation_generation
                ))
            }
        })
    }

    fn commit_atomic_cutover<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(self.commit_atomic_cutover_inner(env, target))
    }

    fn delete_source_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(self.delete_pod_inner(env, &env.source_pod_name))
    }

    fn delete_target_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target_pod_name: &'a str,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(self.delete_pod_inner(env, target_pod_name))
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
