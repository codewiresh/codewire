//! `metal-v2` zero-drop live migration execution inside
//! `LiveMigrateEnvironmentWorkflow` (#8109 Milestone 2).
//!
//! Bridges `AdminService.MigrateEnvironment` -> Temporal
//! `LiveMigrateEnvironmentWorkflow` -> `RuntimeDriver::live_migrate_metal_vm`
//! (`MetalDriver::live_migrate_vm`), keeping existing `standard` Kubernetes
//! Phase 1/Phase 2 migration paths completely untouched.

use codewire_orchestration_core::runtime::metal::LiveMigrationReceipt;
use codewire_orchestration_core::sandbox::claim_name;
use codewire_orchestration_core::sandbox::direct_pool::is_valid_target_node_name;
use codewire_orchestration_core::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use sqlx::FromRow;

use crate::worker::WorkerContext;
use crate::worker::env_data::load_backend_row;

use super::audit::{MigrationOutcome, SandboxMigratedAuditEvent, record_sandbox_migrated_audit};
use super::engine::{MigrationError, MigrationResult};
use super::has_active_lifecycle_op;
use super::live::{LiveMigrationParams, LiveMigrationWorkflowError};
use super::storage_sync::BoxFuture;

/// Preflight snapshot for a `metal-v2` Sandbox live migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalLiveMigrationEnvSnapshot {
    pub environment_id: String,
    pub organization_id: String,
    pub runtime_profile: String,
    pub isolation_tier: String,
    pub state: String,
    pub desired_state: String,
    pub deletion_requested: bool,
    pub active_lifecycle_op: bool,
    pub vm_id: String,
    pub has_metal_driver: bool,
    pub org_allowed_for_metal_v2: bool,
}

/// Abstract backend for `metal-v2` live migration so workflow orchestration,
/// fail-closed preflight, backend sync, and audit recording are testable
/// without a live Postgres instance.
pub trait MetalLiveMigrationBackend: Send + Sync {
    fn load_preflight<'a>(
        &'a self,
        environment_id: &'a str,
    ) -> BoxFuture<'a, Result<MetalLiveMigrationEnvSnapshot, LiveMigrationWorkflowError>>;

    fn live_migrate_vm<'a>(
        &'a self,
        vm_id: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<LiveMigrationReceipt, String>>;

    fn sync_backend_row<'a>(
        &'a self,
        environment_id: &'a str,
        receipt: &'a LiveMigrationReceipt,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()>;
}

/// Pure fail-closed preflight validation for `metal-v2` live migration.
pub fn validate_metal_v2_live_preflight(
    env: &MetalLiveMigrationEnvSnapshot,
    target_node: &str,
) -> Result<(), LiveMigrationWorkflowError> {
    if !is_valid_target_node_name(target_node) {
        return Err(LiveMigrationWorkflowError::Preflight(
            MigrationError::InvalidTargetNode(target_node.to_owned()),
        ));
    }
    if env.isolation_tier == "confidential" || env.runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Err(LiveMigrationWorkflowError::Preflight(
            MigrationError::UnsupportedRuntimeProfile {
                profile: if env.isolation_tier == "confidential" {
                    format!("{}/confidential", env.runtime_profile)
                } else {
                    env.runtime_profile.clone()
                },
            },
        ));
    }
    if env.deletion_requested || env.active_lifecycle_op {
        return Err(LiveMigrationWorkflowError::Preflight(
            MigrationError::ConflictingLifecycleOp,
        ));
    }
    if env.state != "running" || env.desired_state != "running" {
        return Err(LiveMigrationWorkflowError::NotRunning {
            state: env.state.clone(),
            desired_state: env.desired_state.clone(),
        });
    }
    if !env.has_metal_driver {
        return Err(LiveMigrationWorkflowError::Preflight(
            MigrationError::PreflightInternal(
                "metal-v2 live migration requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)".into(),
            ),
        ));
    }
    if !env.org_allowed_for_metal_v2 {
        return Err(LiveMigrationWorkflowError::Preflight(
            MigrationError::PreflightInternal(format!(
                "organization {:?} is not opted into metal-v2 live migration",
                env.organization_id
            )),
        ));
    }
    if env.vm_id.trim().is_empty() {
        return Err(LiveMigrationWorkflowError::MissingSourcePod(
            env.environment_id.clone(),
        ));
    }
    Ok(())
}

/// Execute `metal-v2` zero-drop live migration against `backend`, recording a
/// structured `sandbox.migrated` audit event on both success and rollback.
pub async fn run_metal_v2_live_migration(
    backend: &dyn MetalLiveMigrationBackend,
    params: &LiveMigrationParams,
) -> Result<MigrationResult, LiveMigrationWorkflowError> {
    let env = backend.load_preflight(&params.environment_id).await?;
    validate_metal_v2_live_preflight(&env, &params.target_node)?;

    let receipt = match backend
        .live_migrate_vm(&env.vm_id, &params.target_node)
        .await
    {
        Ok(receipt) => receipt,
        Err(err) => {
            backend
                .record_audit(&SandboxMigratedAuditEvent {
                    environment_id: params.environment_id.clone(),
                    source_node: "unknown".to_owned(),
                    target_node: params.target_node.clone(),
                    pause_duration_ms: 0,
                    outcome: MigrationOutcome::RolledBack,
                    fallback_reason: Some(format!("metal_v2_live_migration_failed: {err}")),
                    actor_user_id: params.actor_user_id.clone(),
                })
                .await;
            return Err(LiveMigrationWorkflowError::SourceSendPreflightFailed(err));
        }
    };

    if !receipt.fenced_before_unpause {
        let err = "metal-v2 live migration receipt did not confirm epoch fencing before unpause"
            .to_owned();
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: params.environment_id.clone(),
                source_node: receipt.source_node.clone(),
                target_node: receipt.target_node.clone(),
                pause_duration_ms: receipt.pause_duration_ms,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(err.clone()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(LiveMigrationWorkflowError::TargetReceiveFailed(err));
    }

    if let Err(err) = backend
        .sync_backend_row(&params.environment_id, &receipt)
        .await
    {
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: params.environment_id.clone(),
                source_node: receipt.source_node.clone(),
                target_node: receipt.target_node.clone(),
                pause_duration_ms: receipt.pause_duration_ms,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(format!("metal_v2_backend_sync_failed: {err}")),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(LiveMigrationWorkflowError::CutoverFailed(err));
    }

    // Invalidate any pooled daemon channels bound to the pre-migration node so
    // post-cutover RPCs open against the target worker.
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(&params.environment_id);

    backend
        .record_audit(&SandboxMigratedAuditEvent {
            environment_id: params.environment_id.clone(),
            source_node: receipt.source_node.clone(),
            target_node: receipt.target_node.clone(),
            pause_duration_ms: receipt.pause_duration_ms,
            outcome: MigrationOutcome::Succeeded,
            fallback_reason: None,
            actor_user_id: params.actor_user_id.clone(),
        })
        .await;

    Ok(MigrationResult {
        environment_id: params.environment_id.clone(),
        source_node: receipt.source_node,
        target_node: receipt.target_node,
        pause_duration_ms: receipt.pause_duration_ms,
        cleanup_warning: None,
    })
}

/// Live worker entrypoint called from [`super::execute_live_migration`] when
/// an environment runs on `metal-v2`.
pub async fn execute_metal_v2_live_migration(
    ctx: &WorkerContext,
    params: &LiveMigrationParams,
) -> Result<MigrationResult, LiveMigrationWorkflowError> {
    let backend = WorkerMetalLiveMigrationBackend { ctx };
    run_metal_v2_live_migration(&backend, params).await
}

#[derive(Debug, FromRow)]
struct MetalEnvPreflightRow {
    id: String,
    organization_id: String,
    runtime_profile: String,
    isolation_tier: String,
    state: String,
    desired_state: String,
    deletion_requested_at: Option<time::OffsetDateTime>,
}

struct WorkerMetalLiveMigrationBackend<'a> {
    ctx: &'a WorkerContext,
}

impl WorkerMetalLiveMigrationBackend<'_> {
    async fn load_preflight_inner(
        &self,
        environment_id: &str,
    ) -> Result<MetalLiveMigrationEnvSnapshot, LiveMigrationWorkflowError> {
        let row: Option<MetalEnvPreflightRow> = sqlx::query_as(
            r#"SELECT id, organization_id, runtime_profile, isolation_tier,
                      state, desired_state, deletion_requested_at
                 FROM environments
                WHERE id = $1"#,
        )
        .bind(environment_id)
        .fetch_optional(&self.ctx.pool)
        .await
        .map_err(|e| {
            LiveMigrationWorkflowError::Preflight(MigrationError::PreflightInternal(format!(
                "load metal-v2 environment for live migration: {e}"
            )))
        })?;
        let Some(row) = row else {
            return Err(LiveMigrationWorkflowError::Preflight(
                MigrationError::EnvironmentNotFound(environment_id.to_owned()),
            ));
        };
        let active_lifecycle_op = has_active_lifecycle_op(&self.ctx.pool, environment_id)
            .await
            .map_err(|e| {
                LiveMigrationWorkflowError::Preflight(MigrationError::PreflightInternal(format!(
                    "check active lifecycle ops for metal-v2 migration: {e}"
                )))
            })?;
        let vm_id = match load_backend_row(&self.ctx.pool, environment_id).await {
            Ok(backend) if !backend.pod_name.trim().is_empty() => backend.pod_name,
            Ok(backend) if !backend.claim_name.trim().is_empty() => backend.claim_name,
            Ok(_) | Err(_) => claim_name(&row.id),
        };
        let has_metal_driver = self
            .ctx
            .runtime
            .as_ref()
            .is_some_and(|rt| rt.has_metal_driver());
        let org_allowed_for_metal_v2 = self
            .ctx
            .runtime
            .as_ref()
            .is_some_and(|rt| rt.metal_v2_allowed_for_org(&row.organization_id));

        Ok(MetalLiveMigrationEnvSnapshot {
            environment_id: row.id,
            organization_id: row.organization_id,
            runtime_profile: row.runtime_profile,
            isolation_tier: row.isolation_tier,
            state: row.state,
            desired_state: row.desired_state,
            deletion_requested: row.deletion_requested_at.is_some(),
            active_lifecycle_op,
            vm_id,
            has_metal_driver,
            org_allowed_for_metal_v2,
        })
    }
}

impl MetalLiveMigrationBackend for WorkerMetalLiveMigrationBackend<'_> {
    fn load_preflight<'a>(
        &'a self,
        environment_id: &'a str,
    ) -> BoxFuture<'a, Result<MetalLiveMigrationEnvSnapshot, LiveMigrationWorkflowError>> {
        Box::pin(self.load_preflight_inner(environment_id))
    }

    fn live_migrate_vm<'a>(
        &'a self,
        vm_id: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<LiveMigrationReceipt, String>> {
        Box::pin(async move {
            let runtime = self.ctx.runtime.as_ref().ok_or_else(|| {
                "runtime driver unavailable for metal-v2 live migration".to_owned()
            })?;
            runtime
                .live_migrate_metal_vm(vm_id, target_node)
                .await
                .map_err(|err| format!("{err:#}"))
        })
    }

    fn sync_backend_row<'a>(
        &'a self,
        environment_id: &'a str,
        receipt: &'a LiveMigrationReceipt,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let vip = receipt.virtual_ip.to_string();
            let updated = sqlx::query(
                r#"UPDATE sandbox_environment_backend
                      SET pod_ip = $1,
                          pod_name = $2,
                          sandbox_claim_uid = $3,
                          node_name = COALESCE(NULLIF($5, ''), node_name)
                    WHERE environment_id = $4"#,
            )
            .bind(&vip)
            .bind(&receipt.vm_id)
            .bind(&receipt.target_record.claim_uid)
            .bind(environment_id)
            .bind(&receipt.target_node)
            .execute(&self.ctx.pool)
            .await
            .map_err(|e| {
                format!("sync sandbox_environment_backend after metal-v2 migration: {e}")
            })?;
            if updated.rows_affected() > 1 {
                return Err(format!(
                    "unexpected backend row count ({}) for environment {environment_id}",
                    updated.rows_affected()
                ));
            }
            Ok(())
        })
    }

    fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = record_sandbox_migrated_audit(&self.ctx.pool, event).await {
                tracing::warn!(
                    environment_id = %event.environment_id,
                    error = %err,
                    "failed to record sandbox.migrated audit event for metal-v2"
                );
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use codewire_metal_worker::cgroup::InMemoryCgroupManager;
    use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
    use codewire_metal_worker::migration::{EpochAuthority, EpochVerifier};
    use codewire_metal_worker::netns::InMemoryNetnsManager;
    use codewire_metal_worker::server::{ServerState, build_router};
    use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
    use codewire_metal_worker::vmm::InProcessVmmBackend;
    use codewire_orchestration_core::runtime::metal::{
        MetalDriver, MetalDriverConfig, MetalWorkerEndpoint,
    };
    use codewire_orchestration_core::runtime::{
        Placement, RuntimeClaims as _, RuntimeLifecycle as _,
    };
    use codewire_orchestration_core::sandbox::ClaimOpts;
    use codewire_orchestration_core::sandbox::template::MetalV2OrgGate;

    use super::*;

    fn valid_snapshot() -> MetalLiveMigrationEnvSnapshot {
        MetalLiveMigrationEnvSnapshot {
            environment_id: "env-m2-1".to_owned(),
            organization_id: "org-m2".to_owned(),
            runtime_profile: RUNTIME_PROFILE_METAL_V2.to_owned(),
            isolation_tier: "standard".to_owned(),
            state: "running".to_owned(),
            desired_state: "running".to_owned(),
            deletion_requested: false,
            active_lifecycle_op: false,
            vm_id: "sandbox-env-m2-1".to_owned(),
            has_metal_driver: true,
            org_allowed_for_metal_v2: true,
        }
    }

    #[test]
    fn metal_v2_preflight_enforces_profile_state_org_gate_and_driver_presence() {
        assert!(validate_metal_v2_live_preflight(&valid_snapshot(), "metal-node-b").is_ok());

        // Invalid node name rejected.
        assert!(matches!(
            validate_metal_v2_live_preflight(&valid_snapshot(), "BAD_NODE"),
            Err(LiveMigrationWorkflowError::Preflight(
                MigrationError::InvalidTargetNode(_)
            ))
        ));

        // Confidential or non-metal-v2 rejected.
        let mut conf = valid_snapshot();
        conf.isolation_tier = "confidential".to_owned();
        assert!(matches!(
            validate_metal_v2_live_preflight(&conf, "metal-node-b"),
            Err(LiveMigrationWorkflowError::Preflight(
                MigrationError::UnsupportedRuntimeProfile { .. }
            ))
        ));

        // Non-running rejected.
        let mut stopped = valid_snapshot();
        stopped.state = "suspended".to_owned();
        assert!(matches!(
            validate_metal_v2_live_preflight(&stopped, "metal-node-b"),
            Err(LiveMigrationWorkflowError::NotRunning { .. })
        ));

        // Unconfigured MetalDriver or non-opted-in org rejected fail-closed.
        let mut no_driver = valid_snapshot();
        no_driver.has_metal_driver = false;
        assert!(validate_metal_v2_live_preflight(&no_driver, "metal-node-b").is_err());

        let mut no_org = valid_snapshot();
        no_org.org_allowed_for_metal_v2 = false;
        assert!(validate_metal_v2_live_preflight(&no_org, "metal-node-b").is_err());
    }

    async fn spawn_test_worker(
        node_name: &str,
        auth_token: &str,
        verifier: EpochVerifier,
    ) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = WorkerConfig {
            node_name: node_name.to_owned(),
            state_root: dir.path().to_path_buf(),
            kernel_path: std::path::PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 32,
            total_memory_mib: 65_536,
            max_vms: 64,
            uid_base: DEFAULT_UID_BASE,
        };
        let manager = Arc::new(
            MetalVmManager::new_with_epoch_verifier(
                cfg,
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(InProcessVmmBackend::new()),
                Some(verifier),
            )
            .expect("init worker"),
        );
        let router = build_router(ServerState {
            manager,
            auth_token: Arc::new(auth_token.to_owned()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            // Test server terminates when the test runtime drops.
            let _ = axum::serve(listener, router).await;
        });
        (dir, format!("http://{addr}"))
    }

    struct DriverBackedTestMigration {
        driver: Arc<MetalDriver>,
        snapshot: MetalLiveMigrationEnvSnapshot,
        synced: Mutex<Vec<(String, String)>>,
        audits: Mutex<Vec<SandboxMigratedAuditEvent>>,
    }

    impl MetalLiveMigrationBackend for DriverBackedTestMigration {
        fn load_preflight<'a>(
            &'a self,
            _environment_id: &'a str,
        ) -> BoxFuture<'a, Result<MetalLiveMigrationEnvSnapshot, LiveMigrationWorkflowError>>
        {
            Box::pin(async { Ok(self.snapshot.clone()) })
        }

        fn live_migrate_vm<'a>(
            &'a self,
            vm_id: &'a str,
            target_node: &'a str,
        ) -> BoxFuture<'a, Result<LiveMigrationReceipt, String>> {
            Box::pin(async move {
                self.driver
                    .live_migrate_metal_vm(vm_id, target_node)
                    .await
                    .map_err(|e| format!("{e:#}"))
            })
        }

        fn sync_backend_row<'a>(
            &'a self,
            environment_id: &'a str,
            receipt: &'a LiveMigrationReceipt,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                self.synced
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((environment_id.to_owned(), receipt.virtual_ip.to_string()));
                Ok(())
            })
        }

        fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.audits
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(event.clone());
            })
        }
    }

    #[tokio::test]
    async fn run_metal_v2_live_migration_executes_epoch_fenced_move_and_records_audit() {
        let authority = EpochAuthority::from_seed([0x61_u8; 32]);
        let verifier = authority.verifier();
        let (_dir_a, url_a) =
            spawn_test_worker("metal-route-a", "tok-route", verifier.clone()).await;
        let (_dir_b, url_b) = spawn_test_worker("metal-route-b", "tok-route", verifier).await;

        let driver = Arc::new(
            MetalDriver::new(MetalDriverConfig {
                endpoints: vec![
                    MetalWorkerEndpoint {
                        node_name: "metal-route-a".into(),
                        base_url: url_a,
                    },
                    MetalWorkerEndpoint {
                        node_name: "metal-route-b".into(),
                        base_url: url_b,
                    },
                ],
                discovery: None,
                auth_token: "tok-route".into(),
                default_golden_snapshot_id: None,
                org_gate: MetalV2OrgGate::parse("org-m2").expect("parse gate"),
                request_timeout: Duration::from_secs(5),
                tls: None,
                epoch_authority: Some(authority),
                default_igvm_path: None,
                r2_gateway_url: None,
                confidential_render: None,
            })
            .expect("MetalDriver"),
        );

        let placement = Placement::new("metal-v2");
        let created = driver
            .claim_with_details(
                &placement,
                &ClaimOpts {
                    environment_id: "env-m2-route-1".into(),
                    org_id: "org-m2".into(),
                    operation_generation: 1,
                    template_ref: String::new(),
                    warm_pool_ref: String::new(),
                    env_overrides: std::collections::BTreeMap::new(),
                    additional_pod_labels: std::collections::BTreeMap::new(),
                    cpu_millicores: 1000,
                    memory_mib: 512,
                    disk_gib: 10,
                    dedicated_cpu: false,
                    nested_kvm: false,
                    image_ref: None,
                    claim_name_override: None,
                    inline_binding: None,
                    volumes: Vec::new(),
                    required_node: None,
                    ..Default::default()
                },
            )
            .await
            .expect("claim metal-v2 VM");

        let mut snap = valid_snapshot();
        snap.environment_id = "env-m2-route-1".to_owned();
        snap.vm_id = created.claim.name.clone();

        let backend = DriverBackedTestMigration {
            driver: Arc::clone(&driver),
            snapshot: snap,
            synced: Mutex::new(Vec::new()),
            audits: Mutex::new(Vec::new()),
        };

        let result = run_metal_v2_live_migration(
            &backend,
            &LiveMigrationParams {
                environment_id: "env-m2-route-1".to_owned(),
                target_node: "metal-route-b".to_owned(),
                actor_user_id: Some("admin-1".to_owned()),
                sync_timeout: Duration::from_secs(60),
                sync_poll_interval: Duration::from_secs(1),
                dual_primary_ttl: None,
            },
        )
        .await
        .expect("metal-v2 live migration succeeds");

        assert_eq!(result.environment_id, "env-m2-route-1");
        assert_eq!(result.source_node, "metal-route-a");
        assert_eq!(result.target_node, "metal-route-b");
        assert!(result.cleanup_warning.is_none());

        let synced_vip = {
            let synced = backend
                .synced
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            assert_eq!(synced.len(), 1);
            assert_eq!(synced[0].0, "env-m2-route-1");
            synced[0].1.clone()
        };

        {
            let audits = backend
                .audits
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            assert_eq!(audits.len(), 1);
            assert_eq!(audits[0].outcome, MigrationOutcome::Succeeded);
            assert_eq!(audits[0].source_node, "metal-route-a");
            assert_eq!(audits[0].target_node, "metal-route-b");
            assert_eq!(audits[0].actor_user_id.as_deref(), Some("admin-1"));
        }

        // Probing the migrated environment confirms it now runs on metal-route-b
        // with the identical stable virtual IP.
        let probe = driver
            .probe(&placement, "env-m2-route-1")
            .await
            .expect("probe after migration");
        assert_eq!(probe.node_name, "metal-route-b");
        assert_eq!(probe.pod_ip, synced_vip);

        // Attempting to migrate to an unknown target node fails closed and
        // records a RolledBack audit event without touching the running VM.
        let err = run_metal_v2_live_migration(
            &backend,
            &LiveMigrationParams {
                environment_id: "env-m2-route-1".to_owned(),
                target_node: "metal-route-missing".to_owned(),
                actor_user_id: Some("admin-1".to_owned()),
                sync_timeout: Duration::from_secs(60),
                sync_poll_interval: Duration::from_secs(1),
                dual_primary_ttl: None,
            },
        )
        .await
        .expect_err("unknown target node must fail closed");
        assert!(matches!(
            err,
            LiveMigrationWorkflowError::SourceSendPreflightFailed(_)
        ));
        let audits = backend
            .audits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[1].outcome, MigrationOutcome::RolledBack);
        assert!(
            audits[1]
                .fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("metal_v2_live_migration_failed"))
        );
    }
}
