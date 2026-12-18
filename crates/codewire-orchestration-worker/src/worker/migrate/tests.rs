use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::audit::{MigrationOutcome, SANDBOX_MIGRATED_AUDIT_ACTION, SandboxMigratedAuditEvent};
use super::engine::{
    HibernateStageOutcome, MigrationBackend, MigrationEnvironmentSnapshot, MigrationError,
    Phase1MigrationParams, TargetNodePreflight, run_phase1_migration,
};
use super::storage_sync::{
    BoxFuture, ReplicaSyncState, StorageReplicaSyncClient, StorageSyncError,
    UnconfiguredStorageReplicaSyncClient, clamp_sync_timeout,
};
use crate::worker::lifecycle::hibernate::hibernate_reason_for_stop;

#[derive(Debug, Default)]
struct FakeStorageState {
    added: Vec<(String, String, String)>,
    removed: Vec<(String, String, String)>,
    source_present: bool,
    target_present: bool,
    add_error: Option<StorageSyncError>,
    remove_source_error: Option<StorageSyncError>,
    poll_states: VecDeque<Result<ReplicaSyncState, StorageSyncError>>,
}

struct FakeStorageSync {
    source_node: String,
    target_node: String,
    state: Arc<Mutex<FakeStorageState>>,
}

impl FakeStorageSync {
    fn new(source_node: &str, target_node: &str) -> (Self, Arc<Mutex<FakeStorageState>>) {
        let state = Arc::new(Mutex::new(FakeStorageState {
            source_present: true,
            ..Default::default()
        }));
        (
            Self {
                source_node: source_node.to_owned(),
                target_node: target_node.to_owned(),
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl StorageReplicaSyncClient for FakeStorageSync {
    fn add_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        let namespace = namespace.to_owned();
        let pvc_name = pvc_name.to_owned();
        let target_node = target_node.to_owned();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            if let Some(err) = st.add_error.clone() {
                return Err(err);
            }
            st.added.push((namespace, pvc_name, target_node.clone()));
            if target_node == self.target_node {
                st.target_present = true;
            }
            Ok(())
        })
    }

    fn replica_state<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        _node: &'a str,
    ) -> BoxFuture<'a, Result<ReplicaSyncState, StorageSyncError>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.poll_states
                .pop_front()
                .unwrap_or(Ok(ReplicaSyncState::UpToDate))
        })
    }

    fn remove_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        let namespace = namespace.to_owned();
        let pvc_name = pvc_name.to_owned();
        let node = node.to_owned();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            if node == self.source_node
                && let Some(err) = st.remove_source_error.clone()
            {
                return Err(err);
            }
            st.removed.push((namespace, pvc_name, node.clone()));
            if node == self.source_node {
                st.source_present = false;
            } else if node == self.target_node {
                st.target_present = false;
            }
            Ok(())
        })
    }
}

#[derive(Debug, Default)]
struct FakeBackendLog {
    hibernate_calls: usize,
    restore_calls: Vec<(String, Option<u64>)>,
    rollback_calls: Vec<(String, Option<u64>)>,
    source_replica_present_during_restore: Option<bool>,
    audits: Vec<SandboxMigratedAuditEvent>,
}

struct FakeMigrationBackend {
    env: MigrationEnvironmentSnapshot,
    target: TargetNodePreflight,
    storage_state: Arc<Mutex<FakeStorageState>>,
    hibernate_result: Result<HibernateStageOutcome, String>,
    restore_result: Result<(), String>,
    rollback_result: Result<(), String>,
    log: Arc<Mutex<FakeBackendLog>>,
}

impl FakeMigrationBackend {
    fn standard_running(storage_state: Arc<Mutex<FakeStorageState>>) -> Self {
        Self {
            env: MigrationEnvironmentSnapshot {
                environment_id: "env-migrate-1".to_owned(),
                runtime_profile: "standard".to_owned(),
                isolation_tier: "default".to_owned(),
                state: "running".to_owned(),
                desired_state: "running".to_owned(),
                deletion_requested: false,
                active_lifecycle_op: false,
                source_node: "runtime-node-1".to_owned(),
                source_region: Some("eu-central".to_owned()),
                namespace: "sandboxes".to_owned(),
                pvc_name: "cw-dpool-2000m-4096mi-20gi-a1b2c3d4-0123abcd-workspace".to_owned(),
                required_cpu_millicores: 2000,
                required_memory_mib: 4096,
            },
            target: TargetNodePreflight {
                node_name: "runtime-node-2".to_owned(),
                ready: true,
                schedulable: true,
                region: Some("eu-central".to_owned()),
                available_cpu_millicores: 16000,
                available_memory_mib: 32768,
            },
            storage_state,
            hibernate_result: Ok(HibernateStageOutcome {
                vm_restore_generation: Some(42),
            }),
            restore_result: Ok(()),
            rollback_result: Ok(()),
            log: Arc::new(Mutex::new(FakeBackendLog::default())),
        }
    }
}

impl MigrationBackend for FakeMigrationBackend {
    fn load_preflight<'a>(
        &'a self,
        _environment_id: &'a str,
        _target_node: &'a str,
    ) -> BoxFuture<'a, Result<(MigrationEnvironmentSnapshot, TargetNodePreflight), MigrationError>>
    {
        let pair = (self.env.clone(), self.target.clone());
        Box::pin(async move { Ok(pair) })
    }

    fn hibernate_source<'a>(
        &'a self,
        _env: &'a MigrationEnvironmentSnapshot,
    ) -> BoxFuture<'a, Result<HibernateStageOutcome, String>> {
        let res = self.hibernate_result.clone();
        Box::pin(async move {
            self.log.lock().unwrap().hibernate_calls += 1;
            res
        })
    }

    fn restore_on_target<'a>(
        &'a self,
        _env: &'a MigrationEnvironmentSnapshot,
        target_node: &'a str,
        vm_restore_generation: Option<u64>,
    ) -> BoxFuture<'a, Result<(), String>> {
        let target_node = target_node.to_owned();
        let res = self.restore_result.clone();
        Box::pin(async move {
            let source_present = self.storage_state.lock().unwrap().source_present;
            let mut log = self.log.lock().unwrap();
            log.source_replica_present_during_restore = Some(source_present);
            log.restore_calls.push((target_node, vm_restore_generation));
            res
        })
    }

    fn rollback_failed_target<'a>(
        &'a self,
        _env: &'a MigrationEnvironmentSnapshot,
        target_node: &'a str,
        vm_restore_generation: Option<u64>,
    ) -> BoxFuture<'a, Result<(), String>> {
        let target_node = target_node.to_owned();
        let res = self.rollback_result.clone();
        Box::pin(async move {
            self.log
                .lock()
                .unwrap()
                .rollback_calls
                .push((target_node, vm_restore_generation));
            res
        })
    }

    fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()> {
        let event = event.clone();
        Box::pin(async move {
            self.log.lock().unwrap().audits.push(event);
        })
    }
}

fn default_params() -> Phase1MigrationParams {
    Phase1MigrationParams {
        environment_id: "env-migrate-1".to_owned(),
        target_node: "runtime-node-2".to_owned(),
        actor_user_id: Some("admin-user-1".to_owned()),
        sync_timeout: Duration::from_secs(10),
        sync_poll_interval: Duration::from_millis(1),
    }
}

#[test]
fn hibernate_reason_for_stop_maps_migrate_stop_reason() {
    assert_eq!(
        hibernate_reason_for_stop(Some("hibernate_migrate")),
        Some("migrate")
    );
    assert_eq!(hibernate_reason_for_stop(Some("other")), None);
}

#[test]
fn clamp_sync_timeout_bounds_default_and_maximum() {
    assert_eq!(clamp_sync_timeout(None), Duration::from_secs(600));
    assert_eq!(clamp_sync_timeout(Some(0)), Duration::from_secs(600));
    assert_eq!(clamp_sync_timeout(Some(120)), Duration::from_secs(120));
    assert_eq!(clamp_sync_timeout(Some(99999)), Duration::from_secs(1800));
}

#[tokio::test]
async fn happy_path_syncs_hibernates_restores_keeps_source_until_healthy_and_audits() {
    let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    {
        let mut st = storage_state.lock().unwrap();
        st.poll_states.push_back(Ok(ReplicaSyncState::Syncing {
            progress_percent: Some(30),
        }));
        st.poll_states.push_back(Ok(ReplicaSyncState::Syncing {
            progress_percent: Some(85),
        }));
        st.poll_states.push_back(Ok(ReplicaSyncState::UpToDate));
    }
    let backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));

    let res = run_phase1_migration(&backend, &storage, &default_params())
        .await
        .expect("happy path migration should succeed");

    assert_eq!(res.environment_id, "env-migrate-1");
    assert_eq!(res.source_node, "runtime-node-1");
    assert_eq!(res.target_node, "runtime-node-2");
    assert!(res.cleanup_warning.is_none());

    let log = backend.log.lock().unwrap();
    assert_eq!(log.hibernate_calls, 1);
    assert_eq!(
        log.restore_calls,
        vec![("runtime-node-2".to_owned(), Some(42))]
    );
    assert!(log.rollback_calls.is_empty());
    // Invariant: source replica MUST still be UpToDate while target restores.
    assert_eq!(log.source_replica_present_during_restore, Some(true));

    // Only AFTER target proved healthy is the source replica removed.
    let st = storage_state.lock().unwrap();
    assert_eq!(st.added.len(), 1);
    assert_eq!(
        st.added[0],
        (
            "sandboxes".to_owned(),
            "cw-dpool-2000m-4096mi-20gi-a1b2c3d4-0123abcd-workspace".to_owned(),
            "runtime-node-2".to_owned()
        )
    );
    assert_eq!(st.removed.len(), 1);
    assert_eq!(
        st.removed[0],
        (
            "sandboxes".to_owned(),
            "cw-dpool-2000m-4096mi-20gi-a1b2c3d4-0123abcd-workspace".to_owned(),
            "runtime-node-1".to_owned()
        )
    );
    assert!(!st.source_present);
    assert!(st.target_present);

    // Verify sandbox.migrated audit event shape.
    assert_eq!(log.audits.len(), 1);
    let audit = &log.audits[0];
    assert_eq!(SANDBOX_MIGRATED_AUDIT_ACTION, "sandbox.migrated");
    assert_eq!(audit.outcome, MigrationOutcome::Succeeded);
    assert_eq!(audit.severity(), "info");
    assert_eq!(audit.source_node, "runtime-node-1");
    assert_eq!(audit.target_node, "runtime-node-2");
    assert!(audit.fallback_reason.is_none());
    let meta = audit.metadata_json();
    assert_eq!(meta["outcome"], "succeeded");
    assert_eq!(meta["source_node"], "runtime-node-1");
    assert_eq!(meta["target_node"], "runtime-node-2");
    assert!(meta.get("fallback_reason").is_none());
}

#[tokio::test]
async fn preflight_refuses_confidential_and_gvisor_fail_closed_without_mutating_storage() {
    for (profile, tier, expected_reason) in [
        (
            "standard",
            "confidential",
            "unsupported_runtime_profile:confidential",
        ),
        ("gvisor", "default", "unsupported_runtime_profile:gvisor"),
        ("runc", "default", "unsupported_runtime_profile:runc"),
    ] {
        let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
        let mut backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));
        backend.env.runtime_profile = profile.to_owned();
        backend.env.isolation_tier = tier.to_owned();

        let err = run_phase1_migration(&backend, &storage, &default_params())
            .await
            .expect_err("non-standard runtime must be refused fail-closed");
        assert!(matches!(
            err,
            MigrationError::UnsupportedRuntimeProfile { .. }
        ));

        let st = storage_state.lock().unwrap();
        assert!(st.added.is_empty());
        assert!(st.removed.is_empty());
        assert!(st.source_present);

        let log = backend.log.lock().unwrap();
        assert_eq!(log.hibernate_calls, 0);
        assert!(log.restore_calls.is_empty());
        assert_eq!(log.audits.len(), 1);
        assert_eq!(log.audits[0].outcome, MigrationOutcome::Aborted);
        assert_eq!(
            log.audits[0].fallback_reason.as_deref(),
            Some(expected_reason)
        );
        assert_eq!(log.audits[0].severity(), "warning");
    }
}

#[tokio::test]
async fn preflight_refuses_unhealthy_wrong_region_insufficient_headroom_and_same_node() {
    type BackendMutator = Box<dyn FnOnce(&mut FakeMigrationBackend)>;
    let cases: Vec<(&str, BackendMutator, &str)> = vec![
        (
            "same_node",
            Box::new(|b| b.env.source_node = "runtime-node-2".to_owned()),
            "same_source_and_target_node",
        ),
        (
            "unhealthy_target",
            Box::new(|b| b.target.ready = false),
            "target_node_unhealthy",
        ),
        (
            "cordoned_target",
            Box::new(|b| b.target.schedulable = false),
            "target_node_unhealthy",
        ),
        (
            "region_mismatch",
            Box::new(|b| b.target.region = Some("us-east".to_owned())),
            "target_region_mismatch",
        ),
        (
            "insufficient_ram",
            Box::new(|b| b.target.available_memory_mib = 1024),
            "insufficient_target_headroom",
        ),
        (
            "conflicting_op",
            Box::new(|b| b.env.active_lifecycle_op = true),
            "conflicting_lifecycle_op",
        ),
        (
            "missing_volume",
            Box::new(|b| b.env.pvc_name.clear()),
            "missing_workspace_volume",
        ),
    ];

    for (name, mutate, expected_reason) in cases {
        let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
        let mut backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));
        mutate(&mut backend);

        let err = run_phase1_migration(&backend, &storage, &default_params())
            .await
            .expect_err(&format!("preflight case {name} must fail"));
        assert_eq!(err.audit_reason(), expected_reason, "case {name}");
        assert!(
            storage_state.lock().unwrap().added.is_empty(),
            "case {name}"
        );
        assert_eq!(
            backend.log.lock().unwrap().hibernate_calls,
            0,
            "case {name}"
        );
    }
}

#[tokio::test]
async fn unconfigured_storage_sync_fails_closed_without_hibernating() {
    let (_storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    let backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));
    let unconfigured = UnconfiguredStorageReplicaSyncClient;

    let err = run_phase1_migration(&backend, &unconfigured, &default_params())
        .await
        .expect_err("unconfigured storage sync must fail closed");
    assert_eq!(
        err,
        MigrationError::ReplicaSyncFailed(StorageSyncError::NotConfigured)
    );
    let log = backend.log.lock().unwrap();
    assert_eq!(log.hibernate_calls, 0);
    assert_eq!(log.audits.len(), 1);
    assert_eq!(
        log.audits[0].fallback_reason.as_deref(),
        Some("storage_replica_sync_not_configured")
    );
}

#[tokio::test]
async fn stage2_sync_degraded_or_timeout_cleans_up_target_replica_and_leaves_source_untouched() {
    // Degraded replica during background sync.
    let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    storage_state
        .lock()
        .unwrap()
        .poll_states
        .push_back(Ok(ReplicaSyncState::Degraded {
            detail: "diskless peer".to_owned(),
        }));
    let backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));

    let err = run_phase1_migration(&backend, &storage, &default_params())
        .await
        .expect_err("degraded replica must abort");
    assert_eq!(err.audit_reason(), "replica_sync_degraded");
    {
        let st = storage_state.lock().unwrap();
        assert_eq!(st.removed.len(), 1);
        assert_eq!(st.removed[0].2, "runtime-node-2");
        assert!(st.source_present);
        assert!(!st.target_present);
    }
    {
        let log = backend.log.lock().unwrap();
        assert_eq!(log.hibernate_calls, 0);
        assert!(log.restore_calls.is_empty());
        assert_eq!(log.audits[0].outcome, MigrationOutcome::Aborted);
        assert_eq!(log.audits[0].pause_duration_ms, 0);
    }

    // Timeout waiting for UpToDate.
    let (storage2, storage_state2) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    for _ in 0..20 {
        storage_state2
            .lock()
            .unwrap()
            .poll_states
            .push_back(Ok(ReplicaSyncState::Syncing {
                progress_percent: Some(50),
            }));
    }
    let backend2 = FakeMigrationBackend::standard_running(Arc::clone(&storage_state2));
    let mut params = default_params();
    params.sync_timeout = Duration::from_millis(5);
    params.sync_poll_interval = Duration::from_millis(2);

    let err = run_phase1_migration(&backend2, &storage2, &params)
        .await
        .expect_err("sync timeout must abort");
    assert_eq!(err.audit_reason(), "replica_sync_timeout");
    assert!(storage_state2.lock().unwrap().source_present);
    assert!(!storage_state2.lock().unwrap().target_present);
    assert_eq!(backend2.log.lock().unwrap().hibernate_calls, 0);
}

#[tokio::test]
async fn stage3_hibernate_failure_cleans_up_target_replica_and_keeps_source_replica() {
    let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    let mut backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));
    backend.hibernate_result = Err("daemon refused hibernate".to_owned());

    let err = run_phase1_migration(&backend, &storage, &default_params())
        .await
        .expect_err("hibernate failure must abort");
    assert_eq!(err.audit_reason(), "hibernate_failed");

    let st = storage_state.lock().unwrap();
    assert_eq!(st.removed.len(), 1);
    assert_eq!(st.removed[0].2, "runtime-node-2");
    assert!(st.source_present);
    assert!(!st.target_present);

    let log = backend.log.lock().unwrap();
    assert_eq!(log.hibernate_calls, 1);
    assert!(log.restore_calls.is_empty());
    assert!(log.rollback_calls.is_empty());
    assert_eq!(log.audits[0].outcome, MigrationOutcome::Aborted);
    assert_eq!(
        log.audits[0].fallback_reason.as_deref(),
        Some("hibernate_failed")
    );
}

#[tokio::test]
async fn stage4_target_restore_failure_rolls_back_to_source_and_keeps_source_replica_uptodate() {
    let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    let mut backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));
    backend.restore_result = Err("target attestation failed".to_owned());

    let err = run_phase1_migration(&backend, &storage, &default_params())
        .await
        .expect_err("target restore failure must roll back");
    assert_eq!(err.audit_reason(), "target_restore_failed_rolled_back");

    let st = storage_state.lock().unwrap();
    // Source replica MUST remain UpToDate; only target replica is removed!
    assert!(st.source_present);
    assert!(!st.target_present);
    assert_eq!(st.removed.len(), 1);
    assert_eq!(st.removed[0].2, "runtime-node-2");

    let log = backend.log.lock().unwrap();
    assert_eq!(
        log.rollback_calls,
        vec![("runtime-node-2".to_owned(), Some(42))]
    );
    assert_eq!(log.audits.len(), 1);
    assert_eq!(log.audits[0].outcome, MigrationOutcome::RolledBack);
    assert_eq!(log.audits[0].severity(), "warning");
    assert_eq!(
        log.audits[0].fallback_reason.as_deref(),
        Some("target_restore_failed_rolled_back")
    );
}

#[tokio::test]
async fn stage5_source_cleanup_failure_does_not_roll_back_healthy_target() {
    let (storage, storage_state) = FakeStorageSync::new("runtime-node-1", "runtime-node-2");
    storage_state.lock().unwrap().remove_source_error =
        Some(StorageSyncError::Transport("transient 503".to_owned()));
    let backend = FakeMigrationBackend::standard_running(Arc::clone(&storage_state));

    let res = run_phase1_migration(&backend, &storage, &default_params())
        .await
        .expect("healthy target must not roll back when source cleanup fails");
    assert!(res.cleanup_warning.is_some());

    let log = backend.log.lock().unwrap();
    assert!(log.rollback_calls.is_empty());
    assert_eq!(log.audits[0].outcome, MigrationOutcome::Succeeded);
    assert!(
        log.audits[0]
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("source_replica_cleanup_failed:"))
    );
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn phase1_migration_fencing_blocks_active_ops_and_never_resurrects_destroyed_sandbox()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        sqlx::query("INSERT INTO users (id, email) VALUES ('u-mig', 'u-mig@example.test')")
            .execute(pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-mig', 'Org Mig', 'org-mig', 'u-mig')",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, name, project_spec, state, desired_state, environment_operation_generation) \
             VALUES ('env-mig', 'org-mig', 'u-mig', 'sandbox', 'env-mig', '{}'::jsonb, 'running', 'started', 5)",
        )
        .execute(pool)
        .await?;

        // 1. No active lifecycle op initially; capturing checkpoint sets active_lifecycle_op = true.
        assert!(!super::has_active_lifecycle_op(pool, "env-mig").await?);
        sqlx::query(
            "INSERT INTO environment_checkpoints (id, org_id, environment_id, created_by, name, state) \
             VALUES ('ckpt-mig-1', 'org-mig', 'env-mig', 'u-mig', 'cp1', 'capturing')",
        )
        .execute(pool)
        .await?;
        assert!(super::has_active_lifecycle_op(pool, "env-mig").await?);
        sqlx::query("UPDATE environment_checkpoints SET state = 'ready' WHERE id = 'ckpt-mig-1'")
            .execute(pool)
            .await?;
        assert!(!super::has_active_lifecycle_op(pool, "env-mig").await?);

        // 2. Hibernate transition bumps operation_generation with CAS fencing.
        assert!(
            super::fence_hibernate_transition(pool, "env-mig", "running", 4)
                .await
                .is_err(),
            "stale operation_generation must be rejected"
        );
        let gen_after_hib = super::fence_hibernate_transition(pool, "env-mig", "running", 5)
            .await
            .expect("exact generation fences hibernate");
        assert_eq!(gen_after_hib, 6);

        // 3. Simulate concurrent destroy moving the environment to 'destroying' / 'destroyed'.
        sqlx::query(
            "UPDATE environments SET state = 'destroyed', desired_state = 'destroyed', \
             deletion_requested_at = NOW() WHERE id = 'env-mig'",
        )
        .execute(pool)
        .await?;
        assert!(
            super::fence_restore_transition(pool, "env-mig", &["stopped", "suspended"], gen_after_hib)
                .await
                .is_err(),
            "destroyed sandbox must NEVER be resurrected by Phase 1 restore"
        );
        let state_after: String =
            sqlx::query_scalar("SELECT state FROM environments WHERE id = 'env-mig'")
                .fetch_one(pool)
                .await?;
        assert_eq!(state_after, "destroyed");

        // 4. A legitimately stopped sandbox with matching generation transitions cleanly.
        sqlx::query(
            "UPDATE environments SET state = 'stopped', desired_state = 'stopped', \
             deletion_requested_at = NULL WHERE id = 'env-mig'",
        )
        .execute(pool)
        .await?;
        let gen_after_restore = super::fence_restore_transition(
            pool,
            "env-mig",
            &["stopped", "suspended"],
            gen_after_hib,
        )
        .await
        .expect("stopped sandbox with matching generation restores");
        assert_eq!(gen_after_restore, 7);
        Ok(())
    }
    .await;
    db.finish(result).await
}
