//! Unit tests for Phase 2 Slice 2C dual-Pod live migration, fail-closed
//! rollback, split-brain authority, and dual-primary hard TTL reconciliation
//! (#8023).

use std::sync::Mutex;
use std::time::Duration;

use codewire_orchestration_core::sandbox::template::{
    RUNTIME_PROFILE_STANDARD, StandardStorageLayout,
};
use time::OffsetDateTime;

use super::audit::{MigrationOutcome, SandboxMigratedAuditEvent};
use super::engine::{MigrationEnvironmentSnapshot, TargetNodePreflight};
use super::live::{
    LiveMigrationBackend, LiveMigrationEnvironmentSnapshot, LiveMigrationParams,
    LiveMigrationWorkflowError, SourceSendOutcome, TargetReceivePodReady, VM_MIGRATE_RECORD_MARKER,
    VmMigrateRecord, parse_migrate_record_lines, run_live_migration, validate_live_preflight,
};
use super::storage_sync::{
    BoxFuture, DEFAULT_DUAL_PRIMARY_TTL, DualPrimaryLease, DualPrimaryLeaseTracker,
    MAX_DUAL_PRIMARY_TTL, ReplicaSyncState, StorageReplicaSyncClient, StorageSyncError,
    clamp_dual_primary_ttl, validate_dual_primary_ttl,
};

fn valid_live_env() -> LiveMigrationEnvironmentSnapshot {
    LiveMigrationEnvironmentSnapshot {
        base: MigrationEnvironmentSnapshot {
            environment_id: "11111111-2222-3333-4444-555555555555".to_owned(),
            runtime_profile: RUNTIME_PROFILE_STANDARD.to_owned(),
            isolation_tier: "default".to_owned(),
            state: "running".to_owned(),
            desired_state: "running".to_owned(),
            deletion_requested: false,
            active_lifecycle_op: false,
            source_node: "runtime-node-1".to_owned(),
            source_region: Some("eu-central".to_owned()),
            namespace: "prod-sandboxes".to_owned(),
            pvc_name: "cw-dpool-2000m-4096mi-20gi-12345678-deadbeef-workspace".to_owned(),
            required_cpu_millicores: 2000,
            required_memory_mib: 4096,
        },
        storage_layout: StandardStorageLayout::Block,
        operation_generation: 7,
        source_pod_name: "cw-dpool-2000m-4096mi-20gi-12345678-deadbeef".to_owned(),
        source_pod_ip: "10.244.1.15".to_owned(),
    }
}

fn valid_target() -> TargetNodePreflight {
    TargetNodePreflight {
        node_name: "runtime-node-2".to_owned(),
        ready: true,
        schedulable: true,
        region: Some("eu-central".to_owned()),
        available_cpu_millicores: 8000,
        available_memory_mib: 16384,
    }
}

fn valid_params() -> LiveMigrationParams {
    LiveMigrationParams {
        environment_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        target_node: "runtime-node-2".to_owned(),
        actor_user_id: Some("admin-user-1".to_owned()),
        sync_timeout: Duration::from_secs(5),
        sync_poll_interval: Duration::from_millis(1),
        dual_primary_ttl: Some(Duration::from_secs(90)),
    }
}

struct MockLiveHarness {
    env: LiveMigrationEnvironmentSnapshot,
    target: TargetNodePreflight,
    log: Mutex<Vec<String>>,
    audits: Mutex<Vec<SandboxMigratedAuditEvent>>,
    replica_state_result: Mutex<Result<ReplicaSyncState, StorageSyncError>>,
    enable_dp_err: Option<StorageSyncError>,
    disable_dp_err: Option<StorageSyncError>,
    remove_replica_err: Option<StorageSyncError>,
    create_target_err: Option<String>,
    send_outcome: Result<SourceSendOutcome, String>,
    wait_received_err: Option<String>,
    cutover_err: Option<String>,
    delete_source_err: Option<String>,
}

impl MockLiveHarness {
    fn happy() -> Self {
        Self {
            env: valid_live_env(),
            target: valid_target(),
            log: Mutex::new(Vec::new()),
            audits: Mutex::new(Vec::new()),
            replica_state_result: Mutex::new(Ok(ReplicaSyncState::UpToDate)),
            enable_dp_err: None,
            disable_dp_err: None,
            remove_replica_err: None,
            create_target_err: None,
            send_outcome: Ok(SourceSendOutcome::Sent {
                bytes_sent: 128 * 1024 * 1024,
            }),
            wait_received_err: None,
            cutover_err: None,
            delete_source_err: None,
        }
    }

    fn record(&self, step: impl Into<String>) {
        self.log.lock().unwrap().push(step.into());
    }

    fn steps(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn audits(&self) -> Vec<SandboxMigratedAuditEvent> {
        self.audits.lock().unwrap().clone()
    }
}

impl StorageReplicaSyncClient for MockLiveHarness {
    fn add_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        self.record(format!("add_replica:{namespace}/{pvc_name}@{target_node}"));
        Box::pin(async { Ok(()) })
    }

    fn replica_state<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<ReplicaSyncState, StorageSyncError>> {
        self.record(format!("replica_state:{node}"));
        let res = self.replica_state_result.lock().unwrap().clone();
        Box::pin(async move { res })
    }

    fn remove_replica<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        self.record(format!("remove_replica:{node}"));
        let err = self.remove_replica_err.clone();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn enable_dual_primary<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        operation_generation: u64,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<DualPrimaryLease, StorageSyncError>> {
        self.record(format!(
            "enable_dual_primary:gen={operation_generation}:ttl={}s",
            ttl.as_secs()
        ));
        let err = self.enable_dp_err.clone();
        let lease = DualPrimaryLease {
            namespace: namespace.to_owned(),
            pvc_name: pvc_name.to_owned(),
            operation_generation,
            expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(ttl.as_secs() as i64),
        };
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(lease),
            }
        })
    }

    fn disable_dual_primary<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        operation_generation: u64,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        self.record(format!("disable_dual_primary:gen={operation_generation}"));
        let err = self.disable_dp_err.clone();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
}

impl LiveMigrationBackend for MockLiveHarness {
    fn load_live_preflight<'a>(
        &'a self,
        _environment_id: &'a str,
        _target_node: &'a str,
    ) -> BoxFuture<
        'a,
        Result<(LiveMigrationEnvironmentSnapshot, TargetNodePreflight), LiveMigrationWorkflowError>,
    > {
        let env = self.env.clone();
        let target = self.target.clone();
        Box::pin(async move { Ok((env, target)) })
    }

    fn create_target_receive_pod<'a>(
        &'a self,
        _env: &'a LiveMigrationEnvironmentSnapshot,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<TargetReceivePodReady, String>> {
        self.record(format!("create_target_receive_pod:{target_node}"));
        let err = self.create_target_err.clone();
        Box::pin(async move {
            if let Some(e) = err {
                return Err(e);
            }
            Ok(TargetReceivePodReady {
                pod_name: "cw-dpool-2000m-4096mi-20gi-12345678-beefcafe".to_owned(),
                pod_uid: "target-uid-1".to_owned(),
                pod_ip: "10.244.2.22".to_owned(),
                migration_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                target_cert_sha256: "cd".repeat(32),
            })
        })
    }

    fn invoke_source_send_migration<'a>(
        &'a self,
        _env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> BoxFuture<'a, Result<SourceSendOutcome, String>> {
        self.record(format!(
            "invoke_source_send_migration:{}:{}",
            target.pod_ip, target.migration_port
        ));
        let outcome = self.send_outcome.clone();
        Box::pin(async move { outcome })
    }

    fn wait_for_target_received_and_rebound<'a>(
        &'a self,
        _env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.record(format!("wait_target_received:{}", target.pod_name));
        let err = self.wait_received_err.clone();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn commit_atomic_cutover<'a>(
        &'a self,
        _env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.record(format!("commit_atomic_cutover:{}", target.pod_name));
        let err = self.cutover_err.clone();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn delete_source_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.record(format!("delete_source_pod:{}", env.source_pod_name));
        let err = self.delete_source_err.clone();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn delete_target_pod<'a>(
        &'a self,
        _env: &'a LiveMigrationEnvironmentSnapshot,
        target_pod_name: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.record(format!("delete_target_pod:{target_pod_name}"));
        Box::pin(async { Ok(()) })
    }

    fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()> {
        self.audits.lock().unwrap().push(event.clone());
        Box::pin(async {})
    }
}

#[test]
fn live_preflight_enforces_block_layout_running_state_and_generation() {
    let env = valid_live_env();
    let target = valid_target();
    assert!(validate_live_preflight(&env, &target).is_ok());

    let mut fs_env = env.clone();
    fs_env.storage_layout = StandardStorageLayout::Filesystem;
    assert!(matches!(
        validate_live_preflight(&fs_env, &target),
        Err(
            LiveMigrationWorkflowError::FilesystemStorageLayoutUnsupported {
                layout: StandardStorageLayout::Filesystem
            }
        )
    ));

    let mut suspended = env.clone();
    suspended.base.state = "suspended".to_owned();
    suspended.base.desired_state = "stopped".to_owned();
    assert!(matches!(
        validate_live_preflight(&suspended, &target),
        Err(LiveMigrationWorkflowError::NotRunning { .. })
    ));

    let mut zero_gen = env.clone();
    zero_gen.operation_generation = 0;
    assert!(matches!(
        validate_live_preflight(&zero_gen, &target),
        Err(LiveMigrationWorkflowError::InvalidOperationGeneration)
    ));

    let mut no_ip = env.clone();
    no_ip.source_pod_ip.clear();
    assert!(matches!(
        validate_live_preflight(&no_ip, &target),
        Err(LiveMigrationWorkflowError::MissingSourcePod(_))
    ));

    let mut conf = env;
    conf.base.isolation_tier = "confidential".to_owned();
    assert!(validate_live_preflight(&conf, &target).is_err());
}

#[test]
fn parse_migrate_record_lines_filters_guest_prefix_and_other_generations() {
    let log = format!(
        "guest: {VM_MIGRATE_RECORD_MARKER}{{\"event\":\"received\",\"operation_generation\":7,\"bytes_received\":1,\"bytes_sent\":0}}\n\
         {VM_MIGRATE_RECORD_MARKER}{{\"event\":\"listening\",\"operation_generation\":6,\"port\":7786}}\n\
         {VM_MIGRATE_RECORD_MARKER}{{\"event\":\"listening\",\"operation_generation\":7,\"port\":7786}}\n\
         {VM_MIGRATE_RECORD_MARKER}{{\"event\":\"received\",\"operation_generation\":7,\"bytes_received\":4096,\"bytes_sent\":64}}\n"
    );
    let parsed = parse_migrate_record_lines(&log, 7);
    assert_eq!(
        parsed,
        vec![
            VmMigrateRecord::Listening {
                operation_generation: 7,
                port: 7786,
            },
            VmMigrateRecord::Received {
                operation_generation: 7,
                bytes_received: 4096,
                bytes_sent: 64,
            },
        ]
    );
    assert!(parse_migrate_record_lines(&log, 0).is_empty());
}

#[test]
fn dual_primary_lease_tracker_enforces_hard_ttl_and_reconciles_expired_leases() {
    assert_eq!(clamp_dual_primary_ttl(None), DEFAULT_DUAL_PRIMARY_TTL);
    assert_eq!(clamp_dual_primary_ttl(Some(0)), DEFAULT_DUAL_PRIMARY_TTL);
    assert_eq!(clamp_dual_primary_ttl(Some(9999)), MAX_DUAL_PRIMARY_TTL);

    assert!(validate_dual_primary_ttl("prod-sandboxes", "pvc-1", 1, Duration::ZERO).is_err());
    assert!(
        validate_dual_primary_ttl(
            "prod-sandboxes",
            "pvc-1",
            1,
            MAX_DUAL_PRIMARY_TTL + Duration::from_secs(1)
        )
        .is_err()
    );
    assert!(
        validate_dual_primary_ttl("prod-sandboxes", "pvc-1", 0, Duration::from_secs(60)).is_err()
    );

    let tracker = DualPrimaryLeaseTracker::new();
    let t0 =
        codewire_orchestration_core::time_util::parse_rfc3339_utc("2026-12-17T06:00:00Z").unwrap();
    let lease = tracker
        .grant("prod-sandboxes", "pvc-1", 7, Duration::from_secs(60), t0)
        .expect("grant lease");
    assert_eq!(lease.expires_at, t0 + time::Duration::seconds(60));
    assert_eq!(tracker.active_len(), 1);

    // Conflicting generation while lease is active is refused fail-closed.
    assert!(
        tracker
            .grant(
                "prod-sandboxes",
                "pvc-1",
                8,
                Duration::from_secs(60),
                t0 + time::Duration::seconds(10)
            )
            .is_err()
    );

    // Another PVC with a longer lease stays active when pvc-1 expires.
    tracker
        .grant("prod-sandboxes", "pvc-2", 3, Duration::from_secs(180), t0)
        .expect("grant second lease");
    let expired = tracker.drain_expired(t0 + time::Duration::seconds(61));
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].pvc_name, "pvc-1");
    assert_eq!(tracker.active_len(), 1);

    assert!(tracker.release("prod-sandboxes", "pvc-2", 3));
    assert_eq!(tracker.active_len(), 0);
}

#[tokio::test]
async fn live_migration_happy_path_executes_all_six_stages_in_order() {
    let harness = MockLiveHarness::happy();
    let result = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect("live migration succeeds");

    assert_eq!(result.source_node, "runtime-node-1");
    assert_eq!(result.target_node, "runtime-node-2");
    assert!(result.cleanup_warning.is_none());

    assert_eq!(
        harness.steps(),
        vec![
            "add_replica:prod-sandboxes/cw-dpool-2000m-4096mi-20gi-12345678-deadbeef-workspace@runtime-node-2",
            "replica_state:runtime-node-2",
            "enable_dual_primary:gen=7:ttl=90s",
            "create_target_receive_pod:runtime-node-2",
            "invoke_source_send_migration:10.244.2.22:7786",
            "wait_target_received:cw-dpool-2000m-4096mi-20gi-12345678-beefcafe",
            "commit_atomic_cutover:cw-dpool-2000m-4096mi-20gi-12345678-beefcafe",
            "delete_source_pod:cw-dpool-2000m-4096mi-20gi-12345678-deadbeef",
            "disable_dual_primary:gen=7",
            "remove_replica:runtime-node-1",
        ]
    );
    let audits = harness.audits();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].outcome, MigrationOutcome::Succeeded);
}

#[tokio::test]
async fn live_migration_stage3_target_prepare_failure_disables_dual_primary_and_cleans_replica() {
    let mut harness = MockLiveHarness::happy();
    harness.create_target_err = Some("target pod never emitted listening".to_owned());

    let err = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect_err("target prepare fails");
    assert!(matches!(
        err,
        LiveMigrationWorkflowError::TargetPodPrepareFailed(_)
    ));
    assert_eq!(
        harness.steps(),
        vec![
            "add_replica:prod-sandboxes/cw-dpool-2000m-4096mi-20gi-12345678-deadbeef-workspace@runtime-node-2",
            "replica_state:runtime-node-2",
            "enable_dual_primary:gen=7:ttl=90s",
            "create_target_receive_pod:runtime-node-2",
            "delete_target_pod:cw-mig-11111111-2222-3333-4444-555555555555-g7",
            "disable_dual_primary:gen=7",
            "remove_replica:runtime-node-2",
        ]
    );
    assert_eq!(harness.audits()[0].outcome, MigrationOutcome::Aborted);
}

#[tokio::test]
async fn live_migration_source_preflight_failure_leaves_source_untouched_and_disables_dual_primary()
{
    let mut harness = MockLiveHarness::happy();
    harness.send_outcome = Ok(SourceSendOutcome::PreflightFailed {
        reason: "peer-auth-failed".to_owned(),
    });

    let err = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect_err("source preflight fails");
    assert!(matches!(
        err,
        LiveMigrationWorkflowError::SourceSendPreflightFailed(_)
    ));
    let steps = harness.steps();
    assert!(
        steps
            .contains(&"delete_target_pod:cw-dpool-2000m-4096mi-20gi-12345678-beefcafe".to_owned())
    );
    assert!(steps.contains(&"disable_dual_primary:gen=7".to_owned()));
    assert!(steps.contains(&"remove_replica:runtime-node-2".to_owned()));
    assert!(!steps.iter().any(|s| s.starts_with("commit_atomic_cutover")));
    assert!(!steps.iter().any(|s| s.starts_with("delete_source_pod")));
    assert_eq!(harness.audits()[0].outcome, MigrationOutcome::Aborted);
}

#[tokio::test]
async fn live_migration_aborted_post_commit_still_cuts_over_when_target_confirms_received() {
    let mut harness = MockLiveHarness::happy();
    harness.send_outcome = Ok(SourceSendOutcome::AbortedPostCommit {
        reason: "tunnel-eof-after-final-frame".to_owned(),
    });

    let result = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect("target confirmed receipt, so cutover succeeds");
    assert_eq!(result.target_node, "runtime-node-2");
    assert!(harness.steps().contains(
        &"commit_atomic_cutover:cw-dpool-2000m-4096mi-20gi-12345678-beefcafe".to_owned()
    ));
    assert_eq!(harness.audits()[0].outcome, MigrationOutcome::Succeeded);
}

#[tokio::test]
async fn live_migration_target_receive_failure_never_commits_cutover_or_deletes_source_replica() {
    let mut harness = MockLiveHarness::happy();
    harness.wait_received_err = Some("receive-failed: rebind-failed".to_owned());

    let err = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect_err("target did not confirm receipt");
    assert!(matches!(
        err,
        LiveMigrationWorkflowError::TargetReceiveFailed(_)
    ));
    let steps = harness.steps();
    assert!(
        steps
            .contains(&"delete_target_pod:cw-dpool-2000m-4096mi-20gi-12345678-beefcafe".to_owned())
    );
    assert!(steps.contains(&"disable_dual_primary:gen=7".to_owned()));
    assert!(steps.contains(&"remove_replica:runtime-node-2".to_owned()));
    assert!(!steps.iter().any(|s| s.starts_with("commit_atomic_cutover")));
    assert!(!steps.iter().any(|s| s == "remove_replica:runtime-node-1"));
    assert_eq!(harness.audits()[0].outcome, MigrationOutcome::RolledBack);
}

#[tokio::test]
async fn live_migration_stage6_cleanup_errors_surface_as_warnings_after_cutover() {
    let mut harness = MockLiveHarness::happy();
    harness.disable_dp_err = Some(StorageSyncError::Transport("transient timeout".to_owned()));
    harness.remove_replica_err = Some(StorageSyncError::Transport("linstor busy".to_owned()));

    let result = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect("committed migration succeeds despite cleanup warnings");
    let warning = result.cleanup_warning.expect("cleanup warning recorded");
    assert!(warning.contains("disable_dual_primary_failed"));
    assert!(warning.contains("source_replica_cleanup_failed"));
    assert_eq!(harness.audits()[0].outcome, MigrationOutcome::Succeeded);
}

#[tokio::test]
async fn live_migration_post_cutover_db_failure_never_kills_authoritative_target_pod_or_replica() {
    let mut harness = MockLiveHarness::happy();
    harness.cutover_err = Some("transient postgres connection reset".to_owned());

    let err = run_live_migration(&harness, &harness, &valid_params())
        .await
        .expect_err("persistent cutover DB error surfaces CutoverFailed");
    assert!(matches!(err, LiveMigrationWorkflowError::CutoverFailed(_)));

    let steps = harness.steps();
    let commit_attempts = steps
        .iter()
        .filter(|s| s.starts_with("commit_atomic_cutover:"))
        .count();
    assert_eq!(
        commit_attempts, 3,
        "must retry commit_atomic_cutover 3 times"
    );
    assert!(
        !steps.iter().any(|s| s.starts_with("delete_target_pod:")),
        "post-cutover failure must NEVER delete the live authoritative target Pod: {steps:?}"
    );
    assert!(
        !steps.iter().any(|s| s == "remove_replica:runtime-node-2"),
        "post-cutover failure must NEVER drop target node's DRBD replica: {steps:?}"
    );
    assert!(
        !steps.iter().any(|s| s.starts_with("disable_dual_primary:")),
        "post-cutover failure must not tear down DRBD state while cutover is unreconciled: {steps:?}"
    );
    assert_eq!(harness.audits()[0].outcome, MigrationOutcome::Aborted);
}

#[tokio::test]
async fn live_migration_post_cutover_transient_db_failure_retries_and_succeeds() {
    struct TransientCutoverBackend {
        inner: MockLiveHarness,
        failures_left: Mutex<u32>,
    }
    impl LiveMigrationBackend for TransientCutoverBackend {
        fn load_live_preflight<'a>(
            &'a self,
            environment_id: &'a str,
            target_node: &'a str,
        ) -> BoxFuture<
            'a,
            Result<
                (LiveMigrationEnvironmentSnapshot, TargetNodePreflight),
                LiveMigrationWorkflowError,
            >,
        > {
            self.inner.load_live_preflight(environment_id, target_node)
        }
        fn create_target_receive_pod<'a>(
            &'a self,
            env: &'a LiveMigrationEnvironmentSnapshot,
            target_node: &'a str,
        ) -> BoxFuture<'a, Result<TargetReceivePodReady, String>> {
            self.inner.create_target_receive_pod(env, target_node)
        }
        fn invoke_source_send_migration<'a>(
            &'a self,
            env: &'a LiveMigrationEnvironmentSnapshot,
            target: &'a TargetReceivePodReady,
        ) -> BoxFuture<'a, Result<SourceSendOutcome, String>> {
            self.inner.invoke_source_send_migration(env, target)
        }
        fn wait_for_target_received_and_rebound<'a>(
            &'a self,
            env: &'a LiveMigrationEnvironmentSnapshot,
            target: &'a TargetReceivePodReady,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.inner.wait_for_target_received_and_rebound(env, target)
        }
        fn commit_atomic_cutover<'a>(
            &'a self,
            _env: &'a LiveMigrationEnvironmentSnapshot,
            target: &'a TargetReceivePodReady,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.inner
                .record(format!("commit_atomic_cutover:{}", target.pod_name));
            let mut left = self.failures_left.lock().unwrap();
            if *left > 0 {
                *left -= 1;
                Box::pin(async { Err("transient pg hiccup".to_owned()) })
            } else {
                Box::pin(async { Ok(()) })
            }
        }
        fn delete_source_pod<'a>(
            &'a self,
            env: &'a LiveMigrationEnvironmentSnapshot,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.inner.delete_source_pod(env)
        }
        fn delete_target_pod<'a>(
            &'a self,
            env: &'a LiveMigrationEnvironmentSnapshot,
            target_pod_name: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.inner.delete_target_pod(env, target_pod_name)
        }
        fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()> {
            self.inner.record_audit(event)
        }
    }

    let backend = TransientCutoverBackend {
        inner: MockLiveHarness::happy(),
        failures_left: Mutex::new(2),
    };
    let result = run_live_migration(&backend, &backend.inner, &valid_params())
        .await
        .expect("3rd attempt succeeds");
    assert_eq!(result.target_node, "runtime-node-2");
    let steps = backend.inner.steps();
    assert_eq!(
        steps
            .iter()
            .filter(|s| s.starts_with("commit_atomic_cutover:"))
            .count(),
        3
    );
    assert!(!steps.iter().any(|s| s.starts_with("delete_target_pod:")));
    assert_eq!(
        backend.inner.audits()[0].outcome,
        MigrationOutcome::Succeeded
    );
}
