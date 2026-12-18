//! Phase 2 Slice 2C dual-Pod Cloud Hypervisor live-migration state machine
//! with fail-closed rollback, split-brain safety, and time-bounded DRBD
//! `allow-two-primaries` (#8023).
//!
//! Execution flow:
//! 1. **Preflight:** require `standard` runtime (never `confidential` or
//!    `gvisor`), `state == running`, raw `Block` storage layout (never
//!    `Filesystem`, Guardrail #2), `operation_generation >= 1`, healthy target
//!    node in the same region with sufficient CPU/RAM headroom.
//! 2. **Background DRBD replica sync:** add target replica and poll until
//!    `UpToDate`. Failure removes target replica; source Sandbox is untouched.
//! 3. **Time-bounded DRBD `allow-two-primaries` (Guardrail #3):** enable
//!    dual-primary on this single PVC with hard TTL `<= MAX_DUAL_PRIMARY_TTL`.
//!    Every exit path disables `allow-two-primaries`.
//! 4. **Create target Pod (`receive-migration`):** VAP-admitted raw Block Pod
//!    on target node via `nodeAffinity` (never `pod.spec.nodeName`), pinned to
//!    `operation_generation`; wait for host-observed
//!    `vm-migrate-record {"event":"listening"}`.
//! 5. **Source `SendMigration` -> target `received` + `rebind-ok` -> atomic
//!    cutover:** invoke source `SendMigration(target_pod_ip, mTLS_pin)`. If
//!    source fails preflight before commit, source is untouched and we clean up
//!    target + disable dual-primary + remove target replica. Once source
//!    commits stop-and-copy, source never resumes; target is authoritative
//!    ONLY if it emits `vm-migrate-record {"event":"received"}` + `rebind-ok`.
//!    On confirmation, atomically flip `sandbox_environment_backend` to target
//!    Pod, update coordinator tailnet endpoint, and delete source Pod.
//! 6. **Cleanup:** disable `allow-two-primaries` (after source Pod exits) and
//!    remove source DRBD replica, returning to `placementCount: 1`.

use std::time::{Duration, Instant};

use codewire_orchestration_core::sandbox::direct_pool::is_valid_target_node_name;
use codewire_orchestration_core::sandbox::template::{
    RUNTIME_PROFILE_STANDARD, StandardStorageLayout,
};
use serde::Deserialize;
use thiserror::Error;

use super::audit::{MigrationOutcome, SandboxMigratedAuditEvent};
use super::engine::{
    MigrationEnvironmentSnapshot, MigrationError, MigrationResult, TargetNodePreflight,
    validate_preflight,
};
use super::storage_sync::{
    BoxFuture, StorageReplicaSyncClient, StorageSyncError, clamp_dual_primary_ttl,
    wait_for_replica_up_to_date,
};

/// Host-observed Pod log marker written exclusively by `pod-runtime` for
/// live-migration lifecycle events (matching
/// `codewire_local_vmm::pod_runtime::live_migration::MIGRATE_RECORD_MARKER`).
pub const VM_MIGRATE_RECORD_MARKER: &str = "standard runtime: vm-migrate-record ";

/// Parsed host-emitted `vm-migrate-record` event from a `standard` Pod log.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum VmMigrateRecord {
    Listening {
        operation_generation: u64,
        port: u16,
    },
    Received {
        operation_generation: u64,
        bytes_received: u64,
        bytes_sent: u64,
    },
    ReceiveFailed {
        operation_generation: u64,
        reason: String,
    },
    Sent {
        operation_generation: u64,
        bytes_sent: u64,
        bytes_received: u64,
    },
    SendFailed {
        operation_generation: u64,
        phase: String,
        reason: String,
    },
    SendAborted {
        operation_generation: u64,
        phase: String,
        reason: String,
    },
}

impl VmMigrateRecord {
    pub const fn operation_generation(&self) -> u64 {
        match self {
            Self::Listening {
                operation_generation,
                ..
            }
            | Self::Received {
                operation_generation,
                ..
            }
            | Self::ReceiveFailed {
                operation_generation,
                ..
            }
            | Self::Sent {
                operation_generation,
                ..
            }
            | Self::SendFailed {
                operation_generation,
                ..
            }
            | Self::SendAborted {
                operation_generation,
                ..
            } => *operation_generation,
        }
    }
}

/// Parse host-emitted `vm-migrate-record` lines for an exact
/// `operation_generation`. Lines not starting with
/// [`VM_MIGRATE_RECORD_MARKER`] (including guest-prefixed lines) and records
/// for other generations are ignored fail-closed.
pub fn parse_migrate_record_lines(log: &str, expected_generation: u64) -> Vec<VmMigrateRecord> {
    if expected_generation == 0 {
        return Vec::new();
    }
    log.lines()
        .filter_map(|line| {
            let json = line.strip_prefix(VM_MIGRATE_RECORD_MARKER)?;
            let record: VmMigrateRecord = serde_json::from_str(json).ok()?;
            (record.operation_generation() == expected_generation).then_some(record)
        })
        .collect()
}

/// Extended preflight snapshot for Phase 2 live migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveMigrationEnvironmentSnapshot {
    pub base: MigrationEnvironmentSnapshot,
    pub storage_layout: StandardStorageLayout,
    pub operation_generation: u64,
    pub source_pod_name: String,
    pub source_pod_ip: String,
}

/// Ready target receive-migration Pod coordinates returned by Stage 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetReceivePodReady {
    pub pod_name: String,
    pub pod_uid: String,
    pub pod_ip: String,
    pub migration_port: u16,
    pub target_cert_sha256: String,
}

/// Outcome of invoking source `pod-runtime` `SendMigration`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceSendOutcome {
    /// Failed before stop-and-copy committed; source VM is still running.
    PreflightFailed { reason: String },
    /// Transfer completed cleanly; source VMM exited and will never resume.
    Sent { bytes_sent: u64 },
    /// Transfer failed after stop-and-copy committed; source VMM exited and
    /// will never resume. Target is authoritative only if it emits `received`.
    AbortedPostCommit { reason: String },
}

/// Parameters controlling a Phase 2 live-migration execution.
#[derive(Debug, Clone)]
pub struct LiveMigrationParams {
    pub environment_id: String,
    pub target_node: String,
    pub actor_user_id: Option<String>,
    pub sync_timeout: Duration,
    pub sync_poll_interval: Duration,
    pub dual_primary_ttl: Option<Duration>,
}

/// Typed, fail-closed errors for Phase 2 live migration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LiveMigrationWorkflowError {
    #[error(transparent)]
    Preflight(#[from] MigrationError),
    #[error(
        "live migration requires raw Block storage layout (environment has {layout:?}; use Phase 1 hibernate-move)"
    )]
    FilesystemStorageLayoutUnsupported { layout: StandardStorageLayout },
    #[error(
        "live migration requires a running Sandbox (state={state:?}, desired={desired_state:?})"
    )]
    NotRunning {
        state: String,
        desired_state: String,
    },
    #[error("live migration operation_generation must be >= 1")]
    InvalidOperationGeneration,
    #[error("source Pod identity (name/IP) is missing for environment {0}")]
    MissingSourcePod(String),
    #[error("background replica sync failed: {0}")]
    ReplicaSyncFailed(StorageSyncError),
    #[error("enabling temporary DRBD allow-two-primaries failed: {0}")]
    DualPrimaryEnableFailed(StorageSyncError),
    #[error("creating or waiting for target receive-migration Pod failed: {0}")]
    TargetPodPrepareFailed(String),
    #[error("source SendMigration failed before commit (source still running): {0}")]
    SourceSendPreflightFailed(String),
    #[error("live migration failed after commit (target did not confirm receipt): {0}")]
    TargetReceiveFailed(String),
    #[error("atomic backend cutover failed: {0}")]
    CutoverFailed(String),
}

impl LiveMigrationWorkflowError {
    pub fn audit_reason(&self) -> String {
        match self {
            Self::Preflight(err) => err.audit_reason(),
            Self::FilesystemStorageLayoutUnsupported { .. } => {
                "live_migration_requires_block_layout".to_owned()
            }
            Self::NotRunning { state, .. } => format!("live_migration_not_running:{state}"),
            Self::InvalidOperationGeneration => "invalid_operation_generation".to_owned(),
            Self::MissingSourcePod(_) => "missing_source_pod".to_owned(),
            Self::ReplicaSyncFailed(StorageSyncError::NotConfigured) => {
                "storage_replica_sync_not_configured".to_owned()
            }
            Self::ReplicaSyncFailed(StorageSyncError::Timeout { .. }) => {
                "replica_sync_timeout".to_owned()
            }
            Self::ReplicaSyncFailed(_) => "replica_sync_failed".to_owned(),
            Self::DualPrimaryEnableFailed(_) => "dual_primary_enable_failed".to_owned(),
            Self::TargetPodPrepareFailed(_) => "target_receive_pod_failed".to_owned(),
            Self::SourceSendPreflightFailed(_) => "source_send_preflight_failed".to_owned(),
            Self::TargetReceiveFailed(_) => "target_receive_failed".to_owned(),
            Self::CutoverFailed(_) => "atomic_cutover_failed".to_owned(),
        }
    }
}

/// Pure fail-closed preflight validator for Phase 2 live migration.
pub fn validate_live_preflight(
    env: &LiveMigrationEnvironmentSnapshot,
    target: &TargetNodePreflight,
) -> Result<(), LiveMigrationWorkflowError> {
    validate_preflight(&env.base, target)?;
    if env.base.runtime_profile != RUNTIME_PROFILE_STANDARD {
        return Err(LiveMigrationWorkflowError::Preflight(
            MigrationError::UnsupportedRuntimeProfile {
                profile: env.base.runtime_profile.clone(),
            },
        ));
    }
    if env.storage_layout != StandardStorageLayout::Block {
        return Err(
            LiveMigrationWorkflowError::FilesystemStorageLayoutUnsupported {
                layout: env.storage_layout,
            },
        );
    }
    if env.base.state != "running" || env.base.desired_state != "running" {
        return Err(LiveMigrationWorkflowError::NotRunning {
            state: env.base.state.clone(),
            desired_state: env.base.desired_state.clone(),
        });
    }
    if env.operation_generation == 0 {
        return Err(LiveMigrationWorkflowError::InvalidOperationGeneration);
    }
    if env.source_pod_name.trim().is_empty() || env.source_pod_ip.trim().is_empty() {
        return Err(LiveMigrationWorkflowError::MissingSourcePod(
            env.base.environment_id.clone(),
        ));
    }
    Ok(())
}

/// Abstract backend operations invoked by [`run_live_migration`], allowing
/// deterministic unit testing of every stage, failure, and rollback path.
pub trait LiveMigrationBackend: Send + Sync {
    /// Load environment, storage layout, source Pod identity, and target node
    /// preflight state.
    fn load_live_preflight<'a>(
        &'a self,
        environment_id: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<
        'a,
        Result<(LiveMigrationEnvironmentSnapshot, TargetNodePreflight), LiveMigrationWorkflowError>,
    >;

    /// Stage 3: Deterministic target receive-migration Pod name planned before
    /// Pod creation so a Stage 3 timeout or failure can always clean up a
    /// partially created target Pod before disabling dual-primary.
    fn planned_target_pod_name(&self, env: &LiveMigrationEnvironmentSnapshot) -> String {
        deterministic_target_pod_name(&env.base.environment_id, env.operation_generation)
    }

    /// Stage 3: Create the VAP-admitted raw Block `receive-migration` target
    /// Pod on `target_node` (via `nodeAffinity`, never `pod.spec.nodeName`)
    /// and wait for host-observed `vm-migrate-record {"event":"listening"}`.
    fn create_target_receive_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<TargetReceivePodReady, String>>;

    /// Stage 4: Invoke source `pod-runtime` `SendMigration(target_pod_ip, mTLS_pin)`.
    fn invoke_source_send_migration<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> BoxFuture<'a, Result<SourceSendOutcome, String>>;

    /// Stage 5a: Wait for target `vm-migrate-record {"event":"received"}` and
    /// post-receive `rebind-ok` / Ready confirmation.
    fn wait_for_target_received_and_rebound<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Stage 5b: Atomically flip `sandbox_environment_backend` (and Pod-scoped
    /// workspace binding) to `target` and update the coordinator tailnet
    /// endpoint.
    fn commit_atomic_cutover<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Delete the source Pod and wait absent so it releases DRBD primary.
    fn delete_source_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Best-effort cleanup of a failed or aborted target Pod.
    fn delete_target_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target_pod_name: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Record the `sandbox.migrated` audit event.
    fn record_audit<'a>(&'a self, event: &'a SandboxMigratedAuditEvent) -> BoxFuture<'a, ()>;
}

async fn cleanup_pre_cutover_failure(
    backend: &dyn LiveMigrationBackend,
    storage_sync: &dyn StorageReplicaSyncClient,
    env: &LiveMigrationEnvironmentSnapshot,
    target_node: &str,
    target_pod_name: Option<&str>,
    dual_primary_enabled: bool,
) {
    if let Some(pod_name) = target_pod_name
        && let Err(err) = backend.delete_target_pod(env, pod_name).await
    {
        tracing::warn!(
            environment_id = %env.base.environment_id,
            target_pod = pod_name,
            error = %err,
            "live-migration rollback: failed to delete target Pod"
        );
    }
    if dual_primary_enabled
        && let Err(err) = storage_sync
            .disable_dual_primary(
                &env.base.namespace,
                &env.base.pvc_name,
                env.operation_generation,
            )
            .await
    {
        tracing::warn!(
            environment_id = %env.base.environment_id,
            error = %err,
            "live-migration rollback: failed to disable DRBD allow-two-primaries (hard TTL reconciler will sweep)"
        );
    }
    if let Err(err) = storage_sync
        .remove_replica(&env.base.namespace, &env.base.pvc_name, target_node)
        .await
    {
        tracing::warn!(
            environment_id = %env.base.environment_id,
            target_node,
            error = %err,
            "live-migration rollback: failed to remove target DRBD replica"
        );
    }
}

/// Deterministic Kubernetes Pod name for a Stage 3 receive-migration target
/// Pod so Stage 3 failure cleanup never loses track of a partially created Pod.
pub fn deterministic_target_pod_name(environment_id: &str, operation_generation: u64) -> String {
    let sanitized: String = environment_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let suffix = format!("-g{operation_generation}");
    let max_prefix = 63_usize.saturating_sub("cw-mig-".len() + suffix.len());
    let prefix = sanitized
        .trim_matches('-')
        .chars()
        .take(max_prefix)
        .collect::<String>();
    let prefix = prefix.trim_end_matches('-');
    if prefix.is_empty() {
        format!("cw-mig-env{suffix}")
    } else {
        format!("cw-mig-{prefix}{suffix}")
    }
}

/// Bounded retry schedule for Stage 5b `commit_atomic_cutover` after the
/// target VM has already resumed execution and become authoritative.
const COMMIT_CUTOVER_MAX_ATTEMPTS: u32 = 3;
const COMMIT_CUTOVER_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Execute the full 6-stage Phase 2 Cloud Hypervisor live-migration workflow
/// with fail-closed rollback, split-brain safety, and guaranteed
/// `allow-two-primaries` teardown on every exit path (#8023).
pub async fn run_live_migration(
    backend: &dyn LiveMigrationBackend,
    storage_sync: &dyn StorageReplicaSyncClient,
    params: &LiveMigrationParams,
) -> Result<MigrationResult, LiveMigrationWorkflowError> {
    if !is_valid_target_node_name(&params.target_node) {
        let err = LiveMigrationWorkflowError::Preflight(MigrationError::InvalidTargetNode(
            params.target_node.clone(),
        ));
        record_aborted_audit(
            backend,
            &params.environment_id,
            "",
            &params.target_node,
            0,
            &err,
            &params.actor_user_id,
        )
        .await;
        return Err(err);
    }

    // Preflight
    let (env, target) = match backend
        .load_live_preflight(&params.environment_id, &params.target_node)
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            record_aborted_audit(
                backend,
                &params.environment_id,
                "",
                &params.target_node,
                0,
                &err,
                &params.actor_user_id,
            )
            .await;
            return Err(err);
        }
    };
    if let Err(err) = validate_live_preflight(&env, &target) {
        record_aborted_audit(
            backend,
            &env.base.environment_id,
            &env.base.source_node,
            &params.target_node,
            0,
            &err,
            &params.actor_user_id,
        )
        .await;
        return Err(err);
    }

    // Stage 1: Background DRBD replica sync to target node (`UpToDate`).
    if let Err(sync_err) = storage_sync
        .add_replica(&env.base.namespace, &env.base.pvc_name, &params.target_node)
        .await
    {
        let err = LiveMigrationWorkflowError::ReplicaSyncFailed(sync_err);
        record_aborted_audit(
            backend,
            &env.base.environment_id,
            &env.base.source_node,
            &params.target_node,
            0,
            &err,
            &params.actor_user_id,
        )
        .await;
        return Err(err);
    }
    if let Err(sync_err) = wait_for_replica_up_to_date(
        storage_sync,
        &env.base.namespace,
        &env.base.pvc_name,
        &params.target_node,
        params.sync_timeout,
        params.sync_poll_interval,
    )
    .await
    {
        cleanup_pre_cutover_failure(
            backend,
            storage_sync,
            &env,
            &params.target_node,
            None,
            false,
        )
        .await;
        let err = LiveMigrationWorkflowError::ReplicaSyncFailed(sync_err);
        record_aborted_audit(
            backend,
            &env.base.environment_id,
            &env.base.source_node,
            &params.target_node,
            0,
            &err,
            &params.actor_user_id,
        )
        .await;
        return Err(err);
    }

    // Stage 2: Enable time-bounded DRBD `allow-two-primaries` on this single PVC.
    let dual_primary_ttl = clamp_dual_primary_ttl(params.dual_primary_ttl.map(|d| d.as_secs()));
    if let Err(dp_err) = storage_sync
        .enable_dual_primary(
            &env.base.namespace,
            &env.base.pvc_name,
            env.operation_generation,
            dual_primary_ttl,
        )
        .await
    {
        cleanup_pre_cutover_failure(
            backend,
            storage_sync,
            &env,
            &params.target_node,
            None,
            false,
        )
        .await;
        let err = LiveMigrationWorkflowError::DualPrimaryEnableFailed(dp_err);
        record_aborted_audit(
            backend,
            &env.base.environment_id,
            &env.base.source_node,
            &params.target_node,
            0,
            &err,
            &params.actor_user_id,
        )
        .await;
        return Err(err);
    }

    // Stage 3: Compute deterministic target Pod name before creating the
    // target Pod (`receive-migration`) so a Stage 3 timeout or failure never
    // leaks the target Pod or strands DRBD in dual-primary.
    let planned_target_pod_name = backend.planned_target_pod_name(&env);
    let target_pod = match backend
        .create_target_receive_pod(&env, &params.target_node)
        .await
    {
        Ok(ready) => ready,
        Err(detail) => {
            cleanup_pre_cutover_failure(
                backend,
                storage_sync,
                &env,
                &params.target_node,
                Some(&planned_target_pod_name),
                true,
            )
            .await;
            let err = LiveMigrationWorkflowError::TargetPodPrepareFailed(detail);
            record_aborted_audit(
                backend,
                &env.base.environment_id,
                &env.base.source_node,
                &params.target_node,
                0,
                &err,
                &params.actor_user_id,
            )
            .await;
            return Err(err);
        }
    };

    // Stage 4: Invoke source `pod-runtime` `SendMigration(target_pod_ip, mTLS_pin)`.
    let pause_started = Instant::now();
    match backend
        .invoke_source_send_migration(&env, &target_pod)
        .await
    {
        Ok(SourceSendOutcome::Sent { .. } | SourceSendOutcome::AbortedPostCommit { .. }) => {
            // Point of no return crossed on source: target is authoritative
            // ONLY if it confirms `received` + `rebind-ok` in Stage 5.
        }
        Ok(SourceSendOutcome::PreflightFailed { reason }) => {
            cleanup_pre_cutover_failure(
                backend,
                storage_sync,
                &env,
                &params.target_node,
                Some(&target_pod.pod_name),
                true,
            )
            .await;
            let err = LiveMigrationWorkflowError::SourceSendPreflightFailed(reason);
            record_aborted_audit(
                backend,
                &env.base.environment_id,
                &env.base.source_node,
                &params.target_node,
                0,
                &err,
                &params.actor_user_id,
            )
            .await;
            return Err(err);
        }
        Err(detail) => {
            cleanup_pre_cutover_failure(
                backend,
                storage_sync,
                &env,
                &params.target_node,
                Some(&target_pod.pod_name),
                true,
            )
            .await;
            let err = LiveMigrationWorkflowError::SourceSendPreflightFailed(detail);
            record_aborted_audit(
                backend,
                &env.base.environment_id,
                &env.base.source_node,
                &params.target_node,
                0,
                &err,
                &params.actor_user_id,
            )
            .await;
            return Err(err);
        }
    }

    // Stage 5: Confirm target `vm-migrate-record {"event":"received"}` + `rebind-ok`,
    // then atomically flip `sandbox_environment_backend` + tailnet endpoint and
    // delete the source Pod.
    if let Err(detail) = backend
        .wait_for_target_received_and_rebound(&env, &target_pod)
        .await
    {
        let pause_ms = u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        cleanup_pre_cutover_failure(
            backend,
            storage_sync,
            &env,
            &params.target_node,
            Some(&target_pod.pod_name),
            true,
        )
        .await;
        let err = LiveMigrationWorkflowError::TargetReceiveFailed(detail);
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: env.base.environment_id.clone(),
                source_node: env.base.source_node.clone(),
                target_node: params.target_node.clone(),
                pause_duration_ms: pause_ms,
                outcome: MigrationOutcome::RolledBack,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    // Stage 5b: Point of no return has been crossed — the target VM has resumed
    // and is actively writing to DRBD on `target_node` while the source VMM has
    // exited. Retry `commit_atomic_cutover` on transient DB errors, and NEVER
    // call `cleanup_pre_cutover_failure` (which would kill the live authoritative
    // target Pod and drop its DRBD replica).
    let mut cutover_err = None;
    for attempt in 1..=COMMIT_CUTOVER_MAX_ATTEMPTS {
        match backend.commit_atomic_cutover(&env, &target_pod).await {
            Ok(()) => {
                cutover_err = None;
                break;
            }
            Err(detail) => {
                tracing::warn!(
                    environment_id = %env.base.environment_id,
                    target_node = %params.target_node,
                    target_pod = %target_pod.pod_name,
                    attempt,
                    max_attempts = COMMIT_CUTOVER_MAX_ATTEMPTS,
                    error = %detail,
                    "post-cutover commit_atomic_cutover failed; retrying without disturbing live target VM"
                );
                cutover_err = Some(detail);
                if attempt < COMMIT_CUTOVER_MAX_ATTEMPTS {
                    tokio::time::sleep(COMMIT_CUTOVER_RETRY_BACKOFF * attempt).await;
                }
            }
        }
    }
    if let Some(detail) = cutover_err {
        let pause_ms = u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::error!(
            environment_id = %env.base.environment_id,
            source_node = %env.base.source_node,
            target_node = %params.target_node,
            target_pod = %target_pod.pod_name,
            error = %detail,
            "commit_atomic_cutover failed after target VM became authoritative; leaving live target Pod and DRBD replica intact for fail-closed recovery"
        );
        let err = LiveMigrationWorkflowError::CutoverFailed(detail);
        backend
            .record_audit(&SandboxMigratedAuditEvent {
                environment_id: env.base.environment_id.clone(),
                source_node: env.base.source_node.clone(),
                target_node: params.target_node.clone(),
                pause_duration_ms: pause_ms,
                outcome: MigrationOutcome::Aborted,
                fallback_reason: Some(err.audit_reason()),
                actor_user_id: params.actor_user_id.clone(),
            })
            .await;
        return Err(err);
    }

    let pause_duration_ms = u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // Stage 6: Delete source Pod, disable `allow-two-primaries`, and remove
    // source DRBD replica returning to `placementCount: 1`.
    let mut warnings = Vec::new();
    if let Err(err) = backend.delete_source_pod(&env).await {
        tracing::warn!(
            environment_id = %env.base.environment_id,
            source_pod = %env.source_pod_name,
            error = %err,
            "live migration committed on target, but deleting source Pod failed"
        );
        warnings.push(format!("source_pod_delete_failed:{err}"));
    }
    if let Err(err) = storage_sync
        .disable_dual_primary(
            &env.base.namespace,
            &env.base.pvc_name,
            env.operation_generation,
        )
        .await
    {
        tracing::warn!(
            environment_id = %env.base.environment_id,
            error = %err,
            "live migration committed on target, but disabling DRBD allow-two-primaries failed"
        );
        warnings.push(format!("disable_dual_primary_failed:{err}"));
    }
    if let Err(err) = storage_sync
        .remove_replica(
            &env.base.namespace,
            &env.base.pvc_name,
            &env.base.source_node,
        )
        .await
    {
        tracing::warn!(
            environment_id = %env.base.environment_id,
            source_node = %env.base.source_node,
            error = %err,
            "live migration committed on target, but removing old source DRBD replica failed"
        );
        warnings.push(format!("source_replica_cleanup_failed:{err}"));
    }

    let cleanup_warning = (!warnings.is_empty()).then(|| warnings.join(";"));
    backend
        .record_audit(&SandboxMigratedAuditEvent {
            environment_id: env.base.environment_id.clone(),
            source_node: env.base.source_node.clone(),
            target_node: params.target_node.clone(),
            pause_duration_ms,
            outcome: MigrationOutcome::Succeeded,
            fallback_reason: cleanup_warning.clone(),
            actor_user_id: params.actor_user_id.clone(),
        })
        .await;

    Ok(MigrationResult {
        environment_id: env.base.environment_id,
        source_node: env.base.source_node,
        target_node: params.target_node.clone(),
        pause_duration_ms,
        cleanup_warning,
    })
}

async fn record_aborted_audit(
    backend: &dyn LiveMigrationBackend,
    environment_id: &str,
    source_node: &str,
    target_node: &str,
    pause_duration_ms: u64,
    err: &LiveMigrationWorkflowError,
    actor_user_id: &Option<String>,
) {
    backend
        .record_audit(&SandboxMigratedAuditEvent {
            environment_id: environment_id.to_owned(),
            source_node: source_node.to_owned(),
            target_node: target_node.to_owned(),
            pause_duration_ms,
            outcome: MigrationOutcome::Aborted,
            fallback_reason: Some(err.audit_reason()),
            actor_user_id: actor_user_id.clone(),
        })
        .await;
}
