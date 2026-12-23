//! Live Kubernetes + `pods/exec` implementation of [`LiveMigrationBackend`]
//! for Phase 2 Cloud Hypervisor TCP live migration on `standard` raw Block
//! PVCs (#8023, Slices 2B–2C).

use std::sync::Mutex;
use std::time::Duration;

use codewire_orchestration_core::sandbox::direct_pool::{
    DIRECT_SLOT_PREFIX, LiveMigrationTargetSpec, configure_live_migration_target_pod,
};
use k8s_openapi::api::core::v1::Pod;
use kube::Api;
use kube::api::PostParams;
use sha2::{Digest as _, Sha256};
use sqlx::FromRow;

use super::audit::SandboxMigratedAuditEvent;
use super::engine::{MigrationError, TargetNodePreflight};
use super::live::{
    LiveMigrationBackend, LiveMigrationEnvironmentSnapshot, LiveMigrationWorkflowError,
    SourceSendOutcome, TargetReceivePodReady, VmMigrateRecord, deterministic_target_pod_name,
    parse_migrate_record_lines,
};
use super::pki::EphemeralLiveMigrationPki;
use super::{
    MIGRATION_RESTORE_STATES, Phase1MigrationBackend, record_sandbox_migrated_audit, storage_sync,
};
use crate::runtime::Placement;
use crate::worker::WorkerContext;
use crate::worker::activity_authority::ActivityAuthority;
use crate::worker::env_data::{load_backend_row, load_environment};
use crate::worker::lifecycle::{DELETED_TIMEOUT, direct};

const TARGET_POD_RUNNING_TIMEOUT: Duration = Duration::from_secs(90);
const TARGET_LISTENING_TIMEOUT: Duration = Duration::from_secs(60);
const SOURCE_SEND_TIMEOUT: Duration = Duration::from_secs(180);
const TARGET_RECEIVED_TIMEOUT: Duration = Duration::from_secs(60);
const LIVE_MIGRATION_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Derives a deterministic, VAP-admitted `cw-dpool-<pool_suffix>-<hex8>`
/// target Pod slot name that is guaranteed distinct from `source_pod_name`.
/// Falls back to [`deterministic_target_pod_name`] when `source_pod_name` does
/// not follow the `cw-dpool-*` slot convention.
pub(super) fn derive_migration_target_slot_name(
    source_pod_name: &str,
    environment_id: &str,
    operation_generation: u64,
) -> String {
    if source_pod_name.starts_with(DIRECT_SLOT_PREFIX)
        && let Some((prefix, rand8)) = source_pod_name.rsplit_once('-')
        && rand8.len() == 8
        && rand8
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        let mut hasher = Sha256::new();
        hasher.update(environment_id.as_bytes());
        hasher.update(b":");
        hasher.update(operation_generation.to_be_bytes());
        hasher.update(b":");
        hasher.update(source_pod_name.as_bytes());
        let digest = hasher.finalize();
        let mut b = [digest[0], digest[1], digest[2], digest[3]];
        let mut candidate = format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]);
        if candidate == rand8 {
            b[3] ^= 0xff;
            candidate = format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]);
        }
        return format!("{prefix}-{candidate}");
    }
    deterministic_target_pod_name(environment_id, operation_generation)
}

/// Evaluates parsed target Pod logs for Stage 3 (`listening` vs `receive-failed`).
fn classify_target_listening(records: &[VmMigrateRecord]) -> Option<Result<u16, String>> {
    if let Some(VmMigrateRecord::Listening { port, .. }) = records
        .iter()
        .find(|r| matches!(r, VmMigrateRecord::Listening { .. }))
    {
        return Some(Ok(*port));
    }
    if let Some(VmMigrateRecord::ReceiveFailed { reason, .. }) = records
        .iter()
        .find(|r| matches!(r, VmMigrateRecord::ReceiveFailed { .. }))
    {
        return Some(Err(format!("target Pod reported receive-failed: {reason}")));
    }
    None
}

/// Evaluates parsed source Pod logs for Stage 4 (`sent` / `send-failed` / `send-aborted`).
fn classify_source_send(records: &[VmMigrateRecord]) -> Option<SourceSendOutcome> {
    if let Some(VmMigrateRecord::Sent { bytes_sent, .. }) = records
        .iter()
        .find(|r| matches!(r, VmMigrateRecord::Sent { .. }))
    {
        return Some(SourceSendOutcome::Sent {
            bytes_sent: *bytes_sent,
        });
    }
    if let Some(VmMigrateRecord::SendAborted { reason, .. }) = records
        .iter()
        .find(|r| matches!(r, VmMigrateRecord::SendAborted { .. }))
    {
        return Some(SourceSendOutcome::AbortedPostCommit {
            reason: reason.clone(),
        });
    }
    if let Some(VmMigrateRecord::SendFailed { reason, .. }) = records
        .iter()
        .find(|r| matches!(r, VmMigrateRecord::SendFailed { .. }))
    {
        return Some(SourceSendOutcome::PreflightFailed {
            reason: reason.clone(),
        });
    }
    None
}

/// Evaluates parsed target Pod logs for Stage 5a (`received` vs `receive-failed`).
fn classify_target_received(records: &[VmMigrateRecord]) -> Option<Result<(), String>> {
    if records
        .iter()
        .any(|r| matches!(r, VmMigrateRecord::Received { .. }))
    {
        return Some(Ok(()));
    }
    if let Some(VmMigrateRecord::ReceiveFailed { reason, .. }) = records
        .iter()
        .find(|r| matches!(r, VmMigrateRecord::ReceiveFailed { .. }))
    {
        return Some(Err(format!("target Pod reported receive-failed: {reason}")));
    }
    None
}

pub(super) struct LiveMigrationWorkerBackend<'a> {
    ctx: &'a WorkerContext,
    ephemeral_pki: Mutex<Option<EphemeralLiveMigrationPki>>,
}

impl<'a> LiveMigrationWorkerBackend<'a> {
    pub(super) fn new(ctx: &'a WorkerContext) -> Self {
        Self {
            ctx,
            ephemeral_pki: Mutex::new(None),
        }
    }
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

    async fn create_target_receive_pod_inner(
        &self,
        env: &LiveMigrationEnvironmentSnapshot,
        target_node: &str,
    ) -> Result<TargetReceivePodReady, String> {
        let kube = self
            .ctx
            .kube
            .as_ref()
            .ok_or_else(|| "Kubernetes client unavailable".to_owned())?;
        let runtime = self
            .ctx
            .require_runtime()
            .map_err(|e| format!("runtime driver unavailable: {e:#}"))?;
        let env_row = load_environment(&self.ctx.pool, &env.base.environment_id)
            .await
            .map_err(|e| format!("load environment for live migration target Pod: {e}"))?;
        let backend_row = load_backend_row(&self.ctx.pool, &env.base.environment_id)
            .await
            .map_err(|e| format!("load backend row for live migration target Pod: {e}"))?;
        let authority = ActivityAuthority::capture(
            &self.ctx.pool,
            &env.base.environment_id,
            env_row.operation_generation,
        )
        .await
        .map_err(|e| format!("capture authority for live migration target Pod: {e}"))?;

        let source_pvc_name = backend_row
            .workspace_pvc_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&env.base.pvc_name);
        let source_pvc_uid = backend_row
            .workspace_pvc_uid
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();

        let target_slot_name = derive_migration_target_slot_name(
            &env.source_pod_name,
            &env.base.environment_id,
            env.operation_generation,
        );
        let placeholder_pvc_name = format!("{target_slot_name}-workspace");

        let pki = EphemeralLiveMigrationPki::generate(env.operation_generation)?;
        let receive_json = pki.target_receive_staging_json()?;
        let source_peer_cert_sha256 = pki.source_cert_sha256.clone();
        let target_cert_sha256 = pki.target_cert_sha256.clone();
        *self
            .ephemeral_pki
            .lock()
            .map_err(|_| "live migration PKI lock poisoned".to_owned())? = Some(pki);

        let slot = direct::DirectSlotAnchor {
            ns: &env.base.namespace,
            slot_name: &target_slot_name,
            pvc_name: &placeholder_pvc_name,
            pvc_uid: source_pvc_uid,
            target_node: Some(target_node),
        };
        let mut prepared = direct::render_and_prepare_direct_slot(
            self.ctx,
            kube,
            runtime,
            &env_row,
            &slot,
            &authority,
            MIGRATION_RESTORE_STATES,
            None,
            None,
            None,
        )
        .await
        .map_err(|e| format!("render live migration target Pod {target_slot_name}: {e:#}"))?;

        let migration_port = codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT;
        configure_live_migration_target_pod(
            &mut prepared.objects.pod,
            &LiveMigrationTargetSpec {
                target_node,
                source_pvc_name,
                operation_generation: env.operation_generation,
                migration_port,
                source_peer_cert_sha256: Some(&source_peer_cert_sha256),
            },
        )
        .map_err(|e| format!("configure live migration target Pod {target_slot_name}: {e:#}"))?;

        let placement = Placement::new(&env.base.namespace);
        runtime
            .ensure_direct_access(&placement, &prepared.intent)
            .await
            .map_err(|e| format!("ensure direct access for live migration target Pod: {e:#}"))?;

        let pods_api: Api<Pod> = Api::namespaced(kube.clone(), &env.base.namespace);
        let created = pods_api
            .create(&PostParams::default(), &prepared.objects.pod)
            .await
            .map_err(|e| format!("create live migration target Pod {target_slot_name}: {e}"))?;
        let target_pod_uid = created
            .metadata
            .uid
            .filter(|u| !u.is_empty())
            .ok_or_else(|| format!("created target Pod {target_slot_name} missing UID"))?;

        let target_pod_ip = wait_for_target_pod_running(
            &pods_api,
            &target_slot_name,
            &target_pod_uid,
            target_node,
            TARGET_POD_RUNNING_TIMEOUT,
        )
        .await?;

        runtime
            .stage_live_migration_receive(&placement, &target_slot_name, &receive_json)
            .await
            .map_err(|e| {
                format!("stage live migration receive mTLS bundle on {target_slot_name}: {e:#}")
            })?;

        let bound_port = wait_for_target_listening(
            &pods_api,
            &target_slot_name,
            env.operation_generation,
            TARGET_LISTENING_TIMEOUT,
        )
        .await?;

        Ok(TargetReceivePodReady {
            pod_name: target_slot_name,
            pod_uid: target_pod_uid,
            pod_ip: target_pod_ip,
            migration_port: bound_port,
            target_cert_sha256,
        })
    }

    async fn invoke_source_send_migration_inner(
        &self,
        env: &LiveMigrationEnvironmentSnapshot,
        target: &TargetReceivePodReady,
    ) -> Result<SourceSendOutcome, String> {
        let kube = self
            .ctx
            .kube
            .as_ref()
            .ok_or_else(|| "Kubernetes client unavailable".to_owned())?;
        let runtime = self
            .ctx
            .require_runtime()
            .map_err(|e| format!("runtime driver unavailable: {e:#}"))?;
        let send_json = {
            let guard = self
                .ephemeral_pki
                .lock()
                .map_err(|_| "live migration PKI lock poisoned".to_owned())?;
            let pki = guard.as_ref().ok_or_else(|| {
                "ephemeral live migration PKI missing before source SendMigration".to_owned()
            })?;
            pki.source_send_staging_json(&target.pod_ip, target.migration_port)?
        };

        let placement = Placement::new(&env.base.namespace);
        runtime
            .stage_live_migration_send(&placement, &env.source_pod_name, &send_json)
            .await
            .map_err(|e| {
                format!(
                    "stage live migration send request on source Pod {}: {e:#}",
                    env.source_pod_name
                )
            })?;

        let pods_api: Api<Pod> = Api::namespaced(kube.clone(), &env.base.namespace);
        wait_for_source_send_outcome(
            &pods_api,
            &env.source_pod_name,
            env.operation_generation,
            SOURCE_SEND_TIMEOUT,
        )
        .await
    }

    async fn wait_for_target_received_and_rebound_inner(
        &self,
        env: &LiveMigrationEnvironmentSnapshot,
        target: &TargetReceivePodReady,
    ) -> Result<(), String> {
        let kube = self
            .ctx
            .kube
            .as_ref()
            .ok_or_else(|| "Kubernetes client unavailable".to_owned())?;
        let pods_api: Api<Pod> = Api::namespaced(kube.clone(), &env.base.namespace);
        wait_for_target_received(
            &pods_api,
            &target.pod_name,
            env.operation_generation,
            TARGET_RECEIVED_TIMEOUT,
        )
        .await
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

        if let Some(runtime) = self.ctx.runtime.as_deref() {
            runtime.invalidate_environment_attestation(
                Some(&env.base.namespace),
                &env.base.environment_id,
            );
            runtime.invalidate_pod_name_attestation(&env.base.namespace, &env.source_pod_name);
        }
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(&env.base.environment_id);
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

    fn planned_target_pod_name(&self, env: &LiveMigrationEnvironmentSnapshot) -> String {
        derive_migration_target_slot_name(
            &env.source_pod_name,
            &env.base.environment_id,
            env.operation_generation,
        )
    }

    fn create_target_receive_pod<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target_node: &'a str,
    ) -> storage_sync::BoxFuture<'a, Result<TargetReceivePodReady, String>> {
        Box::pin(self.create_target_receive_pod_inner(env, target_node))
    }

    fn invoke_source_send_migration<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> storage_sync::BoxFuture<'a, Result<SourceSendOutcome, String>> {
        Box::pin(self.invoke_source_send_migration_inner(env, target))
    }

    fn wait_for_target_received_and_rebound<'a>(
        &'a self,
        env: &'a LiveMigrationEnvironmentSnapshot,
        target: &'a TargetReceivePodReady,
    ) -> storage_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(self.wait_for_target_received_and_rebound_inner(env, target))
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

async fn wait_for_target_pod_running(
    pods_api: &Api<Pod>,
    pod_name: &str,
    expected_uid: &str,
    expected_node: &str,
    timeout: Duration,
) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let pod = pods_api
            .get(pod_name)
            .await
            .map_err(|e| format!("read target Pod {pod_name}: {e}"))?;
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        if uid != expected_uid {
            return Err(format!(
                "target Pod {pod_name} UID changed ({uid:?} != {expected_uid:?})"
            ));
        }
        let phase = pod
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .unwrap_or_default();
        if matches!(phase, "Failed" | "Succeeded") {
            return Err(format!(
                "target Pod {pod_name} exited prematurely in phase {phase}"
            ));
        }
        let pod_ip = pod
            .status
            .as_ref()
            .and_then(|s| s.pod_ip.as_deref())
            .map(str::trim)
            .filter(|ip| !ip.is_empty());
        let workspace_running = pod
            .status
            .as_ref()
            .and_then(|s| s.container_statuses.as_ref())
            .is_some_and(|statuses| {
                statuses.iter().any(|cs| {
                    cs.name == "workspace"
                        && cs
                            .state
                            .as_ref()
                            .and_then(|st| st.running.as_ref())
                            .is_some()
                })
            });
        if phase == "Running"
            && workspace_running
            && let Some(ip) = pod_ip
        {
            let actual_node = pod
                .spec
                .as_ref()
                .and_then(|s| s.node_name.as_deref())
                .unwrap_or_default();
            if actual_node != expected_node {
                return Err(format!(
                    "target Pod {pod_name} scheduled on {actual_node:?} instead of {expected_node:?}"
                ));
            }
            return Ok(ip.to_owned());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for target Pod {pod_name} workspace container to reach Running"
            ));
        }
        tokio::time::sleep(LIVE_MIGRATION_POLL_INTERVAL).await;
    }
}

async fn wait_for_target_listening(
    pods_api: &Api<Pod>,
    pod_name: &str,
    operation_generation: u64,
    timeout: Duration,
) -> Result<u16, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(log) = pods_api.logs(pod_name, &Default::default()).await {
            let records = parse_migrate_record_lines(&log, operation_generation);
            if let Some(outcome) = classify_target_listening(&records) {
                return outcome;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for target Pod {pod_name} vm-migrate-record listening (gen {operation_generation})"
            ));
        }
        tokio::time::sleep(LIVE_MIGRATION_POLL_INTERVAL).await;
    }
}

async fn wait_for_source_send_outcome(
    pods_api: &Api<Pod>,
    pod_name: &str,
    operation_generation: u64,
    timeout: Duration,
) -> Result<SourceSendOutcome, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match pods_api.logs(pod_name, &Default::default()).await {
            Ok(log) => {
                let records = parse_migrate_record_lines(&log, operation_generation);
                if let Some(outcome) = classify_source_send(&records) {
                    return Ok(outcome);
                }
            }
            Err(err) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(format!("read source Pod {pod_name} logs timed out: {err}"));
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for source Pod {pod_name} vm-migrate-record send outcome (gen {operation_generation})"
            ));
        }
        tokio::time::sleep(LIVE_MIGRATION_POLL_INTERVAL).await;
    }
}

async fn wait_for_target_received(
    pods_api: &Api<Pod>,
    pod_name: &str,
    operation_generation: u64,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let log = pods_api
            .logs(pod_name, &Default::default())
            .await
            .map_err(|e| format!("read target Pod {pod_name} logs: {e}"))?;
        let records = parse_migrate_record_lines(&log, operation_generation);
        if let Some(outcome) = classify_target_received(&records) {
            return outcome;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "target Pod {pod_name} did not emit vm-migrate-record received for generation {operation_generation} within {}s",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(LIVE_MIGRATION_POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_slot_name_preserves_vap_pool_prefix_and_avoids_source_collision() {
        let source = "cw-dpool-2000m-8192mi-120gi-62caee4b-be1dbe8a";
        let target = derive_migration_target_slot_name(source, "env-123", 4);
        assert_ne!(target, source);
        assert!(target.starts_with("cw-dpool-2000m-8192mi-120gi-62caee4b-"));
        let suffix = target.rsplit_once('-').unwrap().1;
        assert_eq!(suffix.len(), 8);
        assert!(
            suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        // Deterministic for same inputs, changes across generations.
        assert_eq!(
            target,
            derive_migration_target_slot_name(source, "env-123", 4)
        );
        assert_ne!(
            target,
            derive_migration_target_slot_name(source, "env-123", 5)
        );
    }

    #[test]
    fn log_classifiers_map_listening_send_and_received_records() {
        assert_eq!(
            classify_target_listening(&[VmMigrateRecord::Listening {
                operation_generation: 3,
                port: 7786,
            }]),
            Some(Ok(7786))
        );
        assert!(
            classify_target_listening(&[VmMigrateRecord::ReceiveFailed {
                operation_generation: 3,
                reason: "peer-auth-failed".into(),
            }])
            .unwrap()
            .is_err()
        );
        assert_eq!(
            classify_source_send(&[VmMigrateRecord::Sent {
                operation_generation: 3,
                bytes_sent: 4096,
                bytes_received: 64,
            }]),
            Some(SourceSendOutcome::Sent { bytes_sent: 4096 })
        );
        assert_eq!(
            classify_source_send(&[VmMigrateRecord::SendFailed {
                operation_generation: 3,
                phase: "preflight".into(),
                reason: "peer-auth-failed".into(),
            }]),
            Some(SourceSendOutcome::PreflightFailed {
                reason: "peer-auth-failed".into(),
            })
        );
        assert_eq!(
            classify_source_send(&[VmMigrateRecord::SendAborted {
                operation_generation: 3,
                phase: "stop-and-copy".into(),
                reason: "tunnel-io-failed".into(),
            }]),
            Some(SourceSendOutcome::AbortedPostCommit {
                reason: "tunnel-io-failed".into(),
            })
        );
        assert_eq!(
            classify_target_received(&[VmMigrateRecord::Received {
                operation_generation: 3,
                bytes_received: 4096,
                bytes_sent: 64,
            }]),
            Some(Ok(()))
        );
    }
}
