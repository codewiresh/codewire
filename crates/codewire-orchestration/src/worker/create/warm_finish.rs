//! Single-pass post-`access_ready` finish for a confirmed inline warm bind
//! (#6790, preserving #3627 / #3684).
//!
//! Right after `CreateClaim` finishes `access_ready` on a fresh warm bind, the
//! ordinary create loop would otherwise execute three full iterations
//! (`StoreBackend` -> `MarkRunning` -> `PublishSetup`), each probing Claim,
//! Sandbox and Pod and running ~12 serial Postgres transactions. Here we confirm
//! runtime identity once (`wait_runtime_identity`, 1 parallel K8s RTT), commit
//! `store_backend` + `creating -> running` + `mark_started` in one fenced
//! Postgres transaction (verifying the bound `pod_uid` and `claim_uid` are still
//! live), emit `daemon_ready` + `publish_setup` in one fenced transaction, and
//! hand `CreateHandover` straight to inline setup. Any mismatch returns
//! `Ok(None)` so the caller falls through cleanly to the ordinary create loop.

use super::super::activity_authority::ActivityAuthority;
use super::super::env_data::load_environment_in;
use super::super::env_log::{PendingEnvironmentLog, emit_environment_logs_batch_in_transaction};
use super::super::workspace_binding::claim_of;
use super::{CreateHandover, DaemonRead, FreshWarmBind, ready_timeout_for_isolation};
use crate::runtime::RuntimeDriver;

/// Confirms `fresh`'s live Claim -> Sandbox -> Pod readiness once and commits
/// `StoreBackend`, `MarkRunning`, and `PublishSetup` without redundant create
/// loop probes. Returns `Ok(None)` if the live database state diverged from
/// `fresh`, letting the caller fall back to the normal create loop.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %fresh.runtime.environment.id))]
pub(super) async fn finish_fresh_warm_bind_inline(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    mut fresh: FreshWarmBind,
    proven_pod_uid: String,
    daemon_read: Option<DaemonRead>,
) -> anyhow::Result<Option<CreateHandover>> {
    let env_id = fresh.runtime.environment.id.clone();
    if fresh.runtime.environment.state != "creating" || !fresh.runtime.environment.never_ran {
        return Ok(None);
    }
    let backend_for_claim = super::super::env_data::BackendRow {
        namespace: fresh.runtime.namespace.clone(),
        claim_name: fresh.runtime.claim_name.clone(),
        claim_uid: fresh.runtime.claim_uid.clone(),
        pod_ip: fresh.runtime.pod_ip.clone(),
        pod_name: fresh.runtime.pod_name.clone(),
        setup_phase: 0,
        setup_complete: false,
        setup_error: String::new(),
        pod_uid: Some(fresh.runtime.pod_uid.clone()),
        workspace_pvc_uid: None,
    };
    let claim = claim_of(
        &fresh.runtime.environment,
        &backend_for_claim,
        authority.operation_generation(),
    );
    // Preserve #3627: `early_bind` required `bind_ready` (labels converged),
    // not Claim/Sandbox/Pod Ready. Confirm full readiness on the exact bound
    // chain before transitioning to `running`.
    authority
        .run_while_authoritative_for_states(
            &["creating"],
            runtime.wait_runtime_identity(
                &claim,
                &fresh.chain,
                ready_timeout_for_isolation(&fresh.runtime.environment.isolation_tier),
            ),
        )
        .await?;

    // Single fenced transaction: verify the environment row and live bound Pod
    // still match `fresh`, store `pod_ip`/`pod_name`, transition
    // `creating -> running`, mark `started_at`, and emit all four phase logs +
    // lifecycle journal rows atomically.
    let mut tx = authority.pool().begin().await?;
    authority
        .lock_transaction_for_states(&mut tx, &["creating"])
        .await?;
    let current_env = load_environment_in(&mut tx, &env_id).await?;
    if current_env != fresh.runtime.environment {
        tx.commit().await?;
        return Ok(None);
    }
    let updated_backend = sqlx::query(
        r#"UPDATE sandbox_environment_backend
              SET pod_ip = $1, pod_name = $2
            WHERE environment_id = $3
              AND namespace = $4
              AND sandbox_claim_uid = $5
              AND pod_uid = $6"#,
    )
    .bind(&fresh.runtime.pod_ip)
    .bind(&fresh.runtime.pod_name)
    .bind(&env_id)
    .bind(&fresh.runtime.namespace)
    .bind(&fresh.runtime.claim_uid)
    .bind(&fresh.runtime.pod_uid)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated_backend != 1 {
        tx.commit().await?;
        return Ok(None);
    }

    let transition_meta = serde_json::json!({
        "kind": "state_transition",
        "from": "creating",
        "to": "running",
    });
    let started_meta = serde_json::json!({ "kind": "started_at" });
    sqlx::query(
        r#"WITH env_upd AS (
               UPDATE environments
                  SET state = 'running',
                      state_changed_at = NOW(),
                      started_at = NOW(),
                      stopped_at = NULL,
                      last_activity_at = NOW(),
                      error_reason = NULL,
                      error_code = NULL,
                      restart_pending_cause = NULL
                WHERE id = $1 AND state = 'creating'
               RETURNING id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT v.id, e.id, v.phase, v.status, v.message, v.metadata
                 FROM env_upd e
                 CROSS JOIN (VALUES
                     ($2, 'store_backend', 'completed', 'Backend updated', NULL::jsonb),
                     ($3, 'lifecycle_transition', 'completed', 'state transition creating -> running', $6::jsonb),
                     ($4, 'lifecycle_checkpoint', 'completed', 'started timestamp recorded', $7::jsonb),
                     ($5, 'mark_running', 'completed', 'Sandbox running', NULL::jsonb)
                 ) AS v(id, phase, status, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, 'lifecycle_service', j.phase, 'completed',
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN (VALUES
                     ($8, 'transition', 'lifecycle_transition', 'creating', 'running', NULL,
                      'state transition creating -> running', $6::jsonb),
                     ($9, 'checkpoint', 'lifecycle_checkpoint', NULL, NULL, 'started_at',
                      'started timestamp recorded', $7::jsonb)
                 ) AS j(id, kind, phase, from_state, to_state, checkpoint, reason, metadata)
           )
           SELECT pg_notify('environment_logs', id) FROM env_upd"#,
    )
    .bind(&env_id)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(&transition_meta)
    .bind(&started_meta)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    fresh.runtime.entered_running();

    let daemon = match daemon_read {
        Some(read) => read.finish().await,
        None => None,
    };
    let mut defaults_generation = None;
    let mut daemon_msg_meta = None;
    if let Some(daemon) = daemon {
        defaults_generation = daemon.defaults_generation;
        daemon_msg_meta = Some(super::super::setup::daemon_ready_log(&daemon));
    }
    let mut tx = authority.pool().begin().await?;
    authority
        .lock_transaction_for_states(&mut tx, &["running"])
        .await?;
    let mut logs = Vec::with_capacity(2);
    if let Some((message, metadata)) = daemon_msg_meta.as_ref() {
        logs.push(PendingEnvironmentLog {
            phase: "daemon_ready",
            status: "completed",
            message,
            metadata: Some(metadata.clone()),
        });
    }
    logs.push(PendingEnvironmentLog {
        phase: "publish_setup",
        status: "completed",
        message: "",
        metadata: None,
    });
    emit_environment_logs_batch_in_transaction(&mut tx, &env_id, &logs).await?;
    tx.commit().await?;

    Ok(Some(CreateHandover {
        runtime: fresh.runtime,
        proven_pod_uid: Some(proven_pod_uid),
        defaults_generation,
        pod_marks: None,
    }))
}
