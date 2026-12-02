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
use super::super::workspace_binding::claim_of;
use super::{CreateHandover, DaemonRead, FreshWarmBind, ready_timeout_for_isolation};
use crate::runtime::RuntimeDriver;

/// Confirms `fresh`'s live Claim -> Sandbox -> Pod readiness once and commits
/// `StoreBackend`, `MarkRunning`, `daemon_ready`, and `PublishSetup` in one
/// fenced Postgres transaction without redundant create loop probes. Returns
/// `Ok(None)` if the live database state diverged from `fresh`, letting the
/// caller fall back to the normal create loop.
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

    // `daemon_read` has been running since `prove_access_fast` succeeded and
    // depends only on the committed binding, not `state = 'running'`. Collect
    // it before opening the transaction so `store_backend`, `mark_running`,
    // `daemon_ready`, and `publish_setup` commit in one fenced transaction.
    let daemon = match daemon_read {
        Some(read) => read.finish().await,
        None => None,
    };
    let mut defaults_generation = None;
    let mut daemon_ready = false;
    let mut daemon_msg_meta = None;
    if let Some(daemon) = daemon {
        daemon_ready = daemon.state == "ready";
        defaults_generation = daemon.defaults_generation;
        daemon_msg_meta = Some(super::super::setup::daemon_ready_log(&daemon));
    }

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
    let mut log_ids = vec![
        uuid::Uuid::new_v4().simple().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().simple().to_string(),
    ];
    let mut log_phases = vec![
        "store_backend",
        "lifecycle_transition",
        "lifecycle_checkpoint",
        "mark_running",
    ];
    let mut log_messages = vec![
        "Backend updated".to_owned(),
        "state transition creating -> running".to_owned(),
        "started timestamp recorded".to_owned(),
        "Sandbox running".to_owned(),
    ];
    let mut log_metadatas = vec![
        None,
        Some(transition_meta.clone()),
        Some(started_meta.clone()),
        None,
    ];
    if let Some((message, metadata)) = daemon_msg_meta {
        let label = if message.is_empty() {
            super::super::env_log::env_phase_label("daemon_ready").to_owned()
        } else {
            message
        };
        log_ids.push(uuid::Uuid::new_v4().simple().to_string());
        log_phases.push("daemon_ready");
        log_messages.push(label);
        log_metadatas.push(Some(metadata));
    }
    log_ids.push(uuid::Uuid::new_v4().simple().to_string());
    log_phases.push("publish_setup");
    log_messages.push(super::super::env_log::env_phase_label("publish_setup").to_owned());
    log_metadatas.push(None);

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
               SELECT l.id, e.id, l.phase, 'completed', l.message, l.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST($2::text[], $3::text[], $4::text[], $5::jsonb[])
                   AS l(id, phase, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, j.actor, j.phase, 'completed',
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN (VALUES
                     ($6, 'transition', 'lifecycle_service', 'lifecycle_transition', 'creating', 'running', NULL,
                      'state transition creating -> running', $9::jsonb),
                     ($7, 'checkpoint', 'lifecycle_service', 'lifecycle_checkpoint', NULL, NULL, 'started_at',
                      'started timestamp recorded', $10::jsonb),
                     ($8, 'checkpoint', 'worker', 'publish_setup', NULL, NULL, 'publish_setup',
                      'Starting setup', NULL::jsonb)
                 ) AS j(id, kind, actor, phase, from_state, to_state, checkpoint, reason, metadata)
           )
           SELECT pg_notify('environment_logs', id) FROM env_upd"#,
    )
    .bind(&env_id)
    .bind(&log_ids)
    .bind(&log_phases)
    .bind(&log_messages)
    .bind(&log_metadatas)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&transition_meta)
    .bind(&started_meta)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    fresh.runtime.entered_running();

    Ok(Some(CreateHandover {
        runtime: fresh.runtime,
        proven_pod_uid: Some(proven_pod_uid),
        defaults_generation,
        daemon_ready,
        pod_marks: None,
    }))
}
