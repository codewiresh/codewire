use std::time::Duration;

use super::super::super::activity_authority::ActivityAuthority;
use super::super::{CreateHandover, ReconciledRuntime};
use super::{DirectCreateCommitEntries, can_fast_path_noop_setup};
use crate::sandbox::direct_pool::{direct_claim_name, store::WarmPoolSlotRow};

pub(in super::super) struct DirectCreateTx3Input {
    pub slot: WarmPoolSlotRow,
    pub proven_pod_uid: String,
    pub gateway_meta: Option<serde_json::Value>,
    pub daemon_ready: bool,
    pub defaults_generation: Option<i64>,
    pub daemon_msg_meta: Option<(String, serde_json::Value)>,
    pub accepted: Option<Duration>,
    pub org_mutation_lease_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Tx3CommitFlags {
    claim_done: bool,
    lease_released: bool,
}

pub(in super::super) struct DirectCreateTx3Outcome {
    pub handover: CreateHandover,
    pub org_mutation_lease_released: bool,
}

pub(in super::super) async fn commit_direct_create_tx3(
    authority: &ActivityAuthority,
    input: DirectCreateTx3Input,
) -> anyhow::Result<DirectCreateTx3Outcome> {
    let env_id = authority.environment_id();
    let claim_name = direct_claim_name(env_id);
    let claim_uid = input.slot.pod_uid.clone();

    let mut tx = authority.pool().begin().await?;
    let mut final_env = authority
        .lock_transaction_for_states_with_env(&mut tx, &["creating"])
        .await?;
    let eligible_noop_setup = can_fast_path_noop_setup(
        &final_env,
        &input.slot.pod_uid,
        &input.proven_pod_uid,
        input.daemon_ready,
        input.defaults_generation,
    );
    let setup_completed_inline: Option<bool> = sqlx::query_scalar(
        r#"WITH eligible AS (
               SELECT b.environment_id,
                      (
                          $7
                          AND b.setup_phase = 0
                          AND NOT b.setup_complete
                          AND b.setup_owner_generation IS NULL
                          AND b.setup_owner_activity_id IS NULL
                          AND b.setup_owner_attempt IS NULL
                          AND b.setup_owner_phase IS NULL
                          AND b.setup_owner_status IS NULL
                          AND b.setup_owner_pod_uid IS NULL
                          AND b.setup_owner_workflow_run_id IS NULL
                          AND $8::bigint IS NOT NULL
                          AND EXISTS(
                              SELECT 1
                                FROM sandbox_workspace_bindings sb
                               WHERE sb.environment_id = b.environment_id
                                 AND sb.pod_uid = b.pod_uid
                                 AND sb.released_at IS NULL
                                 AND sb.operation_generation = $8
                          )
                      ) AS complete_noop_setup
                 FROM sandbox_environment_backend b
                WHERE b.environment_id = $3
                  AND b.namespace = $4
                  AND b.sandbox_claim_uid = $5
                  AND b.pod_uid = $6
                  FOR UPDATE OF b
           ),
           backend_upd AS (
               UPDATE sandbox_environment_backend b
                  SET pod_ip = $1,
                      pod_name = $2,
                      setup_phase = CASE WHEN e.complete_noop_setup THEN 2 ELSE b.setup_phase END,
                      setup_complete = CASE WHEN e.complete_noop_setup THEN true ELSE b.setup_complete END,
                      setup_error = CASE WHEN e.complete_noop_setup THEN NULL ELSE b.setup_error END
                 FROM eligible e
                WHERE b.environment_id = e.environment_id
               RETURNING e.complete_noop_setup
           )
           SELECT complete_noop_setup FROM backend_upd"#,
    )
    .bind(&input.slot.pod_ip)
    .bind(&input.slot.pod_name)
    .bind(env_id)
    .bind(&input.slot.namespace)
    .bind(&claim_uid)
    .bind(&input.slot.pod_uid)
    .bind(eligible_noop_setup)
    .bind(input.defaults_generation)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(setup_completed_inline) = setup_completed_inline else {
        anyhow::bail!("direct warm backend changed before transition to running");
    };

    let positive_ttl = setup_completed_inline
        .then_some(final_env.ttl_seconds)
        .flatten()
        .filter(|ttl| *ttl > 0);
    let entries = DirectCreateCommitEntries::build(
        input.gateway_meta,
        input.daemon_msg_meta,
        input.accepted,
        setup_completed_inline,
        positive_ttl,
    );

    let inline_claim_done = if setup_completed_inline {
        authority
            .inline_create_done_transition()
            .map(|(generation, active, done)| (generation, active.to_owned(), done))
    } else {
        None
    };
    let fold_org_lease_id = if setup_completed_inline {
        input.org_mutation_lease_id.as_deref()
    } else {
        None
    };

    let commit_flags: Tx3CommitFlags = sqlx::query_as(
        r#"WITH env_upd AS (
               UPDATE environments
                  SET state = 'running',
                      state_changed_at = NOW(),
                      started_at = NOW(),
                      stopped_at = NULL,
                      last_activity_at = NOW(),
                      error_reason = NULL,
                      error_code = NULL,
                      restart_pending_cause = NULL,
                      shutdown_at = CASE
                          WHEN $17::double precision IS NOT NULL
                          THEN NOW() + make_interval(secs => $17)
                          ELSE shutdown_at
                      END
                WHERE id = $1 AND state = 'creating'
               RETURNING id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::jsonb[])
                   AS l(id, phase, status, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, j.actor, j.phase, j.status,
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST(
                     $7::text[], $8::text[], $9::text[], $10::text[], $11::text[],
                     $12::text[], $13::text[], $14::text[], $15::text[], $16::jsonb[]
                 ) AS j(
                     id, kind, actor, phase, status,
                     from_state, to_state, checkpoint, reason, metadata
                 )
           ),
           claim_done AS (
               UPDATE environment_operation_generation_claims
                  SET workflow_run_id = $20
                WHERE $18::bigint IS NOT NULL
                  AND environment_id = $1
                  AND generation = $18
                  AND workflow_run_id = $19
                  AND EXISTS(SELECT 1 FROM env_upd)
               RETURNING environment_id
           ),
           lease_rel AS (
               UPDATE organization_mutation_leases
                  SET state = 'released',
                      released_at = NOW(),
                      updated_at = NOW()
                WHERE $21::text IS NOT NULL
                  AND id = $21
                  AND state = 'active'
                  AND EXISTS(SELECT 1 FROM env_upd)
               RETURNING id
           ),
           notified AS (
               SELECT pg_notify('environment_logs', id) FROM env_upd
           )
           SELECT EXISTS(SELECT 1 FROM claim_done) AS claim_done,
                  EXISTS(SELECT 1 FROM lease_rel) AS lease_released
             FROM notified"#,
    )
    .bind(env_id)
    .bind(&entries.log_ids)
    .bind(&entries.log_phases)
    .bind(&entries.log_statuses)
    .bind(&entries.log_messages)
    .bind(&entries.log_metadatas)
    .bind(&entries.journal_ids)
    .bind(&entries.journal_kinds)
    .bind(&entries.journal_actors)
    .bind(&entries.journal_phases)
    .bind(&entries.journal_statuses)
    .bind(&entries.journal_from_states)
    .bind(&entries.journal_to_states)
    .bind(&entries.journal_checkpoints)
    .bind(&entries.journal_reasons)
    .bind(&entries.journal_metadatas)
    .bind(positive_ttl.map(f64::from))
    .bind(
        inline_claim_done
            .as_ref()
            .map(|(generation, _, _)| *generation),
    )
    .bind(
        inline_claim_done
            .as_ref()
            .map(|(_, active, _)| active.as_str()),
    )
    .bind(inline_claim_done.as_ref().map(|(_, _, done)| done.as_str()))
    .bind(fold_org_lease_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    final_env.state = "running".to_owned();
    final_env.never_ran = false;
    let reconciled = ReconciledRuntime {
        environment: final_env,
        namespace: input.slot.namespace,
        claim_name,
        claim_uid,
        pod_name: input.slot.pod_name,
        pod_uid: input.slot.pod_uid,
        pod_ip: input.slot.pod_ip,
    };

    Ok(DirectCreateTx3Outcome {
        handover: CreateHandover {
            runtime: reconciled,
            proven_pod_uid: Some(input.proven_pod_uid),
            defaults_generation: input.defaults_generation,
            daemon_ready: input.daemon_ready,
            setup_completed: setup_completed_inline,
            inline_claim_marked_done: commit_flags.claim_done,
            pod_marks: None,
        },
        org_mutation_lease_released: commit_flags.lease_released,
    })
}
