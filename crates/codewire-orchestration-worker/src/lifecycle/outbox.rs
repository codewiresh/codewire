//! Transactional outbox lifecycle transitions for `public.orchestration_jobs`
//! (D3B Phase 2, #8840).
//!
//! Each helper commits the environment intent/state transition, lifecycle log
//! and journal rows, and the durable `orchestration_jobs` row + `pg_notify`
//! inside a single PostgreSQL transaction so callers never observe
//! `dispatch_ambiguous`.

use super::{LogEntry, PgLifecycleStore, Service, StartQuota};
use crate::worker::jobs::{EnqueueJobRequest, JobKind, store};

impl Service<PgLifecycleStore> {
    /// Atomically request hibernate (`desired_state = 'stopped'`,
    /// `stop_reason = stop_reason`), write the lifecycle intent log/journal,
    /// and enqueue `JobKind::R2Hibernate` + `pg_notify` in one transaction.
    pub async fn request_hibernate_with_outbox(
        &self,
        env_id: &str,
        org_id: &str,
        stop_reason: &str,
    ) -> anyhow::Result<bool> {
        let mut tx = self.store.pool.begin().await?;
        if let Some(authority) = &self.store.authority {
            authority.lock_transaction(&mut tx).await?;
        }
        let result = sqlx::query(
            r#"UPDATE environments
                  SET desired_state = 'stopped', stop_reason = $3,
                      state_changed_at = NOW()
                WHERE id = $1 AND org_id = $2
                  AND state = 'running' AND desired_state = 'started'"#,
        )
        .bind(env_id)
        .bind(org_id)
        .bind(stop_reason)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(false);
        }
        PgLifecycleStore::append_log_and_journal(
            &mut tx,
            env_id,
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: format!("hibernate requested ({stop_reason})"),
                metadata: serde_json::json!({
                    "kind": "hibernate",
                    "stop_reason": stop_reason,
                }),
            },
        )
        .await?;
        let req = EnqueueJobRequest::new(JobKind::R2Hibernate, env_id)
            .with_environment_id(env_id)
            .with_payload_field("stop_reason", serde_json::json!(stop_reason));
        store::enqueue_job_in_tx(&mut tx, &req).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Atomically admit a stopped/hibernated environment start under the
    /// organization quota lock, set `desired_state = 'started'`, write the
    /// lifecycle intent log/journal, and enqueue `outbox_kind` + `pg_notify`
    /// in the same transaction.
    pub async fn admit_start_with_outbox(
        &self,
        env_id: &str,
        org_id: &str,
        isolation_tier: &str,
        quota: StartQuota<'_>,
        outbox_kind: JobKind,
    ) -> anyhow::Result<String> {
        if isolation_tier != "standard"
            && isolation_tier != "gvisor"
            && isolation_tier != "confidential"
        {
            anyhow::bail!("unsupported environment isolation tier {isolation_tier:?}");
        }

        let mut tx = self.store.pool.begin().await?;
        if !crate::quota::lock_org_quota_admission_in(&mut tx, org_id).await? {
            anyhow::bail!("organization {org_id} not found");
        }
        let (backend, disk_gb, budget_exceeded_at, max_cost_nano_usd, cumulative_cost_nano_usd): (
            String,
            i32,
            Option<time::OffsetDateTime>,
            Option<i64>,
            i64,
        ) = sqlx::query_as(
            "SELECT runtime_backend, disk_gb, budget_exceeded_at, max_cost_nano_usd, cumulative_cost_nano_usd \
             FROM environments WHERE id = $1 AND org_id = $2",
        )
        .bind(env_id)
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        super::check_spend_ceiling_not_exceeded(
            budget_exceeded_at,
            max_cost_nano_usd,
            cumulative_cost_nano_usd,
        )?;
        crate::quota::check_quota_in(
            &mut tx,
            org_id,
            crate::quota::QuotaRequest {
                credit_enforcement: quota.credit_enforcement,
                quota: quota.quota,
                env_type: quota.env_type,
                backend: crate::runtime::RuntimeBackend::parse(&backend)?,
                cpu_millicores: quota.cpu_millicores,
                memory_mb: quota.memory_mb,
                disk_gb,
                user_id: None,
            },
        )
        .await?;
        let entry = if isolation_tier == "confidential" {
            let changed = sqlx::query(
                "UPDATE environments SET desired_state = 'started', stop_reason = NULL, error_reason = CASE WHEN error_code IN ('no_capacity', 'node_maintenance', 'sandbox_stopped', 'sandbox_replacing', 'sandbox_restarted', 'sandbox_replacement_fuse') THEN NULL ELSE error_reason END, error_code = NULL, restarted_at = NULL, restart_cause = NULL, suspended_at = NULL, state_changed_at = NOW() WHERE id = $1 AND org_id = $2 AND state = 'stopped'",
            )
            .bind(env_id)
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
            if changed.rows_affected() != 1 {
                anyhow::bail!("environment is no longer stopped");
            }
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: "desired state -> started (confidential)".into(),
                metadata: serde_json::json!({
                    "kind": "desired_state",
                    "desired_state": "started",
                    "isolation_tier": "confidential",
                }),
            }
        } else {
            let changed = sqlx::query(
                "UPDATE environments SET desired_state = 'started', stop_reason = NULL, error_reason = CASE WHEN error_code IN ('no_capacity', 'node_maintenance', 'sandbox_stopped', 'sandbox_replacing', 'sandbox_restarted', 'sandbox_replacement_fuse') THEN NULL ELSE error_reason END, error_code = NULL, restarted_at = NULL, restart_cause = NULL, suspended_at = NULL, state_changed_at = NOW() WHERE id = $1 AND org_id = $2",
            )
            .bind(env_id)
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
            if changed.rows_affected() != 1 {
                anyhow::bail!("environment not found");
            }
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: "desired state -> started".into(),
                metadata: serde_json::json!({
                    "kind": "desired_state",
                    "desired_state": "started",
                }),
            }
        };
        PgLifecycleStore::append_log_and_journal(&mut tx, env_id, entry).await?;
        let req = EnqueueJobRequest::new(outbox_kind, env_id).with_environment_id(env_id);
        let op_id = store::enqueue_job_returning_id_in_tx(&mut tx, &req).await?;
        tx.commit().await?;
        Ok(op_id)
    }

    /// Atomically admit and reset an errored Confidential environment to
    /// `pending` / `desired_state = 'started'` under the organization quota
    /// lock, enforcing spend ceilings and full quota/credit/plan/activation
    /// admission, and enqueue `JobKind::SevSnpBoot` + `pg_notify` in one
    /// transaction.
    pub async fn retry_confidential_start_with_outbox(
        &self,
        env_id: &str,
        org_id: &str,
        quota: StartQuota<'_>,
    ) -> anyhow::Result<String> {
        let mut tx = self.store.pool.begin().await?;
        if !crate::quota::lock_org_quota_admission_in(&mut tx, org_id).await? {
            anyhow::bail!("organization {org_id} not found");
        }
        let (backend, disk_gb, budget_exceeded_at, max_cost_nano_usd, cumulative_cost_nano_usd): (
            String,
            i32,
            Option<time::OffsetDateTime>,
            Option<i64>,
            i64,
        ) = sqlx::query_as(
            "SELECT runtime_backend, disk_gb, budget_exceeded_at, max_cost_nano_usd, cumulative_cost_nano_usd \
             FROM environments WHERE id = $1 AND org_id = $2",
        )
        .bind(env_id)
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        super::check_spend_ceiling_not_exceeded(
            budget_exceeded_at,
            max_cost_nano_usd,
            cumulative_cost_nano_usd,
        )?;
        crate::quota::check_quota_in(
            &mut tx,
            org_id,
            crate::quota::QuotaRequest {
                credit_enforcement: quota.credit_enforcement,
                quota: quota.quota,
                env_type: quota.env_type,
                backend: crate::runtime::RuntimeBackend::parse(&backend)?,
                cpu_millicores: quota.cpu_millicores,
                memory_mb: quota.memory_mb,
                disk_gb,
                user_id: None,
            },
        )
        .await?;
        let changed = sqlx::query(
            r#"UPDATE environments SET state = 'pending', desired_state = 'started', stop_reason = NULL,
               error_reason = NULL, error_code = NULL,
               restarted_at = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restarted_at END,
               restart_cause = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restart_cause END,
               restart_pending_cause = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restart_pending_cause END,
               retry_count = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN 0 ELSE retry_count + 1 END,
               state_changed_at = NOW()
               WHERE id = $1 AND org_id = $2 AND state = 'error'"#,
        )
        .bind(env_id)
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            anyhow::bail!("environment is no longer errored");
        }
        PgLifecycleStore::append_log_and_journal(
            &mut tx,
            env_id,
            LogEntry {
                phase: "lifecycle_transition",
                status: "completed",
                message: "state transition error -> pending (confidential)".into(),
                metadata: serde_json::json!({
                    "kind": "state_transition",
                    "from": "error",
                    "to": "pending",
                    "strategy": "retry_reset",
                    "isolation_tier": "confidential",
                }),
            },
        )
        .await?;
        let req = EnqueueJobRequest::new(JobKind::SevSnpBoot, env_id).with_environment_id(env_id);
        let op_id = store::enqueue_job_returning_id_in_tx(&mut tx, &req).await?;
        tx.commit().await?;
        Ok(op_id)
    }

    /// Atomically admit and reset an errored or pending environment for retry
    /// under the organization quota lock, enforcing spend ceilings and (for
    /// `state = 'error'`) full quota/credit/plan/activation admission, and
    /// enqueue `outbox_kind` (`ColdOciPull` or `SevSnpBoot`) + `pg_notify`
    /// in one transaction.
    pub async fn reset_for_retry_with_outbox(
        &self,
        env_id: &str,
        org_id: &str,
        quota: StartQuota<'_>,
        outbox_kind: JobKind,
    ) -> anyhow::Result<String> {
        let mut tx = self.store.pool.begin().await?;
        if let Some(authority) = &self.store.authority {
            authority.lock_transaction(&mut tx).await?;
        }
        if !crate::quota::lock_org_quota_admission_in(&mut tx, org_id).await? {
            anyhow::bail!("organization {org_id} not found");
        }
        let (
            state,
            backend,
            disk_gb,
            budget_exceeded_at,
            max_cost_nano_usd,
            cumulative_cost_nano_usd,
        ): (
            String,
            String,
            i32,
            Option<time::OffsetDateTime>,
            Option<i64>,
            i64,
        ) = sqlx::query_as(
            "SELECT state, runtime_backend, disk_gb, budget_exceeded_at, max_cost_nano_usd, cumulative_cost_nano_usd \
             FROM environments WHERE id = $1 AND org_id = $2",
        )
        .bind(env_id)
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        super::check_spend_ceiling_not_exceeded(
            budget_exceeded_at,
            max_cost_nano_usd,
            cumulative_cost_nano_usd,
        )?;
        let parsed_backend = crate::runtime::RuntimeBackend::parse(&backend)?;
        if state == "error" {
            crate::quota::check_quota_in(
                &mut tx,
                org_id,
                crate::quota::QuotaRequest {
                    credit_enforcement: quota.credit_enforcement,
                    quota: quota.quota,
                    env_type: quota.env_type,
                    backend: parsed_backend,
                    cpu_millicores: quota.cpu_millicores,
                    memory_mb: quota.memory_mb,
                    disk_gb,
                    user_id: None,
                },
            )
            .await?;
        } else {
            crate::quota::check_not_suspended_in(&mut tx, org_id).await?;
            if parsed_backend.platform_compute() && quota.credit_enforcement.is_on() {
                crate::quota::check_credit_in(&mut tx, org_id).await?;
            }
        }
        let changed = sqlx::query(
            r#"UPDATE environments SET state = 'pending',
               desired_state = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN 'started' ELSE desired_state END,
               stop_reason = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE stop_reason END,
               error_reason = NULL, error_code = NULL,
               restarted_at = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restarted_at END,
               restart_cause = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restart_cause END,
               restart_pending_cause = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restart_pending_cause END,
               retry_count = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN 0 ELSE retry_count + 1 END,
               state_changed_at = NOW()
               WHERE id = $1 AND org_id = $2 AND state = 'error'"#,
        )
        .bind(env_id)
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() > 0 {
            PgLifecycleStore::append_log_and_journal(
                &mut tx,
                env_id,
                LogEntry {
                    phase: "lifecycle_transition",
                    status: "completed",
                    message: "state transition error -> pending (retry reset)".into(),
                    metadata: serde_json::json!({
                        "kind": "state_transition",
                        "from": "error",
                        "to": "pending",
                        "strategy": "retry_reset",
                    }),
                },
            )
            .await?;
        }
        let req = EnqueueJobRequest::new(outbox_kind, env_id).with_environment_id(env_id);
        let op_id = store::enqueue_job_returning_id_in_tx(&mut tx, &req).await?;
        tx.commit().await?;
        Ok(op_id)
    }
}
