//! Environment lifecycle service.
//!
//! Every state mutation goes through `exec_logged`: the UPDATE plus,
//! when a row actually changed, an `environment_logs` row and an
//! `environment_lifecycle_journal` entry in the same transaction —
//! so the journal stays a faithful recovery record for every transition.

mod outbox;

use sqlx::PgPool;

use crate::log_notifications::ENVIRONMENT_LOGS_CHANNEL;
use crate::worker::activity_authority::ActivityAuthority;

/// Mirrors `environmentlifecycle.Snapshot`.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub id: String,
    pub state: String,
    pub desired_state: String,
    pub external_cleanup_complete: bool,
}

/// Mirrors `environmentlifecycle.Action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Noop,
    Create,
    Start,
    Stop,
    RestartSources,
    /// Resume an active resize operation, for example one whose worker
    /// stopped during its final attempt.
    Resize,
    /// Resume an active in-place checkpoint restore operation.
    Restore,
    Destroy,
    Unhandled,
}

/// Mirrors `ErrStateNotTransitioned` — matched by callers that treat a
/// lost CAS as a warning.
pub const STATE_NOT_TRANSITIONED: &str = "environment state did not transition";

/// The instant one destroy attempt began proving that an environment's
/// runtime is gone, read from the database clock that also stamps lease
/// transitions.
///
/// A runtime dispatch that settled as ambiguous before this instant had
/// already stopped acting, so every runtime effect it could have left on the
/// environment is removed or proven absent by the cleanup steps that follow.
/// One that settled later may have acted while the proof ran, so it needs a
/// new attempt. Lease expiry is never part of this decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeAbsenceProof {
    started_at: time::PrimitiveDateTime,
}

impl RuntimeAbsenceProof {
    /// Call before the first cleanup step of a destroy attempt.
    pub async fn begin(pool: &PgPool) -> anyhow::Result<Self> {
        let started_at = sqlx::query_scalar("SELECT LOCALTIMESTAMP")
            .fetch_one(pool)
            .await
            .map_err(|error| anyhow::anyhow!("read runtime absence proof start: {error}"))?;
        Ok(Self { started_at })
    }
}

/// Mirrors `environmentlifecycle.Store` (the slice the worker needs).
pub trait LifecycleStore {
    fn reset_for_retry(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn compare_and_swap(
        &self,
        env_id: &str,
        from_state: &str,
        to_state: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn compare_and_swap_any(
        &self,
        env_id: &str,
        from_states: &[&str],
        to_state: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_error(
        &self,
        env_id: &str,
        reason: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn mark_started(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn mark_stopped(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn complete_external_cleanup(
        &self,
        env_id: &str,
        already_destroyed: bool,
        proof: RuntimeAbsenceProof,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn schedule_shutdown_after_ttl(
        &self,
        env_id: &str,
        ttl_seconds: i32,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn set_desired_state(
        &self,
        env_id: &str,
        desired_state: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn request_stop(
        &self,
        env_id: &str,
        reason: StopReason,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn request_idle_stop(
        &self,
        env_id: &str,
        seen_activity: Option<time::OffsetDateTime>,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn clear_deletion_grace(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn request_destroy(
        &self,
        env_id: &str,
        from_state: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn request_destroy_with_outbox(
        &self,
        env_id: &str,
        from_state: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_ttl_warning_sent(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn mark_error_for_states(
        &self,
        env_id: &str,
        reason: &str,
        states: &[&str],
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_sandbox_stopped(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn trip_replacement_fuse(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_sandbox_replacing(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_running_failed(
        &self,
        env_id: &str,
        reason: &str,
        cause: RestartCause,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_restarted(
        &self,
        env_id: &str,
        cause: RestartCause,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn mark_restarted_if_unleased(
        &self,
        env_id: &str,
        cause: RestartCause,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn refuse_for_no_capacity(
        &self,
        env_id: &str,
        refusal: NoCapacityRefusal,
        states: &[&str],
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn fail_create(
        &self,
        env_id: &str,
        end: FailedCreate,
        message: &str,
        states: &[&str],
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn protect(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn unprotect(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
    fn cancel_deletion(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn extend_ttl(
        &self,
        env_id: &str,
        additional_seconds: i32,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn set_idle_stop(
        &self,
        env_id: &str,
        idle_stop_seconds: i32,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn set_idle_suspend(
        &self,
        env_id: &str,
        idle_suspend_seconds: i32,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn set_idle_hibernate(
        &self,
        env_id: &str,
        idle_hibernate_seconds: i32,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn request_hibernate(
        &self,
        env_id: &str,
        org_id: &str,
        stop_reason: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
    fn clear_hibernate(
        &self,
        env_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
}

/// What a start asks of its organization's environment quota: the limits,
/// read before the admission transaction, and the environment's own shape.
#[derive(Debug, Clone, Copy)]
pub struct StartQuota<'a> {
    pub credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    pub quota: crate::quota::OrgQuota,
    pub env_type: &'a str,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
}

/// Mirrors `environmentlifecycle.Service` over any store.
pub struct Service<S> {
    store: S,
}

impl Service<PgLifecycleStore> {
    /// Mirrors `NewForPool`.
    pub fn for_pool(pool: PgPool) -> Self {
        Service {
            store: PgLifecycleStore {
                pool,
                authority: None,
            },
        }
    }

    /// Lifecycle service for a Temporal activity. Every mutation and its
    /// paired log/journal rows are fenced by the captured durable intent.
    pub fn for_activity(pool: PgPool, authority: ActivityAuthority) -> Self {
        Service {
            store: PgLifecycleStore {
                pool,
                authority: Some(authority),
            },
        }
    }

    /// Admits a start: under the organization row lock it checks the
    /// environment quota (#3256), the same for every tier (#3381), then
    /// records the start intent, all in one transaction. A
    /// stopped environment that intends to start counts as active, so
    /// concurrent starts in one organization cannot both pass admission
    /// before either becomes active. A refused quota surfaces as the
    /// [`AppError`](codewire_server_core::AppError) inside the error.
    pub async fn admit_start(
        &self,
        env_id: &str,
        org_id: &str,
        isolation_tier: &str,
        quota: StartQuota<'_>,
    ) -> anyhow::Result<()> {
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
        // A host environment's start needs no credit or compute headroom.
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
        check_spend_ceiling_not_exceeded(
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
                metadata: serde_json::json!({"kind": "desired_state", "desired_state": "started", "isolation_tier": "confidential"}),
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
                metadata: serde_json::json!({"kind": "desired_state", "desired_state": "started"}),
            }
        };
        PgLifecycleStore::append_log_and_journal(&mut tx, env_id, entry).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Retries an errored Confidential start under the organization quota lock,
    /// enforcing spend ceilings and full quota/credit/plan/activation admission
    /// because `state = 'error'` rows do not count toward active org quotas.
    pub async fn retry_confidential_start(
        &self,
        env_id: &str,
        org_id: &str,
        quota: StartQuota<'_>,
    ) -> anyhow::Result<()> {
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
        check_spend_ceiling_not_exceeded(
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
        tx.commit().await?;
        Ok(())
    }

    /// Admits a retry of an errored or pending environment under the
    /// organization quota lock, enforcing spend ceilings and (for `state =
    /// 'error'`, which does not count toward active org quotas) full
    /// credit/plan/quota/activation admission before transitioning `error ->
    /// pending`.
    pub async fn admit_reset_for_retry(
        &self,
        env_id: &str,
        org_id: &str,
        quota: StartQuota<'_>,
    ) -> anyhow::Result<()> {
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
        check_spend_ceiling_not_exceeded(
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
        tx.commit().await?;
        Ok(())
    }
}

/// Refuses starting, retrying, or resuming a sandbox whose per-sandbox spend
/// ceiling (`max_cost_nano_usd`) has been reached or already stamped in
/// `budget_exceeded_at`.
pub fn check_spend_ceiling_not_exceeded(
    budget_exceeded_at: Option<time::OffsetDateTime>,
    max_cost_nano_usd: Option<i64>,
    cumulative_cost_nano_usd: i64,
) -> Result<(), codewire_server_core::AppError> {
    if budget_exceeded_at.is_some()
        || max_cost_nano_usd.is_some_and(|max| cumulative_cost_nano_usd >= max)
    {
        return Err(codewire_server_core::AppError::Coded {
            status: axum::http::StatusCode::PRECONDITION_FAILED,
            code: "budget_exceeded",
            detail: "this sandbox has reached its spend ceiling; raise or clear max_cost before starting or resuming it".into(),
        });
    }
    Ok(())
}

impl<S: LifecycleStore> Service<S> {
    pub fn new(store: S) -> Self {
        Service { store }
    }

    pub async fn reset_for_retry(&self, env_id: &str) -> anyhow::Result<()> {
        self.store
            .reset_for_retry(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("reset to pending: {e:#}"))
    }

    /// Mirrors `Transition`.
    pub async fn transition(&self, env_id: &str, from: &str, to: &str) -> anyhow::Result<()> {
        let ok = self
            .store
            .compare_and_swap(env_id, from, to)
            .await
            .map_err(|e| anyhow::anyhow!("transition {from}->{to}: {e:#}"))?;
        if !ok {
            anyhow::bail!("transition {from}->{to}: {STATE_NOT_TRANSITIONED}");
        }
        Ok(())
    }

    /// Mirrors `TransitionAny`.
    pub async fn transition_any(
        &self,
        env_id: &str,
        to: &str,
        from_states: &[&str],
    ) -> anyhow::Result<()> {
        let ok = self
            .store
            .compare_and_swap_any(env_id, from_states, to)
            .await
            .map_err(|e| anyhow::anyhow!("transition {from_states:?}->{to}: {e:#}"))?;
        if !ok {
            anyhow::bail!("transition {from_states:?}->{to}: {STATE_NOT_TRANSITIONED}");
        }
        Ok(())
    }

    pub async fn mark_error(&self, env_id: &str, reason: &str) -> anyhow::Result<()> {
        self.store
            .mark_error(env_id, reason)
            .await
            .map_err(|e| anyhow::anyhow!("mark error: {e:#}"))
    }

    pub async fn mark_started(&self, env_id: &str) -> anyhow::Result<()> {
        self.store
            .mark_started(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("mark started: {e:#}"))
    }

    pub async fn mark_stopped(&self, env_id: &str) -> anyhow::Result<()> {
        self.store
            .mark_stopped(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("mark stopped: {e:#}"))
    }

    /// Write the durable cleanup marker after `proof`'s attempt removed the
    /// environment's runtime.
    pub async fn complete_external_cleanup(
        &self,
        env_id: &str,
        already_destroyed: bool,
        proof: RuntimeAbsenceProof,
    ) -> anyhow::Result<()> {
        self.store
            .complete_external_cleanup(env_id, already_destroyed, proof)
            .await
            .map_err(|e| anyhow::anyhow!("complete external cleanup: {e:#}"))
    }

    pub async fn schedule_shutdown_after_ttl(
        &self,
        env_id: &str,
        ttl_seconds: i32,
    ) -> anyhow::Result<()> {
        self.store
            .schedule_shutdown_after_ttl(env_id, ttl_seconds)
            .await
            .map_err(|e| anyhow::anyhow!("schedule shutdown after ttl: {e:#}"))
    }

    pub async fn set_desired_state(&self, env_id: &str, desired: &str) -> anyhow::Result<()> {
        self.store
            .set_desired_state(env_id, desired)
            .await
            .map_err(|e| anyhow::anyhow!("set desired state to {desired}: {e:#}"))
    }

    /// Sets desired state `stopped` and records why (#3384).
    pub async fn request_stop(&self, env_id: &str, reason: StopReason) -> anyhow::Result<()> {
        self.store
            .request_stop(env_id, reason)
            .await
            .map_err(|e| anyhow::anyhow!("request stop ({}): {e:#}", reason.as_str()))
    }

    /// Stops an idle Sandbox (#3384), only while it is still meant to run,
    /// its `last_activity_at` is still `seen_activity` and no request has
    /// opened since: activity that arrives during the check wins. True when
    /// it stopped it.
    pub async fn request_idle_stop(
        &self,
        env_id: &str,
        seen_activity: Option<time::OffsetDateTime>,
    ) -> anyhow::Result<bool> {
        self.store
            .request_idle_stop(env_id, seen_activity)
            .await
            .map_err(|e| anyhow::anyhow!("request idle stop: {e:#}"))
    }

    pub async fn clear_deletion_grace(&self, env_id: &str) -> anyhow::Result<()> {
        self.store
            .clear_deletion_grace(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("clear deletion grace: {e:#}"))
    }

    /// Atomically clears deletion grace metadata, transitions `from_state` ->
    /// `destroying`, sets `desired_state = 'destroyed'`, closes open billing
    /// sessions, and records the lifecycle logs and journal in one transaction.
    /// Returns `Ok(false)` when the environment is protected or no longer in
    /// `from_state`.
    pub async fn request_destroy(&self, env_id: &str, from_state: &str) -> anyhow::Result<bool> {
        self.store
            .request_destroy(env_id, from_state)
            .await
            .map_err(|e| anyhow::anyhow!("request destroy ({from_state} -> destroying): {e:#}"))
    }

    /// Atomically transition to `destroying` / `desired_state = 'destroyed'`,
    /// close billing sessions, AND enqueue `JobKind::DestroyGc` + `pg_notify`
    /// inside the same Postgres transaction (D3B atomic outbox, #8840).
    pub async fn request_destroy_with_outbox(
        &self,
        env_id: &str,
        from_state: &str,
    ) -> anyhow::Result<bool> {
        self.store
            .request_destroy_with_outbox(env_id, from_state)
            .await
            .map_err(|e| {
                anyhow::anyhow!("request destroy with outbox ({from_state} -> destroying): {e:#}")
            })
    }

    pub async fn mark_ttl_warning_sent(&self, env_id: &str) -> anyhow::Result<()> {
        self.store
            .mark_ttl_warning_sent(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("mark ttl warning sent: {e:#}"))
    }

    pub async fn mark_error_for_states(
        &self,
        env_id: &str,
        reason: &str,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        self.store
            .mark_error_for_states(env_id, reason, states)
            .await
            .map_err(|e| anyhow::anyhow!("mark error for states {states:?}: {e:#}"))
    }

    /// A running sandbox's Pod failed: tell its user, with the code the next
    /// return to running turns into a notice (#3772).
    pub async fn mark_sandbox_stopped(&self, env_id: &str) -> anyhow::Result<bool> {
        self.store
            .mark_sandbox_stopped(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("mark sandbox stopped: {e:#}"))
    }

    /// Trips the outer Pod replacement fuse (#5384) after a second unrequested
    /// terminal-Pod or runtime-replacement failure within 10 minutes.
    pub async fn trip_replacement_fuse(&self, env_id: &str) -> anyhow::Result<bool> {
        self.store
            .trip_replacement_fuse(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("trip replacement fuse: {e:#}"))
    }

    /// A running sandbox's runtime is being replaced: it is starting again, and
    /// its user is told so, with the code the next return to running turns
    /// into a notice (#4311). `false` when it was no longer running.
    pub async fn mark_sandbox_replacing(&self, env_id: &str) -> anyhow::Result<bool> {
        self.store
            .mark_sandbox_replacing(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("mark sandbox replacing: {e:#}"))
    }

    /// A running Sandbox orchestration found failed: `error`, holding why it
    /// restarts for its next run to record (#5997, #6104). `false` when it was
    /// no longer running.
    pub async fn mark_running_failed(
        &self,
        env_id: &str,
        reason: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        self.store
            .mark_running_failed(env_id, reason, cause)
            .await
            .map_err(|e| anyhow::anyhow!("mark running failed: {e:#}"))
    }

    /// A running Sandbox restarted without a member asking and stayed
    /// running: record when and why with its restart notice (#5997). `false`
    /// when it was no longer running.
    pub async fn mark_restarted(&self, env_id: &str, cause: RestartCause) -> anyhow::Result<bool> {
        self.store
            .mark_restarted(env_id, cause)
            .await
            .map_err(|e| anyhow::anyhow!("mark restarted: {e:#}"))
    }

    /// Records a restart of a running Sandbox that stayed `running` across an
    /// external Pod replacement when no active `environment_runtime_dispatch`
    /// lease (such as an in-progress daemon repair) owns the replacement
    /// (#5997, #6104).
    pub async fn mark_restarted_if_unleased(
        &self,
        env_id: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        self.store
            .mark_restarted_if_unleased(env_id, cause)
            .await
            .map_err(|e| anyhow::anyhow!("mark restarted if unleased: {e:#}"))
    }

    /// Ends a create or a start the cluster has no room for, with its code and
    /// message, and states the next step: the next reconcile destroys a create
    /// and stops a start. Nothing retries it (#3635).
    pub async fn refuse_for_no_capacity(
        &self,
        env_id: &str,
        refusal: NoCapacityRefusal,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        self.store
            .refuse_for_no_capacity(env_id, refusal, states)
            .await
            .map_err(|e| anyhow::anyhow!("refuse for no capacity from {states:?}: {e:#}"))
    }

    /// Ends a create whose workspace container cannot start, with its code and
    /// the kubelet's reason, and states the next step: the next reconcile
    /// destroys it, which releases its claim and its slot. Nothing retries it,
    /// since the same Pod would fail the same way (#4431).
    pub async fn fail_create_for_container_start(
        &self,
        env_id: &str,
        message: &str,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        self.store
            .fail_create(env_id, FailedCreate::ContainerStart, message, states)
            .await
            .map_err(|e| anyhow::anyhow!("fail create for container start from {states:?}: {e:#}"))
    }

    /// Ends a create whose Pod's first bind was refused because its front
    /// door doesn't serve every host the selection needs, naming them (#6290).
    /// Nothing retries it: the same front door would refuse it again.
    pub async fn fail_create_for_front_door_hosts(
        &self,
        env_id: &str,
        message: &str,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        self.store
            .fail_create(
                env_id,
                FailedCreate::FrontDoorHostsUnserved,
                message,
                states,
            )
            .await
            .map_err(|e| anyhow::anyhow!("fail create for front-door hosts from {states:?}: {e:#}"))
    }

    /// Ends a create whose Pod's first bind was refused for its bound secrets
    /// (#4003), with `end`'s code and the refusal's sentence. Nothing retries
    /// it: the same selection would be refused again.
    pub async fn fail_create_for_bound_secrets(
        &self,
        env_id: &str,
        end: FailedCreate,
        message: &str,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        self.store
            .fail_create(env_id, end, message, states)
            .await
            .map_err(|e| anyhow::anyhow!("fail create for bound secrets from {states:?}: {e:#}"))
    }

    /// Mirrors `Protect`: Ok(true) → a live row was protected.
    pub async fn protect(&self, env_id: &str) -> anyhow::Result<bool> {
        self.store
            .protect(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("protect environment: {e:#}"))
    }

    pub async fn unprotect(&self, env_id: &str) -> anyhow::Result<()> {
        self.store
            .unprotect(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("unprotect environment: {e:#}"))
    }

    /// Mirrors `CancelDeletion`: Ok(true) → a pending deletion existed.
    pub async fn cancel_deletion(&self, env_id: &str) -> anyhow::Result<bool> {
        self.store
            .cancel_deletion(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("cancel deletion: {e:#}"))
    }

    /// Mirrors `ExtendTTL`: Ok(true) → the environment was live.
    pub async fn extend_ttl(&self, env_id: &str, additional_seconds: i32) -> anyhow::Result<bool> {
        self.store
            .extend_ttl(env_id, additional_seconds)
            .await
            .map_err(|e| anyhow::anyhow!("extend ttl: {e:#}"))
    }

    /// Records the environment's own idle stop (#3384); false when it is
    /// destroyed or gone.
    pub async fn set_idle_stop(
        &self,
        env_id: &str,
        idle_stop_seconds: i32,
    ) -> anyhow::Result<bool> {
        self.store
            .set_idle_stop(env_id, idle_stop_seconds)
            .await
            .map_err(|e| anyhow::anyhow!("set idle stop: {e:#}"))
    }

    /// Records the environment's own idle suspend (#5529); false when it is
    /// destroyed or gone.
    pub async fn set_idle_suspend(&self, env_id: &str, seconds: i32) -> anyhow::Result<bool> {
        self.store
            .set_idle_suspend(env_id, seconds)
            .await
            .map_err(|e| anyhow::anyhow!("set idle suspend: {e:#}"))
    }

    /// Records the environment's own idle hibernate (#6647); false when it is
    /// destroyed or gone.
    pub async fn set_idle_hibernate(&self, env_id: &str, seconds: i32) -> anyhow::Result<bool> {
        self.store
            .set_idle_hibernate(env_id, seconds)
            .await
            .map_err(|e| anyhow::anyhow!("set idle hibernate: {e:#}"))
    }

    /// Transitions a running `standard` environment to desired_state='stopped'
    /// with a hibernate stop reason (`hibernate_user` or `hibernate_idle`) so
    /// the serialized Temporal stop handler performs the hibernate handoff.
    pub async fn request_hibernate(
        &self,
        env_id: &str,
        org_id: &str,
        stop_reason: &str,
    ) -> anyhow::Result<bool> {
        self.store
            .request_hibernate(env_id, org_id, stop_reason)
            .await
            .map_err(|e| anyhow::anyhow!("request hibernate: {e:#}"))
    }

    /// Clears the hibernated mark and metadata on a stopped environment (e.g.
    /// when `cw stop` discards its hibernate state). Returns true if a
    /// hibernated mark was cleared.
    pub async fn clear_hibernate(&self, env_id: &str) -> anyhow::Result<bool> {
        self.store
            .clear_hibernate(env_id)
            .await
            .map_err(|e| anyhow::anyhow!("clear hibernate: {e:#}"))
    }

    /// Mirrors `PrepareStop`: Ok(true) → proceed with the stop.
    /// Accepts every non-stopped, non-terminal state (including `error`,
    /// `pending`, `creating`, `starting`, `resizing`, `restoring`) so a stop
    /// releases whatever runtime resources the Sandbox holds.
    pub async fn prepare_stop(&self, snap: &Snapshot) -> anyhow::Result<bool> {
        match snap.state.as_str() {
            "stopped" | "destroying" | "destroyed" | "archiving" | "archived" => Ok(false),
            "stopping" => Ok(true),
            other => {
                self.transition(&snap.id, other, "stopping").await?;
                Ok(true)
            }
        }
    }

    pub async fn complete_stop(&self, env_id: &str) -> anyhow::Result<()> {
        self.transition(env_id, "stopping", "stopped").await
    }

    /// Mirrors `PrepareStart`.
    pub async fn prepare_start(&self, snap: &Snapshot) -> anyhow::Result<bool> {
        match snap.state.as_str() {
            "stopped" | "error" => {
                self.transition_any(&snap.id, "starting", &["stopped", "error"])
                    .await?;
                Ok(true)
            }
            // An interrupted Start resumes its runtime checks without
            // resetting the persisted setup/install phase.
            "starting" => Ok(true),
            _ => Ok(false),
        }
    }

    pub async fn complete_start(&self, env_id: &str) -> anyhow::Result<()> {
        self.transition(env_id, "starting", "running").await
    }

    /// Mirrors `PrepareDestroy`.
    pub async fn prepare_destroy(&self, snap: &Snapshot) -> anyhow::Result<bool> {
        match snap.state.as_str() {
            "destroyed" => Ok(!snap.external_cleanup_complete),
            "destroying" => Ok(true),
            other => {
                self.transition(&snap.id, other, "destroying").await?;
                Ok(true)
            }
        }
    }

    pub async fn complete_destroy(
        &self,
        env_id: &str,
        proof: RuntimeAbsenceProof,
    ) -> anyhow::Result<()> {
        self.complete_external_cleanup(env_id, false, proof).await
    }

    /// Mirrors `Reconcile`: next action from the snapshot; the
    /// error→pending retry reset happens here, like in Go.
    pub async fn reconcile(&self, snap: &Snapshot) -> anyhow::Result<Action> {
        if snap.desired_state == "destroyed" && !snap.external_cleanup_complete {
            return Ok(Action::Destroy);
        }
        if snap.state == snap.desired_state
            || (snap.desired_state == "started" && snap.state == "running")
        {
            return Ok(Action::Noop);
        }
        let (d, s) = (snap.desired_state.as_str(), snap.state.as_str());
        match (d, s) {
            ("started", "creating") => Ok(Action::Create),
            ("started", "starting") => Ok(Action::Create),
            ("started", "stopped") => Ok(Action::Start),
            ("stopped", "running") => Ok(Action::Stop),
            ("started", "pending") => Ok(Action::Create),
            ("started", "error") => {
                self.reset_for_retry(&snap.id).await?;
                Ok(Action::Create)
            }
            ("stopped", "stopping") => Ok(Action::Stop),
            ("started", "stopping") => Ok(Action::RestartSources),
            ("resized", "resizing") => Ok(Action::Resize),
            ("started", "restoring") => Ok(Action::Restore),
            ("destroyed", _) => Ok(Action::Destroy),
            _ => Ok(Action::Unhandled),
        }
    }
}

mod destroy;
mod external_cleanup;
mod restart;
mod stop_reason;
pub use restart::RestartCause;
pub use stop_reason::StopReason;

mod outcomes;
pub use outcomes::{
    BOUND_HOST_CONFLICT_ERROR_CODE, BOUND_HOST_RESERVED_ERROR_CODE,
    CONTAINER_START_FAILED_ERROR_CODE, FRONT_DOOR_HOSTS_UNSERVED_ERROR_CODE, FailedCreate,
    NO_CAPACITY_ERROR_CODE, NODE_MAINTENANCE_ERROR_CODE, NoCapacityRefusal,
    REPLACEMENT_FUSE_WINDOW, SANDBOX_REPLACEMENT_FUSE_ERROR_CODE, SANDBOX_REPLACEMENT_FUSE_MESSAGE,
    SANDBOX_REPLACING_ERROR_CODE, SANDBOX_REPLACING_MESSAGE, SANDBOX_RESTARTED_ERROR_CODE,
    SANDBOX_STOPPED_ERROR_CODE, SANDBOX_STOPPED_MESSAGE, TOO_MANY_BOUND_HOSTS_ERROR_CODE,
    TRANSIENT_SCHEDULING_ERROR_TTL, is_transient_scheduling_error_code, replacement_fuse_active,
    transient_scheduling_error_expired,
};

#[derive(Clone)]
pub struct PgLifecycleStore {
    pub pool: PgPool,
    authority: Option<ActivityAuthority>,
}

struct LogEntry {
    phase: &'static str,
    status: &'static str,
    message: String,
    metadata: serde_json::Value,
}

impl PgLifecycleStore {
    /// Mirrors `execLogged`: UPDATE + (rows>0 → lifecycle log + journal)
    /// in one transaction. Returns rows_affected.
    async fn exec_logged(
        &self,
        env_id: &str,
        query: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
        entry: LogEntry,
    ) -> anyhow::Result<u64> {
        self.exec_logged_inner(env_id, query, entry, false).await
    }

    async fn exec_logged_inner(
        &self,
        env_id: &str,
        query: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
        entry: LogEntry,
        close_billing_sessions: bool,
    ) -> anyhow::Result<u64> {
        let mut tx = self.pool.begin().await?;
        if let Some(authority) = &self.authority {
            authority.lock_transaction(&mut tx).await?;
        }
        let tag = query.execute(&mut *tx).await?;
        if tag.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(0);
        }

        if close_billing_sessions {
            Self::close_open_billing_sessions(&mut tx, env_id).await?;
        }
        Self::append_log_and_journal(&mut tx, env_id, entry).await?;
        tx.commit().await?;
        Ok(tag.rows_affected())
    }

    /// Closes any open `sandbox_running_sessions` for an environment entering
    /// destroy, capped at `last_observed_at` (#5675, #7399) so stalled
    /// external cleanup cannot accrue indefinite usage billing.
    async fn close_open_billing_sessions(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        env_id: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE sandbox_running_sessions
                  SET ended_at = COALESCE(ended_at, last_observed_at), -- not NOW(): #5675
                      end_reason = COALESCE(end_reason, 'environment_destroyed'),
                      updated_at = NOW()
                WHERE environment_id = $1
                  AND ended_at IS NULL"#,
        )
        .bind(env_id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn append_log_and_journal(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        env_id: &str,
        entry: LogEntry,
    ) -> anyhow::Result<()> {
        sqlx::query(
            r#"INSERT INTO environment_logs (id, environment_id, phase, status, message, metadata)
               VALUES ($1, $2, $3, $4, $5, $6)"#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(env_id)
        .bind(entry.phase)
        .bind(entry.status)
        .bind(&entry.message)
        .bind(&entry.metadata)
        .execute(&mut **tx)
        .await?;

        // journalEntryFromLifecycleLog: kind/actor/from/to/checkpoint
        // derived from the phase + string-typed metadata values.
        let meta_str = |key: &str| -> Option<String> {
            entry
                .metadata
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let (kind, from_state, to_state, checkpoint) = match entry.phase {
            "lifecycle_transition" => ("transition", meta_str("from"), meta_str("to"), None),
            "lifecycle_checkpoint" => ("checkpoint", None, None, meta_str("kind")),
            "lifecycle_error" => ("error", meta_str("from"), None, None),
            "lifecycle_intent" => ("intent", None, meta_str("desired_state"), meta_str("kind")),
            "lifecycle_warning" => ("warning", None, None, meta_str("kind")),
            "lifecycle_observation" => ("observation", None, None, meta_str("kind")),
            other => (other, None, None, None),
        };
        let null_if_empty = |v: Option<String>| v.filter(|s| !s.is_empty());

        sqlx::query(
            r#"INSERT INTO environment_lifecycle_journal
               (id, environment_id, kind, actor, phase, status, from_state, to_state, checkpoint, reason, metadata)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(env_id)
        .bind(kind)
        .bind("lifecycle_service")
        .bind(entry.phase)
        .bind(entry.status)
        .bind(null_if_empty(from_state))
        .bind(null_if_empty(to_state))
        .bind(null_if_empty(checkpoint))
        .bind(if entry.message.is_empty() {
            None
        } else {
            Some(entry.message.as_str())
        })
        .bind(&entry.metadata)
        .execute(&mut **tx)
        .await?;
        // Log followers wake on this at commit, as for the worker's logs;
        // without it they saw a transition only at their 15 s heartbeat.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(ENVIRONMENT_LOGS_CHANNEL)
            .bind(env_id)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    async fn enqueue_suspension_notice_non_blocking(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        org_id: &str,
        env_id: &str,
        stopped_at: time::OffsetDateTime,
    ) {
        if let Err(error) = sqlx::query("SAVEPOINT sandbox_suspension_notice_enqueue")
            .execute(&mut **tx)
            .await
        {
            tracing::warn!(
                %error,
                environment_id = %env_id,
                "could not create savepoint for suspension stop member email notice"
            );
            return;
        }
        let insert = sqlx::query(
            "INSERT INTO sandbox_suspension_notices (org_id, environment_id, stopped_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(env_id)
        .bind(stopped_at)
        .execute(&mut **tx)
        .await;
        match insert {
            Ok(_) => {
                if let Err(error) =
                    sqlx::query("RELEASE SAVEPOINT sandbox_suspension_notice_enqueue")
                        .execute(&mut **tx)
                        .await
                {
                    tracing::warn!(
                        %error,
                        environment_id = %env_id,
                        "could not release suspension stop notice savepoint"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    environment_id = %env_id,
                    "failed to enqueue suspension stop member email notice; continuing stop"
                );
                if let Err(rollback_err) =
                    sqlx::query("ROLLBACK TO SAVEPOINT sandbox_suspension_notice_enqueue")
                        .execute(&mut **tx)
                        .await
                {
                    tracing::warn!(
                        error = %rollback_err,
                        environment_id = %env_id,
                        "could not roll back suspension stop notice savepoint"
                    );
                }
            }
        }
    }
}

impl LifecycleStore for PgLifecycleStore {
    async fn reset_for_retry(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                r#"UPDATE environments SET state = 'pending',
                   desired_state = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN 'started' ELSE desired_state END,
                   stop_reason = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE stop_reason END,
                   error_reason = NULL, error_code = NULL,
                   restarted_at = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restarted_at END,
                   restart_cause = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restart_cause END,
                   restart_pending_cause = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN NULL ELSE restart_pending_cause END,
                   retry_count = CASE WHEN error_code = 'sandbox_replacement_fuse' THEN 0 ELSE retry_count + 1 END,
                   state_changed_at = NOW()
                   WHERE id = $1 AND state = 'error'"#,
            )
            .bind(env_id),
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
        Ok(())
    }

    async fn compare_and_swap(
        &self,
        env_id: &str,
        from_state: &str,
        to_state: &str,
    ) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged_inner(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET state = $1, state_changed_at = NOW()
                       WHERE id = $2 AND state = $3"#,
                )
                .bind(to_state)
                .bind(env_id)
                .bind(from_state),
                LogEntry {
                    phase: "lifecycle_transition",
                    status: "completed",
                    message: format!("state transition {from_state} -> {to_state}"),
                    metadata: serde_json::json!({
                        "kind": "state_transition",
                        "from": from_state,
                        "to": to_state,
                    }),
                },
                matches!(to_state, "destroying" | "destroyed"),
            )
            .await?;
        Ok(rows == 1)
    }

    async fn compare_and_swap_any(
        &self,
        env_id: &str,
        from_states: &[&str],
        to_state: &str,
    ) -> anyhow::Result<bool> {
        let from_vec: Vec<String> = from_states.iter().map(|s| s.to_string()).collect();
        // Go renders []string with %v: "[a b]".
        let from_disp = format!("[{}]", from_vec.join(" "));
        let rows = self
            .exec_logged_inner(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET state = $3, state_changed_at = NOW()
                       WHERE id = $1 AND state = ANY($2)"#,
                )
                .bind(env_id)
                .bind(from_vec.clone())
                .bind(to_state),
                LogEntry {
                    phase: "lifecycle_transition",
                    status: "completed",
                    message: format!("state transition {from_disp} -> {to_state}"),
                    metadata: serde_json::json!({
                        "kind": "state_transition",
                        "from": from_vec,
                        "to": to_state,
                    }),
                },
                matches!(to_state, "destroying" | "destroyed"),
            )
            .await?;
        Ok(rows == 1)
    }

    async fn mark_error(&self, env_id: &str, reason: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                r#"UPDATE environments SET state = 'error', error_reason = $1, error_code = NULL,
                   state_changed_at = NOW()
                   WHERE id = $2"#,
            )
            .bind(reason)
            .bind(env_id),
            LogEntry {
                phase: "lifecycle_error",
                status: "failed",
                message: reason.to_string(),
                metadata: serde_json::json!({ "kind": "error", "reason": reason }),
            },
        )
        .await?;
        Ok(())
    }

    async fn mark_started(&self, env_id: &str) -> anyhow::Result<()> {
        self.mark_started_now(env_id).await
    }

    async fn mark_stopped(&self, env_id: &str) -> anyhow::Result<()> {
        self.mark_stopped_now(env_id).await
    }

    async fn complete_external_cleanup(
        &self,
        env_id: &str,
        already_destroyed: bool,
        proof: RuntimeAbsenceProof,
    ) -> anyhow::Result<()> {
        self.complete_external_cleanup_now(env_id, already_destroyed, proof)
            .await
    }

    async fn schedule_shutdown_after_ttl(
        &self,
        env_id: &str,
        ttl_seconds: i32,
    ) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                r#"UPDATE environments
                   SET shutdown_at = NOW() + make_interval(secs => $1)
                   WHERE id = $2 AND state = 'running'"#,
            )
            .bind(f64::from(ttl_seconds))
            .bind(env_id),
            LogEntry {
                phase: "lifecycle_checkpoint",
                status: "completed",
                message: format!("scheduled shutdown after ttl {ttl_seconds}s"),
                metadata: serde_json::json!({ "kind": "shutdown_at", "ttl_seconds": ttl_seconds }),
            },
        )
        .await?;
        Ok(())
    }

    async fn set_desired_state(&self, env_id: &str, desired_state: &str) -> anyhow::Result<()> {
        // Mirrors SetDesiredState's protection gate on destruction.
        if desired_state == "destroyed" {
            let protected: Option<(bool,)> =
                sqlx::query_as("SELECT protected FROM environments WHERE id = $1")
                    .bind(env_id)
                    .fetch_optional(&self.pool)
                    .await
                    .unwrap_or(None);
            if protected.is_some_and(|(p,)| p) {
                anyhow::bail!("environment is protected from deletion");
            }
        }
        self.exec_logged_inner(
            env_id,
            sqlx::query(
                r#"UPDATE environments SET desired_state = $2, state_changed_at = NOW()
                   WHERE id = $1"#,
            )
            .bind(env_id)
            .bind(desired_state),
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: format!("desired state -> {desired_state}"),
                metadata: serde_json::json!({ "kind": "desired_state", "desired_state": desired_state }),
            },
            desired_state == "destroyed",
        )
        .await?;
        Ok(())
    }

    async fn request_idle_stop(
        &self,
        env_id: &str,
        seen_activity: Option<time::OffsetDateTime>,
    ) -> anyhow::Result<bool> {
        let reason = StopReason::Idle.as_str();
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    r#"UPDATE environments e SET desired_state = 'stopped', stop_reason = $2,
                       idle_stop_at = NULL, state_changed_at = NOW()
                       WHERE e.id = $1 AND e.desired_state = 'started'
                         AND e.last_activity_at IS NOT DISTINCT FROM $3
                         AND {}"#,
                    crate::worker::idle_stop::NO_OPEN_REQUEST
                )))
                .bind(env_id)
                .bind(reason)
                .bind(seen_activity),
                LogEntry {
                    phase: "lifecycle_intent",
                    status: "completed",
                    message: format!("desired state -> stopped ({reason})"),
                    metadata: serde_json::json!({ "kind": "desired_state", "desired_state": "stopped", "stop_reason": reason }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn request_stop(&self, env_id: &str, reason: StopReason) -> anyhow::Result<()> {
        let reason_str = reason.as_str();
        if reason == StopReason::Suspended {
            let mut tx = self.pool.begin().await?;
            let updated: Option<(String, time::OffsetDateTime)> = sqlx::query_as(
                r#"UPDATE environments
                   SET desired_state = 'stopped', stop_reason = $2, state_changed_at = NOW()
                   WHERE id = $1 AND desired_state = 'started'
                   RETURNING org_id, NOW()"#,
            )
            .bind(env_id)
            .bind(reason_str)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((org_id, stopped_at)) = updated {
                Self::append_log_and_journal(
                    &mut tx,
                    env_id,
                    LogEntry {
                        phase: "lifecycle_intent",
                        status: "completed",
                        message: format!("desired state -> stopped ({reason_str})"),
                        metadata: serde_json::json!({ "kind": "desired_state", "desired_state": "stopped", "stop_reason": reason_str }),
                    },
                )
                .await?;
                Self::enqueue_suspension_notice_non_blocking(&mut tx, &org_id, env_id, stopped_at)
                    .await;
            }
            tx.commit().await?;
            return Ok(());
        }
        self.exec_logged(
            env_id,
            sqlx::query(
                r#"UPDATE environments SET desired_state = 'stopped', stop_reason = $2,
                   idle_stop_at = NULL, state_changed_at = NOW()
                   WHERE id = $1"#,
            )
            .bind(env_id)
            .bind(reason_str),
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: format!("desired state -> stopped ({reason_str})"),
                metadata: serde_json::json!({ "kind": "desired_state", "desired_state": "stopped", "stop_reason": reason_str }),
            },
        )
        .await?;
        Ok(())
    }

    async fn clear_deletion_grace(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                r#"UPDATE environments
                   SET deletion_requested_at = NULL,
                       deletion_requested_by = NULL,
                       deletion_grace_until = NULL
                   WHERE id = $1"#,
            )
            .bind(env_id),
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: "cleared deletion grace metadata".into(),
                metadata: serde_json::json!({ "kind": "clear_deletion_grace" }),
            },
        )
        .await?;
        Ok(())
    }

    async fn request_destroy(&self, env_id: &str, from_state: &str) -> anyhow::Result<bool> {
        self.request_destroy_inner(env_id, from_state, false).await
    }

    async fn request_destroy_with_outbox(
        &self,
        env_id: &str,
        from_state: &str,
    ) -> anyhow::Result<bool> {
        self.request_destroy_inner(env_id, from_state, true).await
    }

    async fn mark_ttl_warning_sent(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query("UPDATE environments SET ttl_warning_sent_at = NOW() WHERE id = $1")
                .bind(env_id),
            LogEntry {
                phase: "lifecycle_warning",
                status: "completed",
                message: "ttl warning sent".into(),
                metadata: serde_json::json!({ "kind": "ttl_warning_sent" }),
            },
        )
        .await?;
        Ok(())
    }

    async fn mark_error_for_states(
        &self,
        env_id: &str,
        reason: &str,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        let states_vec: Vec<String> = states.iter().map(|s| s.to_string()).collect();
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET state = 'error', error_reason = $1, error_code = NULL,
                       state_changed_at = NOW()
                       WHERE id = $2 AND state = ANY($3)"#,
                )
                .bind(reason)
                .bind(env_id)
                .bind(states_vec.clone()),
                LogEntry {
                    phase: "lifecycle_error",
                    status: "failed",
                    message: reason.to_string(),
                    metadata: serde_json::json!({ "kind": "error", "reason": reason, "from": states_vec }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn refuse_for_no_capacity(
        &self,
        env_id: &str,
        refusal: NoCapacityRefusal,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        let states_vec: Vec<String> = states.iter().map(|s| s.to_string()).collect();
        let phase = if refusal.code == NODE_MAINTENANCE_ERROR_CODE {
            "lifecycle_node_maintenance"
        } else {
            "lifecycle_no_capacity"
        };
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments
                       SET state = $1, desired_state = $2, error_code = $3, error_reason = $4,
                           state_changed_at = NOW()
                       WHERE id = $5 AND state = ANY($6) AND desired_state = 'started'"#,
                )
                .bind(refusal.state)
                .bind(refusal.desired_state)
                .bind(refusal.code)
                .bind(refusal.message)
                .bind(env_id)
                .bind(states_vec.clone()),
                LogEntry {
                    phase,
                    status: "failed",
                    message: refusal.message.to_string(),
                    metadata: serde_json::json!({
                        "kind": refusal.code,
                        "from": states_vec,
                        "state": refusal.state,
                        "desired_state": refusal.desired_state,
                    }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn fail_create(
        &self,
        env_id: &str,
        end: FailedCreate,
        message: &str,
        states: &[&str],
    ) -> anyhow::Result<bool> {
        let (code, phase) = end.code_and_phase();
        let states_vec: Vec<String> = states.iter().map(|s| s.to_string()).collect();
        Ok(self
            .exec_logged_inner(
                env_id,
                sqlx::query(
                    "UPDATE environments SET state = 'error', desired_state = 'destroyed', \
                     error_code = $1, error_reason = $2, state_changed_at = NOW() \
                     WHERE id = $3 AND state = ANY($4) AND desired_state = 'started'",
                )
                .bind(code)
                .bind(message)
                .bind(env_id)
                .bind(states_vec.clone()),
                LogEntry {
                    phase,
                    status: "failed",
                    message: message.to_string(),
                    metadata: serde_json::json!({
                        "kind": code,
                        "from": states_vec,
                        "state": "error",
                        "desired_state": "destroyed",
                    }),
                },
                true,
            )
            .await?
            > 0)
    }

    async fn mark_sandbox_stopped(&self, env_id: &str) -> anyhow::Result<bool> {
        self.mark_sandbox_stopped_now(env_id).await
    }

    async fn trip_replacement_fuse(&self, env_id: &str) -> anyhow::Result<bool> {
        self.trip_replacement_fuse_now(env_id).await
    }

    async fn mark_sandbox_replacing(&self, env_id: &str) -> anyhow::Result<bool> {
        self.mark_sandbox_replacing_now(env_id).await
    }

    async fn mark_running_failed(
        &self,
        env_id: &str,
        reason: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        self.mark_running_failed_now(env_id, reason, cause).await
    }

    async fn mark_restarted(&self, env_id: &str, cause: RestartCause) -> anyhow::Result<bool> {
        self.mark_restarted_now(env_id, cause).await
    }

    async fn mark_restarted_if_unleased(
        &self,
        env_id: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        self.mark_restarted_if_unleased_now(env_id, cause).await
    }

    async fn protect(&self, env_id: &str) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET protected = true,
                       deletion_requested_at = NULL, deletion_requested_by = NULL, deletion_grace_until = NULL
                       WHERE id = $1 AND state NOT IN ('destroyed', 'destroying')"#,
                )
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_intent",
                    status: "completed",
                    message: "environment protected".into(),
                    metadata: serde_json::json!({ "kind": "protect" }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn unprotect(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query("UPDATE environments SET protected = false WHERE id = $1").bind(env_id),
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: "environment unprotected".into(),
                metadata: serde_json::json!({ "kind": "unprotect" }),
            },
        )
        .await?;
        Ok(())
    }

    async fn cancel_deletion(&self, env_id: &str) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET
                       deletion_requested_at = NULL,
                       deletion_requested_by = NULL,
                       deletion_grace_until = NULL
                       WHERE id = $1 AND deletion_grace_until IS NOT NULL"#,
                )
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_intent",
                    status: "completed",
                    message: "pending deletion cancelled".into(),
                    metadata: serde_json::json!({ "kind": "cancel_deletion" }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn extend_ttl(&self, env_id: &str, additional_seconds: i32) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET
                       shutdown_at = GREATEST(COALESCE(shutdown_at, NOW()), NOW()) + make_interval(secs => $1),
                       ttl_warning_sent_at = NULL,
                       deletion_requested_at = NULL,
                       deletion_requested_by = NULL,
                       deletion_grace_until = NULL
                       WHERE id = $2 AND state NOT IN ('destroyed', 'destroying')"#,
                )
                .bind(f64::from(additional_seconds))
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_intent",
                    status: "completed",
                    message: format!("ttl extended by {additional_seconds}s"),
                    metadata: serde_json::json!({
                        "kind": "extend_ttl",
                        "additional_seconds": additional_seconds,
                    }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn set_idle_stop(&self, env_id: &str, idle_stop_seconds: i32) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments SET idle_stop_seconds = $1, idle_stop_at = NULL
                       WHERE id = $2 AND state NOT IN ('destroyed', 'destroying')"#,
                )
                .bind(idle_stop_seconds)
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_intent",
                    status: "completed",
                    message: format!("idle stop set to {idle_stop_seconds}s"),
                    metadata: serde_json::json!({
                        "kind": "idle_stop",
                        "idle_stop_seconds": idle_stop_seconds,
                    }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    async fn set_idle_suspend(&self, env_id: &str, seconds: i32) -> anyhow::Result<bool> {
        let query = sqlx::query(
            r#"UPDATE environments SET idle_suspend_seconds = $1
               WHERE id = $2 AND state NOT IN ('destroyed', 'destroying')"#,
        )
        .bind(seconds)
        .bind(env_id);
        let entry = LogEntry {
            phase: "lifecycle_intent",
            status: "completed",
            message: format!("idle suspend set to {seconds}s"),
            metadata: serde_json::json!({ "kind": "idle_suspend", "idle_suspend_seconds": seconds }),
        };
        Ok(self.exec_logged(env_id, query, entry).await? > 0)
    }

    async fn set_idle_hibernate(&self, env_id: &str, seconds: i32) -> anyhow::Result<bool> {
        let query = sqlx::query(
            r#"UPDATE environments SET idle_hibernate_seconds = $1
               WHERE id = $2 AND state NOT IN ('destroyed', 'destroying')"#,
        )
        .bind(seconds)
        .bind(env_id);
        let entry = LogEntry {
            phase: "lifecycle_intent",
            status: "completed",
            message: format!("idle hibernate set to {seconds}s"),
            metadata: serde_json::json!({ "kind": "idle_hibernate", "idle_hibernate_seconds": seconds }),
        };
        Ok(self.exec_logged(env_id, query, entry).await? > 0)
    }

    async fn request_hibernate(
        &self,
        env_id: &str,
        org_id: &str,
        stop_reason: &str,
    ) -> anyhow::Result<bool> {
        let query = sqlx::query(
            r#"UPDATE environments
                  SET desired_state = 'stopped', stop_reason = $3,
                      state_changed_at = NOW()
                WHERE id = $1 AND org_id = $2
                  AND state = 'running' AND desired_state = 'started'"#,
        )
        .bind(env_id)
        .bind(org_id)
        .bind(stop_reason);
        let entry = LogEntry {
            phase: "lifecycle_intent",
            status: "completed",
            message: format!("hibernate requested ({stop_reason})"),
            metadata: serde_json::json!({ "kind": "hibernate", "stop_reason": stop_reason }),
        };
        Ok(self.exec_logged(env_id, query, entry).await? > 0)
    }

    async fn clear_hibernate(&self, env_id: &str) -> anyhow::Result<bool> {
        let query = sqlx::query(
            r#"UPDATE environments
                  SET hibernated_at = NULL, hibernate_reason = NULL,
                      hibernate_record = NULL, hibernate_fallback_reason = NULL
                WHERE id = $1 AND state = 'stopped' AND hibernated_at IS NOT NULL"#,
        )
        .bind(env_id);
        let entry = LogEntry {
            phase: "lifecycle_intent",
            status: "completed",
            message: "hibernated state cleared".into(),
            metadata: serde_json::json!({ "kind": "clear_hibernate" }),
        };
        Ok(self.exec_logged(env_id, query, entry).await? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockState {
        calls: Vec<String>,
        cas_result: bool,
    }

    #[derive(Clone)]
    struct MockStore(Arc<Mutex<MockState>>);

    impl MockStore {
        fn new(cas_result: bool) -> Self {
            MockStore(Arc::new(Mutex::new(MockState {
                cas_result,
                ..Default::default()
            })))
        }
        fn calls(&self) -> Vec<String> {
            self.0.lock().unwrap().calls.clone()
        }
    }

    impl LifecycleStore for MockStore {
        async fn reset_for_retry(&self, _: &str) -> anyhow::Result<()> {
            self.0.lock().unwrap().calls.push("reset_for_retry".into());
            Ok(())
        }
        async fn compare_and_swap(&self, _: &str, from: &str, to: &str) -> anyhow::Result<bool> {
            let mut s = self.0.lock().unwrap();
            s.calls.push(format!("cas:{from}->{to}"));
            Ok(s.cas_result)
        }
        async fn compare_and_swap_any(
            &self,
            _: &str,
            from: &[&str],
            to: &str,
        ) -> anyhow::Result<bool> {
            let mut s = self.0.lock().unwrap();
            s.calls.push(format!("cas_any:{from:?}->{to}"));
            Ok(s.cas_result)
        }
        async fn mark_error(&self, _: &str, _: &str) -> anyhow::Result<()> {
            self.0.lock().unwrap().calls.push("mark_error".into());
            Ok(())
        }
        async fn mark_started(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn mark_stopped(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn complete_external_cleanup(
            &self,
            _: &str,
            _: bool,
            _: RuntimeAbsenceProof,
        ) -> anyhow::Result<()> {
            self.0
                .lock()
                .unwrap()
                .calls
                .push("complete_external_cleanup".into());
            Ok(())
        }
        async fn schedule_shutdown_after_ttl(&self, _: &str, _: i32) -> anyhow::Result<()> {
            Ok(())
        }
        async fn set_desired_state(&self, _: &str, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn request_stop(&self, _: &str, _: StopReason) -> anyhow::Result<()> {
            Ok(())
        }
        async fn request_idle_stop(
            &self,
            _: &str,
            _: Option<time::OffsetDateTime>,
        ) -> anyhow::Result<bool> {
            Ok(false)
        }
        async fn clear_deletion_grace(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn request_destroy(&self, _: &str, from_state: &str) -> anyhow::Result<bool> {
            let mut s = self.0.lock().unwrap();
            s.calls
                .push(format!("request_destroy:{from_state}->destroying"));
            Ok(s.cas_result)
        }
        async fn request_destroy_with_outbox(
            &self,
            _: &str,
            from_state: &str,
        ) -> anyhow::Result<bool> {
            let mut s = self.0.lock().unwrap();
            s.calls.push(format!(
                "request_destroy_with_outbox:{from_state}->destroying"
            ));
            Ok(s.cas_result)
        }
        async fn mark_ttl_warning_sent(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn mark_error_for_states(
            &self,
            _: &str,
            _: &str,
            _: &[&str],
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn mark_sandbox_stopped(&self, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn trip_replacement_fuse(&self, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn mark_sandbox_replacing(&self, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn mark_running_failed(
            &self,
            _: &str,
            _: &str,
            _: RestartCause,
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn mark_restarted(&self, _: &str, _: RestartCause) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn mark_restarted_if_unleased(
            &self,
            _: &str,
            _: RestartCause,
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn refuse_for_no_capacity(
            &self,
            _: &str,
            _: NoCapacityRefusal,
            _: &[&str],
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn fail_create(
            &self,
            _: &str,
            _: FailedCreate,
            _: &str,
            _: &[&str],
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn protect(&self, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn unprotect(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn cancel_deletion(&self, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn extend_ttl(&self, _: &str, _: i32) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn set_idle_stop(&self, _: &str, _: i32) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn set_idle_suspend(&self, _: &str, _: i32) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn set_idle_hibernate(&self, _: &str, _: i32) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn request_hibernate(&self, _: &str, _: &str, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn clear_hibernate(&self, _: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
    }

    fn snap(state: &str, desired: &str) -> Snapshot {
        Snapshot {
            id: "env-1".into(),
            state: state.into(),
            desired_state: desired.into(),
            external_cleanup_complete: false,
        }
    }

    #[tokio::test]
    async fn reconcile_matrix_mirrors_go() {
        let svc = Service::new(MockStore::new(true));
        // Noop cases.
        assert_eq!(
            svc.reconcile(&snap("running", "started")).await.unwrap(),
            Action::Noop
        );
        assert_eq!(
            svc.reconcile(&snap("stopped", "stopped")).await.unwrap(),
            Action::Noop
        );
        // Create cases.
        for s in ["creating", "starting", "pending"] {
            assert_eq!(
                svc.reconcile(&snap(s, "started")).await.unwrap(),
                Action::Create,
                "{s}"
            );
        }
        // Start / stop.
        assert_eq!(
            svc.reconcile(&snap("stopped", "started")).await.unwrap(),
            Action::Start
        );
        assert_eq!(
            svc.reconcile(&snap("running", "stopped")).await.unwrap(),
            Action::Stop
        );
        assert_eq!(
            svc.reconcile(&snap("stopping", "stopped")).await.unwrap(),
            Action::Stop
        );
        // Destroy regardless of current state.
        assert_eq!(
            svc.reconcile(&snap("running", "destroyed")).await.unwrap(),
            Action::Destroy
        );
        assert_eq!(
            svc.reconcile(&snap("error", "destroyed")).await.unwrap(),
            Action::Destroy
        );
        // Durable managed source restart does not fall into create recovery.
        assert_eq!(
            svc.reconcile(&snap("stopping", "started")).await.unwrap(),
            Action::RestartSources
        );
        // An interrupted resize resumes its own operation.
        assert_eq!(
            svc.reconcile(&snap("resizing", "resized")).await.unwrap(),
            Action::Resize
        );
        // An interrupted checkpoint restore resumes its own operation.
        assert_eq!(
            svc.reconcile(&snap("restoring", "started")).await.unwrap(),
            Action::Restore
        );
    }

    #[tokio::test]
    async fn reconcile_error_started_resets_then_creates() {
        let store = MockStore::new(true);
        let svc = Service::new(store.clone());
        assert_eq!(
            svc.reconcile(&snap("error", "started")).await.unwrap(),
            Action::Create
        );
        assert_eq!(store.calls(), vec!["reset_for_retry".to_string()]);
    }

    #[tokio::test]
    async fn prepare_stop_accepts_every_non_stopped_non_terminal_state() {
        for state in [
            "running",
            "error",
            "pending",
            "creating",
            "starting",
            "resizing",
            "restoring",
        ] {
            let store = MockStore::new(true);
            let svc = Service::new(store.clone());
            assert!(
                svc.prepare_stop(&snap(state, "stopped")).await.unwrap(),
                "prepare_stop should accept {state}"
            );
            assert_eq!(store.calls(), vec![format!("cas:{state}->stopping")]);
        }

        let store = MockStore::new(true);
        let svc = Service::new(store.clone());
        assert!(
            svc.prepare_stop(&snap("stopping", "stopped"))
                .await
                .unwrap()
        );
        assert!(store.calls().is_empty());

        for state in [
            "stopped",
            "destroying",
            "destroyed",
            "archiving",
            "archived",
        ] {
            let store = MockStore::new(true);
            let svc = Service::new(store.clone());
            assert!(
                !svc.prepare_stop(&snap(state, "stopped")).await.unwrap(),
                "prepare_stop should skip {state}"
            );
            assert!(store.calls().is_empty());
        }
    }

    #[tokio::test]
    async fn prepare_start_accepts_stopped_and_error() {
        let store = MockStore::new(true);
        let svc = Service::new(store.clone());
        assert!(
            svc.prepare_start(&snap("stopped", "started"))
                .await
                .unwrap()
        );
        assert!(svc.prepare_start(&snap("error", "started")).await.unwrap());
        assert!(
            svc.prepare_start(&snap("starting", "started"))
                .await
                .unwrap()
        );
        assert!(
            !svc.prepare_start(&snap("running", "started"))
                .await
                .unwrap()
        );
        assert_eq!(
            store.calls(),
            vec![
                r#"cas_any:["stopped", "error"]->starting"#.to_string(),
                r#"cas_any:["stopped", "error"]->starting"#.to_string()
            ]
        );
    }

    #[tokio::test]
    async fn complete_start_drives_starting_to_running() {
        // The start activity reaches `running` via this CAS once the
        // claim is Ready and the pod IP is recorded (mirroring the create
        // path's MarkRunning), independent of the post-running SSH access
        // steps. A winning CAS (starting -> running) succeeds.
        let store = MockStore::new(true);
        let svc = Service::new(store.clone());
        svc.complete_start("env-1").await.unwrap();
        assert_eq!(store.calls(), vec!["cas:starting->running".to_string()]);
    }

    #[tokio::test]
    async fn complete_start_is_idempotent_when_already_running() {
        // A lost CAS (the env is already `running` — e.g. a Temporal retry
        // of the start activity, or a reconcile that already advanced it)
        // surfaces StateNotTransitioned. The start handler treats this as a
        // no-op rather than a failure, so a stop->start that already
        // reached `running` is not re-flipped to `error`.
        let svc = Service::new(MockStore::new(false));
        let err = svc.complete_start("env-1").await.unwrap_err();
        assert!(
            format!("{err:#}").contains(STATE_NOT_TRANSITIONED),
            "lost complete_start CAS must surface StateNotTransitioned: {err:#}"
        );
    }

    #[tokio::test]
    async fn prepare_destroy_skips_destroyed_resumes_destroying() {
        let store = MockStore::new(true);
        let svc = Service::new(store.clone());
        assert!(
            svc.prepare_destroy(&snap("destroyed", "destroyed"))
                .await
                .unwrap()
        );
        assert!(
            svc.prepare_destroy(&snap("destroying", "destroyed"))
                .await
                .unwrap()
        );
        assert!(
            svc.prepare_destroy(&snap("running", "destroyed"))
                .await
                .unwrap()
        );
        assert_eq!(store.calls(), vec!["cas:running->destroying".to_string()]);
    }

    #[tokio::test]
    async fn prepare_destroy_skips_only_a_proven_destroyed_environment() {
        let store = MockStore::new(true);
        let svc = Service::new(store);
        let mut snapshot = snap("destroyed", "destroyed");
        snapshot.external_cleanup_complete = true;
        assert!(!svc.prepare_destroy(&snapshot).await.unwrap());
    }

    #[tokio::test]
    async fn lost_cas_surfaces_state_not_transitioned() {
        let svc = Service::new(MockStore::new(false));
        let err = svc
            .prepare_stop(&snap("running", "stopped"))
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains(STATE_NOT_TRANSITIONED),
            "{err:#}"
        );
        let err = svc.complete_start("env-1").await.unwrap_err();
        assert!(
            format!("{err:#}").contains("transition starting->running"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn request_destroy_delegates_atomic_destroy_transition() {
        let store = MockStore::new(true);
        let svc = Service::new(store.clone());
        assert!(svc.request_destroy("env-1", "running").await.unwrap());
        assert_eq!(
            store.calls(),
            vec!["request_destroy:running->destroying".to_string()]
        );

        let rejected = Service::new(MockStore::new(false));
        assert!(!rejected.request_destroy("env-1", "running").await.unwrap());
    }

    #[test]
    fn spend_ceiling_guard_refuses_stamped_or_reached_budget() {
        let now = time::OffsetDateTime::now_utc();
        assert!(check_spend_ceiling_not_exceeded(None, None, 10_000).is_ok());
        assert!(check_spend_ceiling_not_exceeded(None, Some(10_000), 9_999).is_ok());

        for (exceeded_at, max_cost, cumulative) in [
            (Some(now), None, 0),
            (Some(now), Some(10_000), 0),
            (None, Some(10_000), 10_000),
            (None, Some(10_000), 15_000),
        ] {
            let err = check_spend_ceiling_not_exceeded(exceeded_at, max_cost, cumulative)
                .expect_err("breached spend ceiling must be refused");
            match err {
                codewire_server_core::AppError::Coded { status, code, .. } => {
                    assert_eq!(status, axum::http::StatusCode::PRECONDITION_FAILED);
                    assert_eq!(code, "budget_exceeded");
                }
                other => panic!("expected Coded budget_exceeded, got {other:?}"),
            }
        }
    }
}
