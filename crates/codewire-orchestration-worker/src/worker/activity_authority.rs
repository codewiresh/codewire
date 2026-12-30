//! Durable authority fence for Temporal environment activities.
//!
//! A workflow execution ID only serializes work inside one live run. The
//! durable command authority is the environment's committed `desired_state`
//! plus its required operation generation. Database mutations take a row lock
//! and verify both in the same transaction as the write.

use std::future::Future;
use std::time::Duration;

use anyhow::Context as _;
use sqlx::postgres::{PgArguments, PgQueryResult};
use sqlx::query::Query;
use sqlx::{PgPool, Postgres, Transaction};
use temporalio_common::protos::temporal::api::enums::v1::WorkflowExecutionStatus;

const AUTHORITY_POLL_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const EXTERNAL_MUTATION_TIMEOUT: Duration = Duration::from_secs(30);
/// Matches `MetalDriver`'s `CONFIDENTIAL_CREATE_HTTP_TIMEOUT` (300s) so
/// confidential AMD SEV-SNP `POST /v1/vms` (in-guest KBS attestation plus
/// LUKS2 + dm-integrity + ext4 formatting) and start/resume calls do not
/// abort at the 30s non-confidential cap.
pub(crate) const CONFIDENTIAL_METAL_EXTERNAL_MUTATION_TIMEOUT: Duration = Duration::from_secs(300);
/// Claim-row prefix while an inline warm create owns a generation.
pub(crate) const INLINE_CREATE_ACTIVE_PREFIX: &str = "inline-create-active:";
/// Claim-row prefix once an inline warm create has finished and handed off
/// cleanly so Temporal can take over the same generation without bumping it.
pub(crate) const INLINE_CREATE_DONE_PREFIX: &str = "inline-create-done:";
/// Claim-row prefix while an inline D3A lifecycle operation (e.g. checkpoint
/// restore) owns a generation.
pub(crate) const INLINE_OP_ACTIVE_PREFIX: &str = "inline-op-active:";
/// Claim-row prefix once an inline D3A lifecycle operation has finished so
/// Temporal can take over the same generation without bumping it.
pub(crate) const INLINE_OP_DONE_PREFIX: &str = "inline-op-done:";

pub fn inline_create_active_run_id(environment_id: &str) -> String {
    format!("{INLINE_CREATE_ACTIVE_PREFIX}{environment_id}")
}

pub(crate) fn inline_create_done_run_id(environment_id: &str) -> String {
    format!("{INLINE_CREATE_DONE_PREFIX}{environment_id}")
}

pub fn inline_op_active_run_id(op_kind: &str, environment_id: &str) -> String {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    format!(
        "{INLINE_OP_ACTIVE_PREFIX}{op_kind}:{environment_id}:{}",
        &nonce[..12]
    )
}

pub(crate) fn inline_op_done_run_id(op_kind: &str, environment_id: &str) -> String {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    format!(
        "{INLINE_OP_DONE_PREFIX}{op_kind}:{environment_id}:{}",
        &nonce[..12]
    )
}

pub(crate) fn is_inline_create_active(workflow_run_id: &str) -> bool {
    workflow_run_id.starts_with(INLINE_CREATE_ACTIVE_PREFIX)
}

pub(crate) fn is_inline_create_done(workflow_run_id: &str) -> bool {
    workflow_run_id.starts_with(INLINE_CREATE_DONE_PREFIX)
}

/// Whether `workflow_run_id` names any in-flight inline API operation
/// (`inline-create-active:*` or `inline-op-active:*`).
pub(crate) fn is_inline_active_claim(workflow_run_id: &str) -> bool {
    is_inline_create_active(workflow_run_id) || workflow_run_id.starts_with(INLINE_OP_ACTIVE_PREFIX)
}

/// Whether `workflow_run_id` names any completed inline API operation
/// (`inline-create-done:*` or `inline-op-done:*`) whose generation Temporal
/// may take over cleanly without bumping generation.
pub(crate) fn is_inline_done_claim(workflow_run_id: &str) -> bool {
    is_inline_create_done(workflow_run_id) || workflow_run_id.starts_with(INLINE_OP_DONE_PREFIX)
}

#[derive(Debug)]
pub struct AuthorityLost;

impl std::fmt::Display for AuthorityLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("environment activity lost authority")
    }
}

impl std::error::Error for AuthorityLost {}

pub fn is_authority_lost(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<AuthorityLost>())
}

#[derive(Clone, Debug)]
pub struct ActivityAuthority {
    pool: PgPool,
    environment_id: String,
    desired_state: String,
    operation_generation: i64,
    /// The run the generation's claim row named at capture. A run that takes
    /// the generation over renames the row, so every check compares it as
    /// well as the generation (#6103). `None` only where no claim row exists
    /// for the generation.
    claim_run: Option<String>,
}

/// An environment's lifecycle intent and the run its current generation's
/// claim row names, read together.
#[derive(sqlx::FromRow)]
struct CurrentAuthority {
    desired_state: String,
    state: String,
    generation: i64,
    claim_run: Option<String>,
}

async fn read_current(pool: &PgPool, environment_id: &str) -> anyhow::Result<CurrentAuthority> {
    sqlx::query_as::<_, CurrentAuthority>(
        "SELECT e.desired_state, e.state, e.environment_operation_generation AS generation,
                c.workflow_run_id AS claim_run
           FROM environments e
           LEFT JOIN environment_operation_generation_claims c
             ON c.environment_id = e.id
            AND c.generation = e.environment_operation_generation
          WHERE e.id = $1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AuthorityLost.into())
}

/// Locks the claim row of `generation` `FOR SHARE` and requires it still to
/// name `claim_run`, the run an authority was captured for (#6103). A run
/// that takes the generation over renames the row under `FOR UPDATE`, so a
/// write guarded by this check commits before the takeover or is refused
/// after it. The claim row is locked before the environment row, the order
/// the takeover takes them in.
pub(crate) async fn lock_claim_run(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
    generation: i64,
    claim_run: Option<&str>,
) -> anyhow::Result<()> {
    let current: Option<String> = sqlx::query_scalar(
        "SELECT workflow_run_id FROM environment_operation_generation_claims
          WHERE environment_id = $1 AND generation = $2
          FOR SHARE",
    )
    .bind(environment_id)
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await?;
    if current.as_deref() != claim_run {
        return Err(AuthorityLost.into());
    }
    Ok(())
}

/// A short-lived environment-row lock held across one external mutation.
///
/// Kubernetes and Cloudflare cannot participate in the Postgres transaction,
/// but the API commits every lifecycle state/intent change through this same
/// row. Holding the lock until the external mutation and its durable bookkeeping
/// complete gives them one serialization boundary: a replacement command
/// either commits before this guard (and the guard refuses to run) or after it
/// (and therefore observes the side effect it must reconcile).
pub struct ExternalMutationGuard {
    tx: Transaction<'static, Postgres>,
}

impl ExternalMutationGuard {
    pub fn transaction(&mut self) -> &mut Transaction<'static, Postgres> {
        &mut self.tx
    }

    pub async fn commit(self) -> anyhow::Result<()> {
        await_external_mutation(async move {
            self.tx.commit().await?;
            Ok(())
        })
        .await
    }
}

/// After a takeover, release a `claimed` setup owner at `generation`: it has
/// launched nothing. A `running` or `reaping` one may hide a live exec: it
/// stays, and the new run's first setup step outranks it and reaps it before
/// launching anything (#6153).
async fn release_claimed_setup_owner(
    tx: &mut sqlx::PgConnection,
    environment_id: &str,
    generation: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET setup_owner_generation = NULL,
                setup_owner_activity_id = NULL,
                setup_owner_attempt = NULL,
                setup_owner_phase = NULL,
                setup_owner_status = NULL,
                setup_owner_pod_uid = NULL,
                setup_owner_workflow_run_id = NULL
          WHERE environment_id = $1 AND setup_owner_generation = $2
            AND setup_owner_status = 'claimed'",
    )
    .bind(environment_id)
    .bind(generation)
    .execute(tx)
    .await?;
    Ok(())
}

impl ActivityAuthority {
    /// Capture the currently committed intent for an environment activity.
    ///
    /// The generation is required and must exactly match the current durable
    /// generation. A hard-deleted row is ordinary authority loss. The run
    /// holding the generation's claim at capture is pinned with it, so a
    /// caller outside a workflow run is fenced by a takeover too.
    pub async fn capture(
        pool: &PgPool,
        environment_id: &str,
        operation_generation: i64,
    ) -> anyhow::Result<Self> {
        if operation_generation <= 0 {
            return Err(AuthorityLost.into());
        }
        let current = read_current(pool, environment_id).await?;
        if operation_generation != current.generation {
            return Err(AuthorityLost.into());
        }
        Ok(Self {
            pool: pool.clone(),
            environment_id: environment_id.to_string(),
            desired_state: current.desired_state,
            operation_generation,
            claim_run: current.claim_run,
        })
    }

    /// As [`Self::capture`], for an activity of run `workflow_run_id`: the
    /// generation's claim row must name that run (#6103). An activity still
    /// executing for a run whose generation another run has taken over is
    /// refused here and at every later check.
    pub async fn capture_for_run(
        pool: &PgPool,
        environment_id: &str,
        operation_generation: i64,
        workflow_run_id: &str,
    ) -> anyhow::Result<Self> {
        let authority = Self::capture(pool, environment_id, operation_generation).await?;
        if authority.claim_run.as_deref() != Some(workflow_run_id) {
            return Err(AuthorityLost.into());
        }
        Ok(authority)
    }

    /// Capture authority only when the command still matches its required
    /// lifecycle intent. A mismatched command is stale before it starts.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
    pub async fn capture_required(
        pool: &PgPool,
        environment_id: &str,
        desired_state: &str,
        operation_generation: i64,
    ) -> anyhow::Result<Self> {
        let authority = Self::capture(pool, environment_id, operation_generation).await?;
        if authority.desired_state != desired_state {
            return Err(AuthorityLost.into());
        }
        Ok(authority)
    }

    pub fn environment_id(&self) -> &str {
        &self.environment_id
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn desired_state(&self) -> &str {
        &self.desired_state
    }

    pub fn operation_generation(&self) -> i64 {
        self.operation_generation
    }

    /// The run the generation's claim row named at capture.
    pub fn claim_run(&self) -> Option<&str> {
        self.claim_run.as_deref()
    }

    /// Returns `(generation, active_run_id, done_run_id)` when this authority
    /// holds an active inline warm-create generation claim that needs to be
    /// transitioned to `inline-create-done:*`.
    pub fn inline_create_done_transition(&self) -> Option<(i64, &str, String)> {
        let active = self.claim_run.as_deref()?;
        if !active.starts_with(INLINE_CREATE_ACTIVE_PREFIX) {
            return None;
        }
        Some((
            self.operation_generation,
            active,
            inline_create_done_run_id(&self.environment_id),
        ))
    }

    /// Marks an inline warm-create generation claim finished so Temporal can
    /// take over the same generation on any later lifecycle action without
    /// bumping generation or replacing the Pod.
    pub async fn mark_inline_create_done(&self) -> anyhow::Result<()> {
        let Some((generation, active, done)) = self.inline_create_done_transition() else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE environment_operation_generation_claims
                SET workflow_run_id = $4
              WHERE environment_id = $1
                AND generation = $2
                AND workflow_run_id = $3",
        )
        .bind(&self.environment_id)
        .bind(generation)
        .bind(active)
        .bind(&done)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Captures the environment's current generation and claim row when its
    /// `desired_state` and `state` match, without bumping generation. Used by
    /// inline D3A pause/resume and capture cores to fence DB commits against
    /// concurrent lifecycle transitions (stop, destroy, resize, restore).
    pub async fn capture_current_for_states(
        pool: &PgPool,
        environment_id: &str,
        expected_desired_state: &str,
        expected_states: &[&str],
    ) -> anyhow::Result<Option<Self>> {
        let current = match read_current(pool, environment_id).await {
            Ok(current) => current,
            Err(err) if is_authority_lost(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        if current.desired_state != expected_desired_state
            || !expected_states.contains(&current.state.as_str())
        {
            return Ok(None);
        }
        Ok(Some(Self {
            pool: pool.clone(),
            environment_id: environment_id.to_owned(),
            desired_state: current.desired_state,
            operation_generation: current.generation,
            claim_run: current.claim_run,
        }))
    }

    /// Claims an inline generation fence for an in-place checkpoint restore
    /// (`state = 'restoring'`, `desired_state = 'started'`).
    ///
    /// Takes over an already-finished inline claim (`is_inline_done_claim`)
    /// without bumping `environment_operation_generation`, or allocates
    /// generation 1 if generation is 0. Returns `Ok(None)` without mutating
    /// anything if a live Temporal workflow run (or another active inline op)
    /// currently holds the generation so the caller falls back cleanly to
    /// Temporal without racing an active workflow.
    pub async fn claim_inline_restoring(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(pool, environment_id, "restore", "started", &["restoring"])
            .await
    }

    /// Claims an inline generation fence for a `destroy_gc` job
    /// (`desired_state = 'destroyed'`, any environment state including
    /// `running`/`stopped` set by TTL eviction or graced deletion).
    ///
    /// Takes over an already-finished inline claim (`is_inline_done_claim`) —
    /// or any non-active leftover Temporal claim when `CODEWIRE_TEMPORAL_DISABLED=1` —
    /// without bumping `environment_operation_generation`, or allocates
    /// generation 1 if generation is 0. Returns `Ok(None)` without mutating
    /// anything if a live Temporal workflow run (while Temporal is enabled) or
    /// another active inline op currently holds the generation.
    pub async fn claim_inline_destroying(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(
            pool,
            environment_id,
            "destroy",
            "destroyed",
            &[
                "pending",
                "creating",
                "running",
                "starting",
                "stopping",
                "stopped",
                "resizing",
                "restoring",
                "destroying",
                "destroyed",
                "error",
            ],
        )
        .await
    }

    /// Claims an inline generation fence for an `r2_hibernate` / native stop job
    /// (`desired_state = 'stopped'`, any stoppable non-stopped, non-terminal state).
    ///
    /// Returns `Ok(None)` without mutating anything when a live Temporal
    /// workflow (while Temporal is enabled) or another active inline op
    /// currently holds the generation.
    pub async fn claim_inline_stopping(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(
            pool,
            environment_id,
            "hibernate",
            "stopped",
            &[
                "pending",
                "creating",
                "starting",
                "running",
                "stopping",
                "resizing",
                "restoring",
                "error",
            ],
        )
        .await
    }

    /// Claims an inline generation fence for an `r2_uffd_wake` job
    /// (`desired_state = 'started'`, `state IN ('stopped', 'starting', 'error')`).
    ///
    /// Returns `Ok(None)` without mutating anything when a live Temporal
    /// workflow (or another active inline op) currently holds the generation.
    pub async fn claim_inline_starting(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(
            pool,
            environment_id,
            "wake",
            "started",
            &["stopped", "starting", "error"],
        )
        .await
    }

    /// Claims an inline generation fence for a native boot/setup job
    /// (`cold_oci_pull` or `sev_snp_boot`, `desired_state = 'started'`,
    /// `state IN ('pending', 'creating', 'running')`).
    ///
    /// Returns `Ok(None)` without mutating anything when a live Temporal
    /// workflow (or another active inline op) currently holds the generation.
    pub async fn claim_inline_booting(
        pool: &PgPool,
        environment_id: &str,
        op_kind: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(
            pool,
            environment_id,
            op_kind,
            "started",
            &["pending", "creating", "running"],
        )
        .await
    }

    /// Claims an inline generation fence for a native `environment_resize` job
    /// (`desired_state = 'resized'`, `state = 'resizing'`).
    ///
    /// Returns `Ok(None)` without mutating anything when a live Temporal
    /// workflow (or another active inline op) currently holds the generation.
    pub async fn claim_inline_resizing(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(pool, environment_id, "resize", "resized", &["resizing"])
            .await
    }

    /// Claims an inline generation fence for a native `retry_setup` job
    /// (`desired_state = 'started'`, `state IN ('running', 'creating')`).
    ///
    /// Returns `Ok(None)` without mutating anything when a live Temporal
    /// workflow (or another active inline op) currently holds the generation.
    pub async fn claim_inline_setup(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(
            pool,
            environment_id,
            "retry_setup",
            "started",
            &["running", "creating"],
        )
        .await
    }

    /// Claims an inline generation fence for a native `restart_sources` job
    /// (`desired_state = 'started'`, `state IN ('stopping', 'stopped', 'starting')`).
    ///
    /// Returns `Ok(None)` without mutating anything when a live Temporal
    /// workflow (or another active inline op) currently holds the generation.
    pub async fn claim_inline_restart_sources(
        pool: &PgPool,
        environment_id: &str,
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent(
            pool,
            environment_id,
            "restart_sources",
            "started",
            &["stopping", "stopped", "starting"],
        )
        .await
    }

    async fn claim_inline_for_intent(
        pool: &PgPool,
        environment_id: &str,
        op_kind: &str,
        required_desired_state: &str,
        allowed_states: &[&str],
    ) -> anyhow::Result<Option<Self>> {
        Self::claim_inline_for_intent_with_mode(
            pool,
            environment_id,
            op_kind,
            required_desired_state,
            allowed_states,
            crate::worker::jobs::temporal_disabled(),
        )
        .await
    }

    pub(crate) async fn claim_inline_for_intent_with_mode(
        pool: &PgPool,
        environment_id: &str,
        op_kind: &str,
        required_desired_state: &str,
        allowed_states: &[&str],
        temporal_disabled: bool,
    ) -> anyhow::Result<Option<Self>> {
        let active_run_id = inline_op_active_run_id(op_kind, environment_id);
        let mut tx = pool.begin().await?;
        let env_row: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT desired_state, state, environment_operation_generation
               FROM environments
              WHERE id = $1
              FOR UPDATE",
        )
        .bind(environment_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((desired_state, state, current_generation)) = env_row else {
            return Ok(None);
        };
        if desired_state != required_desired_state
            || !allowed_states.iter().any(|allowed| *allowed == state)
        {
            return Ok(None);
        }
        let holder: Option<String> = sqlx::query_scalar(
            "SELECT workflow_run_id
               FROM environment_operation_generation_claims
              WHERE environment_id = $1 AND generation = $2
              FOR UPDATE",
        )
        .bind(environment_id)
        .bind(current_generation)
        .fetch_optional(&mut *tx)
        .await?;

        let claimed_generation = match holder.as_deref() {
            Some(holder_run)
                if is_inline_done_claim(holder_run)
                    || (temporal_disabled && !is_inline_active_claim(holder_run)) =>
            {
                // Take over a completed inline claim (or a leftover pre-cutover
                // Temporal workflow run claim when Temporal is disabled) in
                // place with `scheduled_at_unix_nanos = 1` so any subsequent
                // Temporal run can still take over cleanly after rollback.
                let updated = sqlx::query(
                    "UPDATE environment_operation_generation_claims
                        SET workflow_run_id = $3, scheduled_at_unix_nanos = 1
                      WHERE environment_id = $1
                        AND generation = $2
                        AND workflow_run_id = $4",
                )
                .bind(environment_id)
                .bind(current_generation)
                .bind(&active_run_id)
                .bind(holder_run)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if updated != 1 {
                    return Ok(None);
                }
                release_claimed_setup_owner(&mut tx, environment_id, current_generation).await?;
                current_generation
            }
            None if current_generation == 0 => {
                let next_gen = 1_i64;
                sqlx::query(
                    "UPDATE environments
                        SET environment_operation_generation = $2
                      WHERE id = $1",
                )
                .bind(environment_id)
                .bind(next_gen)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "INSERT INTO environment_operation_generation_claims
                         (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
                     VALUES ($1, $2, $3, 1)",
                )
                .bind(environment_id)
                .bind(&active_run_id)
                .bind(next_gen)
                .execute(&mut *tx)
                .await?;
                next_gen
            }
            None if temporal_disabled && current_generation > 0 => {
                sqlx::query(
                    "INSERT INTO environment_operation_generation_claims
                         (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
                     VALUES ($1, $2, $3, 1)",
                )
                .bind(environment_id)
                .bind(&active_run_id)
                .bind(current_generation)
                .execute(&mut *tx)
                .await?;
                release_claimed_setup_owner(&mut tx, environment_id, current_generation).await?;
                current_generation
            }
            // A live Temporal workflow run (while Temporal is enabled) or
            // another active inline op holds the current generation; decline
            // inline takeover so concurrent operations never race.
            _ => return Ok(None),
        };
        tx.commit().await?;
        Ok(Some(Self {
            pool: pool.clone(),
            environment_id: environment_id.to_owned(),
            desired_state,
            operation_generation: claimed_generation,
            claim_run: Some(active_run_id),
        }))
    }

    /// Marks an active inline D3A operation claim (`inline-op-active:*`) done
    /// so Temporal can take over the same generation on any later lifecycle
    /// command or fallback handoff without bumping generation.
    pub async fn mark_inline_op_done(&self, op_kind: &str) -> anyhow::Result<()> {
        let Some(active) = self.claim_run.as_deref() else {
            return Ok(());
        };
        if !active.starts_with(INLINE_OP_ACTIVE_PREFIX) {
            return Ok(());
        }
        let done = inline_op_done_run_id(op_kind, &self.environment_id);
        sqlx::query(
            "UPDATE environment_operation_generation_claims
                SET workflow_run_id = $4
              WHERE environment_id = $1
                AND generation = $2
                AND workflow_run_id = $3",
        )
        .bind(&self.environment_id)
        .bind(self.operation_generation)
        .bind(active)
        .bind(&done)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Whether `current` still carries this authority's intent, generation
    /// and claim run.
    fn holds(&self, current: &CurrentAuthority) -> bool {
        current.desired_state == self.desired_state
            && current.generation == self.operation_generation
            && current.claim_run == self.claim_run
    }

    /// Locks this authority's claim row, as [`lock_claim_run`] does.
    async fn lock_claim(&self, tx: &mut Transaction<'_, Postgres>) -> anyhow::Result<()> {
        lock_claim_run(
            tx,
            &self.environment_id,
            self.operation_generation,
            self.claim_run.as_deref(),
        )
        .await
    }

    /// Claim the next workflow-execution generation before any environment
    /// activity is dispatched for the run.
    pub async fn claim(
        pool: &PgPool,
        environment_id: &str,
        workflow_run_id: &str,
        scheduled_at_unix_nanos: i64,
    ) -> anyhow::Result<i64> {
        Self::claim_taking_over(
            pool,
            environment_id,
            workflow_run_id,
            scheduled_at_unix_nanos,
            None,
        )
        .await
    }

    /// As [`Self::claim`], after asking Temporal about the run that holds the
    /// current generation (#6103). `read_status` reads that run's status:
    /// `Ok(None)` when Temporal has no record of it, an error when the read
    /// failed. A failed read claims nothing and returns the error, so the
    /// claim activity retries; it never moves the generation. A holder that
    /// Temporal describes as closed hands its generation on through
    /// [`Self::claim_taking_over`]; any other holder is replaced as a new run
    /// replaces it.
    pub async fn claim_after_holder<R, F>(
        pool: &PgPool,
        environment_id: &str,
        workflow_run_id: &str,
        scheduled_at_unix_nanos: i64,
        read_status: R,
    ) -> anyhow::Result<i64>
    where
        R: FnOnce(String) -> F,
        F: Future<Output = anyhow::Result<Option<WorkflowExecutionStatus>>>,
    {
        let closed_holder =
            match Self::current_holder(pool, environment_id, workflow_run_id).await? {
                Some(holder) => {
                    let status = read_status(holder.clone())
                        .await
                        .context("read the run that holds the current generation")?;
                    is_closed(status).then_some(holder)
                }
                None => None,
            };
        Self::claim_taking_over(
            pool,
            environment_id,
            workflow_run_id,
            scheduled_at_unix_nanos,
            closed_holder.as_deref(),
        )
        .await
    }

    /// The run named by the current generation's claim row, when that is a
    /// run other than `workflow_run_id`.
    async fn current_holder(
        pool: &PgPool,
        environment_id: &str,
        workflow_run_id: &str,
    ) -> anyhow::Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT c.workflow_run_id
               FROM environments e
               JOIN environment_operation_generation_claims c
                 ON c.environment_id = e.id
                AND c.generation = e.environment_operation_generation
              WHERE e.id = $1 AND c.workflow_run_id <> $2",
        )
        .bind(environment_id)
        .bind(workflow_run_id)
        .fetch_optional(pool)
        .await?)
    }

    /// As [`Self::claim`], taking over `closed_holder`'s claim (#5950,
    /// #6103). `closed_holder` is a run Temporal describes as closed; it
    /// never comes from a command. When it holds the current
    /// generation's claim row and was scheduled earlier, this run takes the
    /// row over, once, and keeps the generation, so a running credentialed
    /// Sandbox's binding, daemon and credential bridge stay current. Anything
    /// else claims as a new run does.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
    pub async fn claim_taking_over(
        pool: &PgPool,
        environment_id: &str,
        workflow_run_id: &str,
        scheduled_at_unix_nanos: i64,
        closed_holder: Option<&str>,
    ) -> anyhow::Result<i64> {
        if workflow_run_id.trim().is_empty() || scheduled_at_unix_nanos < 0 {
            return Err(AuthorityLost.into());
        }
        #[cfg(feature = "kind-e2e")]
        super::fencing_evidence::emit(
            super::fencing_evidence::FencingEvidence::ClaimAttemptStarted {
                environment_id: environment_id.to_string(),
                workflow_run_id: workflow_run_id.to_string(),
            },
        );
        let mut tx = pool.begin().await?;
        let closed_holder = closed_holder.filter(|run| *run != workflow_run_id);
        if let Some(holder) = closed_holder {
            // The claim row first, then the environment row: the order every
            // fenced write takes them in (`lock_claim_run`).
            sqlx::query(
                "SELECT 1 FROM environment_operation_generation_claims
                  WHERE environment_id = $1 AND workflow_run_id = $2
                  FOR UPDATE",
            )
            .bind(environment_id)
            .bind(holder)
            .execute(&mut *tx)
            .await?;
        }
        let current_env: Option<(i64, String)> = sqlx::query_as(
            "SELECT environment_operation_generation, desired_state
               FROM environments
              WHERE id = $1
                FOR UPDATE",
        )
        .bind(environment_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((current_generation, desired_state)) = current_env else {
            return Err(AuthorityLost.into());
        };

        let existing: Option<(i64, i64)> = sqlx::query_as(
            "SELECT generation, scheduled_at_unix_nanos
               FROM environment_operation_generation_claims
              WHERE environment_id = $1 AND workflow_run_id = $2",
        )
        .bind(environment_id)
        .bind(workflow_run_id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((generation, original_scheduled_at)) = existing {
            if generation == current_generation && original_scheduled_at == scheduled_at_unix_nanos
            {
                tx.commit().await?;
                return Ok(generation);
            }
            return Err(AuthorityLost.into());
        }

        // The take-over renames the holder's exact row, so it happens once,
        // the holder's own retries and still-executing activities are fenced
        // as a replaced run's are, and a row that changed since the holder
        // was read matches nothing.
        if let Some(holder) = closed_holder {
            let taken = sqlx::query(
                "UPDATE environment_operation_generation_claims
                    SET workflow_run_id = $3, scheduled_at_unix_nanos = $4
                  WHERE environment_id = $1 AND generation = $2
                    AND workflow_run_id = $5 AND scheduled_at_unix_nanos < $4",
            )
            .bind(environment_id)
            .bind(current_generation)
            .bind(workflow_run_id)
            .bind(scheduled_at_unix_nanos)
            .bind(holder)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if taken == 1 {
                release_claimed_setup_owner(&mut tx, environment_id, current_generation).await?;
                tx.commit().await?;
                return Ok(current_generation);
            }
        }

        let current_scheduled_at: Option<i64> = sqlx::query_scalar(
            "SELECT scheduled_at_unix_nanos
               FROM environment_operation_generation_claims
              WHERE environment_id = $1 AND generation = $2",
        )
        .bind(environment_id)
        .bind(current_generation)
        .fetch_optional(&mut *tx)
        .await?;
        match current_scheduled_at {
            Some(current) if scheduled_at_unix_nanos <= current => {
                return Err(AuthorityLost.into());
            }
            None if current_generation != 0 && desired_state == "destroyed" => {
                // Terminal destroy recovery (#7399): if an environment with
                // `desired_state = 'destroyed'` lost its claim row for the
                // current generation (e.g. from an out-of-band generation
                // bump), allow a strictly newer run to advance past the
                // highest previously recorded claim timestamp so external
                // cleanup can delete leaked Pods/PVCs/Services and finalize
                // `destroyed`.
                let max_scheduled_at: Option<i64> = sqlx::query_scalar(
                    "SELECT MAX(scheduled_at_unix_nanos)
                       FROM environment_operation_generation_claims
                      WHERE environment_id = $1",
                )
                .bind(environment_id)
                .fetch_one(&mut *tx)
                .await?;
                if max_scheduled_at.is_some_and(|max| scheduled_at_unix_nanos <= max) {
                    return Err(AuthorityLost.into());
                }
            }
            None if current_generation != 0 => return Err(AuthorityLost.into()),
            _ => {}
        }

        let generation = current_generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("environment operation generation exhausted"))?;
        sqlx::query(
            "UPDATE environments
                SET environment_operation_generation = $1
              WHERE id = $2",
        )
        .bind(generation)
        .bind(environment_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO environment_operation_generation_claims
                    (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(environment_id)
        .bind(workflow_run_id)
        .bind(generation)
        .bind(scheduled_at_unix_nanos)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(generation)
    }

    /// Claims generation 1, transitions `pending -> creating`, records the
    /// sandbox namespace, and writes the initial `ensure_namespace`,
    /// `create_claim` started, and `lifecycle_transition` log/journal rows in
    /// one atomic transaction for the inline warm-create fast path.
    pub async fn claim_inline_creating(
        pool: &PgPool,
        environment_id: &str,
        workflow_run_id: &str,
        scheduled_at_unix_nanos: i64,
        namespace: &str,
    ) -> anyhow::Result<Self> {
        if workflow_run_id.trim().is_empty()
            || scheduled_at_unix_nanos < 0
            || namespace.trim().is_empty()
        {
            return Err(AuthorityLost.into());
        }
        let generation = 1_i64;
        // Single auto-commit CTE statement: locks the row `FOR UPDATE`,
        // verifies generation/state/intent, performs every write atomically,
        // and fires `pg_notify` in one Postgres round trip instead of four.
        let claimed: i64 = sqlx::query_scalar(
            r#"WITH locked AS (
                   SELECT id
                     FROM environments
                    WHERE id = $1
                      AND environment_operation_generation = 0
                      AND state = 'pending'
                      AND desired_state = 'started'
                      FOR UPDATE
               ),
               env_upd AS (
                   UPDATE environments
                      SET environment_operation_generation = $2,
                          state = 'creating',
                          state_changed_at = NOW()
                    WHERE id IN (SELECT id FROM locked)
                   RETURNING id
               ),
               claim_ins AS (
                   INSERT INTO environment_operation_generation_claims
                       (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
                   SELECT id, $3, $2, $4 FROM env_upd
               ),
               backend_ins AS (
                   INSERT INTO sandbox_environment_backend (environment_id, namespace)
                   SELECT id, $5 FROM env_upd
                   ON CONFLICT (environment_id) DO UPDATE SET namespace = EXCLUDED.namespace
               ),
               log_ins AS (
                   INSERT INTO environment_logs
                       (id, environment_id, phase, status, message, metadata)
                   SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata
                     FROM env_upd e
                     CROSS JOIN (VALUES
                         ($6, 'ensure_namespace', 'completed', 'Namespace ready', NULL::jsonb),
                         ($7, 'create_claim', 'started', 'Requesting sandbox', NULL::jsonb),
                         ($8, 'lifecycle_transition', 'completed',
                          'state transition pending -> creating', $9::jsonb)
                     ) AS l(id, phase, status, message, metadata)
               ),
               journal_ins AS (
                   INSERT INTO environment_lifecycle_journal
                       (id, environment_id, kind, actor, phase, status,
                        from_state, to_state, checkpoint, reason, metadata)
                   SELECT $10, e.id, 'transition', 'lifecycle_service', 'lifecycle_transition',
                          'completed', 'pending', 'creating', NULL,
                          'state transition pending -> creating', $9::jsonb
                     FROM env_upd e
               )
               SELECT COUNT(*)::bigint
                 FROM (SELECT pg_notify('environment_logs', id) FROM env_upd) AS notified"#,
        )
        .bind(environment_id)
        .bind(generation)
        .bind(workflow_run_id)
        .bind(scheduled_at_unix_nanos)
        .bind(namespace)
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(serde_json::json!({
            "kind": "state_transition",
            "from": "pending",
            "to": "creating",
        }))
        .bind(uuid::Uuid::new_v4().to_string())
        .fetch_one(pool)
        .await?;
        if claimed != 1 {
            return Err(AuthorityLost.into());
        }
        Ok(Self::from_inline_claimed(
            pool,
            environment_id,
            workflow_run_id,
            generation,
        ))
    }

    /// Constructs an [`ActivityAuthority`] for a generation-1 inline warm
    /// create already atomically claimed inside the caller's transaction.
    pub fn from_inline_claimed(
        pool: &PgPool,
        environment_id: &str,
        workflow_run_id: &str,
        generation: i64,
    ) -> Self {
        Self {
            pool: pool.clone(),
            environment_id: environment_id.to_owned(),
            desired_state: "started".to_owned(),
            operation_generation: generation,
            claim_run: Some(workflow_run_id.to_owned()),
        }
    }

    /// Revalidate intent without taking a long-lived lock. Use this before
    /// external side effects and periodically while waiting.
    pub async fn ensure(&self) -> anyhow::Result<()> {
        let current = read_current(&self.pool, &self.environment_id).await?;
        if !self.holds(&current) {
            return Err(AuthorityLost.into());
        }
        Ok(())
    }

    /// Revalidate both the durable intent and the lifecycle states in which a
    /// particular operation is allowed to mutate. The state predicate is what
    /// fences an older same-intent run after its replacement has progressed.
    pub async fn ensure_for_states(&self, states: &[&str]) -> anyhow::Result<()> {
        let current = read_current(&self.pool, &self.environment_id).await?;
        if !self.holds(&current) || !states.contains(&current.state.as_str()) {
            return Err(AuthorityLost.into());
        }
        Ok(())
    }

    /// Lock the claim row and the environment row and verify authority. The
    /// locks keep a takeover or an API intent update from racing the guarded
    /// write that follows.
    pub async fn lock_transaction(&self, tx: &mut Transaction<'_, Postgres>) -> anyhow::Result<()> {
        self.lock_claim(tx).await?;
        let current: Option<(String, i64)> = sqlx::query_as(
            "SELECT desired_state, environment_operation_generation
               FROM environments WHERE id = $1 FOR UPDATE",
        )
        .bind(&self.environment_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((desired_state, generation)) = current else {
            return Err(AuthorityLost.into());
        };
        if desired_state != self.desired_state || self.operation_generation != generation {
            return Err(AuthorityLost.into());
        }
        Ok(())
    }

    /// Lock the claim row and the environment row and require both the
    /// captured authority and an operation-specific lifecycle state.
    pub async fn lock_transaction_for_states(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        states: &[&str],
    ) -> anyhow::Result<()> {
        self.lock_claim(tx).await?;
        let current: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT desired_state, state, environment_operation_generation
               FROM environments WHERE id = $1 FOR UPDATE",
        )
        .bind(&self.environment_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((desired_state, state, generation)) = current else {
            return Err(AuthorityLost.into());
        };
        if desired_state != self.desired_state
            || self.operation_generation != generation
            || !states.contains(&state.as_str())
        {
            return Err(AuthorityLost.into());
        }
        Ok(())
    }

    /// As [`Self::lock_transaction_for_states`], loading and returning the
    /// locked [`crate::worker::env_data::EnvironmentRow`] in the same query.
    pub(crate) async fn lock_transaction_for_states_with_env(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        states: &[&str],
    ) -> anyhow::Result<crate::worker::env_data::EnvironmentRow> {
        self.lock_claim(tx).await?;
        let Some(env) =
            crate::worker::env_data::load_environment_for_update_in(tx, &self.environment_id)
                .await?
        else {
            return Err(AuthorityLost.into());
        };
        if env.desired_state != self.desired_state
            || env.operation_generation != self.operation_generation
            || !states.contains(&env.state.as_str())
        {
            return Err(AuthorityLost.into());
        }
        Ok(env)
    }

    /// Lock lifecycle intent while allowing a separate provider connection to
    /// insert rows that reference this immutable environment identifier.
    ///
    /// PostgreSQL foreign-key validation takes `KEY SHARE` on the parent row.
    /// `FOR NO KEY UPDATE` still conflicts with every lifecycle intent update
    /// while avoiding a self-deadlock when external-provider bookkeeping uses
    /// another pooled connection under this guard.
    async fn lock_external_mutation_transaction_for_states(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        states: &[&str],
    ) -> anyhow::Result<()> {
        self.lock_claim(tx).await?;
        let current: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT desired_state, state, environment_operation_generation
               FROM environments WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(&self.environment_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((desired_state, state, generation)) = current else {
            return Err(AuthorityLost.into());
        };
        if desired_state != self.desired_state
            || self.operation_generation != generation
            || !states.contains(&state.as_str())
        {
            return Err(AuthorityLost.into());
        }
        Ok(())
    }

    /// As [`Self::begin_external_mutation`], returning the locked
    /// [`crate::worker::env_data::EnvironmentRow`] from the same
    /// `FOR NO KEY UPDATE` read so callers skip a second `environments` query.
    pub(crate) async fn begin_external_mutation_with_env(
        &self,
        states: &[&str],
    ) -> anyhow::Result<(
        ExternalMutationGuard,
        crate::worker::env_data::EnvironmentRow,
    )> {
        let mut tx = self.pool.begin().await?;
        self.lock_claim(&mut tx).await?;
        let Some(env) = crate::worker::env_data::load_environment_for_no_key_update_in(
            &mut tx,
            &self.environment_id,
        )
        .await?
        else {
            return Err(AuthorityLost.into());
        };
        if env.desired_state != self.desired_state
            || env.operation_generation != self.operation_generation
            || !states.contains(&env.state.as_str())
        {
            return Err(AuthorityLost.into());
        }
        Ok((ExternalMutationGuard { tx }, env))
    }

    /// Execute one durable mutation under the environment authority lock.
    pub async fn execute<'q>(
        &self,
        query: Query<'q, Postgres, PgArguments>,
    ) -> anyhow::Result<PgQueryResult> {
        let mut tx = self.pool.begin().await?;
        self.lock_transaction(&mut tx).await?;
        let result = query.execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Execute one durable mutation under intent + lifecycle-state authority.
    pub async fn execute_for_states<'q>(
        &self,
        states: &[&str],
        query: Query<'q, Postgres, PgArguments>,
    ) -> anyhow::Result<PgQueryResult> {
        let mut tx = self.pool.begin().await?;
        self.lock_transaction_for_states(&mut tx, states).await?;
        let result = query.execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Begin the serialization guard for a short external mutation. Callers
    /// may use the transaction for the matching durable bookkeeping, then must
    /// commit the guard. Dropping it rolls the database work back and releases
    /// the row lock.
    pub async fn begin_external_mutation(
        &self,
        states: &[&str],
    ) -> anyhow::Result<ExternalMutationGuard> {
        await_external_mutation(async {
            let mut tx = self.pool.begin().await?;
            // Bound all three ways this transaction could otherwise pin a pooled
            // connection: waiting for the environment lock, a bookkeeping query,
            // or an external future stalled while the transaction is idle. The
            // client-side deadline is shorter so normal expiry rolls back cleanly
            // before Postgres has to sever the session.
            sqlx::query("SET LOCAL lock_timeout = '35s'")
                .execute(&mut *tx)
                .await?;
            sqlx::query("SET LOCAL statement_timeout = '35s'")
                .execute(&mut *tx)
                .await?;
            sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '35s'")
                .execute(&mut *tx)
                .await?;
            self.lock_external_mutation_transaction_for_states(&mut tx, states)
                .await?;
            Ok(ExternalMutationGuard { tx })
        })
        .await
    }

    /// Run one short external mutation while state/intent changes are
    /// serialized on the environment row.
    pub async fn run_external_mutation<F, T>(&self, states: &[&str], future: F) -> anyhow::Result<T>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        let guard = self.begin_external_mutation(states).await?;
        let value = await_external_mutation(future).await?;
        guard.commit().await?;
        Ok(value)
    }

    /// Poll durable intent while an underlying Kubernetes/gateway wait is
    /// pending. Losing authority drops the wait future immediately.
    pub async fn run_while_authoritative<F, T>(&self, future: F) -> anyhow::Result<T>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        tokio::pin!(future);
        let mut interval = tokio::time::interval(AUTHORITY_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                result = &mut future => return result,
                _ = interval.tick() => self.ensure().await?,
            }
        }
    }

    /// Poll durable intent, generation, and operation-specific lifecycle state
    /// while an underlying wait or remote operation is pending.
    pub async fn run_while_authoritative_for_states<F, T>(
        &self,
        states: &[&str],
        future: F,
    ) -> anyhow::Result<T>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        tokio::pin!(future);
        let mut interval = tokio::time::interval(AUTHORITY_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                result = &mut future => return result,
                _ = interval.tick() => self.ensure_for_states(states).await?,
            }
        }
    }

    /// As [`Self::run_while_authoritative_for_states`], deferring the first
    /// poll by [`AUTHORITY_POLL_INTERVAL`] when the caller just committed a
    /// fenced transaction on the same `states`, avoiding a redundant `t = 0`
    /// database round trip under burst load.
    pub async fn run_while_authoritative_for_states_after_commit<F, T>(
        &self,
        states: &[&str],
        future: F,
    ) -> anyhow::Result<T>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        tokio::pin!(future);
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + AUTHORITY_POLL_INTERVAL,
            AUTHORITY_POLL_INTERVAL,
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                result = &mut future => return result,
                _ = interval.tick() => self.ensure_for_states(states).await?,
            }
        }
    }
}

/// Whether Temporal describes a run as closed, with any close status. Only
/// an explicit close counts: a running run, an unspecified status and a run
/// Temporal has no record of (`None`) do not. A closed run's activities that
/// are still executing are fenced by the claim row's run id, not by the
/// generation (docs/dev/ORCHESTRATION-FENCING.md).
fn is_closed(status: Option<WorkflowExecutionStatus>) -> bool {
    matches!(
        status,
        Some(
            WorkflowExecutionStatus::ContinuedAsNew
                | WorkflowExecutionStatus::Completed
                | WorkflowExecutionStatus::Failed
                | WorkflowExecutionStatus::Terminated
                | WorkflowExecutionStatus::TimedOut
                | WorkflowExecutionStatus::Canceled
        )
    )
}

pub async fn await_external_mutation<F, T>(future: F) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    await_external_mutation_with_timeout(EXTERNAL_MUTATION_TIMEOUT, future).await
}

pub(crate) async fn await_external_mutation_with_timeout<F, T>(
    timeout: Duration,
    future: F,
) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| anyhow::anyhow!("external mutation exceeded {timeout:?}"))?
}

#[cfg(test)]
mod tests;
