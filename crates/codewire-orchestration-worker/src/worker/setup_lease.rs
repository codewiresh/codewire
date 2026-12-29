//! Durable setup phase/process authority for Temporal environment activities.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};

use super::activity_authority::{ActivityAuthority, AuthorityLost, lock_claim_run};
use super::env_log::emit_environment_log_in_transaction;
use super::start_timing::{since_accepted, with_since_accepted};
mod inline_complete;
mod stale_claim;
pub use stale_claim::release_stale_claimed_owner;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupActivityIdentity {
    pub generation: i64,
    pub activity_id: String,
    pub attempt: i32,
}

impl SetupActivityIdentity {
    pub fn new(generation: i64, activity_id: String, attempt: u32) -> anyhow::Result<Self> {
        let attempt: i32 = attempt.try_into().map_err(|_| AuthorityLost)?;
        if generation <= 0 || activity_id.trim().is_empty() || attempt <= 0 {
            return Err(AuthorityLost.into());
        }
        Ok(Self {
            generation,
            activity_id,
            attempt,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupLeaseStatus {
    Claimed,
    Running,
    Reaping,
}

impl SetupLeaseStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::Running => "running",
            Self::Reaping => "reaping",
        }
    }

    fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "claimed" => Ok(Self::Claimed),
            "running" => Ok(Self::Running),
            "reaping" => Ok(Self::Reaping),
            _ => Err(AuthorityLost.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupLeaseRecord {
    pub identity: SetupActivityIdentity,
    /// The run whose activity took the lease: the run its generation's claim
    /// row named then. `None` for a lease written by a worker from before
    /// the run was recorded (#6153).
    pub workflow_run_id: Option<String>,
    pub phase: i32,
    pub status: SetupLeaseStatus,
    pub pod_uid: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseAcquire {
    Acquired,
    AlreadyComplete(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhasePreparation {
    Ready(PhaseAcquire),
    Recover(SetupLeaseRecord),
}

struct LockedSetupRow {
    generation: i64,
    desired_state: String,
    state: String,
    stop_reason: Option<String>,
    since_accepted_secs: Option<f64>,
    setup_phase: i32,
    setup_complete: bool,
    setup_owner_generation: Option<i64>,
    setup_owner_activity_id: Option<String>,
    setup_owner_attempt: Option<i32>,
    setup_owner_phase: Option<i32>,
    setup_owner_status: Option<String>,
    setup_owner_pod_uid: Option<String>,
    setup_owner_workflow_run_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct LockedEnvironmentRow {
    generation: i64,
    desired_state: String,
    state: String,
    stop_reason: Option<String>,
    since_accepted_secs: Option<f64>,
}

#[derive(sqlx::FromRow)]
struct LockedBackendRow {
    setup_phase: i32,
    setup_complete: bool,
    setup_owner_generation: Option<i64>,
    setup_owner_activity_id: Option<String>,
    setup_owner_attempt: Option<i32>,
    setup_owner_phase: Option<i32>,
    setup_owner_status: Option<String>,
    setup_owner_pod_uid: Option<String>,
    setup_owner_workflow_run_id: Option<String>,
}

impl LockedSetupRow {
    fn owner(&self) -> anyhow::Result<Option<SetupLeaseRecord>> {
        let absent = self.setup_owner_generation.is_none()
            && self.setup_owner_activity_id.is_none()
            && self.setup_owner_attempt.is_none()
            && self.setup_owner_phase.is_none()
            && self.setup_owner_status.is_none()
            && self.setup_owner_pod_uid.is_none()
            && self.setup_owner_workflow_run_id.is_none();
        if absent {
            return Ok(None);
        }
        let identity = SetupActivityIdentity {
            generation: self.setup_owner_generation.ok_or(AuthorityLost)?,
            activity_id: self.setup_owner_activity_id.clone().ok_or(AuthorityLost)?,
            attempt: self.setup_owner_attempt.ok_or(AuthorityLost)?,
        };
        if identity.generation <= 0
            || identity.activity_id.trim().is_empty()
            || identity.attempt <= 0
        {
            return Err(AuthorityLost.into());
        }
        let phase = self.setup_owner_phase.ok_or(AuthorityLost)?;
        if phase < 0 {
            return Err(AuthorityLost.into());
        }
        let status =
            SetupLeaseStatus::parse(self.setup_owner_status.as_deref().ok_or(AuthorityLost)?)?;
        let pod_uid = self.setup_owner_pod_uid.clone();
        match status {
            SetupLeaseStatus::Claimed if pod_uid.is_some() => return Err(AuthorityLost.into()),
            SetupLeaseStatus::Running | SetupLeaseStatus::Reaping
                if pod_uid.as_deref().is_none_or(|uid| uid.trim().is_empty()) =>
            {
                return Err(AuthorityLost.into());
            }
            _ => {}
        }
        Ok(Some(SetupLeaseRecord {
            identity,
            workflow_run_id: self.setup_owner_workflow_run_id.clone(),
            phase,
            status,
            pod_uid,
        }))
    }
}

pub struct SetupExecGuard {
    tx: Transaction<'static, Postgres>,
}

pub struct SetupResumeGuard {
    tx: Transaction<'static, Postgres>,
}

pub struct SetupReapGuard {
    tx: Transaction<'static, Postgres>,
}

impl SetupResumeGuard {
    pub async fn commit(self) -> anyhow::Result<()> {
        self.tx.commit().await?;
        Ok(())
    }
}

impl SetupExecGuard {
    pub async fn commit(self) -> anyhow::Result<()> {
        self.tx.commit().await?;
        Ok(())
    }
}

impl SetupReapGuard {
    pub async fn commit(self) -> anyhow::Result<()> {
        self.tx.commit().await?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct SetupPhaseAuthority {
    pool: PgPool,
    environment_id: String,
    identity: SetupActivityIdentity,
    /// The run the generation's claim row named when the activity's
    /// authority was captured (#6103).
    claim_run: Option<String>,
}

impl SetupPhaseAuthority {
    pub fn new(
        activity_authority: ActivityAuthority,
        identity: SetupActivityIdentity,
    ) -> anyhow::Result<Self> {
        if identity.generation != activity_authority.operation_generation() {
            return Err(AuthorityLost.into());
        }
        Ok(Self {
            pool: activity_authority.pool().clone(),
            environment_id: activity_authority.environment_id().to_string(),
            identity,
            claim_run: activity_authority.claim_run().map(str::to_owned),
        })
    }

    pub fn environment_id(&self) -> &str {
        &self.environment_id
    }

    /// Locks the claim row, then the setup rows, and requires this activity
    /// to be current: its generation, its run still named by the claim row
    /// (#6103), and running, started intent. Every guarded write runs in this
    /// transaction, so a takeover is either before it or waits for it.
    async fn lock_current(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> anyhow::Result<LockedSetupRow> {
        lock_claim_run(
            tx,
            &self.environment_id,
            self.identity.generation,
            self.claim_run.as_deref(),
        )
        .await?;
        let row = lock_setup_rows(tx, &self.environment_id).await?;
        require_current(&row, &self.identity)?;
        Ok(row)
    }

    pub fn identity(&self) -> &SetupActivityIdentity {
        &self.identity
    }

    /// Whether `owner` is this activity's own lease: its identity, taken by
    /// its run. After a takeover two runs' setups can share an identity
    /// (#6103), so the run tells them apart.
    fn holds(&self, owner: &SetupLeaseRecord) -> bool {
        owner.identity == self.identity && owner.workflow_run_id == self.claim_run
    }

    /// The lease of this activity at `phase`, which it may write under. The
    /// caller has locked the rows with [`Self::lock_current`].
    fn require_exact_active_owner(
        &self,
        row: &LockedSetupRow,
        phase: i32,
    ) -> anyhow::Result<SetupLeaseRecord> {
        if row.setup_phase != phase {
            return Err(AuthorityLost.into());
        }
        let owner = row.owner()?.ok_or(AuthorityLost)?;
        if !self.holds(&owner) || owner.phase != phase || owner.status == SetupLeaseStatus::Reaping
        {
            return Err(AuthorityLost.into());
        }
        Ok(owner)
    }

    pub async fn prepare_phase(&self, phase: i32) -> anyhow::Result<PhasePreparation> {
        self.prepare_phase_inner(phase, false).await
    }

    pub async fn prepare_post_start_mutation(
        &self,
        phase: i32,
    ) -> anyhow::Result<PhasePreparation> {
        self.prepare_phase_inner(phase, true).await
    }

    async fn prepare_phase_inner(
        &self,
        phase: i32,
        allow_setup_complete: bool,
    ) -> anyhow::Result<PhasePreparation> {
        let identity = &self.identity;
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        if (!allow_setup_complete && row.setup_complete) || row.setup_phase > phase {
            tx.commit().await?;
            return Ok(PhasePreparation::Ready(PhaseAcquire::AlreadyComplete(
                row.setup_phase,
            )));
        }
        if row.setup_phase != phase {
            return Err(AuthorityLost.into());
        }
        let owner = row.owner()?;
        if owner
            .as_ref()
            .is_some_and(|owner| owner.phase != row.setup_phase)
        {
            return Err(AuthorityLost.into());
        }
        match owner {
            None => {
                write_claimed(
                    &mut tx,
                    &self.environment_id,
                    identity,
                    self.claim_run.as_deref(),
                    phase,
                    !allow_setup_complete,
                )
                .await?;
                tx.commit().await?;
                Ok(PhasePreparation::Ready(PhaseAcquire::Acquired))
            }
            Some(owner) if self.holds(&owner) => match owner.status {
                SetupLeaseStatus::Claimed => {
                    tx.commit().await?;
                    Ok(PhasePreparation::Ready(PhaseAcquire::Acquired))
                }
                SetupLeaseStatus::Running | SetupLeaseStatus::Reaping => {
                    mark_reaping(&mut tx, &self.environment_id, &owner).await?;
                    tx.commit().await?;
                    Ok(PhasePreparation::Recover(owner))
                }
            },
            // `lock_current` has just checked, under the claim row's lock,
            // that the generation's claim row names this activity's run.
            Some(owner) if takeover_allowed(identity, self.claim_run.as_deref(), &owner) => {
                match owner.status {
                    SetupLeaseStatus::Claimed => {
                        write_claimed(
                            &mut tx,
                            &self.environment_id,
                            identity,
                            self.claim_run.as_deref(),
                            phase,
                            !allow_setup_complete,
                        )
                        .await?;
                        tx.commit().await?;
                        Ok(PhasePreparation::Ready(PhaseAcquire::Acquired))
                    }
                    SetupLeaseStatus::Running | SetupLeaseStatus::Reaping => {
                        mark_reaping(&mut tx, &self.environment_id, &owner).await?;
                        tx.commit().await?;
                        Ok(PhasePreparation::Recover(owner))
                    }
                }
            }
            Some(_) => Err(AuthorityLost.into()),
        }
    }

    /// Release an exact post-start mutation lease without advancing the
    /// resumable setup phase.
    pub async fn complete_post_start_mutation(&self, phase: i32) -> anyhow::Result<()> {
        let identity = &self.identity;
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase)?;
        let result = sqlx::query(
            "UPDATE sandbox_environment_backend
                SET setup_owner_generation = NULL,
                    setup_owner_activity_id = NULL,
                    setup_owner_attempt = NULL,
                    setup_owner_phase = NULL,
                    setup_owner_status = NULL,
                    setup_owner_pod_uid = NULL,
                    setup_owner_workflow_run_id = NULL
              WHERE environment_id = $1
                AND setup_owner_generation = $2
                AND setup_owner_activity_id = $3
                AND setup_owner_attempt = $4
                AND setup_owner_phase = $5
                AND setup_owner_status IN ('claimed', 'running')",
        )
        .bind(&self.environment_id)
        .bind(identity.generation)
        .bind(&identity.activity_id)
        .bind(identity.attempt)
        .bind(phase)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(AuthorityLost.into());
        }
        tx.commit().await?;
        Ok(())
    }

    /// Transfer a reaped old tuple to this activity after the caller has
    /// observed the old Pod absent and completed the launch quiescence wait.
    /// The lease it takes records this activity's run, so the claim row must
    /// still name that run, checked under its lock like every guarded write.
    pub async fn finish_recovery(
        &self,
        old_owner: &SetupLeaseRecord,
    ) -> anyhow::Result<PhaseAcquire> {
        let identity = &self.identity;
        let mut tx = self.pool.begin().await?;
        lock_claim_run(
            &mut tx,
            &self.environment_id,
            identity.generation,
            self.claim_run.as_deref(),
        )
        .await?;
        let row = lock_setup_rows(&mut tx, &self.environment_id).await?;
        let current_owner = row.owner()?.ok_or(AuthorityLost)?;
        if current_owner.identity != old_owner.identity
            || current_owner.workflow_run_id != old_owner.workflow_run_id
            || current_owner.phase != old_owner.phase
            || current_owner.status != SetupLeaseStatus::Reaping
            || current_owner.pod_uid != old_owner.pod_uid
        {
            return Err(AuthorityLost.into());
        }
        if row.generation != identity.generation
            || row.desired_state != "started"
            || row.state != "running"
            || row.setup_phase != old_owner.phase
        {
            tx.commit().await?;
            return Err(AuthorityLost.into());
        }
        // A setup run cleared any failure when it first claimed; a recovered
        // post-start mutation keeps one (#4767).
        write_claimed(
            &mut tx,
            &self.environment_id,
            identity,
            self.claim_run.as_deref(),
            old_owner.phase,
            false,
        )
        .await?;
        tx.commit().await?;
        Ok(PhaseAcquire::Acquired)
    }

    /// Lock the old reaping tuple and current environment authority across the
    /// bounded Sandbox resume request. `None` means current intent no longer
    /// permits setup; the old reaping tuple remains as exit evidence and the
    /// workspace stays down.
    pub async fn begin_resume(
        &self,
        old_owner: &SetupLeaseRecord,
    ) -> anyhow::Result<Option<SetupResumeGuard>> {
        let identity = &self.identity;
        let mut tx = self.pool.begin().await?;
        set_guard_timeouts(&mut tx).await?;
        let row = lock_setup_rows(&mut tx, &self.environment_id).await?;
        let owner = row.owner()?.ok_or(AuthorityLost)?;
        if owner.identity != old_owner.identity
            || owner.workflow_run_id != old_owner.workflow_run_id
            || owner.phase != old_owner.phase
            || owner.status != SetupLeaseStatus::Reaping
            || owner.pod_uid != old_owner.pod_uid
        {
            return Err(AuthorityLost.into());
        }
        if row.generation != identity.generation
            || row.desired_state != "started"
            || row.state != "running"
            || row.setup_phase != old_owner.phase
        {
            tx.commit().await?;
            return Ok(None);
        }
        Ok(Some(SetupResumeGuard { tx }))
    }

    /// Serialize the bounded scale-to-zero request against every setup lease
    /// transition and exec attachment. Teardown authority is intentionally
    /// tied to the persisted old tuple even after it loses current generation,
    /// except when a hibernate stop has been requested: in that case setup
    /// must not scale the live VM down ahead of `environment.stop` arming
    /// daemon hibernate.
    pub async fn begin_reap(&self, old_owner: &SetupLeaseRecord) -> anyhow::Result<SetupReapGuard> {
        let mut tx = self.pool.begin().await?;
        set_guard_timeouts(&mut tx).await?;
        let row = lock_setup_rows(&mut tx, &self.environment_id).await?;
        let owner = row.owner()?.ok_or(AuthorityLost)?;
        if owner.identity != old_owner.identity
            || owner.workflow_run_id != old_owner.workflow_run_id
            || owner.phase != old_owner.phase
            || owner.status != SetupLeaseStatus::Reaping
            || owner.pod_uid != old_owner.pod_uid
        {
            return Err(AuthorityLost.into());
        }
        if is_hibernate_stop_requested(&row) {
            clear_owner(&mut tx, &self.environment_id, &owner).await?;
            tx.commit().await?;
            return Err(AuthorityLost.into());
        }
        Ok(SetupReapGuard { tx })
    }

    pub async fn mark_running(&self, phase: i32, pod_uid: &str) -> anyhow::Result<()> {
        let identity = &self.identity;
        if pod_uid.trim().is_empty() {
            return Err(AuthorityLost.into());
        }
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        if row.setup_phase != phase {
            return Err(AuthorityLost.into());
        }
        let owner = row.owner()?.ok_or(AuthorityLost)?;
        if !self.holds(&owner) || owner.phase != phase {
            return Err(AuthorityLost.into());
        }
        match owner.status {
            SetupLeaseStatus::Claimed => {
                let result = sqlx::query(
                    "UPDATE sandbox_environment_backend
                        SET setup_owner_status = 'running', setup_owner_pod_uid = $1
                      WHERE environment_id = $2
                        AND setup_owner_generation = $3
                        AND setup_owner_activity_id = $4
                        AND setup_owner_attempt = $5
                        AND setup_owner_phase = $6
                        AND setup_owner_status = 'claimed'
                        AND setup_owner_pod_uid IS NULL",
                )
                .bind(pod_uid)
                .bind(&self.environment_id)
                .bind(identity.generation)
                .bind(&identity.activity_id)
                .bind(identity.attempt)
                .bind(phase)
                .execute(&mut *tx)
                .await?;
                if result.rows_affected() != 1 {
                    return Err(AuthorityLost.into());
                }
            }
            SetupLeaseStatus::Running if owner.pod_uid.as_deref() == Some(pod_uid) => {}
            SetupLeaseStatus::Running | SetupLeaseStatus::Reaping => {
                return Err(AuthorityLost.into());
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn begin_exec(&self, phase: i32, pod_uid: &str) -> anyhow::Result<SetupExecGuard> {
        if pod_uid.trim().is_empty() {
            return Err(AuthorityLost.into());
        }
        let mut tx = self.pool.begin().await?;
        set_guard_timeouts(&mut tx).await?;
        let row = self.lock_current(&mut tx).await?;
        if row.setup_phase != phase {
            return Err(AuthorityLost.into());
        }
        let owner = row.owner()?.ok_or(AuthorityLost)?;
        if !self.holds(&owner) || owner.phase != phase {
            return Err(AuthorityLost.into());
        }
        if owner.status != SetupLeaseStatus::Running || owner.pod_uid.as_deref() != Some(pod_uid) {
            return Err(AuthorityLost.into());
        }
        Ok(SetupExecGuard { tx })
    }

    pub async fn ensure_active(&self, phase: i32) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase)?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn mark_current_reaping(
        &self,
        phase: i32,
    ) -> anyhow::Result<Option<SetupLeaseRecord>> {
        let mut tx = self.pool.begin().await?;
        let row = lock_setup_rows(&mut tx, &self.environment_id).await?;
        let mut owner = row.owner()?.ok_or(AuthorityLost)?;
        if !self.holds(&owner) || owner.phase != phase {
            return Err(AuthorityLost.into());
        }
        match classify_mark_current_reaping(&row, &owner) {
            MarkCurrentReapingAction::NoOp => {
                tx.commit().await?;
                Ok(None)
            }
            MarkCurrentReapingAction::ClearOwnerForHibernate => {
                clear_owner(&mut tx, &self.environment_id, &owner).await?;
                tx.commit().await?;
                Ok(None)
            }
            MarkCurrentReapingAction::MarkReaping => {
                mark_reaping(&mut tx, &self.environment_id, &owner).await?;
                owner.status = SetupLeaseStatus::Reaping;
                tx.commit().await?;
                Ok(Some(owner))
            }
            MarkCurrentReapingAction::AlreadyReaping => {
                tx.commit().await?;
                Ok(Some(owner))
            }
        }
    }

    /// Prepare a cancellation/authority-loss exit that happened between
    /// workspace execs.
    ///
    /// - A `claimed` lease has launched no process and is released immediately.
    /// - A `running` lease on a Sandbox still in `started`/`running` is left
    ///   for the next attempt or replacement run to recover without suspending
    ///   a healthy Sandbox (every exec this activity launched has already
    ///   exited).
    /// - A `running` lease on a Sandbox transitioning into a hibernate stop is
    ///   cleared without reaping so `environment.stop` can arm daemon hibernate
    ///   before scaling the guest down.
    /// - A `running` lease on a Sandbox that has left `started`/`running`
    ///   for a non-hibernate reason becomes `reaping` and must be followed by
    ///   the no-Pod fence and [`Self::finish_teardown_after_no_pod`] before
    ///   the activity returns.
    /// - A `reaping` lease already entered the teardown path (for example
    ///   during an exec wait) and is not re-suspended.
    pub async fn prepare_control_flow_exit(
        &self,
        phase: i32,
    ) -> anyhow::Result<Option<SetupLeaseRecord>> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = lock_setup_rows_optional(&mut tx, &self.environment_id).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let Some(mut owner) = row.owner()? else {
            tx.commit().await?;
            return Ok(None);
        };
        match classify_control_flow_exit(&row, &owner, self.holds(&owner), phase)? {
            ControlFlowExitAction::NoOp => {
                tx.commit().await?;
                Ok(None)
            }
            ControlFlowExitAction::ClearOwner => {
                clear_owner(&mut tx, &self.environment_id, &owner).await?;
                tx.commit().await?;
                Ok(None)
            }
            ControlFlowExitAction::MarkReaping => {
                mark_reaping(&mut tx, &self.environment_id, &owner).await?;
                owner.status = SetupLeaseStatus::Reaping;
                tx.commit().await?;
                Ok(Some(owner))
            }
        }
    }

    /// Release this activity's own post-start lease after an error, if it is
    /// still `claimed` (#6258). One transaction under the setup lock order:
    /// `lock_current` requires the activity's run, generation and the running,
    /// started Sandbox, and the owner is read under those locks and cleared
    /// by its exact tuple. A `running` owner, which may hide a process, and
    /// any other activity's owner are left. Returns the owner it released.
    pub async fn release_own_claimed_owner(
        &self,
        phase: i32,
    ) -> anyhow::Result<Option<SetupLeaseRecord>> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        let Some(owner) = row.owner()?.filter(|owner| {
            owner.identity == self.identity
                && owner.phase == phase
                && owner.status == SetupLeaseStatus::Claimed
        }) else {
            tx.commit().await?;
            return Ok(None);
        };
        clear_owner(&mut tx, &self.environment_id, &owner).await?;
        tx.commit().await?;
        Ok(Some(owner))
    }

    /// Finish a teardown-only recovery after the exact Pod is absent.
    ///
    /// When the same generation has moved out of started/running, clearing the
    /// old tuple lets a later start activity claim the phase. When a newer
    /// generation or same-command retry still owns started/running intent, the
    /// reaping tuple stays as durable exit evidence for that replacement to
    /// transfer through `finish_recovery`.
    pub async fn finish_teardown_after_no_pod(
        &self,
        old_owner: &SetupLeaseRecord,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = lock_setup_rows_optional(&mut tx, &self.environment_id).await? else {
            tx.commit().await?;
            return Ok(());
        };
        let Some(owner) = row.owner()? else {
            tx.commit().await?;
            return Ok(());
        };
        if owner.identity != old_owner.identity
            || owner.workflow_run_id != old_owner.workflow_run_id
            || owner.phase != old_owner.phase
            || owner.pod_uid != old_owner.pod_uid
        {
            tx.commit().await?;
            return Ok(());
        }
        if owner.status != SetupLeaseStatus::Reaping {
            return Err(AuthorityLost.into());
        }
        if should_clear_after_no_pod(&row, old_owner) {
            clear_owner(&mut tx, &self.environment_id, &owner).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn emit_log(
        &self,
        phase_number: i32,
        phase: &str,
        status: &str,
        message: &str,
        metadata: Option<serde_json::Value>,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase_number)?;
        emit_environment_log_in_transaction(
            &mut tx,
            &self.environment_id,
            phase,
            status,
            message,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn complete_phase(
        &self,
        phase_number: i32,
        next_phase: i32,
        phase: &str,
        status: &str,
        message: &str,
        metadata: Option<serde_json::Value>,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase_number)?;
        emit_environment_log_in_transaction(
            &mut tx,
            &self.environment_id,
            phase,
            status,
            message,
            metadata,
        )
        .await?;
        let result = sqlx::query(
            "UPDATE sandbox_environment_backend
                SET setup_phase = $1,
                    setup_owner_generation = NULL,
                    setup_owner_activity_id = NULL,
                    setup_owner_attempt = NULL,
                    setup_owner_phase = NULL,
                    setup_owner_status = NULL,
                    setup_owner_pod_uid = NULL,
                    setup_owner_workflow_run_id = NULL
              WHERE environment_id = $2 AND setup_phase = $3",
        )
        .bind(next_phase)
        .bind(&self.environment_id)
        .bind(phase_number)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(AuthorityLost.into());
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_error(&self, phase: i32, message: &str) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase)?;
        let result = sqlx::query(
            "UPDATE sandbox_environment_backend
                SET setup_error = $1,
                    setup_owner_generation = NULL,
                    setup_owner_activity_id = NULL,
                    setup_owner_attempt = NULL,
                    setup_owner_phase = NULL,
                    setup_owner_status = NULL,
                    setup_owner_pod_uid = NULL,
                    setup_owner_workflow_run_id = NULL
              WHERE environment_id = $2 AND setup_phase = $3",
        )
        .bind(message)
        .bind(&self.environment_id)
        .bind(phase)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(AuthorityLost.into());
        }
        tx.commit().await?;
        Ok(())
    }

    /// Commit setup and its `complete` row. Returns how long after the API
    /// accepted the create setup completed (Program #2238's `setup_complete`
    /// milestone), the time the row carries as `since_accepted_ms`, when it
    /// was read. It is read just before this transaction, on its own
    /// connection, so a failed read cannot abort the commit.
    pub async fn complete_setup(
        &self,
        phase: i32,
        ttl_seconds: Option<i32>,
    ) -> anyhow::Result<Option<Duration>> {
        let accepted = since_accepted(&self.pool, &self.environment_id).await;
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase)?;
        emit_environment_log_in_transaction(
            &mut tx,
            &self.environment_id,
            "complete",
            "completed",
            "Setup complete",
            with_since_accepted(None, accepted),
        )
        .await?;
        let result = sqlx::query(
            "UPDATE sandbox_environment_backend
                SET setup_complete = true,
                    setup_error = NULL,
                    setup_owner_generation = NULL,
                    setup_owner_activity_id = NULL,
                    setup_owner_attempt = NULL,
                    setup_owner_phase = NULL,
                    setup_owner_status = NULL,
                    setup_owner_pod_uid = NULL,
                    setup_owner_workflow_run_id = NULL
              WHERE environment_id = $1 AND setup_phase = $2",
        )
        .bind(&self.environment_id)
        .bind(phase)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(AuthorityLost.into());
        }

        if let Some(ttl_seconds) = ttl_seconds.filter(|ttl| *ttl > 0) {
            let result = sqlx::query(
                "UPDATE environments
                    SET shutdown_at = NOW() + make_interval(secs => $1)
                  WHERE id = $2",
            )
            .bind(f64::from(ttl_seconds))
            .bind(&self.environment_id)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() != 1 {
                return Err(AuthorityLost.into());
            }
            let message = format!("scheduled shutdown after ttl {ttl_seconds}s");
            let metadata = serde_json::json!({ "kind": "shutdown_at", "ttl_seconds": ttl_seconds });
            emit_environment_log_in_transaction(
                &mut tx,
                &self.environment_id,
                "lifecycle_checkpoint",
                "completed",
                &message,
                Some(metadata.clone()),
            )
            .await?;
            sqlx::query(
                r#"INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status, from_state, to_state, checkpoint, reason, metadata)
                   VALUES ($1, $2, 'checkpoint', 'lifecycle_service', 'lifecycle_checkpoint',
                           'completed', NULL, NULL, 'shutdown_at', $3, $4)"#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&self.environment_id)
            .bind(&message)
            .bind(&metadata)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(accepted)
    }

    pub async fn insert_port(
        &self,
        phase: i32,
        port: i32,
        label: &str,
        access: &str,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        self.require_exact_active_owner(&row, phase)?;
        sqlx::query(
            "INSERT INTO environment_ports (environment_id, port, label, access)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(&self.environment_id)
        .bind(port)
        .bind(label)
        .bind(access)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Whether activity `current` of run `current_run`, the run the current
/// generation's claim row names, outranks `owner`. It does when it holds a
/// newer generation. At the same generation it does when the owner's run no
/// longer holds the claim row, which only a takeover leaves (#6153), or when
/// it is a higher attempt of the owner's activity in the same run. Activity
/// ids and attempts are per run, so they are never compared across runs. An
/// owner with no recorded run, written before runs were recorded, is
/// outranked by the run holding the claim.
fn takeover_allowed(
    current: &SetupActivityIdentity,
    current_run: Option<&str>,
    owner: &SetupLeaseRecord,
) -> bool {
    let owned = &owner.identity;
    current.generation > owned.generation
        || (current.generation == owned.generation
            && (owner.workflow_run_id.as_deref() != current_run
                || (current.activity_id == owned.activity_id && current.attempt > owned.attempt)))
}

/// Whether the environment is transitioning into a hibernate stop whose live
/// VM must be handed off intact to `environment.stop` so it can arm daemon
/// hibernate before scaling the guest down.
fn is_hibernate_stop_requested(row: &LockedSetupRow) -> bool {
    row.desired_state == "stopped"
        && super::lifecycle::hibernate::hibernate_reason_for_stop(row.stop_reason.as_deref())
            .is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkCurrentReapingAction {
    NoOp,
    ClearOwnerForHibernate,
    MarkReaping,
    AlreadyReaping,
}

fn classify_mark_current_reaping(
    row: &LockedSetupRow,
    owner: &SetupLeaseRecord,
) -> MarkCurrentReapingAction {
    if owner.status == SetupLeaseStatus::Claimed {
        return MarkCurrentReapingAction::NoOp;
    }
    if is_hibernate_stop_requested(row) {
        return MarkCurrentReapingAction::ClearOwnerForHibernate;
    }
    match owner.status {
        SetupLeaseStatus::Claimed => MarkCurrentReapingAction::NoOp,
        SetupLeaseStatus::Running => MarkCurrentReapingAction::MarkReaping,
        SetupLeaseStatus::Reaping => MarkCurrentReapingAction::AlreadyReaping,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlFlowExitAction {
    NoOp,
    ClearOwner,
    MarkReaping,
}

fn classify_control_flow_exit(
    row: &LockedSetupRow,
    owner: &SetupLeaseRecord,
    holds: bool,
    phase: i32,
) -> anyhow::Result<ControlFlowExitAction> {
    if !holds {
        // A replacement already transferred ownership and is responsible
        // for any recovery attached to its persisted tuple.
        return Ok(ControlFlowExitAction::NoOp);
    }
    if owner.phase != phase || owner.phase != row.setup_phase {
        return Err(AuthorityLost.into());
    }
    match owner.status {
        SetupLeaseStatus::Claimed => Ok(ControlFlowExitAction::ClearOwner),
        SetupLeaseStatus::Running => {
            if row.desired_state == "started" && row.state == "running" {
                Ok(ControlFlowExitAction::NoOp)
            } else if is_hibernate_stop_requested(row) {
                // Leave the live VM running so `environment.stop` can arm
                // daemon hibernate before scaling down instead of reaping
                // the guest with `hibernate_armed=false`.
                Ok(ControlFlowExitAction::ClearOwner)
            } else {
                Ok(ControlFlowExitAction::MarkReaping)
            }
        }
        SetupLeaseStatus::Reaping => Ok(ControlFlowExitAction::NoOp),
    }
}

fn should_clear_after_no_pod(row: &LockedSetupRow, old_owner: &SetupLeaseRecord) -> bool {
    row.generation == old_owner.identity.generation
        && (row.desired_state != "started" || row.state != "running")
}

fn require_current(row: &LockedSetupRow, identity: &SetupActivityIdentity) -> anyhow::Result<()> {
    if row.generation != identity.generation
        || row.desired_state != "started"
        || row.state != "running"
    {
        return Err(AuthorityLost.into());
    }
    Ok(())
}

async fn lock_setup_rows(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
) -> anyhow::Result<LockedSetupRow> {
    lock_setup_rows_optional(tx, environment_id)
        .await?
        .ok_or_else(|| AuthorityLost.into())
}

async fn lock_setup_rows_optional(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
) -> anyhow::Result<Option<LockedSetupRow>> {
    // This explicit two-query acquisition is the program-wide lock order.
    // A joined `FOR UPDATE OF e, b` does not promise which relation PostgreSQL
    // locks first and can deadlock with lifecycle transactions.
    let environment = sqlx::query_as::<_, LockedEnvironmentRow>(
        "SELECT environment_operation_generation AS generation, desired_state, state, stop_reason,
                EXTRACT(EPOCH FROM (clock_timestamp() - created_at))::float8 AS since_accepted_secs
           FROM environments WHERE id = $1 FOR UPDATE",
    )
    .bind(environment_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(environment) = environment else {
        return Ok(None);
    };
    let backend = sqlx::query_as::<_, LockedBackendRow>(
        "SELECT setup_phase,
                setup_complete,
                setup_owner_generation,
                setup_owner_activity_id,
                setup_owner_attempt,
                setup_owner_phase,
                setup_owner_status,
                setup_owner_pod_uid,
                setup_owner_workflow_run_id
           FROM sandbox_environment_backend
          WHERE environment_id = $1
          FOR UPDATE",
    )
    .bind(environment_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthorityLost)?;
    Ok(Some(LockedSetupRow {
        generation: environment.generation,
        desired_state: environment.desired_state,
        state: environment.state,
        stop_reason: environment.stop_reason,
        since_accepted_secs: environment.since_accepted_secs,
        setup_phase: backend.setup_phase,
        setup_complete: backend.setup_complete,
        setup_owner_generation: backend.setup_owner_generation,
        setup_owner_activity_id: backend.setup_owner_activity_id,
        setup_owner_attempt: backend.setup_owner_attempt,
        setup_owner_phase: backend.setup_owner_phase,
        setup_owner_status: backend.setup_owner_status,
        setup_owner_pod_uid: backend.setup_owner_pod_uid,
        setup_owner_workflow_run_id: backend.setup_owner_workflow_run_id,
    }))
}

async fn clear_owner(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
    owner: &SetupLeaseRecord,
) -> anyhow::Result<()> {
    let result = sqlx::query(
        "UPDATE sandbox_environment_backend
            SET setup_owner_generation = NULL,
                setup_owner_activity_id = NULL,
                setup_owner_attempt = NULL,
                setup_owner_phase = NULL,
                setup_owner_status = NULL,
                setup_owner_pod_uid = NULL,
                setup_owner_workflow_run_id = NULL
          WHERE environment_id = $1
            AND setup_owner_generation = $2
            AND setup_owner_activity_id = $3
            AND setup_owner_attempt = $4
            AND setup_owner_phase = $5
            AND setup_owner_status = $6
            AND setup_owner_pod_uid IS NOT DISTINCT FROM $7
            AND setup_owner_workflow_run_id IS NOT DISTINCT FROM $8",
    )
    .bind(environment_id)
    .bind(owner.identity.generation)
    .bind(&owner.identity.activity_id)
    .bind(owner.identity.attempt)
    .bind(owner.phase)
    .bind(owner.status.as_str())
    .bind(&owner.pod_uid)
    .bind(&owner.workflow_run_id)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthorityLost.into());
    }
    Ok(())
}

/// Claim the lease for `identity` of run `workflow_run_id`, the run its
/// activity authority captured. A resumable setup run's claim also clears a recorded
/// failure: from here the Sandbox is setting up again (#4767). A post-start
/// mutation runs on every start and keeps it, or a start would erase why
/// setup failed and leave the Sandbox admitting no session.
async fn write_claimed(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
    identity: &SetupActivityIdentity,
    workflow_run_id: Option<&str>,
    phase: i32,
    clears_failure: bool,
) -> anyhow::Result<()> {
    let result = sqlx::query(
        "UPDATE sandbox_environment_backend
            SET setup_error = CASE WHEN $6 THEN NULL ELSE setup_error END,
                setup_owner_generation = $1,
                setup_owner_activity_id = $2,
                setup_owner_attempt = $3,
                setup_owner_phase = $4,
                setup_owner_status = 'claimed',
                setup_owner_pod_uid = NULL,
                setup_owner_workflow_run_id = $7
          WHERE environment_id = $5",
    )
    .bind(identity.generation)
    .bind(&identity.activity_id)
    .bind(identity.attempt)
    .bind(phase)
    .bind(environment_id)
    .bind(clears_failure)
    .bind(workflow_run_id)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthorityLost.into());
    }
    Ok(())
}

async fn mark_reaping(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
    owner: &SetupLeaseRecord,
) -> anyhow::Result<()> {
    let result = sqlx::query(
        "UPDATE sandbox_environment_backend SET setup_owner_status = 'reaping'
          WHERE environment_id = $1
            AND setup_owner_generation = $2
            AND setup_owner_activity_id = $3
            AND setup_owner_attempt = $4
            AND setup_owner_phase = $5
            AND setup_owner_status = $6
            AND setup_owner_pod_uid = $7
            AND setup_owner_workflow_run_id IS NOT DISTINCT FROM $8",
    )
    .bind(environment_id)
    .bind(owner.identity.generation)
    .bind(&owner.identity.activity_id)
    .bind(owner.identity.attempt)
    .bind(owner.phase)
    .bind(owner.status.as_str())
    .bind(owner.pod_uid.as_deref())
    .bind(owner.workflow_run_id.as_deref())
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthorityLost.into());
    }
    Ok(())
}

async fn set_guard_timeouts(tx: &mut Transaction<'_, Postgres>) -> anyhow::Result<()> {
    sqlx::query("SET LOCAL lock_timeout = '35s'")
        .execute(&mut **tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '35s'")
        .execute(&mut **tx)
        .await?;
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '35s'")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
