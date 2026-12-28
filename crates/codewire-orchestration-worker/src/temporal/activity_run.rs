//! How a lifecycle activity runs: the authority it must hold, its heartbeat
//! while the work is in flight, and what its context says about the command.

use super::*;
use temporalio_common::protos::temporal::api::enums::v1::WorkflowExecutionStatus;
use temporalio_common::protos::temporal::api::workflowservice::v1::DescribeWorkflowExecutionResponse;

/// Verifies that an environment's owning `cell_id` matches the local worker's
/// `local_cell_id`. Empty `env_cell_id` (legacy single-cell rows) is treated as
/// local; any other mismatch returns an error so local Temporal activities
/// never claim or mutate an environment owned by a remote execution cell.
pub(crate) fn check_local_cell_ownership(
    local_cell_id: &codewire_orchestration_core::cell_control::CellId,
    env_cell_id: &str,
    environment_id: &str,
) -> Result<(), String> {
    let trimmed = env_cell_id.trim();
    if !trimmed.is_empty() && trimmed != local_cell_id.as_str() {
        return Err(format!(
            "refusing local lifecycle activity for environment '{environment_id}': \
             owned by remote cell '{trimmed}', not local cell '{}'",
            local_cell_id.as_str()
        ));
    }
    Ok(())
}

impl EnvironmentActivities {
    /// Rejects local Temporal lifecycle execution in [`CellRole::Primary`] mode
    /// when the environment belongs to a remote execution cell (`e.cell_id !=
    /// ctx.cell_id`). Defense-in-depth against cross-region split-brain even if
    /// a workflow signal reaches local Temporal out of band.
    pub(super) async fn ensure_local_cell_owner(
        &self,
        environment_id: &str,
    ) -> Result<(), ActivityError> {
        if self.wctx.cell_role.is_execution() {
            return Ok(());
        }
        let env_cell_id: Option<String> =
            sqlx::query_scalar("SELECT cell_id FROM environments WHERE id = $1")
                .bind(environment_id)
                .fetch_optional(&self.wctx.pool)
                .await
                .map_err(|error| {
                    ActivityError::from(anyhow::anyhow!(
                        "load cell_id for environment '{environment_id}': {error}"
                    ))
                })?;
        if let Some(env_cell_id) = env_cell_id
            && let Err(reason) =
                check_local_cell_ownership(&self.wctx.cell_id, &env_cell_id, environment_id)
        {
            tracing::error!(
                environment_id,
                env_cell_id,
                local_cell_id = %self.wctx.cell_id,
                "refusing local Temporal lifecycle activity for remote-cell environment"
            );
            return Err(ActivityError::application(
                ApplicationFailure::non_retryable(reason),
            ));
        }
        Ok(())
    }

    /// Reports the lifecycle activity outcome back to EU primary via mTLS
    /// `CellControlClient` when running in [`CellRole::Execution`] mode.
    pub(super) async fn report_execution_cell_outcome<T>(
        &self,
        environment_id: &str,
        operation_generation: i64,
        success_state: codewire_orchestration_core::cell_control::CellEnvironmentState,
        result: &Result<T, ActivityError>,
    ) -> Result<(), ActivityError> {
        if !self.wctx.cell_role.is_execution() {
            return Ok(());
        }
        match result {
            Ok(_) => {
                self.wctx
                    .report_cell_environment_state(
                        environment_id,
                        success_state,
                        operation_generation,
                        None,
                        true,
                    )
                    .await
                    .map_err(|error| {
                        ActivityError::from(anyhow::anyhow!(
                            "report execution-cell state '{}' for environment '{environment_id}': {error}",
                            success_state.as_db_str()
                        ))
                    })?;
            }
            Err(ActivityError::Cancelled { .. }) => {}
            Err(error) => {
                if let Err(report_err) = self
                    .wctx
                    .report_cell_environment_state(
                        environment_id,
                        codewire_orchestration_core::cell_control::CellEnvironmentState::Error,
                        operation_generation,
                        Some(format!("{error:?}")),
                        true,
                    )
                    .await
                {
                    tracing::warn!(
                        environment_id,
                        error = %report_err,
                        "execution-cell error state report to EU primary failed"
                    );
                }
            }
        }
        Ok(())
    }

    /// The authority of an activity in this run: the command's generation,
    /// whose claim row must name this activity's own run (#6103).
    pub(super) async fn run_authority(
        &self,
        ctx: &ActivityContext,
        cmd: &EnvironmentActivityCommand,
    ) -> anyhow::Result<ActivityAuthority> {
        ActivityAuthority::capture_for_run(
            &self.wctx.pool,
            &cmd.environment_id,
            cmd.operation_generation,
            &activity_run_id(ctx)?,
        )
        .await
    }

    /// [`Self::run_authority`], when the command still matches its required
    /// lifecycle intent; `None` when it is stale.
    pub(super) async fn required_authority(
        &self,
        ctx: &ActivityContext,
        cmd: &EnvironmentActivityCommand,
        desired_state: &str,
    ) -> Result<Option<ActivityAuthority>, ActivityError> {
        self.ensure_local_cell_owner(&cmd.environment_id).await?;
        match self.run_authority(ctx, cmd).await {
            Ok(authority) if authority.desired_state() == desired_state => Ok(Some(authority)),
            Ok(_) => Ok(None),
            Err(error) if is_authority_lost(&error) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

pub(super) const ACTIVITY_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Records an empty heartbeat. The SDK encodes it before handing it to the
/// worker, which throttles and sends it; encoding `()` cannot fail, and a
/// heartbeat that cannot be sent is never a reason to fail the activity.
pub(super) async fn record_heartbeat(ctx: &ActivityContext) {
    if let Err(error) = ctx.record_heartbeat(()).await {
        tracing::warn!(%error, "activity heartbeat could not be encoded");
    }
}

async fn run_with_heartbeat<T, H, HFut, C, F>(
    interval: Duration,
    mut on_heartbeat: H,
    cancelled: C,
    future: F,
) -> Result<T, ActivityError>
where
    H: FnMut() -> HFut,
    HFut: std::future::Future<Output = ()>,
    C: std::future::Future<Output = ()>,
    F: std::future::Future<Output = Result<T, ActivityError>>,
{
    on_heartbeat().await;
    let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cancelled = Box::pin(cancelled);
    let mut future = Box::pin(future);

    loop {
        tokio::select! {
            _ = &mut cancelled => return Err(ActivityError::cancelled()),
            _ = heartbeat.tick() => on_heartbeat().await,
            result = &mut future => return result,
        }
    }
}

/// Runs `future` while recording a Temporal heartbeat immediately and every
/// [`ACTIVITY_HEARTBEAT_INTERVAL`] until completion or cancellation.
pub(super) async fn run_heartbeating_activity<T, F>(
    ctx: ActivityContext,
    future: F,
) -> Result<T, ActivityError>
where
    F: std::future::Future<Output = Result<T, ActivityError>>,
{
    let cancel_ctx = ctx.clone();
    run_with_heartbeat(
        ACTIVITY_HEARTBEAT_INTERVAL,
        || record_heartbeat(&ctx),
        cancel_ctx.cancelled(),
        future,
    )
    .await
}

pub(super) async fn run_organization_deletion_activity<T, F>(
    ctx: ActivityContext,
    future: F,
) -> Result<T, ActivityError>
where
    F: std::future::Future<Output = Result<T, codewire_server_core::AppError>>,
{
    run_heartbeating_activity(ctx, async move {
        future.await.map_err(|error| {
            ActivityError::from(anyhow::anyhow!(
                "organization deletion activity failed: {error}"
            ))
        })
    })
    .await
}

pub(super) async fn run_environment_activity<T, F>(
    ctx: ActivityContext,
    future: F,
) -> Result<T, ActivityError>
where
    T: Default,
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    let cancel_ctx = ctx.clone();
    let heartbeat_ctx = ctx;
    record_heartbeat(&heartbeat_ctx).await;
    let mut heartbeat = tokio::time::interval(ACTIVITY_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut future = Box::pin(future);

    loop {
        tokio::select! {
            _ = cancel_ctx.cancelled() => return Err(ActivityError::cancelled()),
            _ = heartbeat.tick() => record_heartbeat(&heartbeat_ctx).await,
            result = &mut future => {
                return match result {
                    Ok(value) => Ok(value),
                    Err(error) if is_authority_lost(&error) => Ok(T::default()),
                    Err(error) => Err(error.into()),
                };
            }
        }
    }
}

pub(super) async fn run_claim_activity<F>(
    ctx: ActivityContext,
    future: F,
) -> Result<i64, ActivityError>
where
    F: std::future::Future<Output = anyhow::Result<i64>>,
{
    run_heartbeating_activity(ctx, async move { future.await.map_err(Into::into) }).await
}

/// Setup cancellation must be acknowledged by the setup handler only after it
/// has fenced any ambiguously attached workspace process by observing the Pod
/// absent. Keep heartbeating while that cleanup runs; unlike the ordinary
/// activity wrapper, do not drop the handler future when cancellation arrives.
pub(super) async fn run_cleanup_aware_environment_activity<T, F>(
    ctx: ActivityContext,
    future: F,
) -> Result<T, ActivityError>
where
    T: Default,
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    record_heartbeat(&ctx).await;
    let mut heartbeat = tokio::time::interval(ACTIVITY_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // On the heap: an activity's state machine is large, and this one is
    // otherwise held inside the activity future that the SDK moves.
    let mut future = Box::pin(future);

    loop {
        tokio::select! {
            _ = heartbeat.tick() => record_heartbeat(&ctx).await,
            result = &mut future => {
                return match result {
                    Ok(value) => Ok(value),
                    Err(error) if setup::is_setup_activity_cancelled(&error) => {
                        Err(ActivityError::cancelled())
                    }
                    Err(error) if setup::is_setup_recovery_failed(&error) => {
                        Err(error.into())
                    }
                    Err(error) if is_authority_lost(&error) => Ok(T::default()),
                    Err(error) => Err(error.into()),
                };
            }
        }
    }
}

/// The run this activity belongs to, as Temporal reports it.
fn activity_run_id(ctx: &ActivityContext) -> anyhow::Result<String> {
    Ok(ctx
        .info()
        .workflow_run_id
        .as_deref()
        .map(str::trim)
        .filter(|run_id| !run_id.is_empty())
        .ok_or(AuthorityLost)?
        .to_string())
}

pub(super) fn claim_authority_metadata(ctx: &ActivityContext) -> anyhow::Result<(String, i64)> {
    let info = ctx.info();
    let workflow_run_id = activity_run_id(ctx)?;
    let scheduled_at_unix_nanos = info
        .scheduled_time
        .ok_or(AuthorityLost)?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AuthorityLost)?
        .as_nanos()
        .try_into()
        .map_err(|_| AuthorityLost)?;
    Ok((workflow_run_id, scheduled_at_unix_nanos))
}

pub(super) fn setup_activity_identity(
    ctx: &ActivityContext,
    cmd: &EnvironmentActivityCommand,
) -> anyhow::Result<SetupActivityIdentity> {
    let info = ctx.info();
    SetupActivityIdentity::new(
        cmd.operation_generation,
        info.activity_id.clone(),
        info.attempt,
    )
}

/// What a claim activity knows about the run making it.
pub(super) struct ClaimRun {
    workflow_run_id: String,
    scheduled_at_unix_nanos: i64,
}

impl ClaimRun {
    pub(super) fn of(ctx: &ActivityContext) -> anyhow::Result<Self> {
        let (workflow_run_id, scheduled_at_unix_nanos) = claim_authority_metadata(ctx)?;
        Ok(Self {
            workflow_run_id,
            scheduled_at_unix_nanos,
        })
    }
}

/// The generation this run's claim holds: the current one, when Temporal
/// describes the run holding it as closed (#5950, #6103);
/// otherwise, as for any new run, the next one. A failed Temporal read claims
/// nothing: the claim activity retries, and a run whose attempts run out
/// fails and leaves the generation where it was.
pub(super) async fn claim_for_run(
    wctx: &WorkerContext,
    environment_id: &str,
    claim: &ClaimRun,
) -> anyhow::Result<i64> {
    let trigger = wctx.temporal_trigger.as_deref().ok_or_else(|| {
        anyhow::anyhow!("temporal trigger unavailable while Temporal is disabled")
    })?;
    ActivityAuthority::claim_after_holder(
        &wctx.pool,
        environment_id,
        &claim.workflow_run_id,
        claim.scheduled_at_unix_nanos,
        |holder| async move {
            if crate::worker::activity_authority::is_inline_done_claim(&holder) {
                return Ok(Some(WorkflowExecutionStatus::Completed));
            }
            // Never query Temporal with a synthetic inline run ID (it is not a
            // Temporal UUID and would error with InvalidArgument); report no
            // closed run so `claim_taking_over` bumps generation and fences any
            // orphaned inline op (e.g. after a pod crash).
            if crate::worker::activity_authority::is_inline_active_claim(&holder) {
                return Ok(None);
            }
            trigger.run_status(environment_id, &holder).await
        },
    )
    .await
}

impl TemporalTrigger {
    /// How Temporal describes run `workflow_run_id` of the environment's
    /// workflow. `Ok(None)` is Temporal's answer that it has no such run; a
    /// read that failed is an error.
    pub(crate) async fn run_status(
        &self,
        environment_id: &str,
        workflow_run_id: &str,
    ) -> anyhow::Result<Option<WorkflowExecutionStatus>> {
        let read = self.read_run_status(environment_workflow_id(environment_id), workflow_run_id);
        codewire_server_core::span_free::detached(read).await
    }

    fn read_run_status(
        &self,
        workflow_id: String,
        workflow_run_id: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<Option<WorkflowExecutionStatus>>>
    + Send
    + 'static {
        use temporalio_client::NamespacedClient;
        use temporalio_client::grpc::WorkflowService;
        use temporalio_common::protos::temporal::api::common::v1::WorkflowExecution;
        use temporalio_common::protos::temporal::api::workflowservice::v1::DescribeWorkflowExecutionRequest;
        let mut client = self.client.clone();
        let run_id = workflow_run_id.to_owned();
        async move {
            let namespace = client.namespace();
            let described = WorkflowService::describe_workflow_execution(
                &mut client,
                tonic::Request::new(DescribeWorkflowExecutionRequest {
                    namespace,
                    execution: Some(WorkflowExecution {
                        workflow_id,
                        run_id,
                    }),
                }),
            )
            .await;
            described_status(described.map(tonic::Response::into_inner))
        }
    }
}

/// Temporal's answer for one run: its status, or `None` when Temporal has no
/// record of it (`NotFound`, as once its retention has passed) or reports no
/// status it knows. Any other error is a failed read.
fn described_status(
    described: Result<DescribeWorkflowExecutionResponse, tonic::Status>,
) -> anyhow::Result<Option<WorkflowExecutionStatus>> {
    match described {
        Ok(response) => Ok(response
            .workflow_execution_info
            .and_then(|info| WorkflowExecutionStatus::try_from(info.status).ok())),
        Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
        Err(status) => Err(status.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::{ACTIVITY_HEARTBEAT_INTERVAL, described_status, run_with_heartbeat};
    use crate::temporal::options::ACTIVITY_HEARTBEAT_TIMEOUT;
    use temporalio_common::protos::temporal::api::enums::v1::WorkflowExecutionStatus;
    use temporalio_common::protos::temporal::api::workflow::v1::WorkflowExecutionInfo;
    use temporalio_common::protos::temporal::api::workflowservice::v1::DescribeWorkflowExecutionResponse;
    use temporalio_sdk::activities::ActivityError;
    use tokio_util::sync::CancellationToken;

    #[tokio::test(start_paused = true)]
    async fn heartbeating_activity_records_immediately_and_every_interval() {
        assert!(ACTIVITY_HEARTBEAT_INTERVAL < ACTIVITY_HEARTBEAT_TIMEOUT);
        let beats = Arc::new(AtomicUsize::new(0));
        let beats_for_cb = Arc::clone(&beats);
        let cancel = CancellationToken::new();

        let outcome = run_with_heartbeat(
            ACTIVITY_HEARTBEAT_INTERVAL,
            move || {
                let beats = Arc::clone(&beats_for_cb);
                async move {
                    beats.fetch_add(1, Ordering::SeqCst);
                }
            },
            cancel.cancelled(),
            async {
                tokio::time::sleep(Duration::from_secs(12)).await;
                Ok::<_, ActivityError>(42_u32)
            },
        )
        .await;

        assert_eq!(outcome.unwrap(), 42);
        // Immediate beat at t=0s, then t=5s and t=10s before finishing at t=12s.
        assert_eq!(beats.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeating_activity_stops_on_cancellation() {
        let beats = Arc::new(AtomicUsize::new(0));
        let beats_for_cb = Arc::clone(&beats);
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(6)).await;
            cancel_trigger.cancel();
        });

        let outcome = run_with_heartbeat(
            ACTIVITY_HEARTBEAT_INTERVAL,
            move || {
                let beats = Arc::clone(&beats_for_cb);
                async move {
                    beats.fetch_add(1, Ordering::SeqCst);
                }
            },
            cancel.cancelled(),
            std::future::pending::<Result<(), ActivityError>>(),
        )
        .await;

        assert!(matches!(outcome, Err(ActivityError::Cancelled { .. })));
        assert_eq!(beats.load(Ordering::SeqCst), 2);
    }

    fn described(status: i32) -> Result<DescribeWorkflowExecutionResponse, tonic::Status> {
        Ok(DescribeWorkflowExecutionResponse {
            workflow_execution_info: Some(WorkflowExecutionInfo {
                status,
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// #6103: a read that failed is an error, whatever the failure, so the
    /// claim returns it and retries instead of claiming a new generation;
    /// the old last-attempt fallback to a new generation is gone. Only
    /// Temporal's own answer that it has no such run reads as no status.
    #[test]
    fn a_failed_holder_read_is_an_error_never_a_status() {
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::DeadlineExceeded,
            tonic::Code::Cancelled,
            tonic::Code::Internal,
            tonic::Code::Unknown,
            tonic::Code::ResourceExhausted,
            tonic::Code::PermissionDenied,
            tonic::Code::Unauthenticated,
        ] {
            assert!(
                described_status(Err(tonic::Status::new(code, "temporal unavailable"))).is_err(),
                "{code:?}"
            );
        }
        assert_eq!(
            described_status(Err(tonic::Status::not_found("no such run"))).unwrap(),
            None
        );
    }

    #[test]
    fn a_described_run_reads_as_its_status() {
        for status in [
            WorkflowExecutionStatus::Running,
            WorkflowExecutionStatus::ContinuedAsNew,
            WorkflowExecutionStatus::Completed,
            WorkflowExecutionStatus::Failed,
            WorkflowExecutionStatus::Terminated,
            WorkflowExecutionStatus::TimedOut,
            WorkflowExecutionStatus::Canceled,
        ] {
            assert_eq!(
                described_status(described(status as i32)).unwrap(),
                Some(status),
                "{status:?}"
            );
        }
        assert_eq!(described_status(described(i32::MAX)).unwrap(), None);
        assert_eq!(
            described_status(Ok(DescribeWorkflowExecutionResponse::default())).unwrap(),
            None
        );
    }

    #[test]
    fn check_local_cell_ownership_rejects_remote_cell_and_allows_local_or_empty() {
        let eu = codewire_orchestration_core::cell_control::CellId::parse("eu-1").expect("eu-1");
        assert!(super::check_local_cell_ownership(&eu, "eu-1", "env-eu-1").is_ok());
        assert!(super::check_local_cell_ownership(&eu, "", "env-legacy").is_ok());
        assert!(super::check_local_cell_ownership(&eu, "  ", "env-legacy").is_ok());

        let err = super::check_local_cell_ownership(&eu, "cw-prod-us-1", "env-us-live")
            .expect_err("EU local Temporal must reject US-owned environment");
        assert!(err.contains("env-us-live"), "missing env id: {err}");
        assert!(err.contains("cw-prod-us-1"), "missing remote cell: {err}");
        assert!(err.contains("eu-1"), "missing local cell: {err}");
    }
}
