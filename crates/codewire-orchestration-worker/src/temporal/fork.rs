//! Temporal workflows and activities for direct hosted ephemeral live forks
//! (#6819): capture (raw -> clear -> keep -> trigger target create, or abandon
//! on failure) and ephemeral deletion.

use super::*;

/// One ephemeral fork capture's workflow input.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkCommand {
    pub fork_id: String,
    #[serde(default, skip_serializing_if = "TraceContext::is_empty")]
    pub trace_context: TraceContext,
}

/// What [`ForkActivities::abandon`] records.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkAbandonment {
    pub fork_id: String,
    pub failure_code: String,
    #[serde(default, skip_serializing_if = "TraceContext::is_empty")]
    pub trace_context: TraceContext,
}

/// Target Sandbox to start once `cw-fork-<id>` is `ready`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkTargetCreate {
    pub target_environment_id: String,
    #[serde(default, skip_serializing_if = "TraceContext::is_empty")]
    pub trace_context: TraceContext,
}

pub fn fork_capture_workflow_id(fork_id: &str) -> String {
    format!("fork/capture/{fork_id}")
}

pub fn fork_delete_workflow_id(fork_id: &str) -> String {
    format!("fork/delete/{fork_id}")
}

fn fork_activity_span(
    activity: &'static str,
    fork_id: &str,
    trace_context: &TraceContext,
    ctx: &ActivityContext,
) -> tracing::Span {
    let span = tracing::debug_span!(
        "temporal.activity",
        otel.name = activity,
        otel.kind = "consumer",
        fork_id = %fork_id,
        temporal.attempt = ctx.info().attempt,
    );
    trace_context.attach_to(&span);
    span
}

/// Direct ephemeral live fork activities (#6819); bodies live in
/// [`crate::worker::forks`].
pub struct ForkActivities {
    pub wctx: Arc<WorkerContext>,
}

#[activities]
impl ForkActivities {
    #[activity(name = "ForkCaptureRawActivity")]
    pub async fn capture_raw(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: ForkCommand,
    ) -> Result<Option<String>, ActivityError> {
        let span = fork_activity_span(
            "ForkCaptureRawActivity",
            &cmd.fork_id,
            &cmd.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::forks::capture_raw(&self.wctx, &cmd.fork_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "ForkClearActivity")]
    pub async fn clear(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: ForkCommand,
    ) -> Result<Option<String>, ActivityError> {
        let span = fork_activity_span("ForkClearActivity", &cmd.fork_id, &cmd.trace_context, &ctx);
        run_environment_activity(
            ctx,
            crate::worker::forks::run_clearing(&self.wctx, &cmd.fork_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "ForkKeepActivity")]
    pub async fn keep(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: ForkCommand,
    ) -> Result<Option<String>, ActivityError> {
        let span = fork_activity_span("ForkKeepActivity", &cmd.fork_id, &cmd.trace_context, &ctx);
        run_environment_activity(
            ctx,
            crate::worker::forks::keep_and_finish(&self.wctx, &cmd.fork_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "ForkTriggerTargetCreateActivity")]
    pub async fn trigger_target_create(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ForkTargetCreate,
    ) -> Result<(), ActivityError> {
        let span = fork_activity_span(
            "ForkTriggerTargetCreateActivity",
            &input.target_environment_id,
            &input.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::forks::trigger_target_create(&self.wctx, &input.target_environment_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "ForkAbandonActivity")]
    pub async fn abandon(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ForkAbandonment,
    ) -> Result<(), ActivityError> {
        let span = fork_activity_span(
            "ForkAbandonActivity",
            &input.fork_id,
            &input.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::forks::abandon_capture(&self.wctx, &input.fork_id, &input.failure_code),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "ForkDeleteActivity")]
    pub async fn delete(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: ForkCommand,
    ) -> Result<(), ActivityError> {
        let span = fork_activity_span("ForkDeleteActivity", &cmd.fork_id, &cmd.trace_context, &ctx);
        run_environment_activity(
            ctx,
            crate::worker::forks::delete_fork_capture(&self.wctx, &cmd.fork_id),
        )
        .instrument(span)
        .await
    }
}

fn fork_cleanup_activity_opts() -> ActivityOptions {
    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(30 * 60))
        .heartbeat_timeout(Duration::from_secs(15))
        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
        .retry_policy(RetryPolicy {
            initial_interval: Duration::from_secs(2).try_into().ok(),
            backoff_coefficient: 2.0,
            maximum_interval: Duration::from_secs(60).try_into().ok(),
            maximum_attempts: 0,
            ..Default::default()
        })
        .build()
}

/// One direct ephemeral live fork's capture: raw, clear, keep, trigger target
/// Sandbox creation, or abandon on failure.
#[workflow]
#[derive(Default)]
pub struct ForkCaptureWorkflow {}

#[workflow_methods]
impl ForkCaptureWorkflow {
    #[run(name = "ForkCaptureWorkflow")]
    pub async fn run(ctx: &mut WorkflowContext<Self>, cmd: ForkCommand) -> WorkflowResult<()> {
        let raw = ctx
            .execute_activity(
                ForkActivities::capture_raw,
                cmd.clone(),
                environment_activity_opts(),
            )
            .await;
        let outcome: Result<Option<String>, String> = match raw {
            Ok(Some(code)) => Err(code),
            Err(_) => Err(crate::worker::snapshots::FAILURE_CAPTURE.to_owned()),
            Ok(None) => {
                let cleared = ctx
                    .execute_activity(
                        ForkActivities::clear,
                        cmd.clone(),
                        environment_activity_opts(),
                    )
                    .await;
                match cleared {
                    Ok(Some(code)) => Err(code),
                    Err(_) => Err(crate::worker::snapshots::FAILURE_CAPTURE.to_owned()),
                    Ok(None) => ctx
                        .execute_activity(
                            ForkActivities::keep,
                            cmd.clone(),
                            environment_activity_opts(),
                        )
                        .await
                        .map_err(|_| crate::worker::snapshots::FAILURE_CAPTURE.to_owned()),
                }
            }
        };
        match outcome {
            Ok(Some(target_environment_id)) => {
                ctx.execute_activity(
                    ForkActivities::trigger_target_create,
                    ForkTargetCreate {
                        target_environment_id,
                        trace_context: cmd.trace_context,
                    },
                    fork_cleanup_activity_opts(),
                )
                .await?;
            }
            Ok(None) => {}
            Err(failure_code) => {
                ctx.execute_activity(
                    ForkActivities::abandon,
                    ForkAbandonment {
                        fork_id: cmd.fork_id,
                        failure_code,
                        trace_context: cmd.trace_context,
                    },
                    fork_cleanup_activity_opts(),
                )
                .await?;
            }
        }
        Ok(())
    }
}

/// One ephemeral fork capture's deletion: its `cw-fork-<id>` objects, then its row.
#[workflow]
#[derive(Default)]
pub struct ForkDeleteWorkflow {}

#[workflow_methods]
impl ForkDeleteWorkflow {
    #[run(name = "ForkDeleteWorkflow")]
    pub async fn run(ctx: &mut WorkflowContext<Self>, cmd: ForkCommand) -> WorkflowResult<()> {
        ctx.execute_activity(ForkActivities::delete, cmd, fork_cleanup_activity_opts())
            .await?;
        Ok(())
    }
}

impl TemporalTrigger {
    #[tracing::instrument(
        level = "debug",
        name = "temporal.start_workflow",
        skip_all,
        fields(
            fork_id = %fork_id,
            otel.kind = "producer",
            otel.name = "StartWorkflow:ForkCaptureWorkflow",
        )
    )]
    pub async fn trigger_fork_capture(&self, fork_id: &str) -> anyhow::Result<()> {
        use temporalio_client::WorkflowIdConflictPolicy;
        use temporalio_client::WorkflowStartOptions;
        let options =
            WorkflowStartOptions::new(self.task_queue.as_str(), fork_capture_workflow_id(fork_id))
                .id_conflict_policy(WorkflowIdConflictPolicy::UseExisting)
                .build();
        let input = ForkCommand {
            fork_id: fork_id.to_owned(),
            trace_context: TraceContext::current(),
        };
        let client = self.client.clone();
        codewire_server_core::span_free::detached(async move {
            client
                .start_workflow(ForkCaptureWorkflow::run, input, options)
                .await
                .map(|_| ())
        })
        .await
        .map_err(|error| anyhow::anyhow!("start fork capture workflow: {error}"))
    }

    #[tracing::instrument(
        level = "debug",
        name = "temporal.start_workflow",
        skip_all,
        fields(
            fork_id = %fork_id,
            otel.kind = "producer",
            otel.name = "StartWorkflow:ForkDeleteWorkflow",
        )
    )]
    pub async fn trigger_fork_delete(&self, fork_id: &str) -> anyhow::Result<()> {
        use temporalio_client::WorkflowIdConflictPolicy;
        use temporalio_client::WorkflowStartOptions;
        let options =
            WorkflowStartOptions::new(self.task_queue.as_str(), fork_delete_workflow_id(fork_id))
                .id_conflict_policy(WorkflowIdConflictPolicy::UseExisting)
                .build();
        let input = ForkCommand {
            fork_id: fork_id.to_owned(),
            trace_context: TraceContext::current(),
        };
        let client = self.client.clone();
        codewire_server_core::span_free::detached(async move {
            client
                .start_workflow(ForkDeleteWorkflow::run, input, options)
                .await
                .map(|_| ())
        })
        .await
        .map_err(|error| anyhow::anyhow!("start fork delete workflow: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_workflow_payloads_deny_unknown_fields() {
        let cmd = ForkCommand {
            fork_id: "fork-1".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&cmd).unwrap(),
            r#"{"fork_id":"fork-1"}"#
        );
        assert!(
            serde_json::from_str::<ForkCommand>(r#"{"fork_id":"fork-1","extra":"x"}"#).is_err()
        );
    }
}
