//! Temporal workflows and activities for hosted named VM checkpoints (#6819):
//! capture (raw -> clear -> keep, or abandon on failure) and deletion.

use super::*;

/// One hosted checkpoint's workflow input. The row holds everything else.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointCommand {
    pub checkpoint_id: String,
    #[serde(default, skip_serializing_if = "TraceContext::is_empty")]
    pub trace_context: TraceContext,
}

/// What [`CheckpointActivities::abandon`] records.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointAbandonment {
    pub checkpoint_id: String,
    pub failure_code: String,
    #[serde(default, skip_serializing_if = "TraceContext::is_empty")]
    pub trace_context: TraceContext,
}

pub fn checkpoint_capture_workflow_id(checkpoint_id: &str) -> String {
    format!("checkpoint/capture/{checkpoint_id}")
}

pub fn checkpoint_delete_workflow_id(checkpoint_id: &str) -> String {
    format!("checkpoint/delete/{checkpoint_id}")
}

fn checkpoint_activity_span(
    activity: &'static str,
    checkpoint_id: &str,
    trace_context: &TraceContext,
    ctx: &ActivityContext,
) -> tracing::Span {
    let span = tracing::debug_span!(
        "temporal.activity",
        otel.name = activity,
        otel.kind = "consumer",
        checkpoint_id = %checkpoint_id,
        temporal.attempt = ctx.info().attempt,
    );
    trace_context.attach_to(&span);
    span
}

/// Hosted named VM checkpoint activities (#6819); bodies live in
/// [`crate::worker::checkpoints`].
pub struct CheckpointActivities {
    pub wctx: Arc<WorkerContext>,
}

#[activities]
impl CheckpointActivities {
    #[activity(name = "CheckpointCaptureRawActivity")]
    pub async fn capture_raw(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: CheckpointCommand,
    ) -> Result<Option<String>, ActivityError> {
        let span = checkpoint_activity_span(
            "CheckpointCaptureRawActivity",
            &cmd.checkpoint_id,
            &cmd.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::checkpoints::capture_raw(&self.wctx, &cmd.checkpoint_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "CheckpointClearActivity")]
    pub async fn clear(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: CheckpointCommand,
    ) -> Result<Option<String>, ActivityError> {
        let span = checkpoint_activity_span(
            "CheckpointClearActivity",
            &cmd.checkpoint_id,
            &cmd.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::checkpoints::run_clearing(&self.wctx, &cmd.checkpoint_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "CheckpointKeepActivity")]
    pub async fn keep(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: CheckpointCommand,
    ) -> Result<(), ActivityError> {
        let span = checkpoint_activity_span(
            "CheckpointKeepActivity",
            &cmd.checkpoint_id,
            &cmd.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::checkpoints::keep_and_finish(&self.wctx, &cmd.checkpoint_id),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "CheckpointAbandonActivity")]
    pub async fn abandon(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: CheckpointAbandonment,
    ) -> Result<(), ActivityError> {
        let span = checkpoint_activity_span(
            "CheckpointAbandonActivity",
            &input.checkpoint_id,
            &input.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::checkpoints::abandon_capture(
                &self.wctx,
                &input.checkpoint_id,
                &input.failure_code,
            ),
        )
        .instrument(span)
        .await
    }

    #[activity(name = "CheckpointDeleteActivity")]
    pub async fn delete(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: CheckpointCommand,
    ) -> Result<(), ActivityError> {
        let span = checkpoint_activity_span(
            "CheckpointDeleteActivity",
            &cmd.checkpoint_id,
            &cmd.trace_context,
            &ctx,
        );
        run_environment_activity(
            ctx,
            crate::worker::checkpoints::delete_checkpoint(&self.wctx, &cmd.checkpoint_id),
        )
        .instrument(span)
        .await
    }
}

fn checkpoint_cleanup_activity_opts() -> ActivityOptions {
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

/// One hosted checkpoint's capture: raw, clear, keep, or abandon on failure.
#[workflow]
#[derive(Default)]
pub struct CheckpointCaptureWorkflow {}

#[workflow_methods]
impl CheckpointCaptureWorkflow {
    #[run(name = "CheckpointCaptureWorkflow")]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        cmd: CheckpointCommand,
    ) -> WorkflowResult<()> {
        let raw = ctx
            .execute_activity(
                CheckpointActivities::capture_raw,
                cmd.clone(),
                environment_activity_opts(),
            )
            .await;
        let failure = match raw {
            Ok(Some(code)) => Some(code),
            Err(_) => Some(crate::worker::snapshots::FAILURE_CAPTURE.to_owned()),
            Ok(None) => {
                let cleared = ctx
                    .execute_activity(
                        CheckpointActivities::clear,
                        cmd.clone(),
                        environment_activity_opts(),
                    )
                    .await;
                match cleared {
                    Ok(Some(code)) => Some(code),
                    Err(_) => Some(crate::worker::snapshots::FAILURE_CAPTURE.to_owned()),
                    Ok(None) => ctx
                        .execute_activity(
                            CheckpointActivities::keep,
                            cmd.clone(),
                            environment_activity_opts(),
                        )
                        .await
                        .err()
                        .map(|_| crate::worker::snapshots::FAILURE_CAPTURE.to_owned()),
                }
            }
        };
        if let Some(failure_code) = failure {
            ctx.execute_activity(
                CheckpointActivities::abandon,
                CheckpointAbandonment {
                    checkpoint_id: cmd.checkpoint_id,
                    failure_code,
                    trace_context: cmd.trace_context,
                },
                checkpoint_cleanup_activity_opts(),
            )
            .await?;
        }
        Ok(())
    }
}

/// One hosted checkpoint's deletion: its `cw-ckpt-<id>` objects, then its row.
#[workflow]
#[derive(Default)]
pub struct CheckpointDeleteWorkflow {}

#[workflow_methods]
impl CheckpointDeleteWorkflow {
    #[run(name = "CheckpointDeleteWorkflow")]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        cmd: CheckpointCommand,
    ) -> WorkflowResult<()> {
        ctx.execute_activity(
            CheckpointActivities::delete,
            cmd,
            checkpoint_cleanup_activity_opts(),
        )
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
            checkpoint_id = %checkpoint_id,
            otel.kind = "producer",
            otel.name = "StartWorkflow:CheckpointCaptureWorkflow",
        )
    )]
    pub async fn trigger_checkpoint_capture(&self, checkpoint_id: &str) -> anyhow::Result<()> {
        use temporalio_client::WorkflowIdConflictPolicy;
        use temporalio_client::WorkflowStartOptions;
        let options = WorkflowStartOptions::new(
            self.task_queue.as_str(),
            checkpoint_capture_workflow_id(checkpoint_id),
        )
        .id_conflict_policy(WorkflowIdConflictPolicy::UseExisting)
        .build();
        let input = CheckpointCommand {
            checkpoint_id: checkpoint_id.to_owned(),
            trace_context: TraceContext::current(),
        };
        let client = self.client.clone();
        codewire_server_core::span_free::detached(async move {
            client
                .start_workflow(CheckpointCaptureWorkflow::run, input, options)
                .await
                .map(|_| ())
        })
        .await
        .map_err(|error| anyhow::anyhow!("start checkpoint capture workflow: {error}"))
    }

    #[tracing::instrument(
        level = "debug",
        name = "temporal.start_workflow",
        skip_all,
        fields(
            checkpoint_id = %checkpoint_id,
            otel.kind = "producer",
            otel.name = "StartWorkflow:CheckpointDeleteWorkflow",
        )
    )]
    pub async fn trigger_checkpoint_delete(&self, checkpoint_id: &str) -> anyhow::Result<()> {
        use temporalio_client::WorkflowIdConflictPolicy;
        use temporalio_client::WorkflowStartOptions;
        let options = WorkflowStartOptions::new(
            self.task_queue.as_str(),
            checkpoint_delete_workflow_id(checkpoint_id),
        )
        .id_conflict_policy(WorkflowIdConflictPolicy::UseExisting)
        .build();
        let input = CheckpointCommand {
            checkpoint_id: checkpoint_id.to_owned(),
            trace_context: TraceContext::current(),
        };
        let client = self.client.clone();
        codewire_server_core::span_free::detached(async move {
            client
                .start_workflow(CheckpointDeleteWorkflow::run, input, options)
                .await
                .map(|_| ())
        })
        .await
        .map_err(|error| anyhow::anyhow!("start checkpoint delete workflow: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_workflow_payloads_deny_unknown_fields() {
        let cmd = CheckpointCommand {
            checkpoint_id: "ckpt-1".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&cmd).unwrap(),
            r#"{"checkpoint_id":"ckpt-1"}"#
        );
        assert!(
            serde_json::from_str::<CheckpointCommand>(
                r#"{"checkpoint_id":"ckpt-1","requested_by":"u"}"#
            )
            .is_err()
        );
    }
}
