//! Temporal workflow and activities for Phase 1 cross-node Sandbox migration
//! (`MigrateEnvironmentWorkflow`, #8021).

use super::*;
use crate::worker::migrate::{
    DEFAULT_REPLICA_SYNC_POLL_INTERVAL, MigrationResult, Phase1MigrationParams, clamp_sync_timeout,
    execute_phase1_migration,
};

/// Workflow input for [`MigrateEnvironmentWorkflow`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateEnvironmentCommand {
    pub environment_id: String,
    pub target_node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "TraceContext::is_empty")]
    pub trace_context: TraceContext,
}

/// Canonical Temporal workflow ID for a Sandbox migration. One active migration
/// per environment is enforced by Temporal workflow ID uniqueness.
pub fn migrate_environment_workflow_id(environment_id: &str) -> String {
    format!("migrate/environment/{environment_id}")
}

fn migrate_activity_span(
    activity: &'static str,
    environment_id: &str,
    target_node: &str,
    trace_context: &TraceContext,
    ctx: &ActivityContext,
) -> tracing::Span {
    let span = tracing::debug_span!(
        "temporal.activity",
        otel.name = activity,
        otel.kind = "consumer",
        environment_id = %environment_id,
        target_node = %target_node,
        temporal.attempt = ctx.info().attempt,
    );
    trace_context.attach_to(&span);
    span
}

fn migrate_activity_opts() -> ActivityOptions {
    let retry = RetryPolicy {
        initial_interval: Duration::from_secs(5).try_into().ok(),
        backoff_coefficient: 2.0,
        maximum_interval: Duration::from_secs(30).try_into().ok(),
        // Migration executes fail-closed rollback inside the activity so a
        // failed migration never blindly retries mid-cutover.
        maximum_attempts: 1,
        ..Default::default()
    };
    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(45 * 60))
        .heartbeat_timeout(Duration::from_secs(30))
        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
        .retry_policy(retry)
        .build()
}

/// Temporal activities backing [`MigrateEnvironmentWorkflow`].
pub struct MigrateActivities {
    pub wctx: Arc<WorkerContext>,
}

#[activities]
impl MigrateActivities {
    #[activity(name = "MigrateEnvironmentActivity")]
    pub async fn migrate_environment(
        self: Arc<Self>,
        ctx: ActivityContext,
        cmd: MigrateEnvironmentCommand,
    ) -> Result<MigrationResult, ActivityError> {
        let span = migrate_activity_span(
            "MigrateEnvironmentActivity",
            &cmd.environment_id,
            &cmd.target_node,
            &cmd.trace_context,
            &ctx,
        );
        let params = Phase1MigrationParams {
            environment_id: cmd.environment_id.clone(),
            target_node: cmd.target_node.clone(),
            actor_user_id: cmd.actor_user_id.clone(),
            sync_timeout: clamp_sync_timeout(cmd.sync_timeout_secs),
            sync_poll_interval: DEFAULT_REPLICA_SYNC_POLL_INTERVAL,
        };
        run_environment_activity(ctx, async move {
            execute_phase1_migration(&self.wctx, &params)
                .await
                .map_err(anyhow::Error::new)
        })
        .instrument(span)
        .await
    }
}

/// Phase 1 cross-node Sandbox migration workflow: background DRBD replica sync,
/// standard hibernate-move (`hibernate_reason = 'migrate'`), VAP-admitted
/// target `nodeAffinity` restore, fail-closed rollback, and `sandbox.migrated`
/// audit event.
#[workflow]
#[derive(Default)]
pub struct MigrateEnvironmentWorkflow {}

#[workflow_methods]
impl MigrateEnvironmentWorkflow {
    #[run(name = "MigrateEnvironmentWorkflow")]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        cmd: MigrateEnvironmentCommand,
    ) -> WorkflowResult<MigrationResult> {
        let result = ctx
            .execute_activity(
                MigrateActivities::migrate_environment,
                cmd,
                migrate_activity_opts(),
            )
            .await?;
        Ok(result)
    }
}

impl TemporalTrigger {
    /// Start a Phase 1 cross-node migration workflow for `environment_id`.
    /// Uses `WorkflowIdConflictPolicy::Fail` so concurrent migrations on the
    /// same Sandbox are refused fail-closed.
    #[tracing::instrument(
        level = "debug",
        name = "temporal.start_workflow",
        skip_all,
        fields(
            environment_id = %cmd.environment_id,
            target_node = %cmd.target_node,
            otel.kind = "producer",
            otel.name = "StartWorkflow:MigrateEnvironmentWorkflow",
        )
    )]
    pub async fn trigger_migrate_environment(
        &self,
        mut cmd: MigrateEnvironmentCommand,
    ) -> anyhow::Result<String> {
        use temporalio_client::{WorkflowIdConflictPolicy, WorkflowStartOptions};
        let workflow_id = migrate_environment_workflow_id(&cmd.environment_id);
        let options = WorkflowStartOptions::new(self.task_queue.as_str(), workflow_id.clone())
            .id_conflict_policy(WorkflowIdConflictPolicy::Fail)
            .build();
        if cmd.trace_context.is_empty() {
            cmd.trace_context = TraceContext::current();
        }
        let client = self.client.clone();
        codewire_server_core::span_free::detached(async move {
            client
                .start_workflow(MigrateEnvironmentWorkflow::run, cmd, options)
                .await
                .map(|_| ())
        })
        .await
        .map_err(|error| anyhow::anyhow!("start migrate environment workflow: {error}"))?;
        Ok(workflow_id)
    }
}
