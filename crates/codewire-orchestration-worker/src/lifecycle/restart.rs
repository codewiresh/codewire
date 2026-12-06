//! An unplanned restart of a running Sandbox, recorded with #3772's
//! `sandbox_restarted` code: when it was running again and why (#5997,
//! SPEC.md "Unplanned restarts").

use super::*;

/// Why a running Sandbox restarted without a member asking. The names are
/// `environments.restart_cause`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartCause {
    /// Its Pod failed on a node that is still there.
    PodFailed,
    /// Its Pod was deleted or replaced, as in a node drain or reboot.
    RuntimeReplaced,
    /// Its node was lost and it came back on another.
    NodeLost,
    /// The bootstrap check restarted it because its credential selection,
    /// managed clients or generation changed.
    ConfigurationChanged,
}

impl RestartCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PodFailed => "pod_failed",
            Self::RuntimeReplaced => "runtime_replaced",
            Self::NodeLost => "node_lost",
            Self::ConfigurationChanged => "configuration_changed",
        }
    }

    /// The notice's words for the cause, after "Restarted at HH:MM UTC
    /// after", as `mark_started` words the first two.
    fn after(self) -> &'static str {
        match self {
            Self::PodFailed => "stopping unexpectedly",
            Self::RuntimeReplaced => "its runtime was replaced",
            Self::NodeLost => "the machine it ran on stopped responding",
            Self::ConfigurationChanged => "its credentials or settings changed",
        }
    }
}

impl PgLifecycleStore {
    pub(super) async fn mark_started_now(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                // The cause held since the Sandbox left running (#5997), or for
                // a row marked before that was held, the code it left with. A
                // failed recovery clears the code but never the held cause.
                "UPDATE environments SET started_at = NOW(), stopped_at = NULL, last_activity_at = NOW(),
                   error_reason = CASE COALESCE(restart_pending_cause,
                       CASE error_code WHEN $2 THEN 'pod_failed' WHEN $4 THEN 'runtime_replaced' END)
                     WHEN 'pod_failed' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                       || ' UTC after stopping unexpectedly. Running processes were lost.'
                     WHEN 'runtime_replaced' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                       || ' UTC after its runtime was replaced. Running processes were lost.'
                     ELSE CASE WHEN error_code = $3 THEN error_reason END
                   END,
                   restarted_at = CASE WHEN restart_pending_cause IS NOT NULL OR error_code IN ($2, $4)
                     THEN NOW() ELSE restarted_at END,
                   restart_cause = COALESCE(restart_pending_cause,
                     CASE error_code WHEN $2 THEN 'pod_failed' WHEN $4 THEN 'runtime_replaced' END,
                     restart_cause),
                   error_code = CASE WHEN restart_pending_cause IS NOT NULL OR error_code IN ($2, $3, $4)
                     THEN $3 END,
                   restart_pending_cause = NULL
                  WHERE id = $1 AND state = 'running'",
            )
            .bind(env_id)
            .bind(SANDBOX_STOPPED_ERROR_CODE)
            .bind(SANDBOX_RESTARTED_ERROR_CODE)
            .bind(SANDBOX_REPLACING_ERROR_CODE),
            LogEntry {
                phase: "lifecycle_checkpoint",
                status: "completed",
                message: "started timestamp recorded".into(),
                metadata: serde_json::json!({ "kind": "started_at" }),
            },
        )
        .await?;
        Ok(())
    }

    pub(super) async fn mark_stopped_now(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                "UPDATE environments SET stopped_at = NOW(), restarted_at = NULL, restart_cause = NULL,
                   restart_pending_cause = NULL, suspended_at = NULL,
                   error_reason = CASE WHEN error_code IN ($2, $3) THEN NULL ELSE error_reason END,
                   error_code = CASE WHEN error_code IN ($2, $3) THEN NULL ELSE error_code END
                  WHERE id = $1 AND state = 'stopped'",
            )
            .bind(env_id)
            .bind(SANDBOX_RESTARTED_ERROR_CODE)
            .bind(SANDBOX_REPLACING_ERROR_CODE),
            LogEntry {
                phase: "lifecycle_checkpoint",
                status: "completed",
                message: "stopped timestamp recorded".into(),
                metadata: serde_json::json!({ "kind": "stopped_at" }),
            },
        )
        .await?;
        Ok(())
    }

    pub(super) async fn mark_sandbox_stopped_now(&self, env_id: &str) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments
                       SET state = 'error', error_code = $1, error_reason = $2, state_changed_at = NOW(),
                           restart_pending_cause = 'pod_failed'
                       WHERE id = $3 AND state = 'running'"#,
                )
                .bind(SANDBOX_STOPPED_ERROR_CODE)
                .bind(SANDBOX_STOPPED_MESSAGE)
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_error",
                    status: "failed",
                    message: SANDBOX_STOPPED_MESSAGE.to_string(),
                    metadata: serde_json::json!({ "kind": "error", "code": SANDBOX_STOPPED_ERROR_CODE, "from": ["running"] }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    pub(super) async fn mark_sandbox_replacing_now(&self, env_id: &str) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments
                       SET state = 'starting', error_code = $1, error_reason = $2, state_changed_at = NOW(),
                           restart_pending_cause = 'runtime_replaced'
                       WHERE id = $3 AND state = 'running' AND desired_state = 'started'
                         AND NOT EXISTS (
                             SELECT 1 FROM organization_mutation_leases l
                              WHERE l.environment_id = $3
                                AND l.mutation_class = 'environment_runtime_dispatch'
                                AND l.state = 'active')"#,
                )
                .bind(SANDBOX_REPLACING_ERROR_CODE)
                .bind(SANDBOX_REPLACING_MESSAGE)
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_transition",
                    status: "completed",
                    message: "state transition running -> starting (runtime replaced)".into(),
                    metadata: serde_json::json!({
                        "kind": "state_transition",
                        "from": "running",
                        "to": "starting",
                        "strategy": "runtime_replaced",
                        "code": SANDBOX_REPLACING_ERROR_CODE,
                    }),
                },
            )
            .await?;
        Ok(rows > 0)
    }

    /// Records a restart of a running Sandbox that stayed `running`
    /// throughout, as the bootstrap check's restart does. `false` when it was
    /// no longer running.
    pub(super) async fn mark_restarted_now(
        &self,
        env_id: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    "UPDATE environments SET error_code = $2,
                       error_reason = 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                         || ' UTC after ' || $3 || '. Running processes were lost.',
                       restarted_at = NOW(), restart_cause = $4
                      WHERE id = $1 AND state = 'running'",
                )
                .bind(env_id)
                .bind(SANDBOX_RESTARTED_ERROR_CODE)
                .bind(cause.after())
                .bind(cause.as_str()),
                LogEntry {
                    phase: "lifecycle_checkpoint",
                    status: "completed",
                    message: format!("unplanned restart recorded ({})", cause.as_str()),
                    metadata: serde_json::json!({
                        "kind": "unplanned_restart",
                        "cause": cause.as_str(),
                    }),
                },
            )
            .await?;
        Ok(rows > 0)
    }
}
