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
    /// The bootstrap check restarted it because its credential selection or
    /// settings changed.
    ConfigurationChanged,
    /// A platform release updated its runtime bootstrap.
    PlatformRelease,
    /// The platform restarted it, such as a generation change without an
    /// intended configuration change.
    PlatformRestart,
    /// A connected external account changed.
    ConnectionChanged,
    /// The environment daemon restarted in place inside a running Pod (#6096).
    DaemonRestarted,
}

impl RestartCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PodFailed => "pod_failed",
            Self::RuntimeReplaced => "runtime_replaced",
            Self::NodeLost => "node_lost",
            Self::ConfigurationChanged => "configuration_changed",
            Self::PlatformRelease => "platform_release",
            Self::PlatformRestart => "platform_restart",
            Self::ConnectionChanged => "connection_changed",
            Self::DaemonRestarted => "daemon_restarted",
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
            Self::PlatformRelease => "a platform release",
            Self::PlatformRestart => "a platform restart",
            Self::ConnectionChanged => "a connection changed",
            Self::DaemonRestarted => "the environment daemon restarted",
        }
    }

    /// What the restart lost, appended after the cause sentence. Until
    /// replicated storage (#4670) ships, losing a node loses the workspace's
    /// disk as well as running processes (#6106).
    fn loss_summary(self) -> &'static str {
        match self {
            Self::NodeLost => "Its workspace disk and running processes were lost.",
            Self::PodFailed
            | Self::RuntimeReplaced
            | Self::ConfigurationChanged
            | Self::PlatformRelease
            | Self::PlatformRestart
            | Self::ConnectionChanged
            | Self::DaemonRestarted => "Running processes were lost.",
        }
    }
}

#[derive(sqlx::FromRow)]
struct StartedRow {
    org_id: String,
    restarted_at: Option<chrono::DateTime<chrono::Utc>>,
    new_cause: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RestartedRow {
    org_id: String,
    restarted_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl PgLifecycleStore {
    async fn enqueue_restart_notice_non_blocking(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        org_id: &str,
        env_id: &str,
        cause: &str,
        restarted_at: chrono::DateTime<chrono::Utc>,
    ) {
        if let Err(error) = sqlx::query("SAVEPOINT sandbox_restart_notice_enqueue")
            .execute(&mut **tx)
            .await
        {
            tracing::warn!(
                %error,
                environment_id = %env_id,
                cause,
                "could not create savepoint for unplanned restart email notice"
            );
            return;
        }
        let insert = sqlx::query(
            "INSERT INTO sandbox_restart_notices (org_id, environment_id, cause, restarted_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(org_id)
        .bind(env_id)
        .bind(cause)
        .bind(restarted_at)
        .execute(&mut **tx)
        .await;
        match insert {
            Ok(_) => {
                if let Err(error) = sqlx::query("RELEASE SAVEPOINT sandbox_restart_notice_enqueue")
                    .execute(&mut **tx)
                    .await
                {
                    tracing::warn!(
                        %error,
                        environment_id = %env_id,
                        cause,
                        "could not release unplanned restart email notice savepoint"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    environment_id = %env_id,
                    cause,
                    "failed to enqueue unplanned restart owner email notice; continuing lifecycle transition"
                );
                if let Err(rollback_error) =
                    sqlx::query("ROLLBACK TO SAVEPOINT sandbox_restart_notice_enqueue")
                        .execute(&mut **tx)
                        .await
                {
                    tracing::warn!(
                        %rollback_error,
                        environment_id = %env_id,
                        "could not roll back unplanned restart email notice savepoint"
                    );
                }
            }
        }
    }

    pub(super) async fn mark_started_now(&self, env_id: &str) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        if let Some(authority) = &self.authority {
            authority.lock_transaction(&mut tx).await?;
        }
        // The cause held since the Sandbox left running (#5997), or for
        // a row marked before that was held, the code it left with. A
        // failed recovery clears the code but never the held cause.
        let started: Option<StartedRow> = sqlx::query_as(
            "WITH prev AS (
                 SELECT id, org_id,
                        COALESCE(restart_pending_cause,
                            CASE error_code
                              WHEN $2 THEN 'pod_failed'
                              WHEN $4 THEN 'runtime_replaced'
                            END) AS new_cause
                   FROM environments
                  WHERE id = $1 AND state = 'running'
                  FOR UPDATE
             )
             UPDATE environments e
                SET started_at = NOW(), stopped_at = NULL, last_activity_at = NOW(),
                    idle_stop_at = NULL,
                    error_reason = CASE prev.new_cause
                      WHEN 'pod_failed' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after stopping unexpectedly. Running processes were lost.'
                      WHEN 'runtime_replaced' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after its runtime was replaced. Running processes were lost.'
                      WHEN 'node_lost' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after the machine it ran on stopped responding. Its workspace disk and running processes were lost.'
                      WHEN 'configuration_changed' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after its credentials or settings changed. Running processes were lost.'
                      WHEN 'platform_release' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after a platform release. Running processes were lost.'
                      WHEN 'platform_restart' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after a platform restart. Running processes were lost.'
                      WHEN 'connection_changed' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after a connection changed. Running processes were lost.'
                      WHEN 'daemon_restarted' THEN 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                        || ' UTC after the environment daemon restarted. Running processes were lost.'
                      ELSE CASE WHEN e.error_code = $3 THEN e.error_reason END
                    END,
                    restarted_at = CASE WHEN prev.new_cause IS NOT NULL
                      THEN NOW() ELSE e.restarted_at END,
                    restart_cause = COALESCE(prev.new_cause, e.restart_cause),
                    error_code = CASE WHEN prev.new_cause IS NOT NULL OR e.error_code = $3
                      THEN $3 END,
                    restart_pending_cause = NULL
               FROM prev
              WHERE e.id = prev.id
          RETURNING e.org_id, e.restarted_at, prev.new_cause",
        )
        .bind(env_id)
        .bind(SANDBOX_STOPPED_ERROR_CODE)
        .bind(SANDBOX_RESTARTED_ERROR_CODE)
        .bind(SANDBOX_REPLACING_ERROR_CODE)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(started) = started else {
            tx.commit().await?;
            return Ok(());
        };
        Self::append_log_and_journal(
            &mut tx,
            env_id,
            LogEntry {
                phase: "lifecycle_checkpoint",
                status: "completed",
                message: "started timestamp recorded".into(),
                metadata: serde_json::json!({ "kind": "started_at" }),
            },
        )
        .await?;
        if let (Some(cause), Some(restarted_at)) =
            (started.new_cause.as_deref(), started.restarted_at)
        {
            Self::enqueue_restart_notice_non_blocking(
                &mut tx,
                &started.org_id,
                env_id,
                cause,
                restarted_at,
            )
            .await;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn mark_stopped_now(&self, env_id: &str) -> anyhow::Result<()> {
        self.exec_logged(
            env_id,
            sqlx::query(
                "UPDATE environments SET stopped_at = NOW(), restarted_at = NULL, restart_cause = NULL,
                   restart_pending_cause = NULL, suspended_at = NULL, idle_stop_at = NULL,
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

    /// Trips the outer Pod replacement fuse (#5384): durably pauses the
    /// environment in `state = error` with `desired_state = stopped` so no
    /// automatic replacement or stuck-state sweep restarts it until an
    /// explicit `cw start` resets the fuse.
    pub(super) async fn trip_replacement_fuse_now(&self, env_id: &str) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    r#"UPDATE environments
                       SET state = 'error',
                           desired_state = 'stopped',
                           error_code = $1,
                           error_reason = $2,
                           restart_pending_cause = NULL,
                           state_changed_at = NOW()
                       WHERE id = $3 AND state = 'running'"#,
                )
                .bind(SANDBOX_REPLACEMENT_FUSE_ERROR_CODE)
                .bind(SANDBOX_REPLACEMENT_FUSE_MESSAGE)
                .bind(env_id),
                LogEntry {
                    phase: "lifecycle_error",
                    status: "failed",
                    message: SANDBOX_REPLACEMENT_FUSE_MESSAGE.to_string(),
                    metadata: serde_json::json!({
                        "kind": SANDBOX_REPLACEMENT_FUSE_ERROR_CODE,
                        "code": SANDBOX_REPLACEMENT_FUSE_ERROR_CODE,
                        "from": ["running"],
                        "state": "error",
                        "desired_state": "stopped",
                    }),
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
        self.mark_restarted_where(env_id, cause, false).await
    }

    pub(super) async fn mark_restarted_if_unleased_now(
        &self,
        env_id: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        self.mark_restarted_where(env_id, cause, true).await
    }

    async fn mark_restarted_where(
        &self,
        env_id: &str,
        cause: RestartCause,
        require_unleased: bool,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        if let Some(authority) = &self.authority {
            authority.lock_transaction(&mut tx).await?;
        }
        let sql = if require_unleased {
            "UPDATE environments SET error_code = $2,
               error_reason = 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                 || ' UTC after ' || $3 || '. ' || $5,
               restarted_at = NOW(), restart_cause = $4
              WHERE id = $1 AND state = 'running' AND desired_state = 'started'
                AND NOT EXISTS (
                    SELECT 1 FROM organization_mutation_leases l
                     WHERE l.environment_id = $1
                       AND l.mutation_class = 'environment_runtime_dispatch'
                       AND l.state = 'active')
          RETURNING org_id, restarted_at"
        } else {
            "UPDATE environments SET error_code = $2,
               error_reason = 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI')
                 || ' UTC after ' || $3 || '. ' || $5,
               restarted_at = NOW(), restart_cause = $4
              WHERE id = $1 AND state = 'running'
          RETURNING org_id, restarted_at"
        };
        let restarted: Option<RestartedRow> = sqlx::query_as(sql)
            .bind(env_id)
            .bind(SANDBOX_RESTARTED_ERROR_CODE)
            .bind(cause.after())
            .bind(cause.as_str())
            .bind(cause.loss_summary())
            .fetch_optional(&mut *tx)
            .await?;

        let Some(restarted) = restarted else {
            tx.commit().await?;
            return Ok(false);
        };
        Self::append_log_and_journal(
            &mut tx,
            env_id,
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
        if let Some(restarted_at) = restarted.restarted_at {
            Self::enqueue_restart_notice_non_blocking(
                &mut tx,
                &restarted.org_id,
                env_id,
                cause.as_str(),
                restarted_at,
            )
            .await;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Marks a running Sandbox that orchestration found failed `error`, as
    /// `mark_error_for_states` does, and holds why it restarts for its next
    /// run to record (#5997, #6104): a lost node, or a generic failure that
    /// recovery and a new runtime bring back. Only while it is meant to run; a
    /// stop a member asked for is no restart. `false` when it was no longer
    /// running.
    pub(super) async fn mark_running_failed_now(
        &self,
        env_id: &str,
        reason: &str,
        cause: RestartCause,
    ) -> anyhow::Result<bool> {
        let rows = self
            .exec_logged(
                env_id,
                sqlx::query(
                    "UPDATE environments SET state = 'error', error_reason = $2, error_code = NULL,
                       state_changed_at = NOW(),
                       restart_pending_cause = CASE WHEN type = 'sandbox' AND desired_state = 'started'
                         THEN COALESCE(restart_pending_cause, $3) ELSE restart_pending_cause END
                      WHERE id = $1 AND state = 'running'",
                )
                .bind(env_id)
                .bind(reason)
                .bind(cause.as_str()),
                LogEntry {
                    phase: "lifecycle_error",
                    status: "failed",
                    message: reason.to_string(),
                    metadata: serde_json::json!({
                        "kind": "error",
                        "reason": reason,
                        "from": ["running"],
                        "restart_cause": cause.as_str(),
                    }),
                },
            )
            .await?;
        Ok(rows > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::RestartCause;

    #[test]
    fn node_lost_notice_states_workspace_disk_and_processes_were_lost() {
        assert_eq!(
            RestartCause::NodeLost.after(),
            "the machine it ran on stopped responding"
        );
        assert_eq!(
            RestartCause::NodeLost.loss_summary(),
            "Its workspace disk and running processes were lost."
        );
        for cause in [
            RestartCause::PodFailed,
            RestartCause::RuntimeReplaced,
            RestartCause::ConfigurationChanged,
            RestartCause::PlatformRelease,
            RestartCause::PlatformRestart,
            RestartCause::ConnectionChanged,
            RestartCause::DaemonRestarted,
        ] {
            assert_eq!(cause.loss_summary(), "Running processes were lost.");
        }
    }

    #[test]
    fn every_restart_cause_has_distinct_code_and_plain_notice_words() {
        let all = [
            (
                RestartCause::PodFailed,
                "pod_failed",
                "stopping unexpectedly",
            ),
            (
                RestartCause::RuntimeReplaced,
                "runtime_replaced",
                "its runtime was replaced",
            ),
            (
                RestartCause::NodeLost,
                "node_lost",
                "the machine it ran on stopped responding",
            ),
            (
                RestartCause::ConfigurationChanged,
                "configuration_changed",
                "its credentials or settings changed",
            ),
            (
                RestartCause::PlatformRelease,
                "platform_release",
                "a platform release",
            ),
            (
                RestartCause::PlatformRestart,
                "platform_restart",
                "a platform restart",
            ),
            (
                RestartCause::ConnectionChanged,
                "connection_changed",
                "a connection changed",
            ),
            (
                RestartCause::DaemonRestarted,
                "daemon_restarted",
                "the environment daemon restarted",
            ),
        ];

        for (cause, code, after) in all {
            assert_eq!(cause.as_str(), code);
            assert_eq!(cause.after(), after);
            if cause != RestartCause::ConfigurationChanged {
                assert!(
                    !cause.after().contains("credentials or settings"),
                    "{code} must not blame credentials or settings: {}",
                    cause.after()
                );
            }
        }
    }
}
