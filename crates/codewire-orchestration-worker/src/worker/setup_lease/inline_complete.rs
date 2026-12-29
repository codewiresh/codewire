//! Single-transaction completion for no-op inline setup (#6790).

use std::time::Duration;

use super::SetupPhaseAuthority;
use crate::worker::activity_authority::AuthorityLost;
use crate::worker::env_log::{PendingEnvironmentLog, emit_environment_logs_batch_in_transaction};
use crate::worker::start_timing::with_since_accepted;

impl SetupPhaseAuthority {
    /// Completes a no-op inline setup (`setup_phase == 0`, health already
    /// proven by create's access proof, defaults already written at bind, and
    /// no user setup work) in one fenced transaction instead of 9 serial
    /// lease/log transactions. Returns `Ok(None)` when setup already advanced
    /// or another owner holds the lease so the caller falls back to the normal
    /// phase-by-phase runner.
    pub async fn complete_no_op_setup_inline(
        &self,
        ttl_seconds: Option<i32>,
    ) -> anyhow::Result<Option<Option<Duration>>> {
        let mut tx = self.pool.begin().await?;
        let row = self.lock_current(&mut tx).await?;
        if row.setup_complete || row.setup_phase != 0 || row.owner()?.is_some() {
            tx.commit().await?;
            return Ok(None);
        }
        let accepted = row
            .since_accepted_secs
            .and_then(|seconds| Duration::try_from_secs_f64(seconds.max(0.0)).ok());
        let positive_ttl = ttl_seconds.filter(|ttl| *ttl > 0);
        let updated: i64 = sqlx::query_scalar(
            r#"WITH backend_upd AS (
                   UPDATE sandbox_environment_backend
                      SET setup_phase = 2,
                          setup_complete = true,
                          setup_error = NULL,
                          setup_owner_generation = NULL,
                          setup_owner_activity_id = NULL,
                          setup_owner_attempt = NULL,
                          setup_owner_phase = NULL,
                          setup_owner_status = NULL,
                          setup_owner_pod_uid = NULL,
                          setup_owner_workflow_run_id = NULL
                    WHERE environment_id = $1 AND setup_phase = 0 AND NOT setup_complete
                   RETURNING environment_id
               ),
               ttl_upd AS (
                   UPDATE environments
                      SET shutdown_at = NOW() + make_interval(secs => $2)
                    WHERE id = (SELECT environment_id FROM backend_upd)
                      AND $2 IS NOT NULL
                   RETURNING id
               )
               SELECT COUNT(*)::bigint FROM backend_upd"#,
        )
        .bind(&self.environment_id)
        .bind(positive_ttl.map(f64::from))
        .fetch_one(&mut *tx)
        .await?;
        if updated != 1 {
            return Err(AuthorityLost.into());
        }

        let mut logs = vec![
            PendingEnvironmentLog {
                phase: "health_check",
                status: "started",
                message: "",
                metadata: None,
            },
            PendingEnvironmentLog {
                phase: "health_check",
                status: "completed",
                message: "",
                metadata: Some(serde_json::json!({ "duration_ms": 0 })),
            },
            PendingEnvironmentLog {
                phase: "configure_environment",
                status: "started",
                message: "",
                metadata: None,
            },
            PendingEnvironmentLog {
                phase: "configure_environment",
                status: "completed",
                message: "",
                metadata: Some(serde_json::json!({ "duration_ms": 0 })),
            },
            PendingEnvironmentLog {
                phase: "complete",
                status: "completed",
                message: "Setup complete",
                metadata: with_since_accepted(None, accepted),
            },
        ];

        let ttl_message;
        if let Some(ttl_seconds) = positive_ttl {
            ttl_message = format!("scheduled shutdown after ttl {ttl_seconds}s");
            logs.push(PendingEnvironmentLog {
                phase: "lifecycle_checkpoint",
                status: "completed",
                message: &ttl_message,
                metadata: Some(serde_json::json!({
                    "kind": "shutdown_at",
                    "ttl_seconds": ttl_seconds,
                })),
            });
        }

        emit_environment_logs_batch_in_transaction(&mut tx, &self.environment_id, &logs).await?;
        tx.commit().await?;
        Ok(Some(accepted))
    }
}
