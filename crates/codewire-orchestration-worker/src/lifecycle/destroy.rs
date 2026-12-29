//! Marking an environment for destroy and closing its open billing sessions
//! (moved from `mod.rs`, which is past the file-size limit).

use std::future::Future;
use std::time::Duration;

use super::*;

const PG_DEADLOCK_DETECTED_CODE: &str = "40P01";
const DESTROY_DEADLOCK_MAX_ATTEMPTS: usize = 3;
const DESTROY_DEADLOCK_BASE_BACKOFF: Duration = Duration::from_millis(25);

fn is_pg_deadlock_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<sqlx::Error>()
            .and_then(sqlx::Error::as_database_error)
            .and_then(|db| db.code())
            .is_some_and(|code| code == PG_DEADLOCK_DETECTED_CODE)
    })
}

async fn retry_on_deadlock<T, F, Fut>(
    env_id: &str,
    max_attempts: usize,
    base_backoff: Duration,
    mut op: F,
) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    let attempts = max_attempts.max(1);
    let mut attempt = 0;
    loop {
        attempt += 1;
        match op().await {
            Ok(value) => return Ok(value),
            Err(error) if attempt < attempts && is_pg_deadlock_error(&error) => {
                let backoff = base_backoff
                    .checked_mul(u32::try_from(attempt).unwrap_or(u32::MAX))
                    .unwrap_or(base_backoff);
                tracing::warn!(
                    environment_id = %env_id,
                    attempt,
                    max_attempts = attempts,
                    backoff_ms = backoff.as_millis(),
                    %error,
                    "retrying destroy transition after Postgres 40P01 deadlock"
                );
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
}

impl PgLifecycleStore {
    pub(super) async fn request_destroy_inner(
        &self,
        env_id: &str,
        _from_state: &str,
        enqueue_destroy_gc: bool,
    ) -> anyhow::Result<bool> {
        retry_on_deadlock(
            env_id,
            DESTROY_DEADLOCK_MAX_ATTEMPTS,
            DESTROY_DEADLOCK_BASE_BACKOFF,
            || self.request_destroy_once(env_id, enqueue_destroy_gc),
        )
        .await
    }

    async fn request_destroy_once(
        &self,
        env_id: &str,
        enqueue_destroy_gc: bool,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        if let Some(authority) = &self.authority {
            authority.lock_transaction(&mut tx).await?;
        }
        // Match any non-terminal state so a concurrent `creating -> running`
        // transition does not fail a user delete with a CAS miss (#8018).
        // `FOR NO KEY UPDATE` serializes updates on this row without blocking
        // `FOR KEY SHARE` FK checks from child-table inserts.
        let prev_state: Option<(String,)> = sqlx::query_as(
            r#"WITH prev AS (
                   SELECT id, state AS prev_state
                     FROM environments
                    WHERE id = $1
                      AND state NOT IN ('destroying', 'destroyed')
                      AND NOT protected
                      FOR NO KEY UPDATE
               )
               UPDATE environments
                  SET deletion_requested_at = NULL,
                      deletion_requested_by = NULL,
                      deletion_grace_until = NULL,
                      state = 'destroying',
                      desired_state = 'destroyed',
                      state_changed_at = NOW()
                 FROM prev
                WHERE environments.id = prev.id
               RETURNING prev.prev_state"#,
        )
        .bind(env_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((prev_state,)) = prev_state else {
            tx.commit().await?;
            return Ok(false);
        };
        Self::close_open_billing_sessions(&mut tx, env_id).await?;
        Self::append_log_and_journal(
            &mut tx,
            env_id,
            LogEntry {
                phase: "lifecycle_transition",
                status: "completed",
                message: format!("state transition {prev_state} -> destroying"),
                metadata: serde_json::json!({
                    "kind": "state_transition",
                    "from": prev_state,
                    "to": "destroying",
                }),
            },
        )
        .await?;
        Self::append_log_and_journal(
            &mut tx,
            env_id,
            LogEntry {
                phase: "lifecycle_intent",
                status: "completed",
                message: "desired state -> destroyed".into(),
                metadata: serde_json::json!({
                    "kind": "desired_state",
                    "desired_state": "destroyed",
                }),
            },
        )
        .await?;
        if enqueue_destroy_gc {
            let req = crate::worker::jobs::EnqueueJobRequest::new(
                crate::worker::jobs::JobKind::DestroyGc,
                env_id,
            )
            .with_environment_id(env_id);
            crate::worker::jobs::store::enqueue_job_in_tx(&mut tx, &req).await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::fmt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sqlx::error::{DatabaseError, ErrorKind};

    use super::*;

    #[derive(Debug)]
    struct StubDbError {
        code: &'static str,
    }

    impl fmt::Display for StubDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "stub database error {}", self.code)
        }
    }

    impl std::error::Error for StubDbError {}

    impl DatabaseError for StubDbError {
        fn message(&self) -> &str {
            "stub database error"
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    fn db_err(code: &'static str) -> anyhow::Error {
        anyhow::Error::new(sqlx::Error::Database(Box::new(StubDbError { code })))
    }

    #[tokio::test]
    async fn retry_on_deadlock_retries_40p01_and_succeeds() {
        let attempts = AtomicUsize::new(0);
        let result = retry_on_deadlock("env-1", 3, Duration::ZERO, || {
            let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n < 3 {
                    Err(db_err("40P01"))
                } else {
                    Ok(true)
                }
            }
        })
        .await;
        assert!(result.unwrap());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_on_deadlock_stops_at_max_attempts() {
        let attempts = AtomicUsize::new(0);
        let result: anyhow::Result<bool> = retry_on_deadlock("env-1", 3, Duration::ZERO, || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err(db_err("40P01")) }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_on_deadlock_does_not_retry_non_deadlock_errors() {
        let attempts = AtomicUsize::new(0);
        let result: anyhow::Result<bool> = retry_on_deadlock("env-1", 3, Duration::ZERO, || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err(db_err("23505")) }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
}
