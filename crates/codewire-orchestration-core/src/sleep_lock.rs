//! Per-environment sleep serialization locks shared between manual
//! suspend/resume (`api::environments::suspend`) and background idle-suspend
//! (`worker::idle_suspend`).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;

use codewire_server_core::AppResult;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tokio::sync::OwnedMutexGuard;

const SLEEP_LOCK_TIMEOUT_MS: u64 = 10_000;

/// Transaction-local `idle_in_transaction_session_timeout` applied to
/// [`EnvironmentSleepGuard`] transactions so 180s live snapshots, forks, and
/// checkpoints (plus post-capture VM resume recovery) do not lose their
/// advisory locks at the pool's 60s default idle-in-transaction bound.
pub const SLEEP_GUARD_IDLE_TX_TIMEOUT: Duration = Duration::from_secs(240);

/// SQL advisory-lock namespace held while an environment is quiesced or
/// transitioning sleep state so background callers such as `credential_relay`
/// skip dialing port 7777 without mutating `environments.suspended_at` (#7116).
pub const QUIESCE_ADVISORY_LOCK_PREFIX: &str = "codewire_env_quiesce:";

/// Per-environment in-process sleep mutex registry so concurrent requests on
/// the same replica serialize in memory without occupying extra DB connections.
#[derive(Default)]
pub struct EnvironmentSleepLocks {
    locks: std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
}

impl EnvironmentSleepLocks {
    pub async fn lock(&self, environment_id: &str) -> OwnedMutexGuard<()> {
        let mutex = {
            let mut map = self
                .locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = map.get(environment_id).and_then(Weak::upgrade) {
                existing
            } else {
                let created = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(environment_id.to_owned(), Arc::downgrade(&created));
                created
            }
        };
        mutex.lock_owned().await
    }

    pub fn try_lock(&self, environment_id: &str) -> Option<OwnedMutexGuard<()>> {
        let mutex = {
            let mut map = self
                .locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = map.get(environment_id).and_then(Weak::upgrade) {
                existing
            } else {
                let created = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(environment_id.to_owned(), Arc::downgrade(&created));
                created
            }
        };
        mutex.try_lock_owned().ok()
    }
}

static SLEEP_LOCKS: LazyLock<EnvironmentSleepLocks> = LazyLock::new(EnvironmentSleepLocks::default);

fn sleep_lock_key(environment_id: &str) -> i64 {
    let digest = Sha256::digest(format!("codewire_env_sleep:{environment_id}"));
    let bytes: [u8; 8] = digest[..8].try_into().expect("sha256 is 32 bytes");
    i64::from_le_bytes(bytes)
}

/// Serializes manual suspend/resume and idle-suspend per environment both
/// within a replica and across replicas without locking the `environments` row
/// (so `ReportWake` can always commit `suspended_at = NULL` immediately).
pub struct EnvironmentSleepGuard {
    environment_id: String,
    _local: OwnedMutexGuard<()>,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
}

impl EnvironmentSleepGuard {
    pub async fn release(self) {
        if let Err(error) = self.tx.rollback().await {
            tracing::warn!(
                environment_id = %self.environment_id,
                %error,
                "environment sleep guard rollback failed; advisory lock may have been lost"
            );
        }
    }
}

async fn set_local_sleep_guard_idle_timeout(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    idle_tx_timeout: Duration,
) -> Result<(), sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SET LOCAL idle_in_transaction_session_timeout = '{}ms'",
        idle_tx_timeout.as_millis()
    )))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn lock_environment_sleep(
    pool: &PgPool,
    environment_id: &str,
) -> AppResult<EnvironmentSleepGuard> {
    lock_environment_sleep_with_idle_timeout(pool, environment_id, SLEEP_GUARD_IDLE_TX_TIMEOUT)
        .await
}

async fn lock_environment_sleep_with_idle_timeout(
    pool: &PgPool,
    environment_id: &str,
    idle_tx_timeout: Duration,
) -> AppResult<EnvironmentSleepGuard> {
    let local = SLEEP_LOCKS.lock(environment_id).await;
    let mut tx = pool.begin().await?;
    set_local_sleep_guard_idle_timeout(&mut tx, idle_tx_timeout).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SET LOCAL lock_timeout = '{SLEEP_LOCK_TIMEOUT_MS}ms'"
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(sleep_lock_key(environment_id))
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || $2, 0))")
        .bind(QUIESCE_ADVISORY_LOCK_PREFIX)
        .bind(environment_id)
        .execute(&mut *tx)
        .await?;
    Ok(EnvironmentSleepGuard {
        environment_id: environment_id.to_owned(),
        _local: local,
        tx,
    })
}

/// Non-blocking variant for background `idle_suspend`: skips an environment
/// while manual Suspend/Resume holds its sleep lock.
pub async fn try_lock_environment_sleep(
    pool: &PgPool,
    environment_id: &str,
) -> Result<Option<EnvironmentSleepGuard>, sqlx::Error> {
    let Some(local) = SLEEP_LOCKS.try_lock(environment_id) else {
        return Ok(None);
    };
    let mut tx = pool.begin().await?;
    set_local_sleep_guard_idle_timeout(&mut tx, SLEEP_GUARD_IDLE_TX_TIMEOUT).await?;
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(sleep_lock_key(environment_id))
        .fetch_one(&mut *tx)
        .await?;
    if !acquired {
        // Dropping the transaction cleans up the connection if rollback fails.
        let _ = tx.rollback().await;
        return Ok(None);
    }
    let quiesce_acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1 || $2, 0))")
            .bind(QUIESCE_ADVISORY_LOCK_PREFIX)
            .bind(environment_id)
            .fetch_one(&mut *tx)
            .await?;
    if !quiesce_acquired {
        // Dropping the transaction cleans up the connection if rollback fails.
        let _ = tx.rollback().await;
        return Ok(None);
    }
    Ok(Some(EnvironmentSleepGuard {
        environment_id: environment_id.to_owned(),
        _local: local,
        tx,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_guard_idle_timeout_exceeds_live_capture_window() {
        assert!(
            SLEEP_GUARD_IDLE_TX_TIMEOUT >= Duration::from_secs(240),
            "sleep guard idle timeout ({SLEEP_GUARD_IDLE_TX_TIMEOUT:?}) must exceed 180s live captures plus resume recovery"
        );
    }

    mod database {
        use anyhow::{Context as _, Result, ensure};
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

        use super::*;

        fn database_options() -> Result<PgConnectOptions> {
            Ok(std::env::var("TEST_DATABASE_URL")
                .context("TEST_DATABASE_URL")?
                .parse::<PgConnectOptions>()?)
        }

        /// `EnvironmentSleepGuard` raises `idle_in_transaction_session_timeout`
        /// via `SET LOCAL` so live captures outlive the pool's 60s default
        /// without dropping advisory locks, and restores the session default on
        /// release.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires TEST_DATABASE_URL"]
        async fn sleep_guard_survives_pool_idle_timeout_and_restores_session_default() -> Result<()>
        {
            let options = database_options()?;
            let guard_pool = PgPoolOptions::new()
                .max_connections(1)
                .after_connect(|conn, _| {
                    Box::pin(async move {
                        sqlx::query("SET idle_in_transaction_session_timeout = '500ms'")
                            .execute(conn)
                            .await?;
                        Ok(())
                    })
                })
                .connect_with(options.clone())
                .await?;
            let probe_pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await?;

            let env_id = format!("sleep-guard-test-{}", uuid::Uuid::new_v4());
            let guard = lock_environment_sleep(&guard_pool, &env_id).await?;

            // Sleep past the pool's 500ms default idle_in_transaction_session_timeout.
            tokio::time::sleep(Duration::from_millis(800)).await;

            // Both advisory locks must still be held on the database.
            let mut probe_tx = probe_pool.begin().await?;
            let sleep_free: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                .bind(sleep_lock_key(&env_id))
                .fetch_one(&mut *probe_tx)
                .await?;
            let quiesce_free: bool = sqlx::query_scalar(
                "SELECT pg_try_advisory_xact_lock(hashtextextended($1 || $2, 0))",
            )
            .bind(QUIESCE_ADVISORY_LOCK_PREFIX)
            .bind(&env_id)
            .fetch_one(&mut *probe_tx)
            .await?;
            probe_tx.rollback().await?;
            ensure!(
                !sleep_free && !quiesce_free,
                "advisory locks were lost while sleep guard was held (sleep_free={sleep_free}, quiesce_free={quiesce_free})"
            );

            guard.release().await;

            // After release, both locks are free and the pooled connection's
            // session idle_in_transaction_session_timeout is back to 500ms.
            let mut after_tx = probe_pool.begin().await?;
            let sleep_free_after: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                .bind(sleep_lock_key(&env_id))
                .fetch_one(&mut *after_tx)
                .await?;
            let quiesce_free_after: bool = sqlx::query_scalar(
                "SELECT pg_try_advisory_xact_lock(hashtextextended($1 || $2, 0))",
            )
            .bind(QUIESCE_ADVISORY_LOCK_PREFIX)
            .bind(&env_id)
            .fetch_one(&mut *after_tx)
            .await?;
            after_tx.rollback().await?;
            ensure!(
                sleep_free_after && quiesce_free_after,
                "advisory locks were not released after guard.release()"
            );

            let restored: String = sqlx::query_scalar("SHOW idle_in_transaction_session_timeout")
                .fetch_one(&guard_pool)
                .await?;
            ensure!(
                restored == "500ms",
                "session idle_in_transaction_session_timeout was not restored: {restored}"
            );

            guard_pool.close().await;
            probe_pool.close().await;
            Ok(())
        }
    }
}
