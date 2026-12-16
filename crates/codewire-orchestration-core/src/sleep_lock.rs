//! Per-environment sleep serialization locks shared between manual
//! suspend/resume (`api::environments::suspend`) and background idle-suspend
//! (`worker::idle_suspend`).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Weak};

use codewire_server_core::AppResult;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tokio::sync::OwnedMutexGuard;

const SLEEP_LOCK_TIMEOUT_MS: u64 = 10_000;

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
    _local: OwnedMutexGuard<()>,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
}

impl EnvironmentSleepGuard {
    pub async fn release(self) {
        // Dropping the transaction releases the advisory lock even if rollback fails.
        let _ = self.tx.rollback().await;
    }
}

pub async fn lock_environment_sleep(
    pool: &PgPool,
    environment_id: &str,
) -> AppResult<EnvironmentSleepGuard> {
    let local = SLEEP_LOCKS.lock(environment_id).await;
    let mut tx = pool.begin().await?;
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
    Ok(EnvironmentSleepGuard { _local: local, tx })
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
    Ok(Some(EnvironmentSleepGuard { _local: local, tx }))
}
