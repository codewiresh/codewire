//! Dedicated data-plane cache object index (`codewire-cache-db`) and async
//! blob deletion queue (codewire#7879).
//!
//! Strictly separate from the shared control-plane `codewire-db` database:
//! this crate owns its own SQLx migration history (`./migrations`) and pool.
//! Object uploads write to immutable `orgs/<org_id>/blobs/<ulid>` keys first,
//! then atomically commit the `cache_objects` pointer and enqueue any
//! overwritten or evicted blob key in `cache_blob_deletions` for async batch
//! deletion.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::migrate::Migrator;
use thiserror::Error;

use crate::metrics::CacheMetrics;
use crate::storage::ObjectStore;

// Allow N-1 binaries to start against a database that already has newer
// forward-compatible migrations applied during rolling deploys.
static CACHE_INDEX_MIGRATOR: Migrator = {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.ignore_missing = true;
    migrator
};

/// Default TTL applied to indexed cache objects when none is specified (14 days).
pub const DEFAULT_OBJECT_TTL_SECS: i64 = 14 * 24 * 60 * 60;

/// Default batch size for async blob deletion sweeps.
pub const DEFAULT_DELETION_BATCH_SIZE: i64 = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheObjectRecord {
    pub org_id: String,
    pub scope: String,
    pub protocol: String,
    pub cache_key: String,
    pub blob_key: String,
    pub size_bytes: u64,
    pub artifact_tag: Option<String>,
    pub artifact_duration_ms: Option<u64>,
    pub last_accessed_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct PutObjectInput {
    pub org_id: String,
    pub scope: String,
    pub protocol: String,
    pub cache_key: String,
    pub blob_key: String,
    pub size_bytes: u64,
    pub artifact_tag: Option<String>,
    pub artifact_duration_ms: Option<u64>,
    pub now: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutObjectOutcome {
    pub overwritten_blob_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionReason {
    Overwritten,
    Expired,
    Evicted,
    Orphan,
    Purged,
}

impl DeletionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overwritten => "overwritten",
            Self::Expired => "expired",
            Self::Evicted => "evicted",
            Self::Orphan => "orphan",
            Self::Purged => "purged",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBlobDeletion {
    pub id: i64,
    pub org_id: String,
    pub blob_key: String,
    pub size_bytes: u64,
    pub reason: String,
    pub attempts: i32,
}

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("cache index database error: {0}")]
    Backend(String),
    #[error("invalid index value: {0}")]
    InvalidValue(&'static str),
}

#[async_trait]
pub trait CacheIndexStore: Send + Sync {
    async fn get_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<CacheObjectRecord>, IndexError>;

    async fn touch_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IndexError>;

    async fn put_object(&self, input: PutObjectInput) -> Result<PutObjectOutcome, IndexError>;

    async fn enqueue_blob_deletion(
        &self,
        org_id: &str,
        blob_key: &str,
        size_bytes: u64,
        reason: DeletionReason,
        now: DateTime<Utc>,
    ) -> Result<(), IndexError>;

    async fn evict_expired(&self, now: DateTime<Utc>, limit: i64) -> Result<u64, IndexError>;

    async fn org_usage_bytes(&self, org_id: &str, now: DateTime<Utc>) -> Result<u64, IndexError>;

    async fn claim_pending_deletions(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<PendingBlobDeletion>, IndexError>;

    async fn complete_blob_deletion(&self, id: i64) -> Result<(), IndexError>;

    async fn fail_blob_deletion(
        &self,
        id: i64,
        error: &str,
        next_attempt_at: DateTime<Utc>,
    ) -> Result<(), IndexError>;

    async fn health_check(&self) -> Result<(), IndexError> {
        Ok(())
    }
}

/// PostgreSQL-backed cache object index for the dedicated `codewire-cache-db`
/// CNPG cluster.
pub struct PgCacheIndexStore {
    pool: PgPool,
}

impl PgCacheIndexStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn run_migrations(&self) -> Result<(), IndexError> {
        CACHE_INDEX_MIGRATOR
            .run(&self.pool)
            .await
            .map_err(|e| IndexError::Backend(format!("run cache index migrations: {e}")))
    }
}

#[derive(sqlx::FromRow)]
struct CacheObjectRow {
    org_id: String,
    scope: String,
    protocol: String,
    cache_key: String,
    blob_key: String,
    size_bytes: i64,
    artifact_tag: Option<String>,
    artifact_duration_ms: Option<i64>,
    last_accessed_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct ExistingBlobRow {
    blob_key: String,
    size_bytes: i64,
}

#[derive(sqlx::FromRow)]
struct PendingDeletionRow {
    id: i64,
    org_id: String,
    blob_key: String,
    size_bytes: i64,
    reason: String,
    attempts: i32,
}

#[derive(sqlx::FromRow)]
struct UsageRow {
    total_bytes: i64,
}

impl TryFrom<CacheObjectRow> for CacheObjectRecord {
    type Error = IndexError;

    fn try_from(row: CacheObjectRow) -> Result<Self, Self::Error> {
        let size_bytes = u64::try_from(row.size_bytes)
            .map_err(|_| IndexError::InvalidValue("negative size_bytes in cache_objects"))?;
        let artifact_duration_ms = row
            .artifact_duration_ms
            .map(u64::try_from)
            .transpose()
            .map_err(|_| {
                IndexError::InvalidValue("negative artifact_duration_ms in cache_objects")
            })?;
        Ok(Self {
            org_id: row.org_id,
            scope: row.scope,
            protocol: row.protocol,
            cache_key: row.cache_key,
            blob_key: row.blob_key,
            size_bytes,
            artifact_tag: row.artifact_tag,
            artifact_duration_ms,
            last_accessed_at: row.last_accessed_at,
            expires_at: row.expires_at,
        })
    }
}

#[async_trait]
impl CacheIndexStore for PgCacheIndexStore {
    async fn get_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<CacheObjectRecord>, IndexError> {
        let row: Option<CacheObjectRow> = sqlx::query_as(
            "SELECT org_id, scope, protocol, cache_key, blob_key, size_bytes, \
                    artifact_tag, artifact_duration_ms, last_accessed_at, expires_at \
               FROM cache_objects \
              WHERE org_id = $1 AND scope = $2 AND protocol = $3 AND cache_key = $4 \
                AND (expires_at IS NULL OR expires_at > $5)",
        )
        .bind(org_id)
        .bind(scope)
        .bind(protocol)
        .bind(cache_key)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        row.map(CacheObjectRecord::try_from).transpose()
    }

    async fn touch_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IndexError> {
        sqlx::query(
            "UPDATE cache_objects \
                SET last_accessed_at = $5 \
              WHERE org_id = $1 AND scope = $2 AND protocol = $3 AND cache_key = $4",
        )
        .bind(org_id)
        .bind(scope)
        .bind(protocol)
        .bind(cache_key)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn put_object(&self, input: PutObjectInput) -> Result<PutObjectOutcome, IndexError> {
        let size_i64 = i64::try_from(input.size_bytes)
            .map_err(|_| IndexError::InvalidValue("size_bytes exceeds i64::MAX"))?;
        let duration_i64 = input
            .artifact_duration_ms
            .map(i64::try_from)
            .transpose()
            .map_err(|_| IndexError::InvalidValue("artifact_duration_ms exceeds i64::MAX"))?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        let existing: Option<ExistingBlobRow> = sqlx::query_as(
            "SELECT blob_key, size_bytes \
               FROM cache_objects \
              WHERE org_id = $1 AND scope = $2 AND protocol = $3 AND cache_key = $4 \
                FOR UPDATE",
        )
        .bind(&input.org_id)
        .bind(&input.scope)
        .bind(&input.protocol)
        .bind(&input.cache_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        let mut overwritten_blob_key = None;
        if let Some(prev) = existing
            && prev.blob_key != input.blob_key
        {
            sqlx::query(
                "INSERT INTO cache_blob_deletions \
                     (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at) \
                 VALUES ($1, $2, $3, $4, $5, $5) \
                 ON CONFLICT (blob_key) DO NOTHING",
            )
            .bind(&input.org_id)
            .bind(&prev.blob_key)
            .bind(prev.size_bytes)
            .bind(DeletionReason::Overwritten.as_str())
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;
            overwritten_blob_key = Some(prev.blob_key);
        }

        sqlx::query(
            "INSERT INTO cache_objects \
                 (org_id, scope, protocol, cache_key, blob_key, size_bytes, \
                  artifact_tag, artifact_duration_ms, created_at, last_accessed_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10) \
             ON CONFLICT (org_id, scope, protocol, cache_key) DO UPDATE SET \
                 blob_key = EXCLUDED.blob_key, \
                 size_bytes = EXCLUDED.size_bytes, \
                 artifact_tag = EXCLUDED.artifact_tag, \
                 artifact_duration_ms = EXCLUDED.artifact_duration_ms, \
                 last_accessed_at = EXCLUDED.last_accessed_at, \
                 expires_at = EXCLUDED.expires_at",
        )
        .bind(&input.org_id)
        .bind(&input.scope)
        .bind(&input.protocol)
        .bind(&input.cache_key)
        .bind(&input.blob_key)
        .bind(size_i64)
        .bind(&input.artifact_tag)
        .bind(duration_i64)
        .bind(input.now)
        .bind(input.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        Ok(PutObjectOutcome {
            overwritten_blob_key,
        })
    }

    async fn enqueue_blob_deletion(
        &self,
        org_id: &str,
        blob_key: &str,
        size_bytes: u64,
        reason: DeletionReason,
        now: DateTime<Utc>,
    ) -> Result<(), IndexError> {
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| IndexError::InvalidValue("size_bytes exceeds i64::MAX"))?;
        sqlx::query(
            "INSERT INTO cache_blob_deletions \
                 (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at) \
             VALUES ($1, $2, $3, $4, $5, $5) \
             ON CONFLICT (blob_key) DO NOTHING",
        )
        .bind(org_id)
        .bind(blob_key)
        .bind(size_i64)
        .bind(reason.as_str())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn evict_expired(&self, now: DateTime<Utc>, limit: i64) -> Result<u64, IndexError> {
        let bounded_limit = limit.max(0);
        let result = sqlx::query(
            "WITH expired AS ( \
                 DELETE FROM cache_objects \
                  WHERE ctid IN ( \
                        SELECT ctid FROM cache_objects \
                         WHERE expires_at IS NOT NULL AND expires_at <= $1 \
                         ORDER BY expires_at ASC \
                         LIMIT $2 \
                         FOR UPDATE SKIP LOCKED \
                  ) \
                 RETURNING org_id, blob_key, size_bytes \
             ) \
             INSERT INTO cache_blob_deletions \
                 (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at) \
             SELECT org_id, blob_key, size_bytes, $3, $1, $1 FROM expired \
             ON CONFLICT (blob_key) DO NOTHING",
        )
        .bind(now)
        .bind(bounded_limit)
        .bind(DeletionReason::Expired.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn org_usage_bytes(&self, org_id: &str, now: DateTime<Utc>) -> Result<u64, IndexError> {
        let row: UsageRow = sqlx::query_as(
            "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT AS total_bytes \
               FROM cache_objects \
              WHERE org_id = $1 AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(org_id)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        u64::try_from(row.total_bytes)
            .map_err(|_| IndexError::InvalidValue("negative total_bytes in cache_objects"))
    }

    async fn claim_pending_deletions(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<PendingBlobDeletion>, IndexError> {
        let bounded_limit = limit.max(0);
        let rows: Vec<PendingDeletionRow> = sqlx::query_as(
            "SELECT id, org_id, blob_key, size_bytes, reason, attempts \
               FROM cache_blob_deletions \
              WHERE next_attempt_at <= $1 \
              ORDER BY next_attempt_at ASC, id ASC \
              LIMIT $2",
        )
        .bind(now)
        .bind(bounded_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        rows.into_iter()
            .map(|r| {
                let size_bytes = u64::try_from(r.size_bytes).map_err(|_| {
                    IndexError::InvalidValue("negative size_bytes in cache_blob_deletions")
                })?;
                Ok(PendingBlobDeletion {
                    id: r.id,
                    org_id: r.org_id,
                    blob_key: r.blob_key,
                    size_bytes,
                    reason: r.reason,
                    attempts: r.attempts,
                })
            })
            .collect()
    }

    async fn complete_blob_deletion(&self, id: i64) -> Result<(), IndexError> {
        sqlx::query("DELETE FROM cache_blob_deletions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn fail_blob_deletion(
        &self,
        id: i64,
        error: &str,
        next_attempt_at: DateTime<Utc>,
    ) -> Result<(), IndexError> {
        sqlx::query(
            "UPDATE cache_blob_deletions \
                SET attempts = attempts + 1, \
                    last_error = $2, \
                    next_attempt_at = $3 \
              WHERE id = $1",
        )
        .bind(id)
        .bind(error)
        .bind(next_attempt_at)
        .execute(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn health_check(&self) -> Result<(), IndexError> {
        tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query("SELECT 1").execute(&self.pool),
        )
        .await
        .map_err(|_| IndexError::Backend("cache index readiness check timed out".to_owned()))?
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(())
    }
}

/// Execute one bounded sweep of expired objects and pending blob deletions.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeletionBatchSummary {
    pub expired_evicted: u64,
    pub deleted: u64,
    pub failed: u64,
}

pub async fn run_blob_deletion_batch(
    index: &dyn CacheIndexStore,
    storage: &dyn ObjectStore,
    metrics: &CacheMetrics,
    now: DateTime<Utc>,
    batch_size: i64,
) -> Result<DeletionBatchSummary, IndexError> {
    let mut summary = DeletionBatchSummary {
        expired_evicted: index.evict_expired(now, batch_size).await?,
        ..DeletionBatchSummary::default()
    };

    let pending = index.claim_pending_deletions(now, batch_size).await?;
    for item in pending {
        match storage.delete(&item.blob_key).await {
            Ok(()) => {
                index.complete_blob_deletion(item.id).await?;
                CacheMetrics::inc(&metrics.blob_deletions_completed);
                summary.deleted = summary.deleted.saturating_add(1);
            }
            Err(e) => {
                let backoff_secs = 30_i64
                    .saturating_mul(1_i64 << u32::try_from(item.attempts.clamp(0, 6)).unwrap_or(6));
                let next_attempt = now + chrono::Duration::seconds(backoff_secs);
                index
                    .fail_blob_deletion(item.id, &e.to_string(), next_attempt)
                    .await?;
                CacheMetrics::inc(&metrics.blob_deletions_failed);
                summary.failed = summary.failed.saturating_add(1);
            }
        }
    }

    Ok(summary)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ObjectKey {
    org_id: String,
    scope: String,
    protocol: String,
    cache_key: String,
}

#[derive(Debug, Clone)]
struct MemoryDeletionRow {
    id: i64,
    org_id: String,
    blob_key: String,
    size_bytes: u64,
    reason: String,
    attempts: i32,
    next_attempt_at: DateTime<Utc>,
    last_error: Option<String>,
}

#[derive(Default)]
struct MemoryIndexInner {
    objects: HashMap<ObjectKey, CacheObjectRecord>,
    deletions: Vec<MemoryDeletionRow>,
    next_deletion_id: i64,
}

/// Deterministic in-memory [`CacheIndexStore`] for unit and integration tests.
#[derive(Default)]
pub struct MemoryCacheIndexStore {
    inner: RwLock<MemoryIndexInner>,
    unhealthy: std::sync::atomic::AtomicBool,
}

impl MemoryCacheIndexStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_unhealthy(&self, unhealthy: bool) {
        self.unhealthy
            .store(unhealthy, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn pending_deletions(&self) -> Vec<PendingBlobDeletion> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .deletions
            .iter()
            .map(|d| PendingBlobDeletion {
                id: d.id,
                org_id: d.org_id.clone(),
                blob_key: d.blob_key.clone(),
                size_bytes: d.size_bytes,
                reason: d.reason.clone(),
                attempts: d.attempts,
            })
            .collect()
    }
}

fn enqueue_memory_deletion(
    inner: &mut MemoryIndexInner,
    org_id: &str,
    blob_key: &str,
    size_bytes: u64,
    reason: DeletionReason,
    now: DateTime<Utc>,
) {
    if inner.deletions.iter().any(|d| d.blob_key == blob_key) {
        return;
    }
    inner.next_deletion_id += 1;
    let id = inner.next_deletion_id;
    inner.deletions.push(MemoryDeletionRow {
        id,
        org_id: org_id.to_owned(),
        blob_key: blob_key.to_owned(),
        size_bytes,
        reason: reason.as_str().to_owned(),
        attempts: 0,
        next_attempt_at: now,
        last_error: None,
    });
}

#[async_trait]
impl CacheIndexStore for MemoryCacheIndexStore {
    async fn get_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<CacheObjectRecord>, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = ObjectKey {
            org_id: org_id.to_owned(),
            scope: scope.to_owned(),
            protocol: protocol.to_owned(),
            cache_key: cache_key.to_owned(),
        };
        Ok(guard
            .objects
            .get(&key)
            .filter(|rec| rec.expires_at.is_none_or(|exp| exp > now))
            .cloned())
    }

    async fn touch_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = ObjectKey {
            org_id: org_id.to_owned(),
            scope: scope.to_owned(),
            protocol: protocol.to_owned(),
            cache_key: cache_key.to_owned(),
        };
        if let Some(rec) = guard.objects.get_mut(&key) {
            rec.last_accessed_at = now;
        }
        Ok(())
    }

    async fn put_object(&self, input: PutObjectInput) -> Result<PutObjectOutcome, IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = ObjectKey {
            org_id: input.org_id.clone(),
            scope: input.scope.clone(),
            protocol: input.protocol.clone(),
            cache_key: input.cache_key.clone(),
        };
        let mut overwritten_blob_key = None;
        if let Some(prev) = guard.objects.get(&key).cloned()
            && prev.blob_key != input.blob_key
        {
            enqueue_memory_deletion(
                &mut guard,
                &prev.org_id,
                &prev.blob_key,
                prev.size_bytes,
                DeletionReason::Overwritten,
                input.now,
            );
            overwritten_blob_key = Some(prev.blob_key);
        }
        guard.objects.insert(
            key,
            CacheObjectRecord {
                org_id: input.org_id,
                scope: input.scope,
                protocol: input.protocol,
                cache_key: input.cache_key,
                blob_key: input.blob_key,
                size_bytes: input.size_bytes,
                artifact_tag: input.artifact_tag,
                artifact_duration_ms: input.artifact_duration_ms,
                last_accessed_at: input.now,
                expires_at: input.expires_at,
            },
        );
        Ok(PutObjectOutcome {
            overwritten_blob_key,
        })
    }

    async fn enqueue_blob_deletion(
        &self,
        org_id: &str,
        blob_key: &str,
        size_bytes: u64,
        reason: DeletionReason,
        now: DateTime<Utc>,
    ) -> Result<(), IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        enqueue_memory_deletion(&mut guard, org_id, blob_key, size_bytes, reason, now);
        Ok(())
    }

    async fn evict_expired(&self, now: DateTime<Utc>, limit: i64) -> Result<u64, IndexError> {
        let max_items = usize::try_from(limit.max(0)).unwrap_or(0);
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut expired_keys: Vec<ObjectKey> = guard
            .objects
            .iter()
            .filter(|(_, rec)| rec.expires_at.is_some_and(|exp| exp <= now))
            .map(|(k, _)| k.clone())
            .collect();
        expired_keys.truncate(max_items);

        let mut evicted = 0u64;
        for key in expired_keys {
            if let Some(rec) = guard.objects.remove(&key) {
                enqueue_memory_deletion(
                    &mut guard,
                    &rec.org_id,
                    &rec.blob_key,
                    rec.size_bytes,
                    DeletionReason::Expired,
                    now,
                );
                evicted = evicted.saturating_add(1);
            }
        }
        Ok(evicted)
    }

    async fn org_usage_bytes(&self, org_id: &str, now: DateTime<Utc>) -> Result<u64, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total = guard
            .objects
            .values()
            .filter(|rec| rec.org_id == org_id && rec.expires_at.is_none_or(|exp| exp > now))
            .fold(0u64, |acc, rec| acc.saturating_add(rec.size_bytes));
        Ok(total)
    }

    async fn claim_pending_deletions(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<PendingBlobDeletion>, IndexError> {
        let max_items = usize::try_from(limit.max(0)).unwrap_or(0);
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ready: Vec<&MemoryDeletionRow> = guard
            .deletions
            .iter()
            .filter(|d| d.next_attempt_at <= now)
            .collect();
        ready.sort_by_key(|d| (d.next_attempt_at, d.id));
        ready.truncate(max_items);
        Ok(ready
            .into_iter()
            .map(|d| PendingBlobDeletion {
                id: d.id,
                org_id: d.org_id.clone(),
                blob_key: d.blob_key.clone(),
                size_bytes: d.size_bytes,
                reason: d.reason.clone(),
                attempts: d.attempts,
            })
            .collect())
    }

    async fn complete_blob_deletion(&self, id: i64) -> Result<(), IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.deletions.retain(|d| d.id != id);
        Ok(())
    }

    async fn fail_blob_deletion(
        &self,
        id: i64,
        error: &str,
        next_attempt_at: DateTime<Utc>,
    ) -> Result<(), IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(row) = guard.deletions.iter_mut().find(|d| d.id == id) {
            row.attempts = row.attempts.saturating_add(1);
            row.last_error = Some(error.to_owned());
            row.next_attempt_at = next_attempt_at;
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<(), IndexError> {
        if self.unhealthy.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(IndexError::Backend(
                "simulated cache index outage".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ThrowawayDatabase {
        admin_url: String,
        db_name: String,
        db_url: String,
    }

    impl ThrowawayDatabase {
        async fn create(base_url: &str) -> anyhow::Result<Self> {
            let db_name = format!("cw_cache_idx_{}", uuid::Uuid::new_v4().simple());
            let mut parsed = url::Url::parse(base_url)?;
            parsed.set_path(&format!("/{db_name}"));
            let db_url = parsed.to_string();

            let admin_pool = codewire_server_core::db::checked_pool_options()
                .max_connections(2)
                .connect(base_url)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"CREATE DATABASE "{db_name}""#
            )))
            .execute(&admin_pool)
            .await?;
            admin_pool.close().await;

            Ok(Self {
                admin_url: base_url.to_owned(),
                db_name,
                db_url,
            })
        }

        async fn drop(self) -> anyhow::Result<()> {
            let admin_pool = codewire_server_core::db::checked_pool_options()
                .max_connections(2)
                .connect(&self.admin_url)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
                self.db_name
            )))
            .execute(&admin_pool)
            .await?;
            admin_pool.close().await;
            Ok(())
        }
    }

    /// Runs against a throwaway PostgreSQL database when `TEST_DATABASE_URL` is set.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing at a PostgreSQL server"]
    async fn pg_cache_index_migrations_overwrite_expiry_and_gc_roundtrip() -> anyhow::Result<()> {
        let base_url = std::env::var("TEST_DATABASE_URL")?;
        let test_db = ThrowawayDatabase::create(&base_url).await?;

        let result: anyhow::Result<()> = async {
            let pool = codewire_server_core::db::checked_pool_options()
                .max_connections(4)
                .connect(&test_db.db_url)
                .await?;
            let store = PgCacheIndexStore::new(pool.clone());
            store.run_migrations().await?;
            // Second run must be a clean no-op.
            store.run_migrations().await?;

            let now = Utc::now();
            let future = now + chrono::Duration::hours(1);
            let past = now - chrono::Duration::seconds(30);
            let org = format!("test-org-{}", uuid::Uuid::new_v4());
            let blob1 = format!("orgs/{org}/blobs/01testblob0000000000000001");
            let blob2 = format!("orgs/{org}/blobs/01testblob0000000000000002");
            let blob_exp = format!("orgs/{org}/blobs/01testblob0000000000000003");

            let first = store
                .put_object(PutObjectInput {
                    org_id: org.clone(),
                    scope: "main".to_owned(),
                    protocol: "turbo".to_owned(),
                    cache_key: "hash-abc".to_owned(),
                    blob_key: blob1.clone(),
                    size_bytes: 120,
                    artifact_tag: Some("tag-1".to_owned()),
                    artifact_duration_ms: Some(42),
                    now,
                    expires_at: Some(future),
                })
                .await?;
            assert_eq!(first.overwritten_blob_key, None);
            assert_eq!(store.org_usage_bytes(&org, now).await?, 120);

            let rec = store
                .get_object(&org, "main", "turbo", "hash-abc", now)
                .await?
                .expect("indexed object");
            assert_eq!(rec.blob_key, blob1);
            assert_eq!(rec.artifact_tag.as_deref(), Some("tag-1"));
            assert_eq!(rec.artifact_duration_ms, Some(42));

            // Overwrite enqueues blob1 in cache_blob_deletions.
            let second = store
                .put_object(PutObjectInput {
                    org_id: org.clone(),
                    scope: "main".to_owned(),
                    protocol: "turbo".to_owned(),
                    cache_key: "hash-abc".to_owned(),
                    blob_key: blob2.clone(),
                    size_bytes: 200,
                    artifact_tag: Some("tag-2".to_owned()),
                    artifact_duration_ms: Some(99),
                    now,
                    expires_at: Some(future),
                })
                .await?;
            assert_eq!(second.overwritten_blob_key.as_deref(), Some(blob1.as_str()));
            assert_eq!(store.org_usage_bytes(&org, now).await?, 200);

            // Expired entry is excluded from reads/accounting and evicted into cache_blob_deletions.
            store
                .put_object(PutObjectInput {
                    org_id: org.clone(),
                    scope: "main".to_owned(),
                    protocol: "turbo".to_owned(),
                    cache_key: "hash-expired".to_owned(),
                    blob_key: blob_exp.clone(),
                    size_bytes: 50,
                    artifact_tag: None,
                    artifact_duration_ms: None,
                    now: past,
                    expires_at: Some(past),
                })
                .await?;
            assert!(
                store
                    .get_object(&org, "main", "turbo", "hash-expired", now)
                    .await?
                    .is_none()
            );
            assert_eq!(store.org_usage_bytes(&org, now).await?, 200);
            assert_eq!(store.evict_expired(now, 32).await?, 1);

            let pending = store.claim_pending_deletions(now, 32).await?;
            let overwritten = pending
                .iter()
                .find(|p| p.blob_key == blob1)
                .expect("overwritten blob queued");
            assert_eq!(overwritten.reason, "overwritten");
            let expired = pending
                .iter()
                .find(|p| p.blob_key == blob_exp)
                .expect("expired blob queued");
            assert_eq!(expired.reason, "expired");

            store.complete_blob_deletion(overwritten.id).await?;
            store.complete_blob_deletion(expired.id).await?;
            assert!(store.claim_pending_deletions(now, 32).await?.is_empty());

            pool.close().await;
            Ok(())
        }
        .await;

        let cleanup = test_db.drop().await;
        result?;
        cleanup
    }
}
