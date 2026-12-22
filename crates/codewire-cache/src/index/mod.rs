//! Dedicated data-plane cache object index (`codewire-cache-db`) and async
//! blob deletion queue (codewire#7879).
//!
//! Strictly separate from the shared control-plane `codewire-db` database:
//! this crate owns its own SQLx migration history (`./migrations`) and pool.
//! Object uploads write to immutable `orgs/<org_id>/blobs/<ulid>` keys first,
//! then atomically commit the `cache_objects` pointer and enqueue any
//! overwritten or evicted blob key in `cache_blob_deletions` for async batch
//! deletion.

use std::time::Duration;

use async_trait::async_trait;
use sqlx::PgPool;
use sqlx::migrate::Migrator;
use thiserror::Error;
use time::OffsetDateTime;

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

/// Visibility lease duration applied when claiming a pending blob deletion row
/// with `FOR UPDATE SKIP LOCKED` so concurrent or overlapping sweepers cannot
/// double-process the same tombstone.
pub const DELETION_CLAIM_LEASE_SECS: i64 = 300;

/// Scope class targeted during LRU quota eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionScopeClass {
    /// Non-protected scopes (`pr/*`, `sandbox/*`, `user/*`, etc.).
    NonProtected,
    /// Protected scopes (`main`, `release`).
    Protected,
}

/// Active (non-expired) cache storage usage per organization, split by
/// protected vs. non-protected scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgUsageBreakdown {
    pub org_id: String,
    pub protected_bytes: u64,
    pub non_protected_bytes: u64,
}

impl OrgUsageBreakdown {
    pub fn total_bytes(&self) -> u64 {
        self.protected_bytes
            .saturating_add(self.non_protected_bytes)
    }
}

/// Outcome of one bounded LRU eviction batch for an organization and scope class.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LruEvictionResult {
    pub evicted_count: u64,
    pub evicted_bytes: u64,
    /// True when the candidate query returned `row_limit` rows and still fell
    /// short of `target_bytes`, indicating more candidates may remain.
    pub hit_row_limit: bool,
}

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
    pub last_accessed_at: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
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
    pub now: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GhaUploadStatus {
    Open,
    Uploaded,
    Finalized,
    Aborted,
}

impl GhaUploadStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Uploaded => "uploaded",
            Self::Finalized => "finalized",
            Self::Aborted => "aborted",
        }
    }

    fn parse(raw: &str) -> Result<Self, IndexError> {
        match raw {
            "open" => Ok(Self::Open),
            "uploaded" => Ok(Self::Uploaded),
            "finalized" => Ok(Self::Finalized),
            "aborted" => Ok(Self::Aborted),
            _ => Err(IndexError::InvalidValue(
                "unknown gha_upload_sessions status",
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateGhaUploadSessionInput {
    pub session_id: String,
    pub org_id: String,
    pub scope: String,
    pub cache_key: String,
    pub version: String,
    pub blob_key: String,
    pub s3_upload_id: String,
    pub now: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhaUploadSession {
    pub entry_id: i64,
    pub session_id: String,
    pub org_id: String,
    pub scope: String,
    pub cache_key: String,
    pub version: String,
    pub blob_key: String,
    pub s3_upload_id: String,
    pub status: GhaUploadStatus,
    pub total_size_bytes: u64,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhaUploadBlock {
    pub block_id: String,
    pub part_number: u32,
    pub etag: String,
    pub size_bytes: u64,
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
        now: OffsetDateTime,
    ) -> Result<Option<CacheObjectRecord>, IndexError>;

    async fn find_object_by_prefix(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        key_prefix: &str,
        now: OffsetDateTime,
    ) -> Result<Option<CacheObjectRecord>, IndexError>;

    async fn touch_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: OffsetDateTime,
    ) -> Result<(), IndexError>;

    async fn put_object(&self, input: PutObjectInput) -> Result<PutObjectOutcome, IndexError>;

    async fn enqueue_blob_deletion(
        &self,
        org_id: &str,
        blob_key: &str,
        size_bytes: u64,
        reason: DeletionReason,
        now: OffsetDateTime,
    ) -> Result<(), IndexError>;

    async fn evict_expired(&self, now: OffsetDateTime, limit: i64) -> Result<u64, IndexError>;

    async fn purge_scope(
        &self,
        org_id: &str,
        scope: &str,
        prefix: &str,
        now: OffsetDateTime,
    ) -> Result<u64, IndexError>;

    async fn org_usage_bytes(&self, org_id: &str, now: OffsetDateTime) -> Result<u64, IndexError>;

    async fn org_usage_breakdown(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<OrgUsageBreakdown>, IndexError>;

    async fn evict_lru_bytes(
        &self,
        org_id: &str,
        scope_class: EvictionScopeClass,
        target_bytes: u64,
        now: OffsetDateTime,
        row_limit: i64,
    ) -> Result<LruEvictionResult, IndexError>;

    async fn claim_pending_deletions(
        &self,
        now: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<PendingBlobDeletion>, IndexError>;

    async fn pending_deletion_count(&self) -> Result<u64, IndexError>;

    async fn complete_blob_deletion(&self, id: i64) -> Result<(), IndexError>;

    async fn fail_blob_deletion(
        &self,
        id: i64,
        error: &str,
        next_attempt_at: OffsetDateTime,
    ) -> Result<(), IndexError>;

    async fn create_gha_upload_session(
        &self,
        input: CreateGhaUploadSessionInput,
    ) -> Result<GhaUploadSession, IndexError>;

    async fn get_gha_upload_session(
        &self,
        session_id: &str,
        org_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<GhaUploadSession>, IndexError>;

    async fn allocate_gha_block_part(
        &self,
        session_id: &str,
        block_id: &str,
        preferred_part_number: Option<u32>,
    ) -> Result<u32, IndexError>;

    async fn record_gha_block(
        &self,
        session_id: &str,
        block_id: &str,
        part_number: u32,
        etag: &str,
        size_bytes: u64,
    ) -> Result<(), IndexError>;

    async fn list_gha_blocks(&self, session_id: &str) -> Result<Vec<GhaUploadBlock>, IndexError>;

    async fn mark_gha_session_uploaded(
        &self,
        session_id: &str,
        org_id: &str,
        total_size_bytes: u64,
    ) -> Result<bool, IndexError>;

    async fn finalize_gha_session(
        &self,
        org_id: &str,
        scope: &str,
        cache_key: &str,
        version: &str,
        now: OffsetDateTime,
    ) -> Result<Option<GhaUploadSession>, IndexError>;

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
    last_accessed_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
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

#[derive(sqlx::FromRow)]
struct OrgUsageBreakdownRow {
    org_id: String,
    protected_bytes: i64,
    non_protected_bytes: i64,
}

#[derive(sqlx::FromRow)]
struct LruCandidateRow {
    scope: String,
    protocol: String,
    cache_key: String,
    blob_key: String,
    size_bytes: i64,
}

#[derive(sqlx::FromRow)]
struct CountRow {
    count: i64,
}

#[derive(sqlx::FromRow)]
struct GhaUploadSessionRow {
    entry_id: i64,
    session_id: String,
    org_id: String,
    scope: String,
    cache_key: String,
    version: String,
    blob_key: String,
    s3_upload_id: String,
    status: String,
    total_size_bytes: i64,
    expires_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct GhaUploadBlockRow {
    block_id: String,
    part_number: i32,
    etag: String,
    size_bytes: i64,
}

#[derive(sqlx::FromRow)]
struct PartNumberRow {
    part_number: i32,
}

impl TryFrom<GhaUploadSessionRow> for GhaUploadSession {
    type Error = IndexError;

    fn try_from(row: GhaUploadSessionRow) -> Result<Self, Self::Error> {
        let status = GhaUploadStatus::parse(&row.status)?;
        let total_size_bytes = u64::try_from(row.total_size_bytes)
            .map_err(|_| IndexError::InvalidValue("negative total_size_bytes in gha session"))?;
        Ok(Self {
            entry_id: row.entry_id,
            session_id: row.session_id,
            org_id: row.org_id,
            scope: row.scope,
            cache_key: row.cache_key,
            version: row.version,
            blob_key: row.blob_key,
            s3_upload_id: row.s3_upload_id,
            status,
            total_size_bytes,
            expires_at: row.expires_at,
        })
    }
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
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
        now: OffsetDateTime,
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

    async fn find_object_by_prefix(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        key_prefix: &str,
        now: OffsetDateTime,
    ) -> Result<Option<CacheObjectRecord>, IndexError> {
        let pattern = escape_like_prefix(key_prefix);
        let row: Option<CacheObjectRow> = sqlx::query_as(
            "SELECT org_id, scope, protocol, cache_key, blob_key, size_bytes, \
                    artifact_tag, artifact_duration_ms, last_accessed_at, expires_at \
               FROM cache_objects \
              WHERE org_id = $1 AND scope = $2 AND protocol = $3 \
                AND cache_key LIKE $4 ESCAPE '\\' \
                AND (expires_at IS NULL OR expires_at > $5) \
              ORDER BY created_at DESC, cache_key DESC \
              LIMIT 1",
        )
        .bind(org_id)
        .bind(scope)
        .bind(protocol)
        .bind(pattern)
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
        now: OffsetDateTime,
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
        now: OffsetDateTime,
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

    async fn evict_expired(&self, now: OffsetDateTime, limit: i64) -> Result<u64, IndexError> {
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

    async fn purge_scope(
        &self,
        org_id: &str,
        scope: &str,
        prefix: &str,
        now: OffsetDateTime,
    ) -> Result<u64, IndexError> {
        let row: CountRow = if prefix.is_empty() {
            sqlx::query_as(
                "WITH purged AS ( \
                     DELETE FROM cache_objects \
                      WHERE org_id = $1 AND scope = $2 \
                     RETURNING org_id, blob_key, size_bytes \
                 ), \
                 enqueued AS ( \
                     INSERT INTO cache_blob_deletions \
                         (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at) \
                     SELECT DISTINCT ON (blob_key) org_id, blob_key, size_bytes, $3, $4, $4 \
                       FROM purged \
                     ON CONFLICT (blob_key) DO NOTHING \
                 ) \
                 SELECT COUNT(*)::BIGINT AS count FROM purged",
            )
            .bind(org_id)
            .bind(scope)
            .bind(DeletionReason::Purged.as_str())
            .bind(now)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?
        } else {
            let pattern = escape_like_prefix(prefix);
            sqlx::query_as(
                "WITH purged AS ( \
                     DELETE FROM cache_objects \
                      WHERE org_id = $1 AND scope = $2 AND cache_key LIKE $3 ESCAPE '\\' \
                     RETURNING org_id, blob_key, size_bytes \
                 ), \
                 enqueued AS ( \
                     INSERT INTO cache_blob_deletions \
                         (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at) \
                     SELECT DISTINCT ON (blob_key) org_id, blob_key, size_bytes, $4, $5, $5 \
                       FROM purged \
                     ON CONFLICT (blob_key) DO NOTHING \
                 ) \
                 SELECT COUNT(*)::BIGINT AS count FROM purged",
            )
            .bind(org_id)
            .bind(scope)
            .bind(pattern)
            .bind(DeletionReason::Purged.as_str())
            .bind(now)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?
        };
        u64::try_from(row.count)
            .map_err(|_| IndexError::InvalidValue("negative count in cache_objects purge"))
    }

    async fn org_usage_bytes(&self, org_id: &str, now: OffsetDateTime) -> Result<u64, IndexError> {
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

    async fn org_usage_breakdown(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<OrgUsageBreakdown>, IndexError> {
        let rows: Vec<OrgUsageBreakdownRow> = sqlx::query_as(
            "SELECT org_id, \
                    COALESCE(SUM(CASE WHEN scope IN ('main', 'release') THEN size_bytes ELSE 0 END), 0)::BIGINT AS protected_bytes, \
                    COALESCE(SUM(CASE WHEN scope NOT IN ('main', 'release') THEN size_bytes ELSE 0 END), 0)::BIGINT AS non_protected_bytes \
               FROM cache_objects \
              WHERE expires_at IS NULL OR expires_at > $1 \
              GROUP BY org_id \
              ORDER BY org_id ASC",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        rows.into_iter()
            .map(|r| {
                let protected_bytes = u64::try_from(r.protected_bytes).map_err(|_| {
                    IndexError::InvalidValue("negative protected_bytes in cache_objects")
                })?;
                let non_protected_bytes = u64::try_from(r.non_protected_bytes).map_err(|_| {
                    IndexError::InvalidValue("negative non_protected_bytes in cache_objects")
                })?;
                Ok(OrgUsageBreakdown {
                    org_id: r.org_id,
                    protected_bytes,
                    non_protected_bytes,
                })
            })
            .collect()
    }

    async fn evict_lru_bytes(
        &self,
        org_id: &str,
        scope_class: EvictionScopeClass,
        target_bytes: u64,
        now: OffsetDateTime,
        row_limit: i64,
    ) -> Result<LruEvictionResult, IndexError> {
        let bounded_limit = row_limit.max(0);
        if target_bytes == 0 || bounded_limit == 0 {
            return Ok(LruEvictionResult::default());
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        let query = match scope_class {
            EvictionScopeClass::NonProtected => {
                "SELECT scope, protocol, cache_key, blob_key, size_bytes \
                   FROM cache_objects \
                  WHERE org_id = $1 \
                    AND scope NOT IN ('main', 'release') \
                    AND (expires_at IS NULL OR expires_at > $2) \
                  ORDER BY last_accessed_at ASC, created_at ASC, cache_key ASC \
                  LIMIT $3 \
                  FOR UPDATE SKIP LOCKED"
            }
            EvictionScopeClass::Protected => {
                "SELECT scope, protocol, cache_key, blob_key, size_bytes \
                   FROM cache_objects \
                  WHERE org_id = $1 \
                    AND scope IN ('main', 'release') \
                    AND (expires_at IS NULL OR expires_at > $2) \
                  ORDER BY last_accessed_at ASC, created_at ASC, cache_key ASC \
                  LIMIT $3 \
                  FOR UPDATE SKIP LOCKED"
            }
        };

        let candidates: Vec<LruCandidateRow> = sqlx::query_as(query)
            .bind(org_id)
            .bind(now)
            .bind(bounded_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        let fetched_count = i64::try_from(candidates.len()).unwrap_or(i64::MAX);
        let mut scopes = Vec::new();
        let mut protocols = Vec::new();
        let mut cache_keys = Vec::new();
        let mut blob_keys = Vec::new();
        let mut blob_sizes = Vec::new();
        let mut evicted_bytes = 0u64;

        for row in candidates {
            let size_u64 = u64::try_from(row.size_bytes)
                .map_err(|_| IndexError::InvalidValue("negative size_bytes in cache_objects"))?;
            scopes.push(row.scope);
            protocols.push(row.protocol);
            cache_keys.push(row.cache_key);
            blob_keys.push(row.blob_key);
            blob_sizes.push(row.size_bytes);
            evicted_bytes = evicted_bytes.saturating_add(size_u64);
            if evicted_bytes >= target_bytes {
                break;
            }
        }

        let evicted_count = u64::try_from(cache_keys.len()).unwrap_or(u64::MAX);
        if evicted_count > 0 {
            sqlx::query(
                "DELETE FROM cache_objects AS co \
                  USING UNNEST($2::text[], $3::text[], $4::text[]) AS t(scope, protocol, cache_key) \
                  WHERE co.org_id = $1 \
                    AND co.scope = t.scope \
                    AND co.protocol = t.protocol \
                    AND co.cache_key = t.cache_key",
            )
            .bind(org_id)
            .bind(&scopes)
            .bind(&protocols)
            .bind(&cache_keys)
            .execute(&mut *tx)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

            sqlx::query(
                "INSERT INTO cache_blob_deletions \
                     (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at) \
                 SELECT $1, t.blob_key, t.size_bytes, $2, $3, $3 \
                   FROM UNNEST($4::text[], $5::bigint[]) AS t(blob_key, size_bytes) \
                 ON CONFLICT (blob_key) DO NOTHING",
            )
            .bind(org_id)
            .bind(DeletionReason::Evicted.as_str())
            .bind(now)
            .bind(&blob_keys)
            .bind(&blob_sizes)
            .execute(&mut *tx)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        Ok(LruEvictionResult {
            evicted_count,
            evicted_bytes,
            hit_row_limit: fetched_count >= bounded_limit && evicted_bytes < target_bytes,
        })
    }

    async fn claim_pending_deletions(
        &self,
        now: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<PendingBlobDeletion>, IndexError> {
        let bounded_limit = limit.max(0);
        let lease_until = now + time::Duration::seconds(DELETION_CLAIM_LEASE_SECS);
        let rows: Vec<PendingDeletionRow> = sqlx::query_as(
            "UPDATE cache_blob_deletions \
                SET next_attempt_at = $3 \
              WHERE id IN ( \
                    SELECT id FROM cache_blob_deletions \
                     WHERE next_attempt_at <= $1 \
                     ORDER BY next_attempt_at ASC, id ASC \
                     LIMIT $2 \
                     FOR UPDATE SKIP LOCKED \
              ) \
             RETURNING id, org_id, blob_key, size_bytes, reason, attempts",
        )
        .bind(now)
        .bind(bounded_limit)
        .bind(lease_until)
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

    async fn pending_deletion_count(&self) -> Result<u64, IndexError> {
        let row: CountRow =
            sqlx::query_as("SELECT COUNT(*)::BIGINT AS count FROM cache_blob_deletions")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| IndexError::Backend(e.to_string()))?;
        u64::try_from(row.count)
            .map_err(|_| IndexError::InvalidValue("negative count in cache_blob_deletions"))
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
        next_attempt_at: OffsetDateTime,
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

    async fn create_gha_upload_session(
        &self,
        input: CreateGhaUploadSessionInput,
    ) -> Result<GhaUploadSession, IndexError> {
        let row: GhaUploadSessionRow = sqlx::query_as(
            "INSERT INTO gha_upload_sessions \
                 (session_id, org_id, scope, cache_key, version, blob_key, \
                  s3_upload_id, status, total_size_bytes, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', 0, $8, $9) \
             RETURNING entry_id, session_id, org_id, scope, cache_key, version, \
                       blob_key, s3_upload_id, status, total_size_bytes, expires_at",
        )
        .bind(&input.session_id)
        .bind(&input.org_id)
        .bind(&input.scope)
        .bind(&input.cache_key)
        .bind(&input.version)
        .bind(&input.blob_key)
        .bind(&input.s3_upload_id)
        .bind(input.now)
        .bind(input.expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        GhaUploadSession::try_from(row)
    }

    async fn get_gha_upload_session(
        &self,
        session_id: &str,
        org_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<GhaUploadSession>, IndexError> {
        let row: Option<GhaUploadSessionRow> = sqlx::query_as(
            "SELECT entry_id, session_id, org_id, scope, cache_key, version, \
                    blob_key, s3_upload_id, status, total_size_bytes, expires_at \
               FROM gha_upload_sessions \
              WHERE session_id = $1 AND org_id = $2 AND expires_at > $3",
        )
        .bind(session_id)
        .bind(org_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        row.map(GhaUploadSession::try_from).transpose()
    }

    async fn allocate_gha_block_part(
        &self,
        session_id: &str,
        block_id: &str,
        preferred_part_number: Option<u32>,
    ) -> Result<u32, IndexError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        // Lock parent session row so concurrent block uploads get unique part numbers.
        sqlx::query("SELECT 1 FROM gha_upload_sessions WHERE session_id = $1 FOR UPDATE")
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        if let Some(existing) = sqlx::query_as::<_, PartNumberRow>(
            "SELECT part_number FROM gha_upload_blocks \
              WHERE session_id = $1 AND block_id = $2",
        )
        .bind(session_id)
        .bind(block_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?
        {
            tx.commit()
                .await
                .map_err(|e| IndexError::Backend(e.to_string()))?;
            return u32::try_from(existing.part_number)
                .map_err(|_| IndexError::InvalidValue("invalid part_number"));
        }

        let mut chosen_part = None;
        if let Some(pref) = preferred_part_number
            && (1..=10_000).contains(&pref)
            && let Ok(pref_i32) = i32::try_from(pref)
        {
            let taken: Option<PartNumberRow> = sqlx::query_as(
                "SELECT part_number FROM gha_upload_blocks \
                  WHERE session_id = $1 AND part_number = $2",
            )
            .bind(session_id)
            .bind(pref_i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;
            if taken.is_none() {
                chosen_part = Some(pref_i32);
            }
        }

        let assigned = match chosen_part {
            Some(p) => p,
            None => {
                let next_row: PartNumberRow = sqlx::query_as(
                    "SELECT COALESCE(MAX(part_number), 0) + 1 AS part_number \
                       FROM gha_upload_blocks \
                      WHERE session_id = $1",
                )
                .bind(session_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| IndexError::Backend(e.to_string()))?;
                next_row.part_number
            }
        };

        if !(1..=10_000).contains(&assigned) {
            return Err(IndexError::InvalidValue(
                "multipart upload exceeds S3 10000 part limit",
            ));
        }

        sqlx::query(
            "INSERT INTO gha_upload_blocks (session_id, block_id, part_number, etag, size_bytes) \
             VALUES ($1, $2, $3, '', 0) \
             ON CONFLICT (session_id, block_id) DO NOTHING",
        )
        .bind(session_id)
        .bind(block_id)
        .bind(assigned)
        .execute(&mut *tx)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| IndexError::Backend(e.to_string()))?;

        u32::try_from(assigned).map_err(|_| IndexError::InvalidValue("invalid part_number"))
    }

    async fn record_gha_block(
        &self,
        session_id: &str,
        block_id: &str,
        part_number: u32,
        etag: &str,
        size_bytes: u64,
    ) -> Result<(), IndexError> {
        let part_i32 = i32::try_from(part_number)
            .map_err(|_| IndexError::InvalidValue("part_number out of range"))?;
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| IndexError::InvalidValue("size_bytes exceeds i64::MAX"))?;
        sqlx::query(
            "INSERT INTO gha_upload_blocks (session_id, block_id, part_number, etag, size_bytes) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (session_id, block_id) DO UPDATE SET \
                 etag = EXCLUDED.etag, \
                 size_bytes = EXCLUDED.size_bytes, \
                 uploaded_at = now()",
        )
        .bind(session_id)
        .bind(block_id)
        .bind(part_i32)
        .bind(etag)
        .bind(size_i64)
        .execute(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_gha_blocks(&self, session_id: &str) -> Result<Vec<GhaUploadBlock>, IndexError> {
        let rows: Vec<GhaUploadBlockRow> = sqlx::query_as(
            "SELECT block_id, part_number, etag, size_bytes \
               FROM gha_upload_blocks \
              WHERE session_id = $1 AND etag <> '' \
              ORDER BY part_number ASC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        rows.into_iter()
            .map(|r| {
                let part_number = u32::try_from(r.part_number)
                    .map_err(|_| IndexError::InvalidValue("invalid part_number"))?;
                let size_bytes = u64::try_from(r.size_bytes)
                    .map_err(|_| IndexError::InvalidValue("negative block size_bytes"))?;
                Ok(GhaUploadBlock {
                    block_id: r.block_id,
                    part_number,
                    etag: r.etag,
                    size_bytes,
                })
            })
            .collect()
    }

    async fn mark_gha_session_uploaded(
        &self,
        session_id: &str,
        org_id: &str,
        total_size_bytes: u64,
    ) -> Result<bool, IndexError> {
        let size_i64 = i64::try_from(total_size_bytes)
            .map_err(|_| IndexError::InvalidValue("size_bytes exceeds i64::MAX"))?;
        let res = sqlx::query(
            "UPDATE gha_upload_sessions \
                SET status = 'uploaded', total_size_bytes = $3 \
              WHERE session_id = $1 AND org_id = $2 AND status = 'open'",
        )
        .bind(session_id)
        .bind(org_id)
        .bind(size_i64)
        .execute(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn finalize_gha_session(
        &self,
        org_id: &str,
        scope: &str,
        cache_key: &str,
        version: &str,
        now: OffsetDateTime,
    ) -> Result<Option<GhaUploadSession>, IndexError> {
        let row: Option<GhaUploadSessionRow> = sqlx::query_as(
            "UPDATE gha_upload_sessions \
                SET status = 'finalized' \
              WHERE entry_id = ( \
                    SELECT entry_id FROM gha_upload_sessions \
                     WHERE org_id = $1 AND scope = $2 AND cache_key = $3 \
                       AND version = $4 AND status = 'uploaded' AND expires_at > $5 \
                     ORDER BY entry_id DESC \
                     LIMIT 1 \
                     FOR UPDATE SKIP LOCKED \
              ) \
             RETURNING entry_id, session_id, org_id, scope, cache_key, version, \
                       blob_key, s3_upload_id, status, total_size_bytes, expires_at",
        )
        .bind(org_id)
        .bind(scope)
        .bind(cache_key)
        .bind(version)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| IndexError::Backend(e.to_string()))?;

        row.map(GhaUploadSession::try_from).transpose()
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
    now: OffsetDateTime,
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
                let next_attempt = now + time::Duration::seconds(backoff_secs);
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

mod memory;
pub use memory::MemoryCacheIndexStore;

#[cfg(test)]
mod tests;
