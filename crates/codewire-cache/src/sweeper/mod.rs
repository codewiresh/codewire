//! Leader-elected background cache sweeper for LRU quota enforcement and async
//! object-store tombstone garbage collection (codewire#7880 Scope 1).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use sqlx::{Connection, PgConnection};
use thiserror::Error;
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::index::{CacheIndexStore, EvictionScopeClass, IndexError, PendingBlobDeletion};
use crate::metrics::CacheMetrics;
use crate::policy::{CachedPolicyStore, OrgQuotaConfig, PolicyError};
use crate::storage::ObjectStore;

/// Unique 64-bit PostgreSQL session advisory lock ID for the `codewire-cache`
/// sweeper leader (`"cwcacheg"` in ASCII).
pub const SWEEPER_ADVISORY_LOCK_ID: i64 = 0x6377_6361_6368_6567;

/// Default interval between background sweeper ticks (30 seconds).
pub const DEFAULT_SWEEP_INTERVAL_SECS: u64 = 30;

/// Default row batch size per eviction/deletion query.
pub const DEFAULT_SWEEPER_BATCH_SIZE: i64 = 128;

/// Default concurrent object-storage `DELETE` operations per GC batch.
pub const DEFAULT_DELETION_CONCURRENCY: usize = 8;

/// Maximum bounded LRU eviction batches per org in a single sweep cycle.
pub const MAX_EVICTION_BATCHES_PER_ORG: usize = 16;

/// Base exponential retry backoff for failed object-storage blob deletions (30 s).
pub const BASE_RETRY_BACKOFF_SECS: i64 = 30;

/// Maximum retry backoff cap for failed object-storage blob deletions (1 hour).
pub const MAX_RETRY_BACKOFF_SECS: i64 = 3600;

const LEADER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const LEADER_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
const LEADER_RETRY_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub struct SweeperConfig {
    pub interval: Duration,
    pub batch_size: i64,
    pub deletion_concurrency: usize,
}

impl Default for SweeperConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(DEFAULT_SWEEP_INTERVAL_SECS),
            batch_size: DEFAULT_SWEEPER_BATCH_SIZE,
            deletion_concurrency: DEFAULT_DELETION_CONCURRENCY,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepSummary {
    pub expired_evicted: u64,
    pub lru_non_protected_evicted: u64,
    pub lru_protected_evicted: u64,
    pub lru_evicted_bytes: u64,
    pub blobs_deleted: u64,
    pub blobs_deleted_bytes: u64,
    pub blobs_failed: u64,
    pub pending_deletions: u64,
}

impl SweepSummary {
    pub fn has_activity(&self) -> bool {
        self.expired_evicted > 0
            || self.lru_non_protected_evicted > 0
            || self.lru_protected_evicted > 0
            || self.blobs_deleted > 0
            || self.blobs_failed > 0
    }
}

#[derive(Debug, Error)]
pub enum SweeperError {
    #[error("policy store error: {0}")]
    Policy(#[from] PolicyError),
    #[error("cache index error: {0}")]
    Index(#[from] IndexError),
}

/// Computes the byte floor reserved for protected scopes (`main`, `release`).
pub fn protected_reserve_bytes(quota_bytes: u64, protected_reserve_pct: u8) -> u64 {
    let pct = u128::from(protected_reserve_pct.min(100));
    let reserve = (u128::from(quota_bytes) * pct) / 100;
    u64::try_from(reserve).unwrap_or(quota_bytes)
}

/// Computes the exponential retry backoff duration for a failed blob deletion.
pub fn retry_backoff_duration(attempts: i32) -> time::Duration {
    let shift = u32::try_from(attempts.clamp(0, 7)).unwrap_or(7);
    let secs = BASE_RETRY_BACKOFF_SECS
        .saturating_mul(1_i64 << shift)
        .min(MAX_RETRY_BACKOFF_SECS);
    time::Duration::seconds(secs)
}

/// Attempts to acquire the session-scoped PostgreSQL advisory lock on a primary.
pub async fn try_acquire_advisory_lock(
    conn: &mut PgConnection,
    lock_id: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT CASE WHEN pg_is_in_recovery() THEN FALSE ELSE pg_try_advisory_lock($1) END",
    )
    .bind(lock_id)
    .fetch_one(conn)
    .await
}

/// Verifies the leader connection is still connected to a writable primary.
pub async fn is_primary_alive(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT NOT pg_is_in_recovery()")
        .fetch_one(conn)
        .await
}

/// Executes one bounded sweeper cycle:
/// 1. Evict expired entries first.
/// 2. Enforce `cache_org_configs.quota_bytes` in eviction order:
///    oldest `last_accessed_at` in non-protected scopes (`pr/*`, `sandbox/*`,
///    `user/*`, etc.) -> protected scopes (`main`, `release`) while respecting
///    `protected_reserve_pct`.
/// 3. Concurrently delete claimed `cache_blob_deletions` tombstones from object
///    storage with exponential retry/backoff and metrics.
pub async fn run_sweep_cycle(
    policy: &CachedPolicyStore,
    index: &dyn CacheIndexStore,
    storage: &dyn ObjectStore,
    metrics: &CacheMetrics,
    now: OffsetDateTime,
    config: SweeperConfig,
) -> Result<SweepSummary, SweeperError> {
    let mut summary = SweepSummary::default();

    // Stage 1: Expired entries first.
    let expired = index.evict_expired(now, config.batch_size).await?;
    summary.expired_evicted = expired;
    if expired > 0 {
        CacheMetrics::add(&metrics.evictions_expired_total, expired);
    }

    // Stage 2 & 3: Per-org LRU quota enforcement.
    enforce_org_quotas(policy, index, metrics, now, config.batch_size, &mut summary).await?;

    // Stage 4: Async batch deletion of tombstones from object storage.
    run_concurrent_blob_deletions(index, storage, metrics, now, config, &mut summary).await?;

    summary.pending_deletions = index.pending_deletion_count().await?;
    CacheMetrics::set(&metrics.blob_deletions_pending, summary.pending_deletions);

    Ok(summary)
}

async fn enforce_org_quotas(
    policy: &CachedPolicyStore,
    index: &dyn CacheIndexStore,
    metrics: &CacheMetrics,
    now: OffsetDateTime,
    batch_size: i64,
    summary: &mut SweepSummary,
) -> Result<(), SweeperError> {
    let quotas: HashMap<String, OrgQuotaConfig> = policy
        .list_org_quotas()
        .await?
        .into_iter()
        .map(|q| (q.org_id.clone(), q))
        .collect();
    if quotas.is_empty() {
        return Ok(());
    }

    let usages = index.org_usage_breakdown(now).await?;
    for usage in usages {
        let Some(quota) = quotas.get(&usage.org_id) else {
            continue;
        };
        let total = usage.total_bytes();
        if total <= quota.quota_bytes {
            continue;
        }

        let mut excess = total.saturating_sub(quota.quota_bytes);
        let mut non_protected_exhausted = true;

        // Stage 2: Evict oldest last_accessed_at in non-protected scopes first.
        for _ in 0..MAX_EVICTION_BATCHES_PER_ORG {
            if excess == 0 {
                break;
            }
            let res = index
                .evict_lru_bytes(
                    &usage.org_id,
                    EvictionScopeClass::NonProtected,
                    excess,
                    now,
                    batch_size,
                )
                .await?;
            summary.lru_non_protected_evicted = summary
                .lru_non_protected_evicted
                .saturating_add(res.evicted_count);
            summary.lru_evicted_bytes = summary.lru_evicted_bytes.saturating_add(res.evicted_bytes);
            if res.evicted_count > 0 {
                CacheMetrics::add(
                    &metrics.evictions_lru_non_protected_total,
                    res.evicted_count,
                );
                CacheMetrics::add(&metrics.evicted_bytes_total, res.evicted_bytes);
            }
            excess = excess.saturating_sub(res.evicted_bytes);
            if res.evicted_count == 0 || !res.hit_row_limit {
                non_protected_exhausted = !res.hit_row_limit;
                break;
            }
            non_protected_exhausted = false;
        }

        // Stage 3: Evict protected scopes (main, release) only after non-protected
        // scopes are exhausted, while respecting protected_reserve_pct.
        if excess > 0 && non_protected_exhausted {
            let reserve = protected_reserve_bytes(quota.quota_bytes, quota.protected_reserve_pct);
            let evictable_protected = usage.protected_bytes.saturating_sub(reserve);
            let mut protected_target = excess.min(evictable_protected);
            for _ in 0..MAX_EVICTION_BATCHES_PER_ORG {
                if protected_target == 0 {
                    break;
                }
                let res = index
                    .evict_lru_bytes(
                        &usage.org_id,
                        EvictionScopeClass::Protected,
                        protected_target,
                        now,
                        batch_size,
                    )
                    .await?;
                summary.lru_protected_evicted = summary
                    .lru_protected_evicted
                    .saturating_add(res.evicted_count);
                summary.lru_evicted_bytes =
                    summary.lru_evicted_bytes.saturating_add(res.evicted_bytes);
                if res.evicted_count > 0 {
                    CacheMetrics::add(&metrics.evictions_lru_protected_total, res.evicted_count);
                    CacheMetrics::add(&metrics.evicted_bytes_total, res.evicted_bytes);
                }
                protected_target = protected_target.saturating_sub(res.evicted_bytes);
                if res.evicted_count == 0 || !res.hit_row_limit {
                    break;
                }
            }
        }
    }

    Ok(())
}

enum BlobDeleteOutcome {
    Deleted {
        item: PendingBlobDeletion,
    },
    Failed {
        item: PendingBlobDeletion,
        err: String,
    },
}

async fn run_concurrent_blob_deletions(
    index: &dyn CacheIndexStore,
    storage: &dyn ObjectStore,
    metrics: &CacheMetrics,
    now: OffsetDateTime,
    config: SweeperConfig,
    summary: &mut SweepSummary,
) -> Result<(), SweeperError> {
    let pending = index
        .claim_pending_deletions(now, config.batch_size)
        .await?;
    if pending.is_empty() {
        return Ok(());
    }

    let concurrency = config.deletion_concurrency.max(1);
    let outcomes: Vec<BlobDeleteOutcome> = stream::iter(pending)
        .map(|item| async move {
            match storage.delete(&item.blob_key).await {
                Ok(()) => BlobDeleteOutcome::Deleted { item },
                Err(e) => BlobDeleteOutcome::Failed {
                    item,
                    err: e.to_string(),
                },
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    for outcome in outcomes {
        match outcome {
            BlobDeleteOutcome::Deleted { item } => {
                index.complete_blob_deletion(item.id).await?;
                CacheMetrics::inc(&metrics.blob_deletions_completed);
                CacheMetrics::add(&metrics.blob_deletions_bytes_reclaimed, item.size_bytes);
                summary.blobs_deleted = summary.blobs_deleted.saturating_add(1);
                summary.blobs_deleted_bytes =
                    summary.blobs_deleted_bytes.saturating_add(item.size_bytes);
            }
            BlobDeleteOutcome::Failed { item, err } => {
                let next_attempt = now + retry_backoff_duration(item.attempts);
                index
                    .fail_blob_deletion(item.id, &err, next_attempt)
                    .await?;
                CacheMetrics::inc(&metrics.blob_deletions_failed);
                summary.blobs_failed = summary.blobs_failed.saturating_add(1);
            }
        }
    }

    Ok(())
}

/// Background worker loop that runs sweeps only while `is_leader` is true.
pub async fn run_sweeper_loop(
    is_leader: Arc<AtomicBool>,
    policy: Arc<CachedPolicyStore>,
    index: Arc<dyn CacheIndexStore>,
    storage: Arc<dyn ObjectStore>,
    metrics: Arc<CacheMetrics>,
    config: SweeperConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(config.interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = interval.tick() => {
                if !is_leader.load(Ordering::SeqCst) {
                    continue;
                }
                match run_sweep_cycle(
                    policy.as_ref(),
                    index.as_ref(),
                    storage.as_ref(),
                    metrics.as_ref(),
                    OffsetDateTime::now_utc(),
                    config,
                )
                .await
                {
                    Ok(summary) => {
                        CacheMetrics::inc(&metrics.sweeper_runs_ok);
                        if summary.has_activity() {
                            tracing::info!(
                                expired_evicted = summary.expired_evicted,
                                lru_non_protected_evicted = summary.lru_non_protected_evicted,
                                lru_protected_evicted = summary.lru_protected_evicted,
                                lru_evicted_bytes = summary.lru_evicted_bytes,
                                blobs_deleted = summary.blobs_deleted,
                                blobs_deleted_bytes = summary.blobs_deleted_bytes,
                                blobs_failed = summary.blobs_failed,
                                pending_deletions = summary.pending_deletions,
                                "cache sweeper cycle completed"
                            );
                        }
                    }
                    Err(e) => {
                        CacheMetrics::inc(&metrics.sweeper_runs_error);
                        tracing::warn!(error = %e, "cache sweeper cycle failed");
                    }
                }
            }
        }
    }
}

async fn leader_election_loop(
    database_url: String,
    is_leader: Arc<AtomicBool>,
    metrics: Arc<CacheMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let mut conn = match tokio::time::timeout(
            LEADER_HEARTBEAT_TIMEOUT,
            PgConnection::connect(&database_url),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "cache sweeper leader: failed to connect to index DB");
                if sleep_or_shutdown(LEADER_RETRY_DELAY, &mut shutdown_rx).await {
                    break;
                }
                continue;
            }
            Err(_) => {
                tracing::warn!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "cache sweeper leader: timed out connecting to index DB"
                );
                if sleep_or_shutdown(LEADER_RETRY_DELAY, &mut shutdown_rx).await {
                    break;
                }
                continue;
            }
        };

        let acquired = match tokio::time::timeout(
            LEADER_HEARTBEAT_TIMEOUT,
            try_acquire_advisory_lock(&mut conn, SWEEPER_ADVISORY_LOCK_ID),
        )
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "cache sweeper leader: advisory lock query failed");
                drop(conn);
                if sleep_or_shutdown(LEADER_RETRY_DELAY, &mut shutdown_rx).await {
                    break;
                }
                continue;
            }
            Err(_) => {
                tracing::warn!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "cache sweeper leader: advisory lock query timed out"
                );
                drop(conn);
                if sleep_or_shutdown(LEADER_RETRY_DELAY, &mut shutdown_rx).await {
                    break;
                }
                continue;
            }
        };

        if !acquired {
            drop(conn);
            if sleep_or_shutdown(LEADER_RETRY_DELAY, &mut shutdown_rx).await {
                break;
            }
            continue;
        }

        tracing::info!("cache sweeper leader: acquired advisory lock leadership");
        is_leader.store(true, Ordering::SeqCst);
        CacheMetrics::set(&metrics.sweeper_is_leader, 1);

        hold_leadership(&mut conn, &mut shutdown_rx).await;

        is_leader.store(false, Ordering::SeqCst);
        CacheMetrics::set(&metrics.sweeper_is_leader, 0);
        drop(conn);

        if *shutdown_rx.borrow() {
            tracing::info!("cache sweeper leader: released leadership on shutdown");
            break;
        }
        tracing::warn!("cache sweeper leader: lost leadership connection, retrying");
        if sleep_or_shutdown(Duration::from_secs(2), &mut shutdown_rx).await {
            break;
        }
    }
}

async fn hold_leadership(conn: &mut PgConnection, shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if sleep_or_shutdown(LEADER_HEARTBEAT_INTERVAL, shutdown_rx).await {
            return;
        }
        match tokio::time::timeout(LEADER_HEARTBEAT_TIMEOUT, is_primary_alive(conn)).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                tracing::warn!("cache sweeper leader: database entered recovery");
                return;
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "cache sweeper leader: heartbeat probe failed");
                return;
            }
            Err(_) => {
                tracing::warn!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "cache sweeper leader: heartbeat probe timed out"
                );
                return;
            }
        }
    }
}

async fn sleep_or_shutdown(duration: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = shutdown_rx.changed() => *shutdown_rx.borrow(),
        () = tokio::time::sleep(duration) => false,
    }
}

/// Handle to shut down and join the leader-elected sweeper background tasks.
pub struct SweeperHandle {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl SweeperHandle {
    pub async fn shutdown(self) {
        // Sending on shutdown_tx only fails if all tasks already exited.
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// Spawns the PostgreSQL advisory-lock leader loop and the gated sweeper loop.
pub fn spawn_leader_elected_sweeper(
    index_database_url: String,
    policy: Arc<CachedPolicyStore>,
    index: Arc<dyn CacheIndexStore>,
    storage: Arc<dyn ObjectStore>,
    metrics: Arc<CacheMetrics>,
    config: SweeperConfig,
) -> SweeperHandle {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let is_leader = Arc::new(AtomicBool::new(false));
    let leader_task = tokio::spawn(leader_election_loop(
        index_database_url,
        is_leader.clone(),
        metrics.clone(),
        shutdown_rx.clone(),
    ));
    let sweeper_task = tokio::spawn(run_sweeper_loop(
        is_leader,
        policy,
        index,
        storage,
        metrics,
        config,
        shutdown_rx,
    ));
    SweeperHandle {
        shutdown_tx,
        tasks: vec![leader_task, sweeper_task],
    }
}

#[cfg(test)]
mod tests;
