use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::index::{CacheIndexStore, MemoryCacheIndexStore, PutObjectInput};
use crate::metrics::CacheMetrics;
use crate::policy::{
    CachedPolicyStore, OidcRule, OrgCacheState, OrgQuotaConfig, PolicyError, PolicyStore,
};
use crate::storage::{
    CompletedPart, MemoryObjectStore, ObjectBody, ObjectMeta, ObjectStore, StorageError,
};

use super::{
    BASE_RETRY_BACKOFF_SECS, MAX_RETRY_BACKOFF_SECS, SweepSummary, SweeperConfig,
    protected_reserve_bytes, retry_backoff_duration, run_sweep_cycle, run_sweeper_loop,
};

struct StubPolicyStore {
    quotas: Mutex<Vec<OrgQuotaConfig>>,
}

impl StubPolicyStore {
    fn new(quotas: Vec<OrgQuotaConfig>) -> Self {
        Self {
            quotas: Mutex::new(quotas),
        }
    }
}

#[async_trait]
impl PolicyStore for StubPolicyStore {
    async fn org_state(&self, _org_id: &str) -> Result<Option<OrgCacheState>, PolicyError> {
        Ok(Some(OrgCacheState {
            enabled: true,
            policy_version: 1,
        }))
    }

    async fn oidc_rules(&self, _org_id: &str, _issuer: &str) -> Result<Vec<OidcRule>, PolicyError> {
        Ok(Vec::new())
    }

    async fn list_org_quotas(&self) -> Result<Vec<OrgQuotaConfig>, PolicyError> {
        Ok(self
            .quotas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone())
    }
}

struct FlakyDeleteObjectStore {
    inner: MemoryObjectStore,
    remaining_failures: Mutex<HashMap<String, usize>>,
    delete_attempts: AtomicUsize,
}

impl FlakyDeleteObjectStore {
    fn new() -> Self {
        Self {
            inner: MemoryObjectStore::new(),
            remaining_failures: Mutex::new(HashMap::new()),
            delete_attempts: AtomicUsize::new(0),
        }
    }

    fn fail_deletes_for(&self, key: &str, times: usize) {
        self.remaining_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), times);
    }

    fn keys(&self) -> Vec<String> {
        self.inner.keys()
    }

    fn delete_attempts(&self) -> usize {
        self.delete_attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ObjectStore for FlakyDeleteObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError> {
        self.inner.head(key).await
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectBody>, StorageError> {
        self.inner.get(key).await
    }

    async fn put(&self, key: &str, body: Bytes) -> Result<(), StorageError> {
        self.inner.put(key, body).await
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.delete_attempts.fetch_add(1, Ordering::SeqCst);
        let should_fail = {
            let mut guard = self
                .remaining_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(left) = guard.get_mut(key)
                && *left > 0
            {
                *left -= 1;
                true
            } else {
                false
            }
        };
        if should_fail {
            return Err(StorageError::Backend("simulated transient 503".to_owned()));
        }
        self.inner.delete(key).await
    }

    async fn create_multipart_upload(&self, key: &str) -> Result<String, StorageError> {
        self.inner.create_multipart_upload(key).await
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<String, StorageError> {
        self.inner
            .upload_part(key, upload_id, part_number, body)
            .await
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<(), StorageError> {
        self.inner
            .complete_multipart_upload(key, upload_id, parts)
            .await
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StorageError> {
        self.inner.abort_multipart_upload(key, upload_id).await
    }
}

struct SeedObject<'a> {
    org_id: &'a str,
    scope: &'a str,
    cache_key: &'a str,
    blob_key: &'a str,
    size_bytes: u64,
    last_accessed_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
}

async fn seed_object(
    index: &MemoryCacheIndexStore,
    storage: &dyn ObjectStore,
    obj: SeedObject<'_>,
) {
    storage
        .put(
            obj.blob_key,
            Bytes::from(vec![b'x'; usize::try_from(obj.size_bytes).unwrap_or(0)]),
        )
        .await
        .expect("put blob");
    index
        .put_object(PutObjectInput {
            org_id: obj.org_id.to_owned(),
            scope: obj.scope.to_owned(),
            protocol: "webdav".to_owned(),
            cache_key: obj.cache_key.to_owned(),
            blob_key: obj.blob_key.to_owned(),
            size_bytes: obj.size_bytes,
            artifact_tag: None,
            artifact_duration_ms: None,
            now: obj.last_accessed_at,
            expires_at: obj.expires_at,
        })
        .await
        .expect("put index record");
}

#[test]
fn protected_reserve_and_retry_backoff_math_are_exact_and_bounded() {
    assert_eq!(protected_reserve_bytes(1_000, 50), 500);
    assert_eq!(protected_reserve_bytes(1_000, 0), 0);
    assert_eq!(protected_reserve_bytes(1_000, 100), 1_000);
    assert_eq!(protected_reserve_bytes(1_000, 150), 1_000);
    assert_eq!(protected_reserve_bytes(0, 50), 0);
    let ten_tib: u64 = 10 * 1024 * 1024 * 1024 * 1024;
    assert_eq!(protected_reserve_bytes(ten_tib, 50), ten_tib / 2);

    assert_eq!(
        retry_backoff_duration(0),
        time::Duration::seconds(BASE_RETRY_BACKOFF_SECS)
    );
    assert_eq!(
        retry_backoff_duration(1),
        time::Duration::seconds(BASE_RETRY_BACKOFF_SECS * 2)
    );
    assert_eq!(
        retry_backoff_duration(2),
        time::Duration::seconds(BASE_RETRY_BACKOFF_SECS * 4)
    );
    assert_eq!(
        retry_backoff_duration(20),
        time::Duration::seconds(MAX_RETRY_BACKOFF_SECS)
    );
    assert_eq!(
        retry_backoff_duration(-5),
        time::Duration::seconds(BASE_RETRY_BACKOFF_SECS)
    );
}

#[tokio::test]
async fn sweeper_evicts_expired_then_non_protected_lru_before_protected() {
    let now = OffsetDateTime::now_utc();
    let future = Some(now + time::Duration::hours(2));
    let past = Some(now - time::Duration::seconds(30));

    let policy = CachedPolicyStore::new(
        Arc::new(StubPolicyStore::new(vec![OrgQuotaConfig {
            org_id: "org-a".to_owned(),
            quota_bytes: 250,
            protected_reserve_pct: 50,
        }])),
        Duration::from_secs(5),
    );
    let index = MemoryCacheIndexStore::new();
    let storage = MemoryObjectStore::new();
    let metrics = CacheMetrics::new();

    // Expired entry in main (must be evicted first).
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-a",
            scope: "main",
            cache_key: "expired-main",
            blob_key: "orgs/org-a/blobs/exp1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(300),
            expires_at: past,
        },
    )
    .await;

    // Protected entries: older than non-protected entries, must NOT be evicted
    // when non-protected eviction satisfies the quota.
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-a",
            scope: "main",
            cache_key: "main-old",
            blob_key: "orgs/org-a/blobs/main1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(200),
            expires_at: future,
        },
    )
    .await;
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-a",
            scope: "release",
            cache_key: "rel-mid",
            blob_key: "orgs/org-a/blobs/rel1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(150),
            expires_at: future,
        },
    )
    .await;

    // Non-protected entries: pr/1 (oldest), sandbox/s1 (middle), user/u1 (newest).
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-a",
            scope: "pr/1",
            cache_key: "k-pr",
            blob_key: "orgs/org-a/blobs/pr1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(90),
            expires_at: future,
        },
    )
    .await;
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-a",
            scope: "sandbox/s1",
            cache_key: "k-sb",
            blob_key: "orgs/org-a/blobs/sb1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(60),
            expires_at: future,
        },
    )
    .await;
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-a",
            scope: "user/u1",
            cache_key: "k-user",
            blob_key: "orgs/org-a/blobs/user1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(30),
            expires_at: future,
        },
    )
    .await;

    // Active total = 500, quota = 250 -> excess = 250 -> all 3 non-protected
    // entries (300 bytes) are evicted in LRU order; both protected entries stay.
    let summary = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        now,
        SweeperConfig::default(),
    )
    .await
    .expect("sweep succeeds");

    assert_eq!(
        summary,
        SweepSummary {
            expired_evicted: 1,
            lru_non_protected_evicted: 3,
            lru_protected_evicted: 0,
            lru_evicted_bytes: 300,
            blobs_deleted: 4,
            blobs_deleted_bytes: 400,
            blobs_failed: 0,
            pending_deletions: 0,
        }
    );

    assert_eq!(index.org_usage_bytes("org-a", now).await.unwrap(), 200);
    assert!(
        index
            .get_object("org-a", "main", "webdav", "main-old", now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .get_object("org-a", "release", "webdav", "rel-mid", now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .get_object("org-a", "pr/1", "webdav", "k-pr", now)
            .await
            .unwrap()
            .is_none()
    );

    let remaining_keys = storage.keys();
    assert_eq!(remaining_keys.len(), 2);
    assert!(remaining_keys.contains(&"orgs/org-a/blobs/main1".to_owned()));
    assert!(remaining_keys.contains(&"orgs/org-a/blobs/rel1".to_owned()));
}

#[tokio::test]
async fn sweeper_evicts_protected_scopes_lru_while_respecting_reserve_pct() {
    let now = OffsetDateTime::now_utc();
    let future = Some(now + time::Duration::hours(2));

    // Quota = 200, protected_reserve_pct = 50 -> reserve = 100.
    // Protected usage = 300 (3 x 100), non-protected = 0 -> excess = 100,
    // evictable_protected = 300 - 100 = 200 -> evict oldest 100-byte entry.
    let policy = CachedPolicyStore::new(
        Arc::new(StubPolicyStore::new(vec![
            OrgQuotaConfig {
                org_id: "org-over".to_owned(),
                quota_bytes: 200,
                protected_reserve_pct: 50,
            },
            OrgQuotaConfig {
                org_id: "org-under".to_owned(),
                quota_bytes: 1_000,
                protected_reserve_pct: 50,
            },
        ])),
        Duration::from_secs(5),
    );
    let index = MemoryCacheIndexStore::new();
    let storage = MemoryObjectStore::new();
    let metrics = CacheMetrics::new();

    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-over",
            scope: "main",
            cache_key: "m-oldest",
            blob_key: "orgs/org-over/blobs/m1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(180),
            expires_at: future,
        },
    )
    .await;
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-over",
            scope: "release",
            cache_key: "r-mid",
            blob_key: "orgs/org-over/blobs/r1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(90),
            expires_at: future,
        },
    )
    .await;
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-over",
            scope: "main",
            cache_key: "m-newest",
            blob_key: "orgs/org-over/blobs/m2",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(10),
            expires_at: future,
        },
    )
    .await;

    // Org B is under quota and must remain untouched.
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-under",
            scope: "pr/9",
            cache_key: "b-pr",
            blob_key: "orgs/org-under/blobs/b1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(500),
            expires_at: future,
        },
    )
    .await;

    // Org C has no cache_org_configs row and must remain untouched.
    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-unconfigured",
            scope: "pr/9",
            cache_key: "c-pr",
            blob_key: "orgs/org-unconfigured/blobs/c1",
            size_bytes: 100,
            last_accessed_at: now - time::Duration::seconds(500),
            expires_at: future,
        },
    )
    .await;

    let summary = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        now,
        SweeperConfig::default(),
    )
    .await
    .expect("sweep succeeds");

    assert_eq!(summary.lru_non_protected_evicted, 0);
    assert_eq!(summary.lru_protected_evicted, 1);
    assert_eq!(summary.lru_evicted_bytes, 100);
    assert_eq!(summary.blobs_deleted, 1);
    assert_eq!(index.org_usage_bytes("org-over", now).await.unwrap(), 200);
    assert!(
        index
            .get_object("org-over", "main", "webdav", "m-oldest", now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        index
            .get_object("org-over", "release", "webdav", "r-mid", now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .get_object("org-over", "main", "webdav", "m-newest", now)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(index.org_usage_bytes("org-under", now).await.unwrap(), 100);
    assert_eq!(
        index
            .org_usage_bytes("org-unconfigured", now)
            .await
            .unwrap(),
        100
    );
}

#[tokio::test]
async fn sweeper_respects_protected_reserve_floor_when_quota_is_zero_vs_reserved() {
    let now = OffsetDateTime::now_utc();
    let future = Some(now + time::Duration::hours(2));

    // Quota = 0 -> reserve = 0 -> even protected entries must be evicted.
    let policy = CachedPolicyStore::new(
        Arc::new(StubPolicyStore::new(vec![OrgQuotaConfig {
            org_id: "org-zero".to_owned(),
            quota_bytes: 0,
            protected_reserve_pct: 100,
        }])),
        Duration::from_secs(5),
    );
    let index = MemoryCacheIndexStore::new();
    let storage = MemoryObjectStore::new();
    let metrics = CacheMetrics::new();

    seed_object(
        &index,
        &storage,
        SeedObject {
            org_id: "org-zero",
            scope: "main",
            cache_key: "m1",
            blob_key: "orgs/org-zero/blobs/m1",
            size_bytes: 50,
            last_accessed_at: now - time::Duration::seconds(10),
            expires_at: future,
        },
    )
    .await;

    let summary = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        now,
        SweeperConfig::default(),
    )
    .await
    .expect("sweep succeeds");

    assert_eq!(summary.lru_protected_evicted, 1);
    assert_eq!(index.org_usage_bytes("org-zero", now).await.unwrap(), 0);
    assert!(storage.keys().is_empty());
}

#[tokio::test]
async fn async_blob_deletion_retries_with_exponential_backoff_and_updates_metrics() {
    let t0 = OffsetDateTime::now_utc();
    let policy = CachedPolicyStore::new(
        Arc::new(StubPolicyStore::new(Vec::new())),
        Duration::from_secs(5),
    );
    let index = MemoryCacheIndexStore::new();
    let storage = FlakyDeleteObjectStore::new();
    let metrics = CacheMetrics::new();

    storage
        .put("orgs/o1/blobs/ok1", Bytes::from(vec![b'a'; 40]))
        .await
        .unwrap();
    storage
        .put("orgs/o1/blobs/ok2", Bytes::from(vec![b'b'; 60]))
        .await
        .unwrap();
    storage
        .put("orgs/o1/blobs/flaky", Bytes::from(vec![b'c'; 100]))
        .await
        .unwrap();
    storage.fail_deletes_for("orgs/o1/blobs/flaky", 2);

    index
        .enqueue_blob_deletion(
            "o1",
            "orgs/o1/blobs/ok1",
            40,
            crate::index::DeletionReason::Evicted,
            t0,
        )
        .await
        .unwrap();
    index
        .enqueue_blob_deletion(
            "o1",
            "orgs/o1/blobs/ok2",
            60,
            crate::index::DeletionReason::Expired,
            t0,
        )
        .await
        .unwrap();
    index
        .enqueue_blob_deletion(
            "o1",
            "orgs/o1/blobs/flaky",
            100,
            crate::index::DeletionReason::Overwritten,
            t0,
        )
        .await
        .unwrap();

    // Sweep 1 at t0: ok1 and ok2 delete; flaky fails (attempt 1, next retry at t0 + 30s).
    let s1 = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        t0,
        SweeperConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(s1.blobs_deleted, 2);
    assert_eq!(s1.blobs_deleted_bytes, 100);
    assert_eq!(s1.blobs_failed, 1);
    assert_eq!(s1.pending_deletions, 1);
    assert_eq!(storage.keys(), vec!["orgs/o1/blobs/flaky".to_owned()]);

    // Sweep 2 at t0 + 15s: backoff (30s) has not elapsed, so flaky is skipped.
    let attempts_before = storage.delete_attempts();
    let s2 = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        t0 + time::Duration::seconds(15),
        SweeperConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(s2.blobs_deleted, 0);
    assert_eq!(s2.blobs_failed, 0);
    assert_eq!(s2.pending_deletions, 1);
    assert_eq!(storage.delete_attempts(), attempts_before);

    // Sweep 3 at t0 + 31s: second failure (attempt 2, next retry at +60s).
    let t1 = t0 + time::Duration::seconds(31);
    let s3 = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        t1,
        SweeperConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(s3.blobs_deleted, 0);
    assert_eq!(s3.blobs_failed, 1);
    assert_eq!(s3.pending_deletions, 1);

    // Sweep 4 at t1 + 30s: still within 60s second-attempt backoff.
    let s4 = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        t1 + time::Duration::seconds(30),
        SweeperConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(s4.blobs_deleted, 0);
    assert_eq!(s4.blobs_failed, 0);

    // Sweep 5 at t1 + 61s: succeeds!
    let s5 = run_sweep_cycle(
        &policy,
        &index,
        &storage,
        &metrics,
        t1 + time::Duration::seconds(61),
        SweeperConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(s5.blobs_deleted, 1);
    assert_eq!(s5.blobs_deleted_bytes, 100);
    assert_eq!(s5.blobs_failed, 0);
    assert_eq!(s5.pending_deletions, 0);
    assert!(storage.keys().is_empty());

    let prom = metrics.render_prometheus();
    assert!(prom.contains(r#"codewire_cache_blob_deletions_total{outcome="completed"} 3"#));
    assert!(prom.contains(r#"codewire_cache_blob_deletions_total{outcome="failed"} 2"#));
    assert!(prom.contains("codewire_cache_blob_deletions_bytes_total 200"));
    assert!(prom.contains("codewire_cache_blob_deletions_pending 0"));
}

#[tokio::test]
async fn sweeper_loop_runs_only_while_leader_and_exits_on_shutdown() {
    let policy = Arc::new(CachedPolicyStore::new(
        Arc::new(StubPolicyStore::new(Vec::new())),
        Duration::from_secs(5),
    ));
    let index = Arc::new(MemoryCacheIndexStore::new());
    let storage = Arc::new(MemoryObjectStore::new());
    let metrics = Arc::new(CacheMetrics::new());
    let is_leader = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let handle = tokio::spawn(run_sweeper_loop(
        is_leader.clone(),
        policy,
        index,
        storage,
        metrics.clone(),
        SweeperConfig {
            interval: Duration::from_millis(20),
            batch_size: 16,
            deletion_concurrency: 2,
        },
        shutdown_rx,
    ));

    // Standby replica: must not run any sweep cycles.
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(metrics.sweeper_runs_ok.load(Ordering::Relaxed), 0);

    // Promote to leader: must start executing sweep cycles.
    is_leader.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert!(metrics.sweeper_runs_ok.load(Ordering::Relaxed) >= 1);

    // Graceful shutdown must complete promptly.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("sweeper loop exits cleanly on shutdown")
        .expect("sweeper task did not panic");
}
