use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use async_trait::async_trait;
use time::OffsetDateTime;

use crate::scope::is_protected_scope;

use super::{
    CacheIndexStore, CacheObjectRecord, CreateGhaUploadSessionInput, DELETION_CLAIM_LEASE_SECS,
    DeletionReason, EvictionScopeClass, GhaUploadBlock, GhaUploadSession, GhaUploadStatus,
    IndexError, LruEvictionResult, OrgUsageBreakdown, PendingBlobDeletion, PutObjectInput,
    PutObjectOutcome,
};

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
    next_attempt_at: OffsetDateTime,
    last_error: Option<String>,
}

#[derive(Default)]
struct MemoryIndexInner {
    objects: HashMap<ObjectKey, CacheObjectRecord>,
    deletions: Vec<MemoryDeletionRow>,
    next_deletion_id: i64,
    gha_sessions: HashMap<String, GhaUploadSession>,
    gha_blocks: HashMap<String, HashMap<String, GhaUploadBlock>>,
    next_gha_entry_id: i64,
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
    now: OffsetDateTime,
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
        now: OffsetDateTime,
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

    async fn find_object_by_prefix(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        key_prefix: &str,
        now: OffsetDateTime,
    ) -> Result<Option<CacheObjectRecord>, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let best = guard
            .objects
            .values()
            .filter(|rec| {
                rec.org_id == org_id
                    && rec.scope == scope
                    && rec.protocol == protocol
                    && rec.cache_key.starts_with(key_prefix)
                    && rec.expires_at.is_none_or(|exp| exp > now)
            })
            .max_by(|a, b| {
                a.last_accessed_at
                    .cmp(&b.last_accessed_at)
                    .then_with(|| a.cache_key.cmp(&b.cache_key))
            })
            .cloned();
        Ok(best)
    }

    async fn touch_object(
        &self,
        org_id: &str,
        scope: &str,
        protocol: &str,
        cache_key: &str,
        now: OffsetDateTime,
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
        now: OffsetDateTime,
    ) -> Result<(), IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        enqueue_memory_deletion(&mut guard, org_id, blob_key, size_bytes, reason, now);
        Ok(())
    }

    async fn evict_expired(&self, now: OffsetDateTime, limit: i64) -> Result<u64, IndexError> {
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

    async fn purge_scope(
        &self,
        org_id: &str,
        scope: &str,
        prefix: &str,
        now: OffsetDateTime,
    ) -> Result<u64, IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matching_keys: Vec<ObjectKey> = guard
            .objects
            .keys()
            .filter(|k| {
                k.org_id == org_id
                    && k.scope == scope
                    && (prefix.is_empty() || k.cache_key.starts_with(prefix))
            })
            .cloned()
            .collect();

        let mut purged = 0u64;
        for key in matching_keys {
            if let Some(rec) = guard.objects.remove(&key) {
                enqueue_memory_deletion(
                    &mut guard,
                    &rec.org_id,
                    &rec.blob_key,
                    rec.size_bytes,
                    DeletionReason::Purged,
                    now,
                );
                purged = purged.saturating_add(1);
            }
        }
        Ok(purged)
    }

    async fn org_usage_bytes(&self, org_id: &str, now: OffsetDateTime) -> Result<u64, IndexError> {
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

    async fn org_usage_breakdown(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<OrgUsageBreakdown>, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut by_org: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for rec in guard.objects.values() {
            if rec.expires_at.is_some_and(|exp| exp <= now) {
                continue;
            }
            let entry = by_org.entry(rec.org_id.clone()).or_insert((0, 0));
            if is_protected_scope(&rec.scope) {
                entry.0 = entry.0.saturating_add(rec.size_bytes);
            } else {
                entry.1 = entry.1.saturating_add(rec.size_bytes);
            }
        }
        Ok(by_org
            .into_iter()
            .map(
                |(org_id, (protected_bytes, non_protected_bytes))| OrgUsageBreakdown {
                    org_id,
                    protected_bytes,
                    non_protected_bytes,
                },
            )
            .collect())
    }

    async fn evict_lru_bytes(
        &self,
        org_id: &str,
        scope_class: EvictionScopeClass,
        target_bytes: u64,
        now: OffsetDateTime,
        row_limit: i64,
    ) -> Result<LruEvictionResult, IndexError> {
        let max_rows = usize::try_from(row_limit.max(0)).unwrap_or(0);
        if target_bytes == 0 || max_rows == 0 {
            return Ok(LruEvictionResult::default());
        }

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut candidates: Vec<(ObjectKey, OffsetDateTime, u64)> = guard
            .objects
            .iter()
            .filter(|(_, rec)| {
                let scope_matches = match scope_class {
                    EvictionScopeClass::NonProtected => !is_protected_scope(&rec.scope),
                    EvictionScopeClass::Protected => is_protected_scope(&rec.scope),
                };
                rec.org_id == org_id && scope_matches && rec.expires_at.is_none_or(|exp| exp > now)
            })
            .map(|(k, rec)| (k.clone(), rec.last_accessed_at, rec.size_bytes))
            .collect();

        candidates.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.0.cache_key.cmp(&b.0.cache_key))
                .then_with(|| a.0.scope.cmp(&b.0.scope))
        });

        let fetched_count = candidates.len().min(max_rows);
        candidates.truncate(max_rows);

        let mut evicted_count = 0u64;
        let mut evicted_bytes = 0u64;
        for (key, _, _) in candidates {
            if let Some(rec) = guard.objects.remove(&key) {
                enqueue_memory_deletion(
                    &mut guard,
                    &rec.org_id,
                    &rec.blob_key,
                    rec.size_bytes,
                    DeletionReason::Evicted,
                    now,
                );
                evicted_count = evicted_count.saturating_add(1);
                evicted_bytes = evicted_bytes.saturating_add(rec.size_bytes);
                if evicted_bytes >= target_bytes {
                    break;
                }
            }
        }

        Ok(LruEvictionResult {
            evicted_count,
            evicted_bytes,
            hit_row_limit: fetched_count >= max_rows && evicted_bytes < target_bytes,
        })
    }

    async fn claim_pending_deletions(
        &self,
        now: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<PendingBlobDeletion>, IndexError> {
        let max_items = usize::try_from(limit.max(0)).unwrap_or(0);
        let lease_until = now + time::Duration::seconds(DELETION_CLAIM_LEASE_SECS);
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ready_indices: Vec<(OffsetDateTime, i64, usize)> = guard
            .deletions
            .iter()
            .enumerate()
            .filter(|(_, d)| d.next_attempt_at <= now)
            .map(|(idx, d)| (d.next_attempt_at, d.id, idx))
            .collect();
        ready_indices.sort_by_key(|&(ts, id, _)| (ts, id));
        ready_indices.truncate(max_items);

        let mut claimed = Vec::with_capacity(ready_indices.len());
        for (_, _, idx) in ready_indices {
            let row = &mut guard.deletions[idx];
            row.next_attempt_at = lease_until;
            claimed.push(PendingBlobDeletion {
                id: row.id,
                org_id: row.org_id.clone(),
                blob_key: row.blob_key.clone(),
                size_bytes: row.size_bytes,
                reason: row.reason.clone(),
                attempts: row.attempts,
            });
        }
        Ok(claimed)
    }

    async fn pending_deletion_count(&self) -> Result<u64, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(u64::try_from(guard.deletions.len()).unwrap_or(u64::MAX))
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
        next_attempt_at: OffsetDateTime,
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

    async fn create_gha_upload_session(
        &self,
        input: CreateGhaUploadSessionInput,
    ) -> Result<GhaUploadSession, IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.next_gha_entry_id += 1;
        let session = GhaUploadSession {
            entry_id: guard.next_gha_entry_id,
            session_id: input.session_id.clone(),
            org_id: input.org_id,
            scope: input.scope,
            cache_key: input.cache_key,
            version: input.version,
            blob_key: input.blob_key,
            s3_upload_id: input.s3_upload_id,
            status: GhaUploadStatus::Open,
            total_size_bytes: 0,
            expires_at: input.expires_at,
        };
        guard.gha_sessions.insert(input.session_id, session.clone());
        Ok(session)
    }

    async fn get_gha_upload_session(
        &self,
        session_id: &str,
        org_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<GhaUploadSession>, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard
            .gha_sessions
            .get(session_id)
            .filter(|s| s.org_id == org_id && s.expires_at > now)
            .cloned())
    }

    async fn allocate_gha_block_part(
        &self,
        session_id: &str,
        block_id: &str,
        preferred_part_number: Option<u32>,
    ) -> Result<u32, IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let blocks = guard.gha_blocks.entry(session_id.to_owned()).or_default();
        if let Some(existing) = blocks.get(block_id) {
            return Ok(existing.part_number);
        }
        let assigned = match preferred_part_number {
            Some(pref)
                if (1..=10_000).contains(&pref)
                    && !blocks.values().any(|b| b.part_number == pref) =>
            {
                pref
            }
            _ => blocks
                .values()
                .map(|b| b.part_number)
                .max()
                .unwrap_or(0)
                .saturating_add(1),
        };
        if assigned > 10_000 {
            return Err(IndexError::InvalidValue(
                "multipart upload exceeds S3 10000 part limit",
            ));
        }
        blocks.insert(
            block_id.to_owned(),
            GhaUploadBlock {
                block_id: block_id.to_owned(),
                part_number: assigned,
                etag: String::new(),
                size_bytes: 0,
            },
        );
        Ok(assigned)
    }

    async fn record_gha_block(
        &self,
        session_id: &str,
        block_id: &str,
        part_number: u32,
        etag: &str,
        size_bytes: u64,
    ) -> Result<(), IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let blocks = guard.gha_blocks.entry(session_id.to_owned()).or_default();
        blocks.insert(
            block_id.to_owned(),
            GhaUploadBlock {
                block_id: block_id.to_owned(),
                part_number,
                etag: etag.to_owned(),
                size_bytes,
            },
        );
        Ok(())
    }

    async fn list_gha_blocks(&self, session_id: &str) -> Result<Vec<GhaUploadBlock>, IndexError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<GhaUploadBlock> = guard
            .gha_blocks
            .get(session_id)
            .map(|m| m.values().filter(|b| !b.etag.is_empty()).cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|b| b.part_number);
        Ok(out)
    }

    async fn mark_gha_session_uploaded(
        &self,
        session_id: &str,
        org_id: &str,
        total_size_bytes: u64,
    ) -> Result<bool, IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = guard.gha_sessions.get_mut(session_id)
            && session.org_id == org_id
            && session.status == GhaUploadStatus::Open
        {
            session.status = GhaUploadStatus::Uploaded;
            session.total_size_bytes = total_size_bytes;
            return Ok(true);
        }
        Ok(false)
    }

    async fn finalize_gha_session(
        &self,
        org_id: &str,
        scope: &str,
        cache_key: &str,
        version: &str,
        now: OffsetDateTime,
    ) -> Result<Option<GhaUploadSession>, IndexError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let target_id = guard
            .gha_sessions
            .values()
            .filter(|s| {
                s.org_id == org_id
                    && s.scope == scope
                    && s.cache_key == cache_key
                    && s.version == version
                    && s.status == GhaUploadStatus::Uploaded
                    && s.expires_at > now
            })
            .max_by_key(|s| s.entry_id)
            .map(|s| s.session_id.clone());
        let Some(sid) = target_id else {
            return Ok(None);
        };
        if let Some(session) = guard.gha_sessions.get_mut(&sid) {
            session.status = GhaUploadStatus::Finalized;
            return Ok(Some(session.clone()));
        }
        Ok(None)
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
