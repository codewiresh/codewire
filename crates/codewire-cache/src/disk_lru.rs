//! Ephemeral node-local NVMe read-through / write-through LRU cache layer
//! wrapping a durable backing [`ObjectStore`] (Cloudflare R2 / S3).
//!
//! Keys are stored under `<root>/<sha256(key)[0..2]>/<sha256(key)>` so flat
//! directory sizes remain small and path traversal is impossible. All writes
//! commit to the durable backing store first; losing the local NVMe volume
//! loses zero durable data and self-heals on subsequent misses.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::BodyExt as _;

use crate::scope::sha256_hex;
use crate::storage::{CompletedPart, ObjectBody, ObjectMeta, ObjectStore, StorageError};

/// Default maximum local NVMe cache budget when `CACHE_LOCAL_DIR` is enabled (200 GiB).
pub const DEFAULT_LOCAL_CACHE_MAX_BYTES: u64 = 200 * 1024 * 1024 * 1024;

#[derive(Default, Debug)]
pub struct DiskLruStats {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub puts: AtomicU64,
    pub evictions: AtomicU64,
    pub errors: AtomicU64,
    pub current_bytes: AtomicU64,
}

#[derive(Debug, Clone)]
struct LruEntry {
    size_bytes: u64,
    seq: u64,
}

#[derive(Default)]
struct LruIndex {
    entries: HashMap<String, LruEntry>,
    order: BTreeMap<(u64, String), ()>,
    total_bytes: u64,
    next_seq: u64,
}

impl LruIndex {
    fn touch(&mut self, disk_id: &str) -> Option<u64> {
        let entry = self.entries.get_mut(disk_id)?;
        let old_seq = entry.seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let new_seq = self.next_seq;
        entry.seq = new_seq;
        let size = entry.size_bytes;
        self.order.remove(&(old_seq, disk_id.to_owned()));
        self.order.insert((new_seq, disk_id.to_owned()), ());
        Some(size)
    }

    fn remove(&mut self, disk_id: &str) -> Option<u64> {
        let entry = self.entries.remove(disk_id)?;
        self.order.remove(&(entry.seq, disk_id.to_owned()));
        self.total_bytes = self.total_bytes.saturating_sub(entry.size_bytes);
        Some(entry.size_bytes)
    }

    /// Insert or update an entry and return the list of `disk_id`s evicted to
    /// keep `total_bytes <= max_bytes`.
    fn insert_and_evict(
        &mut self,
        disk_id: String,
        size_bytes: u64,
        max_bytes: u64,
    ) -> Vec<String> {
        if let Some(prev) = self.entries.remove(&disk_id) {
            self.order.remove(&(prev.seq, disk_id.clone()));
            self.total_bytes = self.total_bytes.saturating_sub(prev.size_bytes);
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.entries
            .insert(disk_id.clone(), LruEntry { size_bytes, seq });
        self.order.insert((seq, disk_id.clone()), ());
        self.total_bytes = self.total_bytes.saturating_add(size_bytes);

        let mut evicted = Vec::new();
        while self.total_bytes > max_bytes {
            let Some(((oldest_seq, oldest_id), ())) = self.order.pop_first() else {
                break;
            };
            if oldest_id == disk_id && self.entries.len() == 1 {
                // Keep the just-written entry if it fits within max_bytes.
                self.order.insert((oldest_seq, oldest_id), ());
                break;
            }
            if let Some(removed) = self.entries.remove(&oldest_id) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
                evicted.push(oldest_id);
            }
        }
        evicted
    }
}

/// Bounded read-through / write-through local NVMe LRU cache wrapping a durable
/// backing [`ObjectStore`].
pub struct DiskLruObjectStore {
    root: PathBuf,
    max_bytes: u64,
    max_object_bytes: u64,
    backing: Arc<dyn ObjectStore>,
    index: Mutex<LruIndex>,
    tmp_nonce: AtomicU64,
    stats: Arc<DiskLruStats>,
}

impl DiskLruObjectStore {
    /// Open or initialize the local cache directory, removing any crash-leftover
    /// `.tmp-*` files and indexing existing objects up to `max_bytes`.
    pub async fn open(
        root: PathBuf,
        max_bytes: u64,
        max_object_bytes: u64,
        backing: Arc<dyn ObjectStore>,
    ) -> anyhow::Result<Self> {
        tokio::fs::create_dir_all(&root).await?;

        let mut index = LruIndex::default();
        let mut evicted_on_boot = Vec::new();

        let mut buckets = tokio::fs::read_dir(&root).await?;
        while let Some(bucket_entry) = buckets.next_entry().await? {
            let bucket_path = bucket_entry.path();
            if !bucket_entry.file_type().await?.is_dir() {
                continue;
            }
            let mut files = tokio::fs::read_dir(&bucket_path).await?;
            while let Some(file_entry) = files.next_entry().await? {
                let file_name = file_entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                let path = file_entry.path();
                if name.starts_with(".tmp-") {
                    let _ = tokio::fs::remove_file(&path).await;
                    continue;
                }
                if name.len() != 64 || !name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    continue;
                }
                if let Ok(meta) = file_entry.metadata().await
                    && meta.is_file()
                {
                    let evicted = index.insert_and_evict(name.to_owned(), meta.len(), max_bytes);
                    evicted_on_boot.extend(evicted);
                }
            }
        }

        let stats = Arc::new(DiskLruStats::default());
        stats
            .current_bytes
            .store(index.total_bytes, Ordering::Relaxed);

        let store = Self {
            root,
            max_bytes,
            max_object_bytes,
            backing,
            index: Mutex::new(index),
            tmp_nonce: AtomicU64::new(1),
            stats,
        };

        for disk_id in evicted_on_boot {
            let _ = tokio::fs::remove_file(store.object_path(&disk_id)).await;
        }

        Ok(store)
    }

    pub fn stats(&self) -> Arc<DiskLruStats> {
        Arc::clone(&self.stats)
    }

    fn object_path(&self, disk_id: &str) -> PathBuf {
        self.root.join(&disk_id[..2]).join(disk_id)
    }

    async fn store_local(&self, disk_id: &str, bytes: &[u8]) {
        let size = bytes.len() as u64;
        if size > self.max_bytes || size > self.max_object_bytes {
            return;
        }
        let bucket_dir = self.root.join(&disk_id[..2]);
        if let Err(e) = tokio::fs::create_dir_all(&bucket_dir).await {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, "local cache create_dir_all failed");
            return;
        }
        let nonce = self.tmp_nonce.fetch_add(1, Ordering::Relaxed);
        let tmp_path = bucket_dir.join(format!(".tmp-{disk_id}-{nonce}"));
        let final_path = bucket_dir.join(disk_id);

        if let Err(e) = tokio::fs::write(&tmp_path, bytes).await {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            tracing::warn!(error = %e, "local cache temp write failed");
            return;
        }
        if let Err(e) = tokio::fs::rename(&tmp_path, &final_path).await {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            tracing::warn!(error = %e, "local cache rename failed");
            return;
        }

        let evicted = {
            let mut guard = self
                .index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let evicted = guard.insert_and_evict(disk_id.to_owned(), size, self.max_bytes);
            self.stats
                .current_bytes
                .store(guard.total_bytes, Ordering::Relaxed);
            evicted
        };

        if !evicted.is_empty() {
            self.stats
                .evictions
                .fetch_add(evicted.len() as u64, Ordering::Relaxed);
            for old_id in evicted {
                let _ = tokio::fs::remove_file(self.object_path(&old_id)).await;
            }
        }
    }

    fn forget_local(&self, disk_id: &str) {
        let mut guard = self
            .index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(disk_id);
        self.stats
            .current_bytes
            .store(guard.total_bytes, Ordering::Relaxed);
    }
}

#[async_trait]
impl ObjectStore for DiskLruObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError> {
        let disk_id = sha256_hex(key.as_bytes());
        let cached_size = {
            let mut guard = self
                .index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.touch(&disk_id)
        };
        if let Some(size_bytes) = cached_size {
            if tokio::fs::metadata(self.object_path(&disk_id))
                .await
                .is_ok_and(|m| m.is_file())
            {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(ObjectMeta { size_bytes }));
            }
            self.forget_local(&disk_id);
        }

        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        self.backing.head(key).await
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectBody>, StorageError> {
        let disk_id = sha256_hex(key.as_bytes());
        let in_index = {
            let mut guard = self
                .index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.touch(&disk_id).is_some()
        };
        if in_index {
            match tokio::fs::read(self.object_path(&disk_id)).await {
                Ok(bytes) => {
                    self.stats.hits.fetch_add(1, Ordering::Relaxed);
                    let len = bytes.len() as u64;
                    return Ok(Some(ObjectBody {
                        body: axum::body::Body::from(bytes),
                        content_length: Some(len),
                    }));
                }
                Err(_) => {
                    self.forget_local(&disk_id);
                }
            }
        }

        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        let Some(obj) = self.backing.get(key).await? else {
            return Ok(None);
        };

        // If the object exceeds our local cache budget, stream through directly
        // without buffering locally.
        if obj
            .content_length
            .is_some_and(|len| len > self.max_bytes || len > self.max_object_bytes)
        {
            return Ok(Some(obj));
        }

        let collected = obj
            .body
            .collect()
            .await
            .map_err(|e| StorageError::Backend(format!("read backing body: {e}")))?
            .to_bytes();
        self.store_local(&disk_id, &collected).await;
        let len = collected.len() as u64;
        Ok(Some(ObjectBody {
            body: axum::body::Body::from(collected),
            content_length: Some(len),
        }))
    }

    async fn put(&self, key: &str, body: Bytes) -> Result<(), StorageError> {
        // Durable backing store (R2) commits first.
        self.backing.put(key, body.clone()).await?;
        let disk_id = sha256_hex(key.as_bytes());
        self.store_local(&disk_id, &body).await;
        self.stats.puts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.backing.delete(key).await?;
        let disk_id = sha256_hex(key.as_bytes());
        self.forget_local(&disk_id);
        // Best-effort local NVMe cleanup; the durable blob is already removed.
        let _ = tokio::fs::remove_file(self.object_path(&disk_id)).await;
        Ok(())
    }

    async fn create_multipart_upload(&self, key: &str) -> Result<String, StorageError> {
        self.backing.create_multipart_upload(key).await
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<String, StorageError> {
        self.backing
            .upload_part(key, upload_id, part_number, body)
            .await
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<(), StorageError> {
        self.backing
            .complete_multipart_upload(key, upload_id, parts)
            .await
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StorageError> {
        self.backing.abort_multipart_upload(key, upload_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryObjectStore;

    struct CountingStore {
        inner: MemoryObjectStore,
        heads: AtomicU64,
        gets: AtomicU64,
        puts: AtomicU64,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryObjectStore::new(),
                heads: AtomicU64::new(0),
                gets: AtomicU64::new(0),
                puts: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl ObjectStore for CountingStore {
        async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError> {
            self.heads.fetch_add(1, Ordering::SeqCst);
            self.inner.head(key).await
        }
        async fn get(&self, key: &str) -> Result<Option<ObjectBody>, StorageError> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(key).await
        }
        async fn put(&self, key: &str, body: Bytes) -> Result<(), StorageError> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.inner.put(key, body).await
        }
        async fn delete(&self, key: &str) -> Result<(), StorageError> {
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
        async fn abort_multipart_upload(
            &self,
            key: &str,
            upload_id: &str,
        ) -> Result<(), StorageError> {
            self.inner.abort_multipart_upload(key, upload_id).await
        }
    }

    fn temp_cache_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "codewire-cache-lru-{label}-{}",
            uuid::Uuid::new_v4()
        ))
    }

    #[tokio::test]
    async fn read_through_and_write_through_avoid_backing_reads() -> anyhow::Result<()> {
        let dir = temp_cache_dir("rw");
        let backing = Arc::new(CountingStore::new());
        let lru = DiskLruObjectStore::open(dir.clone(), 1024, 1024, backing.clone()).await?;

        // Write-through: commits to backing AND caches locally.
        lru.put("orgs/a/scopes/s/webdav/k1", Bytes::from_static(b"hello"))
            .await?;
        assert_eq!(backing.puts.load(Ordering::SeqCst), 1);

        // Subsequent HEAD and GET hit NVMe without touching backing store.
        let meta = lru
            .head("orgs/a/scopes/s/webdav/k1")
            .await?
            .expect("head hit");
        assert_eq!(meta.size_bytes, 5);
        let body = lru
            .get("orgs/a/scopes/s/webdav/k1")
            .await?
            .expect("get hit")
            .body
            .collect()
            .await?
            .to_bytes();
        assert_eq!(body.as_ref(), b"hello");
        assert_eq!(backing.heads.load(Ordering::SeqCst), 0);
        assert_eq!(backing.gets.load(Ordering::SeqCst), 0);

        // Read-through: seed backing directly, first GET misses locally then populates NVMe.
        backing
            .inner
            .put("orgs/a/scopes/s/webdav/k2", Bytes::from_static(b"world"))
            .await?;
        let b1 = lru
            .get("orgs/a/scopes/s/webdav/k2")
            .await?
            .expect("read-through")
            .body
            .collect()
            .await?
            .to_bytes();
        assert_eq!(b1.as_ref(), b"world");
        assert_eq!(backing.gets.load(Ordering::SeqCst), 1);

        let b2 = lru
            .get("orgs/a/scopes/s/webdav/k2")
            .await?
            .expect("second get from nvme")
            .body
            .collect()
            .await?
            .to_bytes();
        assert_eq!(b2.as_ref(), b"world");
        assert_eq!(backing.gets.load(Ordering::SeqCst), 1);
        assert_eq!(lru.stats().hits.load(Ordering::Relaxed), 3);

        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(())
    }

    #[tokio::test]
    async fn lru_evicts_least_recently_used_and_cleans_tmp_on_open() -> anyhow::Result<()> {
        let dir = temp_cache_dir("evict");
        let backing = Arc::new(CountingStore::new());
        // Budget fits at most two 6-byte objects (12 bytes).
        let lru = DiskLruObjectStore::open(dir.clone(), 12, 64, backing.clone()).await?;

        lru.put("k1", Bytes::from_static(b"aaaaaa")).await?;
        lru.put("k2", Bytes::from_static(b"bbbbbb")).await?;
        // Touch k1 so k2 becomes least recently used.
        assert!(lru.head("k1").await?.is_some());
        // Inserting k3 (6 bytes) must evict k2 while retaining k1 and k3.
        lru.put("k3", Bytes::from_static(b"cccccc")).await?;

        assert_eq!(lru.stats().evictions.load(Ordering::Relaxed), 1);
        assert_eq!(lru.stats().current_bytes.load(Ordering::Relaxed), 12);
        // k1 is still a local hit (0 backing heads).
        assert!(lru.head("k1").await?.is_some());
        assert_eq!(backing.heads.load(Ordering::SeqCst), 0);
        // k2 was evicted locally, so head falls through to backing store.
        assert!(lru.head("k2").await?.is_some());
        assert_eq!(backing.heads.load(Ordering::SeqCst), 1);

        // Drop a crash-leftover .tmp-* file and verify reopen cleans it and reloads k1+k3.
        let tmp_path = dir.join("00").join(".tmp-stale-99");
        tokio::fs::create_dir_all(dir.join("00")).await?;
        tokio::fs::write(&tmp_path, b"partial").await?;
        drop(lru);

        let reopened = DiskLruObjectStore::open(dir.clone(), 12, 64, backing.clone()).await?;
        assert!(!tmp_path.exists());
        assert_eq!(reopened.stats().current_bytes.load(Ordering::Relaxed), 12);

        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(())
    }
}
