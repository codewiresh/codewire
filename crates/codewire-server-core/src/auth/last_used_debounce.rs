//! Bounded in-memory debounce for best-effort API-key `last_used_at` writes.
//!
//! Stores only operational timestamps keyed by `(pool identity, key_id)`:
//! never credential material or authorization decisions.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use sqlx::PgPool;

/// Minimum interval between best-effort `api_keys.last_used_at` writes for one
/// key within a single process. The SQL predicate already coalesces writes
/// across replicas at 1 minute, so a 30 s per-process debounce eliminates
/// redundant pool borrows during request bursts while keeping `last_used_at`
/// fresh.
pub(super) const API_KEY_LAST_USED_DEBOUNCE: Duration = Duration::from_secs(30);

/// Hard upper bound on tracked keys so memory stays strictly O(1).
const API_KEY_LAST_USED_DEBOUNCE_MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct PoolScopedKey {
    pool_addr: usize,
    database: String,
    key_id: String,
}

impl PoolScopedKey {
    pub(super) fn new(pool: &PgPool, key_id: &str) -> Self {
        let options = pool.connect_options();
        Self {
            pool_addr: Arc::as_ptr(&options).addr(),
            database: options.get_database().unwrap_or_default().to_owned(),
            key_id: key_id.to_owned(),
        }
    }
}

pub(super) struct LastUsedTouchDebounce<K> {
    window: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<K, Instant>>,
}

impl<K: Eq + Hash + Clone> LastUsedTouchDebounce<K> {
    pub(super) fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Some(stamp)` when the caller should issue the DB update now,
    /// or `None` when `key` was already touched within `self.window`.
    pub(super) fn try_acquire(&self, key: K, now: Instant) -> Option<Instant> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&last_touched) = entries.get(&key)
            && now.saturating_duration_since(last_touched) < self.window
        {
            return None;
        }
        if !entries.contains_key(&key) && entries.len() >= self.max_entries {
            entries
                .retain(|_, touched_at| now.saturating_duration_since(*touched_at) < self.window);
            if entries.len() >= self.max_entries
                && let Some(oldest_key) = entries
                    .iter()
                    .min_by_key(|(_, touched_at)| **touched_at)
                    .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(key, now);
        Some(now)
    }

    /// Clears a debounce slot when its background DB write fails or times out
    /// so the next authenticated request can retry immediately.
    pub(super) fn release_if_matching(&self, key: &K, stamp: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.get(key).copied() == Some(stamp) {
            entries.remove(key);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

pub(super) fn api_key_last_used_debounce() -> &'static LastUsedTouchDebounce<PoolScopedKey> {
    static DEBOUNCE: OnceLock<LastUsedTouchDebounce<PoolScopedKey>> = OnceLock::new();
    DEBOUNCE.get_or_init(|| {
        LastUsedTouchDebounce::new(
            API_KEY_LAST_USED_DEBOUNCE,
            API_KEY_LAST_USED_DEBOUNCE_MAX_ENTRIES,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_write_runs_subsequent_writes_within_window_skip_and_expired_writes_resume() {
        let debounce = LastUsedTouchDebounce::new(Duration::from_secs(30), 64);
        let t0 = Instant::now();

        // First touch for a key always runs immediately.
        let first = debounce.try_acquire("key-1".to_owned(), t0);
        assert_eq!(first, Some(t0));

        // Burst of 99 repeats within the 30 s window are debounced.
        for ms in 1..100 {
            let at = t0 + Duration::from_millis(ms);
            assert_eq!(debounce.try_acquire("key-1".to_owned(), at), None);
        }
        assert_eq!(
            debounce.try_acquire("key-1".to_owned(), t0 + Duration::from_secs(29)),
            None
        );

        // Distinct key is unaffected and writes immediately.
        let t_other = t0 + Duration::from_secs(1);
        assert_eq!(
            debounce.try_acquire("key-2".to_owned(), t_other),
            Some(t_other)
        );

        // Once the window elapses, the key writes again.
        let t_expired = t0 + Duration::from_secs(30);
        assert_eq!(
            debounce.try_acquire("key-1".to_owned(), t_expired),
            Some(t_expired)
        );
    }

    #[test]
    fn failed_or_timed_out_touch_releases_slot_for_immediate_retry() {
        let debounce = LastUsedTouchDebounce::new(Duration::from_secs(30), 64);
        let t0 = Instant::now();

        let stamp = debounce.try_acquire("key-1".to_owned(), t0).unwrap();
        assert_eq!(
            debounce.try_acquire("key-1".to_owned(), t0 + Duration::from_millis(5)),
            None
        );

        // Releasing with a stale stamp does not clear a newer entry.
        debounce.release_if_matching(&"key-1".to_owned(), t0 + Duration::from_millis(1));
        assert_eq!(
            debounce.try_acquire("key-1".to_owned(), t0 + Duration::from_millis(10)),
            None
        );

        // Releasing with the matching stamp allows immediate retry.
        debounce.release_if_matching(&"key-1".to_owned(), stamp);
        let t_retry = t0 + Duration::from_millis(20);
        assert_eq!(
            debounce.try_acquire("key-1".to_owned(), t_retry),
            Some(t_retry)
        );
    }

    #[test]
    fn capacity_remains_strictly_bounded_by_evicting_expired_then_oldest() {
        let debounce = LastUsedTouchDebounce::new(Duration::from_secs(30), 4);
        let t0 = Instant::now();

        for i in 0..4 {
            assert!(
                debounce
                    .try_acquire(format!("key-{i}"), t0 + Duration::from_secs(i))
                    .is_some()
            );
        }
        assert_eq!(debounce.len(), 4);

        // Inserting a 5th active key evicts the oldest (key-0) while keeping len <= 4.
        let t_fifth = t0 + Duration::from_secs(10);
        assert!(debounce.try_acquire("key-4".to_owned(), t_fifth).is_some());
        assert_eq!(debounce.len(), 4);
        // Most recent keys remain debounced; oldest was evicted.
        assert_eq!(debounce.try_acquire("key-3".to_owned(), t_fifth), None);
        assert!(debounce.try_acquire("key-0".to_owned(), t_fifth).is_some());
        assert_eq!(debounce.len(), 4);

        // After expiry, a single new insert sweeps expired entries rather than growing.
        let t_later = t0 + Duration::from_secs(60);
        assert!(
            debounce
                .try_acquire("key-fresh".to_owned(), t_later)
                .is_some()
        );
        assert_eq!(debounce.len(), 1);
    }

    #[tokio::test]
    async fn pool_scoped_key_shares_cloned_pool_and_isolates_distinct_pools() {
        let pool_a = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://synthetic:synthetic@127.0.0.1:1/db_a")
            .unwrap();
        let pool_a_clone = pool_a.clone();
        let pool_b = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://synthetic:synthetic@127.0.0.1:1/db_b")
            .unwrap();

        assert_eq!(
            PoolScopedKey::new(&pool_a, "ak-1"),
            PoolScopedKey::new(&pool_a_clone, "ak-1")
        );
        assert_ne!(
            PoolScopedKey::new(&pool_a, "ak-1"),
            PoolScopedKey::new(&pool_b, "ak-1")
        );
    }
}
