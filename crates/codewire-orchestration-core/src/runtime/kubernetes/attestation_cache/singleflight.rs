use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// Per-key async singleflight lock table backed by weak references so idle
/// keys are removed immediately on drop and cancelled leaders wake waiters
/// cleanly without leaking memory.
pub(super) struct SingleflightMap<K: Eq + Hash + Clone> {
    locks: Arc<Mutex<HashMap<K, Weak<tokio::sync::Mutex<()>>>>>,
}

impl<K: Eq + Hash + Clone> Default for SingleflightMap<K> {
    fn default() -> Self {
        Self {
            locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<K: Eq + Hash + Clone> SingleflightMap<K> {
    pub(super) fn acquire(&self, key: K) -> SingleflightLock<K> {
        let lock = {
            let mut map = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(key.clone(), Arc::downgrade(&fresh));
                fresh
            }
        };
        SingleflightLock {
            locks: Arc::clone(&self.locks),
            key,
            lock: Some(lock),
        }
    }

    #[cfg(test)]
    pub(super) fn tracked_key_count(&self) -> usize {
        self.locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

pub(super) struct SingleflightLock<K: Eq + Hash + Clone> {
    locks: Arc<Mutex<HashMap<K, Weak<tokio::sync::Mutex<()>>>>>,
    key: K,
    lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl<K: Eq + Hash + Clone> SingleflightLock<K> {
    pub(super) async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lock
            .as_ref()
            .expect("singleflight lock present until drop")
            .lock()
            .await
    }
}

impl<K: Eq + Hash + Clone> Drop for SingleflightLock<K> {
    fn drop(&mut self) {
        // Drop our strong Arc before checking strong_count under the map lock
        // so the last waiter removes the dead Weak entry without racing a
        // concurrent acquire.
        drop(self.lock.take());
        let mut map = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if map
            .get(&self.key)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            map.remove(&self.key);
        }
    }
}
