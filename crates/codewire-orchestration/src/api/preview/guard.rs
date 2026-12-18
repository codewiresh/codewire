//! Concurrency shedding and short-TTL route lookup caching for the preview
//! proxy so a viral or hostile `*.cwpreview.sh` host cannot saturate
//! orchestration's shared Postgres pool or control-plane workers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::error_page::PreviewFailure;
use super::{PreviewHostMatch, PreviewTarget, PreviewTargetError};

/// Maximum concurrent in-flight preview requests across all preview hosts on
/// one orchestration replica.
pub(super) const MAX_CONCURRENT_PREVIEW_REQUESTS: usize = 128;
/// Maximum concurrent in-flight preview requests allowed for a single preview
/// host so one busy preview cannot consume every slot.
pub(super) const MAX_CONCURRENT_PREVIEW_PER_HOST: usize = 32;
/// How long a preview target DB lookup is reused before re-querying Postgres.
pub(super) const TARGET_CACHE_TTL: Duration = Duration::from_secs(5);
/// Maximum cached preview route entries kept per orchestration replica.
pub(super) const TARGET_CACHE_MAX: usize = 2_048;

#[derive(Clone)]
pub(super) struct PreviewConcurrencyLimiter {
    global: Arc<Semaphore>,
    per_host: Arc<Mutex<HashMap<String, usize>>>,
    max_per_host: usize,
}

impl PreviewConcurrencyLimiter {
    pub(super) fn new(max_global: usize, max_per_host: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global.max(1))),
            per_host: Arc::new(Mutex::new(HashMap::new())),
            max_per_host: max_per_host.max(1),
        }
    }

    pub(super) fn try_acquire(&self, host: &str) -> Option<PreviewSlotGuard> {
        let global_permit = self.global.clone().try_acquire_owned().ok()?;
        let key = host.to_ascii_lowercase();
        let mut counts = self.per_host.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key.clone()).or_insert(0);
        if *count >= self.max_per_host {
            if *count == 0 {
                counts.remove(&key);
            }
            return None;
        }
        *count += 1;
        Some(PreviewSlotGuard {
            _global: global_permit,
            per_host: Arc::clone(&self.per_host),
            host: key,
        })
    }
}

impl Default for PreviewConcurrencyLimiter {
    fn default() -> Self {
        Self::new(
            MAX_CONCURRENT_PREVIEW_REQUESTS,
            MAX_CONCURRENT_PREVIEW_PER_HOST,
        )
    }
}

pub(super) struct PreviewSlotGuard {
    _global: OwnedSemaphorePermit,
    per_host: Arc<Mutex<HashMap<String, usize>>>,
    host: String,
}

impl Drop for PreviewSlotGuard {
    fn drop(&mut self) {
        let mut counts = self.per_host.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.host) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.host);
            }
        }
    }
}

#[derive(Clone)]
enum CachedPreviewLookup {
    Target(PreviewTarget),
    NotFound,
    Failure(PreviewFailure),
}

impl CachedPreviewLookup {
    fn into_result(self) -> Result<PreviewTarget, PreviewTargetError> {
        match self {
            Self::Target(target) => Ok(target),
            Self::NotFound => Err(PreviewTargetError::NotFound),
            Self::Failure(failure) => Err(PreviewTargetError::Failure(failure)),
        }
    }
}

type PreviewTargetKey = (String, String, String);
type PreviewTargetCacheMap = HashMap<PreviewTargetKey, (CachedPreviewLookup, Instant)>;

#[derive(Clone)]
pub(super) struct PreviewTargetCache {
    entries: Arc<Mutex<PreviewTargetCacheMap>>,
    ttl: Duration,
    max_entries: usize,
}

impl PreviewTargetCache {
    pub(super) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    fn key(host_match: &PreviewHostMatch) -> (String, String, String) {
        (
            host_match.org_id.clone(),
            host_match.label.clone(),
            host_match.env_prefix.clone(),
        )
    }

    pub(super) fn get(
        &self,
        host_match: &PreviewHostMatch,
    ) -> Option<Result<PreviewTarget, PreviewTargetError>> {
        let key = Self::key(host_match);
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let (cached, at) = entries.get(&key)?;
        if at.elapsed() < self.ttl {
            return Some(cached.clone().into_result());
        }
        entries.remove(&key);
        None
    }

    pub(super) fn insert(
        &self,
        host_match: &PreviewHostMatch,
        outcome: &Result<PreviewTarget, PreviewTargetError>,
    ) {
        let cached = match outcome {
            Ok(target) if target.state == "running" && !target.suspended && !target.hibernated => {
                CachedPreviewLookup::Target(target.clone())
            }
            // Do not cache non-running, suspended, or hibernated targets so
            // wake-on-access flows always observe fresh DB state immediately.
            Ok(_) => return,
            Err(PreviewTargetError::NotFound) => CachedPreviewLookup::NotFound,
            Err(PreviewTargetError::Failure(failure)) => CachedPreviewLookup::Failure(*failure),
            // Never cache transient DB errors.
            Err(PreviewTargetError::Internal) => return,
        };
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= self.max_entries {
            entries.retain(|_, (_, at)| at.elapsed() < self.ttl);
            if entries.len() >= self.max_entries {
                entries.clear();
            }
        }
        entries.insert(Self::key(host_match), (cached, Instant::now()));
    }
}

impl Default for PreviewTargetCache {
    fn default() -> Self {
        Self::new(TARGET_CACHE_TTL, TARGET_CACHE_MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host_match(label: &str) -> PreviewHostMatch {
        PreviewHostMatch {
            org_id: "org-1".to_owned(),
            label: label.to_owned(),
            env_prefix: "env-abcd".to_owned(),
        }
    }

    fn sample_target(state: &str, suspended: bool, hibernated: bool) -> PreviewTarget {
        PreviewTarget {
            port_id: "port-1".to_owned(),
            port: 3000,
            env_id: "env-abcd1234".to_owned(),
            access: "public".to_owned(),
            created_by: "user-1".to_owned(),
            state: state.to_owned(),
            suspended,
            hibernated,
            pod_ip: "10.0.0.5".to_owned(),
            namespace: "sandboxes".to_owned(),
            isolation_tier: "standard".to_owned(),
            org_admits_streams: true,
        }
    }

    #[test]
    fn concurrency_limiter_enforces_per_host_and_global_caps_and_releases_on_drop() {
        let limiter = PreviewConcurrencyLimiter::new(3, 2);

        let g1 = limiter.try_acquire("App-A.cwpreview.sh").expect("slot 1");
        let g2 = limiter.try_acquire("app-a.cwpreview.sh").expect("slot 2");
        assert!(
            limiter.try_acquire("app-a.cwpreview.sh").is_none(),
            "per-host cap must reject 3rd concurrent request for same host"
        );

        let g3 = limiter
            .try_acquire("app-b.cwpreview.sh")
            .expect("other host gets remaining global slot");
        assert!(
            limiter.try_acquire("app-c.cwpreview.sh").is_none(),
            "global cap must reject 4th concurrent request across hosts"
        );

        drop(g1);
        let g4 = limiter
            .try_acquire("app-a.cwpreview.sh")
            .expect("dropping slot releases per-host and global capacity");
        drop((g2, g3, g4));
        assert!(
            limiter
                .per_host
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "zero-count host entries must be pruned on drop"
        );
    }

    #[test]
    fn target_cache_caches_running_and_not_found_but_skips_waking_and_internal() {
        let cache = PreviewTargetCache::new(Duration::from_secs(5), 2);
        let m1 = sample_host_match("web");
        let m2 = sample_host_match("missing");
        let m3 = sample_host_match("hibernated");

        cache.insert(&m1, &Ok(sample_target("running", false, false)));
        assert!(matches!(cache.get(&m1), Some(Ok(t)) if t.port == 3000));

        cache.insert(&m2, &Err(PreviewTargetError::NotFound));
        assert!(matches!(
            cache.get(&m2),
            Some(Err(PreviewTargetError::NotFound))
        ));

        cache.insert(&m3, &Ok(sample_target("stopped", false, true)));
        assert!(
            cache.get(&m3).is_none(),
            "hibernated targets must bypass cache"
        );

        cache.insert(&m3, &Ok(sample_target("running", true, false)));
        assert!(
            cache.get(&m3).is_none(),
            "suspended targets must bypass cache"
        );

        cache.insert(&m3, &Err(PreviewTargetError::Internal));
        assert!(
            cache.get(&m3).is_none(),
            "internal DB errors must never be cached"
        );

        // Inserting a 3rd entry past max_entries=2 bounds memory without panicking.
        let m4 = sample_host_match("extra");
        cache.insert(&m4, &Err(PreviewTargetError::NotFound));
        assert!(matches!(
            cache.get(&m4),
            Some(Err(PreviewTargetError::NotFound))
        ));
    }

    #[test]
    fn target_cache_expires_entries_after_ttl() {
        let cache = PreviewTargetCache::new(Duration::from_millis(10), 16);
        let m1 = sample_host_match("web");
        cache.insert(&m1, &Ok(sample_target("running", false, false)));
        assert!(cache.get(&m1).is_some());
        std::thread::sleep(Duration::from_millis(20));
        assert!(cache.get(&m1).is_none());
    }
}
