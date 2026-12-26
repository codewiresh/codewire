//! Bounded LRU NVMe cache management for content-addressed golden snapshots
//! and cached custom OCI image disks in [`crate::hosted_guest`].

use std::collections::{BTreeSet, HashSet, VecDeque};

/// Maximum number of non-pinned content-addressed golden snapshots retained on
/// NVMe (default `16`, clamped `1..=64`).
pub const CW_METAL_GOLDEN_SNAPSHOT_MAX_ENTRIES_ENV: &str = "CW_METAL_GOLDEN_SNAPSHOT_MAX_ENTRIES";
pub(crate) const DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES: usize = 16;
pub(crate) const MAX_GOLDEN_SNAPSHOT_MAX_ENTRIES: usize = 64;

/// Maximum number of sealed custom OCI image disks retained on NVMe under
/// `<state_root>/oci-images` (default `32`, clamped `1..=128`).
pub const CW_METAL_OCI_IMAGE_CACHE_MAX_ENTRIES_ENV: &str = "CW_METAL_OCI_IMAGE_CACHE_MAX_ENTRIES";
pub(crate) const DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES: usize = 32;
pub(crate) const MAX_OCI_IMAGE_CACHE_MAX_ENTRIES: usize = 128;

/// Parse `CW_METAL_AUTO_GOLDEN_SNAPSHOT`: enabled by default so custom OCI
/// images and default shapes get sub-500ms CoW golden restores with 0 idle RAM,
/// unless explicitly disabled (`0`, `false`, `no`, `off`).
pub(crate) fn parse_auto_golden_snapshot_enabled(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

/// Parse a bounded cache entry ceiling from an optional env string.
pub(crate) fn parse_bounded_cache_max(raw: Option<&str>, default: usize, max: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default)
        .clamp(1, max)
}

/// Bounded LRU tracker for NVMe-cached content-addressed keys.
///
/// Pinned keys (such as configured default warm-pool shapes) never count
/// against `max_dynamic_entries` and are never evicted. Dynamic keys (such as
/// per-OCI-digest golden snapshots or cached OCI image disks) are ordered
/// least-recently-used at the front and most-recently-used at the back.
#[derive(Debug)]
pub(crate) struct BoundedLruKeys {
    max_dynamic_entries: usize,
    pinned: BTreeSet<String>,
    lru: VecDeque<String>,
}

impl BoundedLruKeys {
    pub(crate) fn new(max_dynamic_entries: usize) -> Self {
        Self {
            max_dynamic_entries: max_dynamic_entries.max(1),
            pinned: BTreeSet::new(),
            lru: VecDeque::new(),
        }
    }

    /// Pin a key so it is always retained and does not consume dynamic LRU budget.
    pub(crate) fn pin(&mut self, key: String) {
        self.lru.retain(|k| k != &key);
        self.pinned.insert(key);
    }

    /// Record a use or insertion of `key`, promoting it to most-recently-used
    /// if it is not pinned.
    pub(crate) fn touch(&mut self, key: &str) {
        if self.pinned.contains(key) {
            return;
        }
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.to_owned());
    }

    /// Remove a specific key from the dynamic LRU (e.g. on failed capture).
    pub(crate) fn remove(&mut self, key: &str) {
        self.lru.retain(|k| k != key);
    }

    /// Evict least-recently-used dynamic keys beyond `max_dynamic_entries`,
    /// skipping any key currently in `protected` (e.g. in-flight captures or
    /// pulls). Returns the evicted keys in eviction order.
    pub(crate) fn evict_excess(&mut self, protected: &HashSet<String>) -> Vec<String> {
        let mut evicted = Vec::new();
        let mut idx = 0;
        while self.lru.len() > self.max_dynamic_entries && idx < self.lru.len() {
            if protected.contains(&self.lru[idx]) {
                idx += 1;
                continue;
            }
            if let Some(key) = self.lru.remove(idx) {
                evicted.push(key);
            }
        }
        evicted
    }

    /// Snapshot the full set of retained keys (pinned + dynamic + protected)
    /// for directory pruning.
    pub(crate) fn keep_set(&self, protected: &HashSet<String>) -> BTreeSet<String> {
        let mut keep = self.pinned.clone();
        keep.extend(self.lru.iter().cloned());
        keep.extend(protected.iter().cloned());
        keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_golden_snapshot_defaults_enabled_and_honors_explicit_opt_out() {
        assert!(parse_auto_golden_snapshot_enabled(None));
        assert!(parse_auto_golden_snapshot_enabled(Some("")));
        assert!(parse_auto_golden_snapshot_enabled(Some("true")));
        assert!(parse_auto_golden_snapshot_enabled(Some("1")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("false")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("0")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("no")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("OFF")));
    }

    #[test]
    fn bounded_lru_evicts_oldest_dynamic_keys_and_preserves_pinned_and_protected() {
        let mut lru = BoundedLruKeys::new(2);
        lru.pin("pinned-default".to_owned());
        lru.touch("oci-a");
        lru.touch("oci-b");
        lru.touch("oci-c");
        // Promote oci-a so oci-b becomes the LRU victim.
        lru.touch("oci-a");

        let protected = HashSet::from(["oci-b".to_owned()]);
        // oci-b is protected (in-flight), so oci-c is evicted instead.
        let evicted = lru.evict_excess(&protected);
        assert_eq!(evicted, vec!["oci-c".to_owned()]);

        let keep = lru.keep_set(&protected);
        assert!(keep.contains("pinned-default"));
        assert!(keep.contains("oci-a"));
        assert!(keep.contains("oci-b"));
        assert!(!keep.contains("oci-c"));

        // Once oci-b is no longer protected, touching oci-d evicts oci-b.
        lru.touch("oci-d");
        let evicted2 = lru.evict_excess(&HashSet::new());
        assert_eq!(evicted2, vec!["oci-b".to_owned()]);
    }
}
