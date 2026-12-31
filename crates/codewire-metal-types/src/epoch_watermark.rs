//! Bounded monotonic migration-epoch watermark map with TTL/LRU eviction and
//! atomic disk persistence (#8109).
//!
//! Used by `MetalVmManager::fenced_epochs`, `InMemoryOverlayDataplane`,
//! `SessionRegistry`, and `MetalDriver` so epoch fencing survives worker
//! restarts while guaranteeing bounded memory across arbitrarily many
//! ephemeral VM lifecycles.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Default upper bound on tracked per-VM epoch watermarks.
pub const DEFAULT_MAX_EPOCH_WATERMARKS: usize = 16_384;

/// Default TTL (seconds) for inactive epoch watermarks (7 days).
pub const DEFAULT_EPOCH_WATERMARK_TTL_SECS: i64 = 7 * 24 * 3_600;

/// On-disk schema version for persisted fenced epoch watermarks.
const PERSISTED_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WatermarkEntry {
    epoch: u64,
    updated_at_unix_secs: i64,
    last_access_seq: u64,
}

/// Serializable entry for persisted epoch watermarks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedEpochWatermark {
    pub epoch: u64,
    pub updated_at_unix_secs: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedWatermarkFile {
    schema_version: u32,
    entries: BTreeMap<String, PersistedEpochWatermark>,
}

/// Bounded per-VM monotonic epoch watermark map with TTL expiration and LRU
/// eviction for unprotected entries.
#[derive(Clone, Debug)]
pub struct EpochWatermarkMap {
    entries: HashMap<String, WatermarkEntry>,
    max_entries: usize,
    ttl_secs: i64,
    access_seq: u64,
}

impl Default for EpochWatermarkMap {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_EPOCH_WATERMARKS,
            DEFAULT_EPOCH_WATERMARK_TTL_SECS,
        )
    }
}

impl EpochWatermarkMap {
    pub fn new(max_entries: usize, ttl_secs: i64) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            ttl_secs: ttl_secs.max(1),
            access_seq: 0,
        }
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.saturating_add(1);
        self.access_seq
    }

    fn is_expired(&self, entry: &WatermarkEntry, now_unix_secs: i64) -> bool {
        now_unix_secs.saturating_sub(entry.updated_at_unix_secs) > self.ttl_secs
    }

    /// Look up the monotonic watermark for `vm_id`, pruning it if expired
    /// (unless protected) and refreshing its LRU recency otherwise.
    pub fn get(&mut self, vm_id: &str, now_unix_secs: i64) -> Option<u64> {
        self.get_with_protected(vm_id, now_unix_secs, |_| false)
    }

    /// Like [`Self::get`], but never expires a key for which `is_protected`
    /// returns `true`.
    pub fn get_with_protected<F>(
        &mut self,
        vm_id: &str,
        now_unix_secs: i64,
        is_protected: F,
    ) -> Option<u64>
    where
        F: Fn(&str) -> bool,
    {
        let expired = self
            .entries
            .get(vm_id)
            .is_some_and(|e| !is_protected(vm_id) && self.is_expired(e, now_unix_secs));
        if expired {
            self.entries.remove(vm_id);
            return None;
        }
        let seq = self.next_seq();
        let entry = self.entries.get_mut(vm_id)?;
        entry.last_access_seq = seq;
        Some(entry.epoch)
    }

    /// Read-only watermark lookup without mutating LRU metadata.
    pub fn peek(&self, vm_id: &str, now_unix_secs: i64) -> Option<u64> {
        let entry = self.entries.get(vm_id)?;
        if self.is_expired(entry, now_unix_secs) {
            return None;
        }
        Some(entry.epoch)
    }

    /// Record `epoch` for `vm_id`, preserving monotonicity (`max(old, new)`)
    /// and bounding total map size via TTL expiration + LRU eviction.
    pub fn record(&mut self, vm_id: String, epoch: u64, now_unix_secs: i64) -> u64 {
        self.record_with_protected(vm_id, epoch, now_unix_secs, |_| false)
    }

    /// Like [`Self::record`], but never evicts entries where `is_protected`
    /// returns `true` (e.g. VMs with active overlay routes or open sessions).
    pub fn record_with_protected<F>(
        &mut self,
        vm_id: String,
        epoch: u64,
        now_unix_secs: i64,
        is_protected: F,
    ) -> u64
    where
        F: Fn(&str) -> bool,
    {
        let seq = self.next_seq();
        if let Some(existing) = self.entries.get_mut(&vm_id) {
            existing.epoch = existing.epoch.max(epoch);
            existing.updated_at_unix_secs = existing.updated_at_unix_secs.max(now_unix_secs);
            existing.last_access_seq = seq;
            return existing.epoch;
        }

        if self.entries.len() >= self.max_entries {
            self.prune_expired(now_unix_secs, &is_protected);
        }
        while self.entries.len() >= self.max_entries {
            let victim = self
                .entries
                .iter()
                .filter(|(k, _)| !is_protected(k.as_str()))
                .min_by_key(|(_, v)| (v.last_access_seq, v.updated_at_unix_secs))
                .map(|(k, _)| k.clone());
            let Some(victim_key) = victim else {
                // Every tracked entry is actively protected; allow temporary
                // growth above soft cap rather than losing live VM fencing.
                break;
            };
            self.entries.remove(&victim_key);
        }

        self.entries.insert(
            vm_id,
            WatermarkEntry {
                epoch,
                updated_at_unix_secs: now_unix_secs,
                last_access_seq: seq,
            },
        );
        epoch
    }

    /// Remove all expired entries that are not protected.
    pub fn prune_expired<F>(&mut self, now_unix_secs: i64, is_protected: &F)
    where
        F: Fn(&str) -> bool,
    {
        let ttl = self.ttl_secs;
        self.entries.retain(|k, v| {
            is_protected(k.as_str()) || now_unix_secs.saturating_sub(v.updated_at_unix_secs) <= ttl
        });
    }

    /// Export non-expired entries sorted by `vm_id` for atomic persistence.
    pub fn snapshot(&self, now_unix_secs: i64) -> BTreeMap<String, PersistedEpochWatermark> {
        self.entries
            .iter()
            .filter(|(_, v)| !self.is_expired(v, now_unix_secs))
            .map(|(k, v)| {
                (
                    k.clone(),
                    PersistedEpochWatermark {
                        epoch: v.epoch,
                        updated_at_unix_secs: v.updated_at_unix_secs,
                    },
                )
            })
            .collect()
    }

    /// Load a persisted fenced-epoch file if present. Missing files return an
    /// empty bounded map; corrupt files log a warning and return an empty map
    /// rather than bricking worker startup.
    pub fn load_persisted(
        path: &Path,
        max_entries: usize,
        ttl_secs: i64,
        now_unix_secs: i64,
    ) -> Self {
        let mut map = Self::new(max_entries, ttl_secs);
        let raw = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return map,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed reading persisted fenced epochs; starting with empty map"
                );
                return map;
            }
        };
        let parsed: PersistedWatermarkFile = match serde_json::from_slice(&raw) {
            Ok(file) => file,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed parsing persisted fenced epochs; starting with empty map"
                );
                return map;
            }
        };
        if parsed.schema_version != PERSISTED_SCHEMA_VERSION {
            tracing::warn!(
                path = %path.display(),
                schema_version = parsed.schema_version,
                expected = PERSISTED_SCHEMA_VERSION,
                "ignoring persisted fenced epochs with unsupported schema version"
            );
            return map;
        }
        // Sort newest-first so if a file has more entries than `max_entries`,
        // the most recently updated watermarks survive.
        let mut entries: Vec<(String, PersistedEpochWatermark)> =
            parsed.entries.into_iter().collect();
        entries.sort_by_key(|(_, v)| v.updated_at_unix_secs);
        for (vm_id, item) in entries {
            if now_unix_secs.saturating_sub(item.updated_at_unix_secs) <= map.ttl_secs {
                map.record(vm_id, item.epoch, item.updated_at_unix_secs);
            }
        }
        map
    }

    /// Persist all non-expired watermarks atomically (`0600` temp file +
    /// `sync_all` + `rename`) so worker restarts never lose fenced epochs.
    pub fn persist_atomic(&self, path: &Path, now_unix_secs: i64) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = PersistedWatermarkFile {
            schema_version: PERSISTED_SCHEMA_VERSION,
            entries: self.snapshot(now_unix_secs),
        };
        let bytes = serde_json::to_vec(&payload)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("fenced_epochs.json"),
            uuid::Uuid::new_v4().simple()
        );
        let tmp_path = path.with_file_name(tmp_name);
        let write_result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_lru_and_ttl_eviction_bound_memory() {
        let mut map = EpochWatermarkMap::new(3, 60);
        assert_eq!(map.record("vm-1".into(), 2, 100), 2);
        // Monotonic: lower epoch never rewinds.
        assert_eq!(map.record("vm-1".into(), 1, 101), 2);
        assert_eq!(map.record("vm-2".into(), 1, 102), 1);
        assert_eq!(map.record("vm-3".into(), 1, 103), 1);
        assert_eq!(map.len(), 3);

        // Touch vm-1 so vm-2 becomes LRU.
        assert_eq!(map.get("vm-1", 104), Some(2));
        // Inserting vm-4 must evict LRU vm-2 while keeping vm-1 and vm-3.
        assert_eq!(map.record("vm-4".into(), 5, 105), 5);
        assert_eq!(map.len(), 3);
        assert_eq!(map.get("vm-2", 106), None);
        assert_eq!(map.get("vm-1", 106), Some(2));
        assert_eq!(map.get("vm-3", 106), Some(1));
        assert_eq!(map.get("vm-4", 106), Some(5));

        // After TTL elapses (now > 105 + 60 = 165), entries expire cleanly.
        assert_eq!(map.get("vm-4", 170), None);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn protected_entries_are_never_evicted() {
        let mut map = EpochWatermarkMap::new(2, 60);
        map.record_with_protected("vm-active".into(), 3, 100, |k| k == "vm-active");
        map.record_with_protected("vm-idle".into(), 1, 101, |k| k == "vm-active");
        // Insert a third entry; vm-idle must be evicted, never vm-active.
        map.record_with_protected("vm-new".into(), 4, 102, |k| k == "vm-active");
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get_with_protected("vm-active", 500, |k| k == "vm-active"),
            Some(3)
        );
        assert_eq!(map.get("vm-idle", 102), None);
        assert_eq!(map.get("vm-new", 102), Some(4));
    }

    #[test]
    fn persist_and_reload_roundtrip_drops_expired_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control").join("fenced_epochs.json");

        let mut map = EpochWatermarkMap::new(16, 120);
        map.record("vm-old".into(), 2, 100);
        map.record("vm-fresh".into(), 4, 250);
        map.persist_atomic(&path, 260).unwrap();

        let reloaded = EpochWatermarkMap::load_persisted(&path, 16, 120, 260);
        assert_eq!(reloaded.peek("vm-old", 260), None);
        assert_eq!(reloaded.peek("vm-fresh", 260), Some(4));
    }
}
