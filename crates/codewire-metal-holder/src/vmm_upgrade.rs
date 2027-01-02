//! Bounded concurrency and automatic cgroup-headroom rollback tracker for
//! same-node in-place VMM upgrades on `cw-metal-holder` (#8109 Pillar 3).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::cgroup;
use crate::error::HolderError;
use crate::init_protocol::PersistedVmmUpgradeLease;
use crate::protocol::{
    DEFAULT_MAX_CONCURRENT_VMM_UPGRADES, DEFAULT_VM_MEMORY_HIGH_PERCENT, MAX_VMM_UPGRADE_LEASE_MS,
    MIN_VMM_UPGRADE_LEASE_MS,
};

struct ActiveVmmUpgradeLease {
    cgroup_path: Option<PathBuf>,
    baseline_memory_max_bytes: Option<u64>,
    baseline_memory_high_bytes: Option<u64>,
    deadline: Instant,
}

/// Tracks active same-node VMM upgrade leases inside `cw-metal-holder`,
/// enforcing the node-wide concurrency ceiling and rolling back temporary
/// cgroup memory headroom automatically on `Rollback`, VM exit, or lease
/// expiration (e.g., if `cw-metal-worker` crashes or times out mid-upgrade).
pub(crate) struct VmmUpgradeLeaseTracker {
    max_concurrent: usize,
    active: HashMap<String, ActiveVmmUpgradeLease>,
}

impl VmmUpgradeLeaseTracker {
    pub(crate) fn new(max_concurrent: usize) -> Self {
        Self {
            max_concurrent: max_concurrent.max(1),
            active: HashMap::new(),
        }
    }

    pub(crate) fn default_bounded() -> Self {
        Self::new(DEFAULT_MAX_CONCURRENT_VMM_UPGRADES)
    }

    pub(crate) fn set_max_concurrent(&mut self, max_concurrent: usize) {
        self.max_concurrent = max_concurrent.max(1);
    }

    pub(crate) fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Acquire a bounded concurrency slot for `vm_id`, temporarily raise its
    /// cgroup `memory.max` / `memory.high` by `extra_memory_bytes` (when
    /// `cgroup_path` is present and `extra_memory_bytes > 0`), and arm the
    /// automatic rollback deadline.
    pub(crate) fn begin(
        &mut self,
        vm_id: &str,
        cgroup_path: Option<&Path>,
        extra_memory_bytes: u64,
        timeout_ms: u64,
    ) -> Result<Option<u64>, HolderError> {
        if self.active.contains_key(vm_id) {
            return Err(HolderError::Busy(format!(
                "VM {vm_id} already has an in-place VMM upgrade in progress"
            )));
        }
        if self.active.len() >= self.max_concurrent {
            return Err(HolderError::Busy(format!(
                "holder VMM upgrade concurrency limit reached ({}/{})",
                self.active.len(),
                self.max_concurrent
            )));
        }

        let clamped_ms = timeout_ms.clamp(MIN_VMM_UPGRADE_LEASE_MS, MAX_VMM_UPGRADE_LEASE_MS);
        let now = Instant::now();
        let deadline = now
            .checked_add(Duration::from_millis(clamped_ms))
            .unwrap_or(now);

        let (baseline_max, baseline_high, effective_max) = match cgroup_path {
            Some(dir) if extra_memory_bytes > 0 => {
                let (cur_max, cur_high) = cgroup::read_vm_memory_limits(dir);
                let boosted_max = cur_max.map(|m| m.saturating_add(extra_memory_bytes));
                let boosted_high = boosted_max.map(|m| {
                    let computed =
                        (m.saturating_mul(DEFAULT_VM_MEMORY_HIGH_PERCENT) / 100) & !4095_u64;
                    if computed == 0 || computed > m {
                        m
                    } else {
                        computed
                    }
                });
                if boosted_max.is_some() {
                    cgroup::write_vm_memory_limits(dir, boosted_max, boosted_high)?;
                }
                (cur_max, cur_high, boosted_max)
            }
            Some(dir) => {
                let (cur_max, cur_high) = cgroup::read_vm_memory_limits(dir);
                (cur_max, cur_high, cur_max)
            }
            None => (None, None, None),
        };

        self.active.insert(
            vm_id.to_owned(),
            ActiveVmmUpgradeLease {
                cgroup_path: cgroup_path.map(Path::to_path_buf),
                baseline_memory_max_bytes: baseline_max,
                baseline_memory_high_bytes: baseline_high,
                deadline,
            },
        );
        Ok(effective_max)
    }

    /// Commit an active VMM upgrade lease, restoring baseline cgroup memory
    /// limits and freeing the concurrency slot.
    pub(crate) fn commit(&mut self, vm_id: &str) -> Result<Option<u64>, HolderError> {
        let Some(lease) = self.active.remove(vm_id) else {
            return Err(HolderError::InvalidRequest(format!(
                "VM {vm_id} has no active VMM upgrade lease to commit"
            )));
        };
        restore_lease_cgroup(&lease)?;
        Ok(lease.baseline_memory_max_bytes)
    }

    /// Idempotently roll back an active VMM upgrade lease (or succeed as a
    /// no-op if already rolled back / expired), restoring baseline cgroup
    /// memory limits and freeing the concurrency slot.
    pub(crate) fn rollback(&mut self, vm_id: &str) -> Result<(Option<u64>, bool), HolderError> {
        let Some(lease) = self.active.remove(vm_id) else {
            return Ok((None, false));
        };
        restore_lease_cgroup(&lease)?;
        Ok((lease.baseline_memory_max_bytes, true))
    }

    /// Release any active upgrade lease when a VM exits or begins teardown.
    pub(crate) fn on_vm_removed(&mut self, vm_id: &str) {
        if let Some(lease) = self.active.remove(vm_id) {
            // Best-effort restore: the cgroup is about to be removed anyway.
            let _ = restore_lease_cgroup(&lease);
        }
    }

    /// Earliest lease expiration deadline across all active upgrades.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.active.values().map(|lease| lease.deadline).min()
    }

    /// Serialize all active VMM upgrade leases deterministically for
    /// [`crate::init_protocol::HolderStateSnapshot`].
    pub(crate) fn snapshot_leases(&self) -> Vec<PersistedVmmUpgradeLease> {
        let now = Instant::now();
        let mut leases: Vec<PersistedVmmUpgradeLease> = self
            .active
            .iter()
            .map(|(vm_id, lease)| {
                let remaining_ms =
                    u64::try_from(lease.deadline.saturating_duration_since(now).as_millis())
                        .unwrap_or(MAX_VMM_UPGRADE_LEASE_MS)
                        .min(MAX_VMM_UPGRADE_LEASE_MS);
                PersistedVmmUpgradeLease {
                    vm_id: vm_id.clone(),
                    cgroup_path: lease.cgroup_path.clone(),
                    baseline_memory_max_bytes: lease.baseline_memory_max_bytes,
                    baseline_memory_high_bytes: lease.baseline_memory_high_bytes,
                    remaining_ms,
                }
            })
            .collect();
        leases.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        leases
    }

    /// Restore persisted VMM upgrade leases after PID 2 restart. Leases for
    /// VMs that are no longer live or have zero remaining time have their
    /// baseline cgroup limits restored immediately rather than staying active.
    /// Returns `true` if any lease was pruned or expired immediately.
    pub(crate) fn restore_leases(
        &mut self,
        leases: Vec<PersistedVmmUpgradeLease>,
        live_vm_ids: &HashSet<String>,
    ) -> bool {
        let now = Instant::now();
        let mut pruned_any = false;
        for persisted in leases {
            let lease = ActiveVmmUpgradeLease {
                cgroup_path: persisted.cgroup_path,
                baseline_memory_max_bytes: persisted.baseline_memory_max_bytes,
                baseline_memory_high_bytes: persisted.baseline_memory_high_bytes,
                deadline: now
                    .checked_add(Duration::from_millis(
                        persisted.remaining_ms.min(MAX_VMM_UPGRADE_LEASE_MS),
                    ))
                    .unwrap_or(now),
            };
            if !live_vm_ids.contains(&persisted.vm_id) || persisted.remaining_ms == 0 {
                pruned_any = true;
                if let Err(err) = restore_lease_cgroup(&lease) {
                    eprintln!(
                        "cw-metal-holder: restored VMM upgrade lease cleanup for {} failed: {err}",
                        persisted.vm_id
                    );
                }
                continue;
            }
            self.active.insert(persisted.vm_id, lease);
        }
        pruned_any
    }

    /// Roll back every upgrade lease whose timeout has elapsed so a crashed or
    /// timed-out worker never leaks elevated cgroup limits or concurrency slots.
    pub(crate) fn expire_overdue(&mut self) -> Vec<String> {
        if self.active.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let expired: Vec<String> = self
            .active
            .iter()
            .filter(|(_, lease)| now >= lease.deadline)
            .map(|(vm_id, _)| vm_id.clone())
            .collect();
        for vm_id in &expired {
            if let Some(lease) = self.active.remove(vm_id)
                && let Err(err) = restore_lease_cgroup(&lease)
            {
                eprintln!(
                    "cw-metal-holder: expired VMM upgrade rollback for {vm_id} failed to restore cgroup limits: {err}"
                );
            }
        }
        expired
    }
}

fn restore_lease_cgroup(lease: &ActiveVmmUpgradeLease) -> Result<(), HolderError> {
    if let Some(dir) = &lease.cgroup_path
        && dir.exists()
        && (lease.baseline_memory_max_bytes.is_some() || lease.baseline_memory_high_bytes.is_some())
    {
        cgroup::write_vm_memory_limits(
            dir,
            lease.baseline_memory_max_bytes,
            lease.baseline_memory_high_bytes,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_enforces_concurrency_limit_and_restores_cgroup_on_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let cg1 = dir.path().join("vm-1");
        let cg2 = dir.path().join("vm-2");
        std::fs::create_dir_all(&cg1).unwrap();
        std::fs::create_dir_all(&cg2).unwrap();
        let base_max: u64 = 2 * 1024 * 1024 * 1024;
        let base_high: u64 = (base_max * 95 / 100) & !4095;
        std::fs::write(cg1.join("memory.max"), format!("{base_max}\n")).unwrap();
        std::fs::write(cg1.join("memory.high"), format!("{base_high}\n")).unwrap();
        std::fs::write(cg2.join("memory.max"), format!("{base_max}\n")).unwrap();
        std::fs::write(cg2.join("memory.high"), format!("{base_high}\n")).unwrap();

        let mut tracker = VmmUpgradeLeaseTracker::new(1);
        let extra: u64 = 1024 * 1024 * 1024;
        let boosted = tracker
            .begin("vm-1", Some(&cg1), extra, 5_000)
            .expect("first upgrade lease should succeed");
        assert_eq!(boosted, Some(base_max + extra));
        assert_eq!(
            cgroup::read_vm_memory_limits(&cg1).0,
            Some(base_max + extra)
        );

        // Duplicate on same VM and concurrency overflow on second VM must reject with Busy.
        assert!(matches!(
            tracker.begin("vm-1", Some(&cg1), extra, 5_000),
            Err(HolderError::Busy(_))
        ));
        assert!(matches!(
            tracker.begin("vm-2", Some(&cg2), extra, 5_000),
            Err(HolderError::Busy(_))
        ));

        // Rollback restores baseline cgroup memory limits and frees the slot.
        let (restored, rolled_back) = tracker.rollback("vm-1").expect("rollback");
        assert!(rolled_back);
        assert_eq!(restored, Some(base_max));
        assert_eq!(
            cgroup::read_vm_memory_limits(&cg1),
            (Some(base_max), Some(base_high))
        );
        assert_eq!(tracker.active_count(), 0);

        // Second VM can now acquire the freed slot and commit cleanly.
        let _ = tracker
            .begin("vm-2", Some(&cg2), extra, 5_000)
            .expect("vm-2 should acquire freed slot");
        let committed = tracker.commit("vm-2").expect("commit vm-2");
        assert_eq!(committed, Some(base_max));
        assert_eq!(
            cgroup::read_vm_memory_limits(&cg2),
            (Some(base_max), Some(base_high))
        );
    }

    #[test]
    fn tracker_auto_rolls_back_expired_leases() {
        let dir = tempfile::tempdir().unwrap();
        let cg = dir.path().join("vm-exp");
        std::fs::create_dir_all(&cg).unwrap();
        let base_max: u64 = 1024 * 1024 * 1024;
        std::fs::write(cg.join("memory.max"), format!("{base_max}\n")).unwrap();
        std::fs::write(cg.join("memory.high"), format!("{base_max}\n")).unwrap();

        let mut tracker = VmmUpgradeLeaseTracker::new(2);
        let extra: u64 = 512 * 1024 * 1024;
        tracker
            .begin("vm-exp", Some(&cg), extra, MIN_VMM_UPGRADE_LEASE_MS)
            .expect("begin lease");
        // Force deadline into the past to test deterministic expiration without sleeping.
        tracker.active.get_mut("vm-exp").unwrap().deadline =
            Instant::now() - Duration::from_secs(1);

        let expired = tracker.expire_overdue();
        assert_eq!(expired, vec!["vm-exp".to_owned()]);
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(cgroup::read_vm_memory_limits(&cg).0, Some(base_max));
    }
}
