//! Eviction victim selection and CoW standby RSS accounting helpers for
//! [`crate::hosted_guest::HostedGuestVmmBackend`] (#8109).

use std::cmp::Reverse;

use crate::memory_budget::idle_warm_slot_footprint_mib;
use crate::vmm::WarmStandbyEvictionPreserve;

/// Metadata for a single warm-pool queue used to pick idle eviction victims
/// without holding any async lock across process teardown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WarmQueueEvictionCandidate<K> {
    pub key: K,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub is_custom_oci: bool,
    pub image_ref: Option<String>,
    pub nested_kvm: bool,
    pub ready_count: usize,
}

impl<K> WarmQueueEvictionCandidate<K> {
    fn matches_preserve(&self, preserve: &WarmStandbyEvictionPreserve) -> bool {
        self.vcpus == preserve.vcpus
            && self.memory_mib == preserve.memory_mib
            && self.disk_gib == preserve.disk_gib
            && self.image_ref == preserve.image_ref
            && self.nested_kvm == preserve.nested_kvm
    }
}

/// Choose an ordered list of queue keys to pop idle warm standbys from until at
/// least `target_reclaim_mib` is reclaimed (or no evictable idle standbys remain).
///
/// Eviction priority:
/// 1. Non-matching custom OCI standbys first (largest nominal shape first).
/// 2. Non-matching default-image standbys (largest nominal shape first).
/// 3. Excess slots of a `preserve` shape only while leaving at least 1 ready
///    standby intact so a matching warm claim keeps its hit.
pub(crate) fn select_idle_eviction_keys<K: Clone>(
    candidates: &[WarmQueueEvictionCandidate<K>],
    target_reclaim_mib: u32,
    preserve: Option<&WarmStandbyEvictionPreserve>,
    per_vm_overhead_mib: u32,
    cow_working_set_mib: u32,
) -> Vec<(K, u32)> {
    if target_reclaim_mib == 0 {
        return Vec::new();
    }

    let mut ordered: Vec<&WarmQueueEvictionCandidate<K>> = candidates
        .iter()
        .filter(|candidate| candidate.ready_count > 0)
        .collect();

    ordered.sort_by_key(|candidate| {
        let is_preserved = preserve.is_some_and(|p| candidate.matches_preserve(p));
        (
            is_preserved,
            !candidate.is_custom_oci,
            Reverse(candidate.memory_mib),
            Reverse(candidate.vcpus),
            Reverse(candidate.ready_count),
        )
    });

    let mut picks = Vec::new();
    let mut reclaimed_mib = 0_u32;

    for candidate in ordered {
        let is_preserved = preserve.is_some_and(|p| candidate.matches_preserve(p));
        let evictable = if is_preserved {
            candidate.ready_count.saturating_sub(1)
        } else {
            candidate.ready_count
        };
        if evictable == 0 {
            continue;
        }
        let slot_mib = idle_warm_slot_footprint_mib(
            candidate.memory_mib,
            per_vm_overhead_mib,
            cow_working_set_mib,
        );
        for _ in 0..evictable {
            picks.push((candidate.key.clone(), slot_mib));
            reclaimed_mib = reclaimed_mib.saturating_add(slot_mib);
            if reclaimed_mib >= target_reclaim_mib {
                return picks;
            }
        }
    }

    picks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_prefers_non_matching_oci_then_largest_shapes_and_preserves_one_matching_slot() {
        let candidates = vec![
            WarmQueueEvictionCandidate {
                key: "default-1g",
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: 120,
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: false,
                ready_count: 2,
            },
            WarmQueueEvictionCandidate {
                key: "default-16g",
                vcpus: 8,
                memory_mib: 16_384,
                disk_gib: 120,
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: false,
                ready_count: 2,
            },
            WarmQueueEvictionCandidate {
                key: "oci-8g",
                vcpus: 4,
                memory_mib: 8_192,
                disk_gib: 120,
                is_custom_oci: true,
                image_ref: Some("ubuntu:24.04".into()),
                nested_kvm: false,
                ready_count: 1,
            },
        ];
        let preserve = WarmStandbyEvictionPreserve {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 120,
            image_ref: None,
            nested_kvm: false,
        };

        // Request 800 MiB -> needs 4 slots (4 * 224 = 896 MiB):
        // 1) oci-8g (224), 2-3) default-1g x2 (672), 4) 1 of 2 default-16g (896),
        // leaving 1 default-16g slot preserved for the claiming create.
        let picks = select_idle_eviction_keys(&candidates, 800, Some(&preserve), 128, 96);
        let keys: Vec<&str> = picks.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec!["oci-8g", "default-1g", "default-1g", "default-16g"]
        );

        // Requesting even more still never evicts the last preserved matching slot.
        let all_picks = select_idle_eviction_keys(&candidates, 10_000, Some(&preserve), 128, 96);
        assert_eq!(all_picks.len(), 4);
    }

    #[test]
    fn eviction_without_preserve_evicts_all_idle_slots_largest_first() {
        let candidates = vec![
            WarmQueueEvictionCandidate {
                key: "default-1g",
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: 120,
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: false,
                ready_count: 1,
            },
            WarmQueueEvictionCandidate {
                key: "default-16g",
                vcpus: 8,
                memory_mib: 16_384,
                disk_gib: 120,
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: false,
                ready_count: 1,
            },
        ];
        let picks = select_idle_eviction_keys(&candidates, 200, None, 128, 96);
        assert_eq!(picks, vec![("default-16g", 224)]);
    }
}
