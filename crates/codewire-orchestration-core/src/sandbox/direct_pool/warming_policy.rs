//! Warming-slot stuck-age and fair-share refill planning for the direct
//! warm-Pod pool reconciler.

use std::time::Duration;

use k8s_openapi::api::core::v1::{ContainerStatus, PersistentVolumeClaim, Pod};

/// A warming slot that never becomes Ready within this window is drained and replaced.
pub(super) const WARMING_STUCK_AGE: Duration = Duration::from_secs(5 * 60);

/// A warming slot still waiting on CSI PVC provisioning (`Pending` Pod with an
/// unbound PVC) gets a wider window exceeding two 3-minute CSI CreateVolume
/// attempts so burst storage retries finish instead of triggering a
/// create/delete thrash loop.
pub(super) const WARMING_PVC_PROVISIONING_STUCK_AGE: Duration = Duration::from_secs(8 * 60);

/// Hard upper bound for a warming slot whose PVC is already `Bound` and whose
/// Pod is actively progressing (`PodScheduled=True`, `Initialized=True`,
/// `ContainerCreating`/`PodInitializing`, or `Running` before `Ready`).
/// Exceeds `WARMING_PVC_PROVISIONING_STUCK_AGE` so a PVC that binds after 5–8m
/// under storage contention is not immediately reaped into a thrashing loop,
/// while still reaping genuinely wedged Pods.
pub(super) const WARMING_BOUND_STARTING_STUCK_AGE: Duration = Duration::from_secs(10 * 60);

const PROGRESSING_WAITING_REASONS: [&str; 2] = ["ContainerCreating", "PodInitializing"];

fn container_has_crash_loop_or_restarts(status: &ContainerStatus) -> bool {
    if status.restart_count > 0 {
        return true;
    }
    status
        .state
        .as_ref()
        .and_then(|s| s.waiting.as_ref())
        .and_then(|w| w.reason.as_deref())
        == Some("CrashLoopBackOff")
}

fn pod_has_crash_loop_or_restarts(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    status
        .init_container_statuses
        .as_deref()
        .into_iter()
        .flatten()
        .chain(status.container_statuses.as_deref().into_iter().flatten())
        .any(container_has_crash_loop_or_restarts)
}

fn container_is_starting_or_running(status: &ContainerStatus) -> bool {
    let Some(state) = status.state.as_ref() else {
        return false;
    };
    if state.running.is_some() {
        return true;
    }
    state
        .waiting
        .as_ref()
        .and_then(|w| w.reason.as_deref())
        .is_some_and(|reason| PROGRESSING_WAITING_REASONS.contains(&reason))
}

fn pod_is_progressing_on_bound_pvc(pod: &Pod) -> bool {
    if pod_is_unschedulable(pod) || pod_has_crash_loop_or_restarts(pod) {
        return false;
    }
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if status.phase.as_deref() == Some("Running") {
        return true;
    }
    if !status.phase.as_deref().is_none_or(|p| p == "Pending") {
        return false;
    }
    let condition_progressing = status
        .conditions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|c| matches!(c.type_.as_str(), "PodScheduled" | "Initialized") && c.status == "True");
    if condition_progressing {
        return true;
    }
    status
        .init_container_statuses
        .as_deref()
        .into_iter()
        .flatten()
        .chain(status.container_statuses.as_deref().into_iter().flatten())
        .any(container_is_starting_or_running)
}

pub(super) fn warming_slot_stuck_age(pod: &Pod, pvc: &PersistentVolumeClaim) -> Duration {
    if pod_is_unschedulable(pod) || pod_has_crash_loop_or_restarts(pod) {
        return WARMING_STUCK_AGE;
    }
    let pod_pending = pod
        .status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .is_none_or(|p| p == "Pending");
    let pvc_bound = pvc
        .status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .is_some_and(|p| p == "Bound");
    if pvc_bound && pod_is_progressing_on_bound_pvc(pod) {
        WARMING_BOUND_STARTING_STUCK_AGE
    } else if pod_pending && !pvc_bound {
        WARMING_PVC_PROVISIONING_STUCK_AGE
    } else {
        WARMING_STUCK_AGE
    }
}

/// Distribute `budget` new warming slots fairly across pools with deficits
/// (`active < target`) while preventing any single depleted shape from
/// starving other deficit shapes when the global warming cap is saturated.
///
/// Each deficit pool receives a guaranteed fair-share warming floor
/// (`max(1, total_deficit_warming / (2 * deficit_pools))`, capped at its own
/// remaining need) before remaining slots follow the priority order:
/// 1. empty pools (`planned_active == 0`) first so no pool stays empty;
/// 2. lowest fill ratio (`planned_active / target`) via exact integer cross-product;
/// 3. smallest target (breaks ties in favor of smaller pools on cold start);
/// 4. original pool index for determinism.
pub(super) fn plan_fair_refill_indices_with_warming(
    demands: &[(usize, usize)],
    in_flight_warming: &[usize],
    budget: usize,
) -> Vec<usize> {
    if budget == 0 || demands.is_empty() {
        return Vec::new();
    }
    let mut planned_active: Vec<usize> = demands.iter().map(|(active, _)| *active).collect();
    let mut planned_warming: Vec<usize> = demands
        .iter()
        .enumerate()
        .map(|(idx, _)| in_flight_warming.get(idx).copied().unwrap_or(0))
        .collect();

    let deficit_pool_count = demands
        .iter()
        .filter(|&&(active, target)| active < target)
        .count();
    if deficit_pool_count == 0 {
        return Vec::new();
    }
    let deficit_in_flight_warming: usize = demands
        .iter()
        .enumerate()
        .filter(|&(_, &(active, target))| active < target)
        .map(|(idx, _)| planned_warming[idx])
        .sum();
    let total_warming = deficit_in_flight_warming.saturating_add(budget);
    let base_floor = if deficit_pool_count <= 1 {
        0
    } else {
        (total_warming / (2 * deficit_pool_count)).max(1)
    };
    let pool_floor: Vec<usize> = demands
        .iter()
        .enumerate()
        .map(|(idx, &(active, target))| {
            let deficit = target.saturating_sub(active);
            if deficit == 0 {
                0
            } else {
                base_floor.min(planned_warming[idx].saturating_add(deficit))
            }
        })
        .collect();

    let mut queue = Vec::with_capacity(budget);
    for step in 0..budget {
        let remaining_budget = budget - step;
        let unmet_floor_total: usize = demands
            .iter()
            .enumerate()
            .filter(|&(idx, &(_, target))| planned_active[idx] < target)
            .map(|(idx, _)| pool_floor[idx].saturating_sub(planned_warming[idx]))
            .sum();
        let restrict_to_unmet_floor = remaining_budget <= unmet_floor_total;

        let best = demands
            .iter()
            .enumerate()
            .filter(|&(idx, &(_, target))| {
                planned_active[idx] < target
                    && (!restrict_to_unmet_floor || planned_warming[idx] < pool_floor[idx])
            })
            .min_by(|&(ia, &(_, ta)), &(ib, &(_, tb))| {
                let pa = planned_active[ia];
                let pb = planned_active[ib];
                (pa > 0)
                    .cmp(&(pb > 0))
                    .then_with(|| {
                        (pa as u128)
                            .saturating_mul(tb as u128)
                            .cmp(&(pb as u128).saturating_mul(ta as u128))
                    })
                    .then_with(|| ta.cmp(&tb))
                    .then_with(|| ia.cmp(&ib))
            })
            .map(|(idx, _)| idx);
        let Some(idx) = best else {
            break;
        };
        planned_active[idx] += 1;
        planned_warming[idx] += 1;
        queue.push(idx);
    }
    queue
}

#[cfg(test)]
pub(super) fn plan_fair_refill_indices(demands: &[(usize, usize)], budget: usize) -> Vec<usize> {
    plan_fair_refill_indices_with_warming(demands, &[], budget)
}

pub(super) fn pod_is_unschedulable(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_deref())
        .unwrap_or_default()
        .iter()
        .any(|c| {
            c.type_ == "PodScheduled"
                && c.status == "False"
                && c.reason.as_deref() == Some("Unschedulable")
        })
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{
        ContainerState, ContainerStateRunning, ContainerStateWaiting, ContainerStatus,
        PersistentVolumeClaimStatus, PodCondition, PodStatus,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
    use k8s_openapi::jiff::Timestamp;

    use super::*;

    fn pvc_with_phase(phase: &str) -> PersistentVolumeClaim {
        PersistentVolumeClaim {
            status: Some(PersistentVolumeClaimStatus {
                phase: Some(phase.to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn pod_with_status(created_at: Timestamp, status: PodStatus) -> Pod {
        Pod {
            metadata: ObjectMeta {
                creation_timestamp: Some(Time(created_at)),
                ..Default::default()
            },
            status: Some(status),
            ..Default::default()
        }
    }

    fn pod_older_than(pod: &Pod, now: Timestamp, max_age: Duration) -> bool {
        let Some(created) = pod.metadata.creation_timestamp.as_ref() else {
            return false;
        };
        let Ok(age): Result<Duration, _> = now.duration_since(created.0).try_into() else {
            return false;
        };
        age >= max_age
    }

    #[test]
    fn fair_refill_prevents_depleted_shape_from_starving_later_shapes_under_global_cap() {
        // Reproduces burst depletion where shape 0 (0/50) sits ahead of shape 1 (47/100)
        // in config order under a global warming cap (16) smaller than total deficit (103).
        let demands = [(0, 50), (47, 100)];
        let plan = plan_fair_refill_indices_with_warming(&demands, &[0, 0], 16);
        assert_eq!(plan.len(), 16);
        let shape0 = plan.iter().filter(|&&idx| idx == 0).count();
        let shape1 = plan.iter().filter(|&&idx| idx == 1).count();
        assert!(shape0 > shape1, "empty shape 0 must still get priority");
        assert!(
            shape1 >= 4,
            "later shape 1 with deficit 53 must not be starved (got {shape1})"
        );

        // Incremental pass: shape 0 already holds 15 in-flight warming slots while
        // shape 1 has 0 warming slots. The single freed warming slot must go to shape 1.
        let incremental =
            plan_fair_refill_indices_with_warming(&[(15, 50), (47, 100)], &[15, 0], 1);
        assert_eq!(incremental, vec![1]);
    }

    #[test]
    fn fair_refill_shares_saturated_cap_across_three_deficit_shapes() {
        // Three shapes with deficits exceeding the global cap (16): every shape
        // receives warming slots regardless of config order.
        let demands = [(0, 50), (10, 50), (47, 100)];
        let plan = plan_fair_refill_indices_with_warming(&demands, &[0, 0, 0], 16);
        assert_eq!(plan.len(), 16);
        let c0 = plan.iter().filter(|&&idx| idx == 0).count();
        let c1 = plan.iter().filter(|&&idx| idx == 1).count();
        let c2 = plan.iter().filter(|&&idx| idx == 2).count();
        assert!(c0 >= 2 && c1 >= 2 && c2 >= 2, "counts: {c0}, {c1}, {c2}");
        assert!(c0 >= c1 && c1 >= c2, "more depleted shapes get >= share");
    }

    #[test]
    fn bound_starting_warming_slot_is_not_reaped_past_initial_threshold_but_reaped_at_hard_bound() {
        let created = Timestamp::from_second(1_765_000_000).unwrap();
        let after_initial = Timestamp::from_second(1_765_000_000 + 360).unwrap(); // 6m (> 5m, < 10m)
        let at_hard_bound = Timestamp::from_second(1_765_000_000 + 600).unwrap(); // 10m (hard bound)
        let bound_pvc = pvc_with_phase("Bound");

        let container_creating = pod_with_status(
            created,
            PodStatus {
                phase: Some("Pending".to_owned()),
                container_statuses: Some(vec![ContainerStatus {
                    state: Some(ContainerState {
                        waiting: Some(ContainerStateWaiting {
                            reason: Some("ContainerCreating".to_owned()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );
        let scheduled_mounting = pod_with_status(
            created,
            PodStatus {
                phase: Some("Pending".to_owned()),
                conditions: Some(vec![PodCondition {
                    type_: "PodScheduled".to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );
        let initialized_pod = pod_with_status(
            created,
            PodStatus {
                phase: Some("Pending".to_owned()),
                conditions: Some(vec![PodCondition {
                    type_: "Initialized".to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );
        let running_not_ready = pod_with_status(
            created,
            PodStatus {
                phase: Some("Running".to_owned()),
                container_statuses: Some(vec![ContainerStatus {
                    state: Some(ContainerState {
                        running: Some(ContainerStateRunning::default()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );

        for pod in [
            &container_creating,
            &scheduled_mounting,
            &initialized_pod,
            &running_not_ready,
        ] {
            let stuck_age = warming_slot_stuck_age(pod, &bound_pvc);
            assert_eq!(stuck_age, WARMING_BOUND_STARTING_STUCK_AGE);
            assert!(
                !pod_older_than(pod, after_initial, stuck_age),
                "progressing Bound slot must not be reaped at 6m"
            );
            assert!(
                pod_older_than(pod, at_hard_bound, stuck_age),
                "wedged Bound slot must still be reaped at hard bound (10m)"
            );
        }
    }

    #[test]
    fn unschedulable_unprogressing_or_crashing_warming_slot_is_reaped_at_initial_threshold() {
        let created = Timestamp::from_second(1_765_000_000).unwrap();
        let after_initial = Timestamp::from_second(1_765_000_000 + 305).unwrap(); // 5m05s
        let bound_pvc = pvc_with_phase("Bound");
        let pending_pvc = pvc_with_phase("Pending");

        let unschedulable_pod = pod_with_status(
            created,
            PodStatus {
                phase: Some("Pending".to_owned()),
                conditions: Some(vec![PodCondition {
                    type_: "PodScheduled".to_owned(),
                    status: "False".to_owned(),
                    reason: Some("Unschedulable".to_owned()),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );
        let unprogressing_pending_pod = pod_with_status(
            created,
            PodStatus {
                phase: Some("Pending".to_owned()),
                ..Default::default()
            },
        );
        let crash_loop_pod = pod_with_status(
            created,
            PodStatus {
                phase: Some("Running".to_owned()),
                container_statuses: Some(vec![ContainerStatus {
                    restart_count: 2,
                    state: Some(ContainerState {
                        waiting: Some(ContainerStateWaiting {
                            reason: Some("CrashLoopBackOff".to_owned()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );

        for (pod, pvc) in [
            (&unschedulable_pod, &pending_pvc),
            (&unschedulable_pod, &bound_pvc),
            (&unprogressing_pending_pod, &bound_pvc),
            (&crash_loop_pod, &bound_pvc),
        ] {
            let stuck_age = warming_slot_stuck_age(pod, pvc);
            assert_eq!(stuck_age, WARMING_STUCK_AGE);
            assert!(
                pod_older_than(pod, after_initial, stuck_age),
                "unprogressing or crashing slot must be reaped past initial threshold"
            );
        }

        // Unbound PVC on a schedulable Pending Pod still gets the 8m provisioning window,
        // and transitioning to Bound + starting never drops the timeout downward.
        let provisioning_age = warming_slot_stuck_age(&unprogressing_pending_pod, &pending_pvc);
        assert_eq!(provisioning_age, WARMING_PVC_PROVISIONING_STUCK_AGE);
        assert!(WARMING_BOUND_STARTING_STUCK_AGE > provisioning_age);
    }
}
