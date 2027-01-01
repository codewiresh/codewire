//! Universal XFS warm-pool shape collapsing, parallel refill concurrency
//! parsing, live `virtio-mem` claim resize, and eviction victim selection
//! helpers for [`crate::hosted_guest::HostedGuestVmmBackend`] (#8109, #9041).

use std::cmp::Reverse;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::cgroup::{CgroupHandle, CgroupManager};
use crate::ch_api;
use crate::error::WorkerError;
use crate::hosted_guest::{WarmPoolShape, WarmPoolTarget};
use crate::memory_budget::{idle_warm_slot_footprint_mib, proportional_vmm_overhead_mib};
use crate::types::VmResources;
use crate::vmm::WarmStandbyEvictionPreserve;

/// Base sparse virtual disk ceiling (GiB) for universal XFS warm standbys and
/// small shapes (#9109). Expands seamlessly on demand via Cloud Hypervisor
/// `vm.resize-disk` + guest online `resize2fs` up to
/// [`UNIVERSAL_WARM_POOL_MAX_DISK_GIB`] (120 GiB).
pub const UNIVERSAL_WARM_POOL_BASE_DISK_GIB: u32 = 32;

/// Maximum sparse virtual disk size (GiB) supported by grow-on-demand on a
/// universal XFS warm standby (120 GiB).
pub const UNIVERSAL_WARM_POOL_MAX_DISK_GIB: u32 = 120;

/// Cloud Hypervisor virtio-blk disk ID for the writable workspace disk
/// (`state.raw`, serial `CWSTATE1`).
pub const STATE_DISK_CH_ID: &str = "cw-state";

/// Compute the unified hosted `state.raw` byte size for `disk_gib`, including
/// Docker and root headroom so Cloud Hypervisor `vm.resize-disk` and guest
/// online `resize2fs` produce the exact length expected by
/// `PodSettings::unified_disk_bytes()` and live checkpoint restore admission.
pub(crate) const fn unified_state_disk_bytes(disk_gib: u32) -> u64 {
    codewire_local_vmm::pod_runtime::metal_guest::metal_unified_disk_bytes(disk_gib)
}

/// Canonical base shape for the universal XFS warm pool and golden snapshots.
/// Every standard Cloud Hypervisor VM boots with `max_vcpus = 32`,
/// `hotplug_method=virtio-mem,hotplug_size=31744M`, and a 32 GiB sparse
/// `state.raw`, allowing a single `1c/1G/32G` standby pool to satisfy any
/// standard shape up to `32c/32G/120G` on claim (#9041, #9109).
pub const UNIVERSAL_WARM_POOL_BASE_SHAPE: WarmPoolShape = WarmPoolShape {
    vcpus: 1,
    memory_mib: 1_024,
    disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
};

/// Maximum vCPUs supported by live CPU hotplug on a universal warm standby.
pub const UNIVERSAL_WARM_POOL_MAX_VCPUS: u32 = 32;

/// Maximum guest RAM (MiB) supported by `virtio-mem` hotplug on a universal
/// warm standby (32 GiB).
pub const UNIVERSAL_WARM_POOL_MAX_MEMORY_MIB: u32 = 32_768;

/// Optional env var configuring the bounded parallel warm-pool refill
/// semaphore width (default `6`, clamped `1..=8`).
pub const CW_METAL_WARM_POOL_REFILL_CONCURRENCY_ENV: &str = "CW_METAL_WARM_POOL_REFILL_CONCURRENCY";
pub(crate) const DEFAULT_WARM_POOL_REFILL_CONCURRENCY: usize = 6;
pub(crate) const MIN_WARM_POOL_REFILL_CONCURRENCY: usize = 1;
pub(crate) const MAX_WARM_POOL_REFILL_CONCURRENCY: usize = 8;

/// Timeout waiting for `PUT /api/v1/vm.resize` and guest `virtio_mem`
/// auto-online convergence on a universal warm-pool claim.
pub(crate) const UNIVERSAL_CLAIM_RESIZE_TIMEOUT: Duration = Duration::from_secs(5);

/// Parse `CW_METAL_WARM_POOL_REFILL_CONCURRENCY` (clamped `1..=8`, default `6`).
pub(crate) fn parse_warm_pool_refill_concurrency(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_WARM_POOL_REFILL_CONCURRENCY)
        .clamp(
            MIN_WARM_POOL_REFILL_CONCURRENCY,
            MAX_WARM_POOL_REFILL_CONCURRENCY,
        )
}

/// Returns `true` when `shape` can be satisfied by hotplugging vCPUs,
/// `virtio-mem` RAM, and grow-on-demand disk on top of
/// [`UNIVERSAL_WARM_POOL_BASE_SHAPE`].
pub const fn is_universal_warm_pool_eligible(shape: WarmPoolShape) -> bool {
    shape.vcpus >= UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus
        && shape.vcpus <= UNIVERSAL_WARM_POOL_MAX_VCPUS
        && shape.memory_mib >= UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib
        && shape.memory_mib <= UNIVERSAL_WARM_POOL_MAX_MEMORY_MIB
        && shape.disk_gib >= UNIVERSAL_WARM_POOL_BASE_DISK_GIB
        && shape.disk_gib <= UNIVERSAL_WARM_POOL_MAX_DISK_GIB
}

/// Map a requested shape to the canonical universal base shape when
/// `universal_enabled` is `true` and the shape fits within the universal
/// hotplug envelope; otherwise return `shape` unchanged.
pub const fn canonical_warm_pool_shape(
    shape: WarmPoolShape,
    universal_enabled: bool,
) -> WarmPoolShape {
    if universal_enabled && is_universal_warm_pool_eligible(shape) {
        UNIVERSAL_WARM_POOL_BASE_SHAPE
    } else {
        shape
    }
}

/// Collapse all universal-eligible configured warm-pool shape targets into a
/// single [`UNIVERSAL_WARM_POOL_BASE_SHAPE`] bucket whose `count` is the sum
/// of the collapsed buckets (clamped to `max_total`), preserving any
/// non-eligible targets unchanged.
pub(crate) fn collapse_universal_warm_pool_targets(
    targets: Vec<WarmPoolTarget>,
    universal_enabled: bool,
    max_total: usize,
) -> Vec<WarmPoolTarget> {
    if !universal_enabled {
        return targets;
    }
    let mut universal_count = 0_usize;
    let mut non_universal = Vec::new();
    for target in targets {
        if target.count == 0 {
            continue;
        }
        if is_universal_warm_pool_eligible(target.shape) {
            universal_count = universal_count.saturating_add(target.count);
        } else {
            non_universal.push(target);
        }
    }
    let mut out = Vec::with_capacity(non_universal.len() + usize::from(universal_count > 0));
    if universal_count > 0 {
        out.push(WarmPoolTarget {
            count: universal_count.min(max_total),
            shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
        });
    }
    out.extend(non_universal);
    out
}

/// Returns `true` when a standby booted at `standby_shape` can satisfy a
/// request for `(req_vcpus, req_memory_mib, req_disk_gib)`.
pub const fn standby_shape_satisfies_request(
    standby_shape: WarmPoolShape,
    universal_enabled: bool,
    req_vcpus: u32,
    req_memory_mib: u32,
    req_disk_gib: u32,
) -> bool {
    if universal_enabled
        && standby_shape.vcpus == UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus
        && standby_shape.memory_mib == UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib
        && standby_shape.disk_gib == UNIVERSAL_WARM_POOL_BASE_SHAPE.disk_gib
    {
        return req_vcpus >= UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus
            && req_vcpus <= UNIVERSAL_WARM_POOL_MAX_VCPUS
            && req_memory_mib >= UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib
            && req_memory_mib <= UNIVERSAL_WARM_POOL_MAX_MEMORY_MIB
            && req_disk_gib >= UNIVERSAL_WARM_POOL_BASE_DISK_GIB
            && req_disk_gib <= UNIVERSAL_WARM_POOL_MAX_DISK_GIB;
    }
    standby_shape.vcpus == req_vcpus
        && standby_shape.memory_mib == req_memory_mib
        && standby_shape.disk_gib == req_disk_gib
}

/// Trigger live vCPU/RAM hotplug (`PUT /api/v1/vm.resize`) and/or sparse
/// `cw-state` disk growth (`PUT /api/v1/vm.resize-disk`) on a claimed
/// universal standby (or canonical golden restore), returning the target RAM
/// bytes that still need `virtio-mem` convergence via
/// [`ch_api::wait_for_memory_actual_size`] (if RAM grew).
pub(crate) async fn trigger_standby_resize_for_claim(
    api_socket: &Path,
    base_shape: WarmPoolShape,
    target: VmResources,
    timeout: Duration,
) -> Result<Option<u64>, WorkerError> {
    let desired_vcpus = if target.vcpus != base_shape.vcpus {
        let vcpus_u8 = u8::try_from(target.vcpus).map_err(|_| {
            WorkerError::InvalidRequest(format!("vcpus {} exceeds u8 range", target.vcpus))
        })?;
        Some(vcpus_u8)
    } else {
        None
    };
    let desired_ram_bytes = if target.memory_mib != base_shape.memory_mib {
        Some(u64::from(target.memory_mib).saturating_mul(1024 * 1024))
    } else {
        None
    };
    let desired_disk_bytes = if target.disk_gib > base_shape.disk_gib {
        Some(unified_state_disk_bytes(target.disk_gib))
    } else {
        None
    };
    if desired_vcpus.is_none() && desired_ram_bytes.is_none() && desired_disk_bytes.is_none() {
        return Ok(None);
    }
    if desired_vcpus.is_some() || desired_ram_bytes.is_some() {
        ch_api::vm_resize(api_socket, desired_vcpus, desired_ram_bytes, timeout).await?;
    }
    if let Some(target_disk_bytes) = desired_disk_bytes {
        ch_api::vm_resize_disk(api_socket, STATE_DISK_CH_ID, target_disk_bytes, timeout).await?;
    }
    Ok(desired_ram_bytes.filter(|_| target.memory_mib > base_shape.memory_mib))
}

/// Hotplug vCPUs, `virtio-mem` RAM, and/or grow the sparse `cw-state` disk on
/// a claimed universal standby (or canonical golden restore) via Cloud
/// Hypervisor `PUT /api/v1/vm.resize` and `PUT /api/v1/vm.resize-disk`,
/// polling `GET /api/v1/vm.info` until `memory_actual_size` reflects the
/// requested guest RAM (#9041, #9109).
pub(crate) async fn resize_standby_for_claim(
    api_socket: &Path,
    base_shape: WarmPoolShape,
    target: VmResources,
    timeout: Duration,
) -> Result<(), WorkerError> {
    if let Some(target_ram_bytes) =
        trigger_standby_resize_for_claim(api_socket, base_shape, target, timeout).await?
    {
        ch_api::wait_for_memory_actual_size(api_socket, target_ram_bytes, timeout).await?;
    }
    Ok(())
}

/// Outcome of raising a standby's cgroup limits and firing `vm.resize` /
/// `vm.resize-disk` before `Activate` starts.
#[derive(Debug)]
pub(crate) struct TriggeredStandbyResize {
    pub updated_cgroup: Option<CgroupHandle>,
    pub pending_ram_bytes: Option<u64>,
}

/// Derive a [`CgroupHandle`] for a holder-backed warm-pool standby so
/// [`trigger_standby_cgroup_and_resize_for_claim`] delegates `UpdateCgroup` to
/// `cw-metal-holder` strictly before `PUT /api/v1/vm.resize` hotplugs guest
/// vCPUs and RAM (#9191).
pub(crate) fn standby_holder_cgroup_handle(
    holder_meta: Option<&crate::holder_client::HolderVmMetadata>,
    base_shape: WarmPoolShape,
) -> Option<CgroupHandle> {
    let path = holder_meta?.cgroup_path.clone()?;
    Some(CgroupHandle {
        path,
        cpu_quota_us: u64::from(base_shape.vcpus)
            .saturating_mul(crate::cgroup::DEFAULT_CPU_PERIOD_US),
        cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
        memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(base_shape.memory_mib),
        pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
    })
}

/// Update the standby's cgroup limits (off the Tokio reactor via
/// `spawn_blocking`) and fire `PUT /api/v1/vm.resize` + optional
/// `PUT /api/v1/vm.resize-disk` without yet blocking on guest `virtio-mem`
/// convergence, preserving the invariant that `memory.max`/`cpu.max` are
/// raised strictly before `vm.resize` hotplugs guest RAM (#9041, #9109).
pub(crate) async fn trigger_standby_cgroup_and_resize_for_claim(
    standby_cgroup: Option<CgroupHandle>,
    cgroup_manager: Option<Arc<dyn CgroupManager>>,
    api_socket: Option<&Path>,
    base_shape: WarmPoolShape,
    target: VmResources,
    timeout: Duration,
) -> Result<TriggeredStandbyResize, WorkerError> {
    let needs_compute_resize =
        target.vcpus != base_shape.vcpus || target.memory_mib != base_shape.memory_mib;
    let needs_disk_grow = target.disk_gib > base_shape.disk_gib;
    let updated_cgroup = if needs_compute_resize
        && let (Some(cg), Some(mgr)) = (standby_cgroup.as_ref(), cgroup_manager)
    {
        let cg_clone = cg.clone();
        let updated = tokio::task::spawn_blocking(move || mgr.update(&cg_clone, target))
            .await
            .map_err(|err| WorkerError::Cgroup(format!("standby cgroup update task failed: {err}")))
            .and_then(|res| res)?;
        Some(updated)
    } else {
        standby_cgroup
    };
    let pending_ram_bytes = if (needs_compute_resize || needs_disk_grow)
        && let Some(socket) = api_socket
    {
        trigger_standby_resize_for_claim(socket, base_shape, target, timeout).await?
    } else {
        None
    };
    Ok(TriggeredStandbyResize {
        updated_cgroup,
        pending_ram_bytes,
    })
}

#[derive(Debug)]
pub(crate) enum ClaimStandbyOverlapError<S, T> {
    Resize {
        standby: S,
        err: WorkerError,
    },
    Activate(WorkerError),
    MemoryConvergence {
        updated_cgroup: Option<CgroupHandle>,
        activated: T,
        err: WorkerError,
    },
}

/// Raise cgroup limits and trigger `PUT /api/v1/vm.resize` (+ optional
/// `PUT /api/v1/vm.resize-disk`) strictly before `Activate`, then overlap
/// `Activate` with `wait_for_memory_actual_size` while awaiting full
/// `virtio-mem` convergence before returning `Ready`.
///
/// Cancel-safety invariant:
/// - If `activate` fails first, `wait_mem` is dropped immediately so we never
///   wait out the 5 s convergence timeout after an activation error.
/// - If `wait_mem` fails first, `activate` is still awaited to completion so
///   its owned `standby` handle is never dropped without teardown; if
///   `activate` returned `Ok(activated)`, it is returned via
///   [`ClaimStandbyOverlapError::MemoryConvergence`] for caller teardown.
#[tracing::instrument(name = "metal_worker.warm_claim", level = "debug", skip_all)]
pub(crate) async fn claim_standby_trigger_then_overlap_activate<S, R, F, A, M, MFut, T>(
    standby: S,
    trigger_fut: R,
    activate: F,
    wait_mem: M,
) -> Result<(Option<CgroupHandle>, T), ClaimStandbyOverlapError<S, T>>
where
    R: std::future::Future<Output = Result<TriggeredStandbyResize, WorkerError>>,
    F: FnOnce(S) -> A,
    A: std::future::Future<Output = Result<T, WorkerError>>,
    M: FnOnce(u64) -> MFut,
    MFut: std::future::Future<Output = Result<(), WorkerError>>,
{
    let t_trigger = std::time::Instant::now();
    let TriggeredStandbyResize {
        updated_cgroup,
        pending_ram_bytes,
    } = match trigger_fut.await {
        Ok(triggered) => triggered,
        Err(err) => return Err(ClaimStandbyOverlapError::Resize { standby, err }),
    };
    let trigger_ms = t_trigger.elapsed().as_millis();
    let Some(target_ram_bytes) = pending_ram_bytes else {
        let activated = activate(standby)
            .await
            .map_err(ClaimStandbyOverlapError::Activate)?;
        return Ok((updated_cgroup, activated));
    };

    let t_overlap = std::time::Instant::now();
    let activate_fut = activate(standby);
    let mem_fut = wait_mem(target_ram_bytes);
    tokio::pin!(activate_fut);
    tokio::pin!(mem_fut);
    let (activated_res, mem_res) = tokio::select! {
        act = &mut activate_fut => {
            match act {
                Ok(activated) => (Ok(activated), mem_fut.await),
                Err(err) => {
                    return Err(ClaimStandbyOverlapError::Activate(err));
                }
            }
        }
        mem = &mut mem_fut => {
            (activate_fut.await, mem)
        }
    };
    let overlap_ms = t_overlap.elapsed().as_millis();
    tracing::debug!(
        trigger_ms,
        overlap_ms,
        target_ram_bytes,
        "warm-pool standby overlapped Activate + virtio-mem convergence finished"
    );
    let activated = activated_res.map_err(ClaimStandbyOverlapError::Activate)?;
    match mem_res {
        Ok(()) => Ok((updated_cgroup, activated)),
        Err(err) => Err(ClaimStandbyOverlapError::MemoryConvergence {
            updated_cgroup,
            activated,
            err,
        }),
    }
}

/// Resize a running Cloud Hypervisor VM in place, wait for guest `virtio-mem`
/// convergence on RAM grow, and sync supervisor metadata.
///
/// Once `PUT /api/v1/vm.resize` succeeds, Cloud Hypervisor has committed the
/// new guest RAM/vCPU configuration; a post-commit timeout or supervisor
/// metadata sync failure logs a warning and returns `Ok(())` so the caller
/// never rolls back cgroup `memory.max` under an already-grown guest.
pub(crate) async fn resize_live_vm_and_sync_supervisor<F, Fut>(
    vm_id: &str,
    api_socket: &Path,
    desired_vcpus: Option<u32>,
    desired_memory_mib: Option<u32>,
    timeout: Duration,
    sync_supervisor: F,
) -> Result<(), WorkerError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), WorkerError>>,
{
    let desired_vcpus_u8 = match desired_vcpus {
        Some(vcpus) => {
            if vcpus == 0 || vcpus > 256 {
                return Err(WorkerError::InvalidRequest(format!(
                    "vcpus {vcpus} must be in 1..=256"
                )));
            }
            Some(u8::try_from(vcpus).map_err(|_| {
                WorkerError::InvalidRequest(format!("vcpus {vcpus} exceeds u8 range"))
            })?)
        }
        None => None,
    };
    let desired_ram = match desired_memory_mib {
        Some(mib) => {
            if !(128..=1_048_576).contains(&mib) {
                return Err(WorkerError::InvalidRequest(format!(
                    "memory_mib {mib} must be in 128..=1048576"
                )));
            }
            Some(u64::from(mib).saturating_mul(1024 * 1024))
        }
        None => None,
    };
    if desired_vcpus_u8.is_none() && desired_ram.is_none() {
        return Ok(());
    }
    let prev_ram = if desired_ram.is_some() {
        ch_api::vm_info(api_socket, timeout)
            .await
            .ok()
            .and_then(|info| info.memory_actual_size)
    } else {
        None
    };
    ch_api::vm_resize(api_socket, desired_vcpus_u8, desired_ram, timeout).await?;
    if let Some(target_ram) = desired_ram
        && prev_ram.is_none_or(|prev| target_ram > prev)
        && let Err(err) = ch_api::wait_for_memory_actual_size(api_socket, target_ram, timeout).await
    {
        tracing::warn!(
            vm_id = %vm_id,
            target_ram_bytes = target_ram,
            error = %err,
            "Cloud Hypervisor vm.resize committed RAM grow but guest virtio-mem convergence timed out; keeping enlarged cgroup limit to avoid OOM"
        );
    }
    if let Err(err) = sync_supervisor().await {
        tracing::warn!(
            vm_id = %vm_id,
            ?desired_vcpus,
            ?desired_memory_mib,
            error = %err,
            "Cloud Hypervisor vm.resize committed but supervisor metadata sync failed; keeping resized state to avoid cgroup rollback OOM"
        );
    }
    Ok(())
}

/// Keep an in-flight warm-pool refill guard alive across the retry backoff
/// sleep so the refill loop does not spawn concurrent retries with no backoff
/// on persistent boot failures.
pub(crate) async fn hold_guard_through_backoff<G>(guard: G, backoff: Duration) {
    tokio::time::sleep(backoff).await;
    drop(guard);
}

/// Metadata for a single warm-pool queue used to pick idle eviction victims
/// without holding any async lock across process teardown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WarmQueueEvictionCandidate<K> {
    pub key: K,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub max_vcpus: Option<u32>,
    pub max_memory_mib: Option<u32>,
    pub max_disk_gib: Option<u32>,
    pub is_custom_oci: bool,
    pub image_ref: Option<String>,
    pub nested_kvm: bool,
    pub ready_count: usize,
}

impl<K> WarmQueueEvictionCandidate<K> {
    fn matches_preserve(&self, preserve: &WarmStandbyEvictionPreserve) -> bool {
        if self.image_ref != preserve.image_ref || self.nested_kvm != preserve.nested_kvm {
            return false;
        }
        let disk_ok = match self.max_disk_gib {
            Some(max_disk) => preserve.disk_gib >= self.disk_gib && preserve.disk_gib <= max_disk,
            None => self.disk_gib == preserve.disk_gib,
        };
        let vcpu_ok = match self.max_vcpus {
            Some(max_vcpus) => preserve.vcpus >= self.vcpus && preserve.vcpus <= max_vcpus,
            None => self.vcpus == preserve.vcpus,
        };
        let mem_ok = match self.max_memory_mib {
            Some(max_mem) => {
                preserve.memory_mib >= self.memory_mib && preserve.memory_mib <= max_mem
            }
            None => self.memory_mib == preserve.memory_mib,
        };
        disk_ok && vcpu_ok && mem_ok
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
    _per_vm_overhead_mib: u32,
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
            proportional_vmm_overhead_mib(candidate.memory_mib),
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

/// Minimum-interval gate for proactive warm-pool liveness sweeps so burst
/// `refill_notify` wakeups (rapid creates/claims) do not repeatedly invoke
/// `holder.adopt_inventory()` or scan `/proc` (#9201).
pub(crate) struct WarmPoolLivenessSweepGate {
    interval: Duration,
    last_sweep: Option<std::time::Instant>,
}

impl WarmPoolLivenessSweepGate {
    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_sweep: None,
        }
    }

    /// Returns `true` when no sweep has run yet or at least `interval` has
    /// elapsed since the previous sweep.
    pub(crate) fn is_due(&self, now: std::time::Instant) -> bool {
        self.last_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= self.interval)
    }

    /// Record that a liveness sweep completed at `now`.
    pub(crate) fn record_sweep(&mut self, now: std::time::Instant) {
        self.last_sweep = Some(now);
    }

    /// Duration remaining until the next sweep is due (`Duration::ZERO` when due now).
    pub(crate) fn time_until_next(&self, now: std::time::Instant) -> Duration {
        match self.last_sweep {
            None => Duration::ZERO,
            Some(last) => self
                .interval
                .saturating_sub(now.saturating_duration_since(last)),
        }
    }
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
                max_vcpus: None,
                max_memory_mib: None,
                max_disk_gib: None,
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
                max_vcpus: None,
                max_memory_mib: None,
                max_disk_gib: None,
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
                max_vcpus: None,
                max_memory_mib: None,
                max_disk_gib: None,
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
                max_vcpus: None,
                max_memory_mib: None,
                max_disk_gib: None,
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
                max_vcpus: None,
                max_memory_mib: None,
                max_disk_gib: None,
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: false,
                ready_count: 1,
            },
        ];
        let picks = select_idle_eviction_keys(&candidates, 200, None, 128, 96);
        assert_eq!(picks, vec![("default-16g", 256)]);
    }

    #[test]
    fn collapse_universal_warm_pool_targets_merges_eligible_buckets_and_preserves_outliers() {
        let targets = vec![
            WarmPoolTarget {
                count: 4,
                shape: WarmPoolShape {
                    vcpus: 1,
                    memory_mib: 1_024,
                    disk_gib: 120,
                },
            },
            WarmPoolTarget {
                count: 2,
                shape: WarmPoolShape {
                    vcpus: 2,
                    memory_mib: 8_192,
                    disk_gib: 120,
                },
            },
            WarmPoolTarget {
                count: 2,
                shape: WarmPoolShape {
                    vcpus: 4,
                    memory_mib: 8_192,
                    disk_gib: 120,
                },
            },
            WarmPoolTarget {
                count: 2,
                shape: WarmPoolShape {
                    vcpus: 4,
                    memory_mib: 16_384,
                    disk_gib: 120,
                },
            },
            WarmPoolTarget {
                count: 2,
                shape: WarmPoolShape {
                    vcpus: 8,
                    memory_mib: 16_384,
                    disk_gib: 120,
                },
            },
            WarmPoolTarget {
                count: 1,
                shape: WarmPoolShape {
                    vcpus: 16,
                    memory_mib: 32_768,
                    disk_gib: 120,
                },
            },
            // Outlier: disk_gib below base ceiling (32 GiB) must remain separate.
            WarmPoolTarget {
                count: 1,
                shape: WarmPoolShape {
                    vcpus: 2,
                    memory_mib: 4_096,
                    disk_gib: 20,
                },
            },
            // Outlier: disk_gib above max universal ceiling (120 GiB) must remain separate.
            WarmPoolTarget {
                count: 1,
                shape: WarmPoolShape {
                    vcpus: 4,
                    memory_mib: 8_192,
                    disk_gib: 200,
                },
            },
            // Outlier: > 32 GiB RAM must remain separate.
            WarmPoolTarget {
                count: 1,
                shape: WarmPoolShape {
                    vcpus: 16,
                    memory_mib: 65_536,
                    disk_gib: 120,
                },
            },
        ];

        let collapsed = collapse_universal_warm_pool_targets(targets.clone(), true, 64);
        assert_eq!(
            collapsed,
            vec![
                WarmPoolTarget {
                    count: 13,
                    shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
                },
                WarmPoolTarget {
                    count: 1,
                    shape: WarmPoolShape {
                        vcpus: 2,
                        memory_mib: 4_096,
                        disk_gib: 20,
                    },
                },
                WarmPoolTarget {
                    count: 1,
                    shape: WarmPoolShape {
                        vcpus: 4,
                        memory_mib: 8_192,
                        disk_gib: 200,
                    },
                },
                WarmPoolTarget {
                    count: 1,
                    shape: WarmPoolShape {
                        vcpus: 16,
                        memory_mib: 65_536,
                        disk_gib: 120,
                    },
                },
            ]
        );

        // When universal_enabled is false (e.g. dm-thin), targets are untouched.
        assert_eq!(
            collapse_universal_warm_pool_targets(targets.clone(), false, 64),
            targets
        );
    }

    #[test]
    fn universal_eligibility_and_canonical_shape_enforce_bounds() {
        let ok_min = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
        };
        let ok_mid = WarmPoolShape {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 64,
        };
        let ok_max = WarmPoolShape {
            vcpus: 32,
            memory_mib: 32_768,
            disk_gib: UNIVERSAL_WARM_POOL_MAX_DISK_GIB,
        };
        assert!(is_universal_warm_pool_eligible(ok_min));
        assert!(is_universal_warm_pool_eligible(ok_mid));
        assert!(is_universal_warm_pool_eligible(ok_max));
        assert!(standby_shape_satisfies_request(
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            true,
            8,
            16_384,
            120,
        ));
        assert!(!standby_shape_satisfies_request(
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            true,
            8,
            16_384,
            20,
        ));
        assert!(!standby_shape_satisfies_request(
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            true,
            8,
            16_384,
            200,
        ));
        assert_eq!(
            canonical_warm_pool_shape(ok_mid, true),
            UNIVERSAL_WARM_POOL_BASE_SHAPE
        );
        assert_eq!(canonical_warm_pool_shape(ok_mid, false), ok_mid);

        for bad in [
            WarmPoolShape {
                vcpus: 0,
                memory_mib: 1_024,
                disk_gib: 120,
            },
            WarmPoolShape {
                vcpus: 33,
                memory_mib: 1_024,
                disk_gib: 120,
            },
            WarmPoolShape {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 120,
            },
            WarmPoolShape {
                vcpus: 1,
                memory_mib: 32_769,
                disk_gib: 120,
            },
            WarmPoolShape {
                vcpus: 2,
                memory_mib: 4_096,
                disk_gib: 20,
            },
            WarmPoolShape {
                vcpus: 2,
                memory_mib: 4_096,
                disk_gib: 121,
            },
        ] {
            assert!(!is_universal_warm_pool_eligible(bad), "{bad:?}");
            assert_eq!(canonical_warm_pool_shape(bad, true), bad);
        }
    }

    #[test]
    fn parse_refill_concurrency_clamps_to_safe_bounds() {
        assert_eq!(
            parse_warm_pool_refill_concurrency(None),
            DEFAULT_WARM_POOL_REFILL_CONCURRENCY
        );
        assert_eq!(
            parse_warm_pool_refill_concurrency(Some("")),
            DEFAULT_WARM_POOL_REFILL_CONCURRENCY
        );
        assert_eq!(
            parse_warm_pool_refill_concurrency(Some("invalid")),
            DEFAULT_WARM_POOL_REFILL_CONCURRENCY
        );
        assert_eq!(parse_warm_pool_refill_concurrency(Some("0")), 1);
        assert_eq!(parse_warm_pool_refill_concurrency(Some("4")), 4);
        assert_eq!(parse_warm_pool_refill_concurrency(Some("8")), 8);
        assert_eq!(parse_warm_pool_refill_concurrency(Some("64")), 8);
    }

    #[test]
    fn eviction_preserves_universal_standby_for_larger_shape_claim() {
        let candidates = vec![
            WarmQueueEvictionCandidate {
                key: "universal-default",
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
                max_vcpus: Some(32),
                max_memory_mib: Some(32_768),
                max_disk_gib: Some(UNIVERSAL_WARM_POOL_MAX_DISK_GIB),
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: false,
                ready_count: 2,
            },
            WarmQueueEvictionCandidate {
                key: "universal-nested",
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
                max_vcpus: Some(32),
                max_memory_mib: Some(32_768),
                max_disk_gib: Some(UNIVERSAL_WARM_POOL_MAX_DISK_GIB),
                is_custom_oci: false,
                image_ref: None,
                nested_kvm: true,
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
        let picks = select_idle_eviction_keys(&candidates, 10_000, Some(&preserve), 128, 96);
        let keys: Vec<&str> = picks.iter().map(|(k, _)| *k).collect();
        // Evicts non-matching nested_kvm slot + 1 of 2 universal-default slots,
        // keeping 1 universal-default slot intact for the 8c/16G claim.
        assert_eq!(keys, vec!["universal-nested", "universal-default"]);
    }

    #[tokio::test]
    async fn resize_standby_for_claim_issues_vm_resize_and_waits_for_memory_convergence() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("ch.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let resize_bodies: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let resize_disk_bodies: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let info_calls = Arc::new(AtomicUsize::new(0));
        let resize_bodies_srv = Arc::clone(&resize_bodies);
        let resize_disk_bodies_srv = Arc::clone(&resize_disk_bodies);
        let info_calls_srv = Arc::clone(&info_calls);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let resize_bodies = Arc::clone(&resize_bodies_srv);
                let resize_disk_bodies = Arc::clone(&resize_disk_bodies_srv);
                let info_calls = Arc::clone(&info_calls_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("PUT /api/v1/vm.resize ") {
                            if let Some((_, body)) = req.split_once("\r\n\r\n") {
                                resize_bodies.lock().unwrap().push(body.to_owned());
                            }
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("PUT /api/v1/vm.resize-disk ") {
                            if let Some((_, body)) = req.split_once("\r\n\r\n") {
                                resize_disk_bodies.lock().unwrap().push(body.to_owned());
                            }
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("GET /api/v1/vm.info ") {
                            let call = info_calls.fetch_add(1, Ordering::SeqCst);
                            // First call reports base 1 GiB (still plugging);
                            // second call reports converged 8 GiB.
                            let actual_bytes: u64 = if call == 0 {
                                1_024 * 1024 * 1024
                            } else {
                                8_192 * 1024 * 1024
                            };
                            let payload = format!(
                                r#"{{"state":"Running","memory_actual_size":{actual_bytes}}}"#
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        // 1. No-op when target matches base shape (1c/1G/32G) -> 0 requests.
        resize_standby_for_claim(
            &sock_path,
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            VmResources {
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
            },
            Duration::from_secs(2),
        )
        .await
        .expect("no-op resize succeeds");
        assert!(resize_bodies.lock().unwrap().is_empty());
        assert!(resize_disk_bodies.lock().unwrap().is_empty());
        assert_eq!(info_calls.load(Ordering::SeqCst), 0);

        // 2. Scaling 1c/1G/32G -> 4c/8G/120G sends vm.resize + vm.resize-disk
        //    and polls vm.info until >= 8 GiB.
        resize_standby_for_claim(
            &sock_path,
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            VmResources {
                vcpus: 4,
                memory_mib: 8_192,
                disk_gib: 120,
            },
            Duration::from_secs(2),
        )
        .await
        .expect("resize + disk grow + virtio-mem convergence succeeds");

        let bodies = resize_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&bodies[0]).unwrap();
        assert_eq!(parsed["desired_vcpus"], 4);
        assert_eq!(parsed["desired_ram"], 8_192_u64 * 1024 * 1024);
        let disk_bodies = resize_disk_bodies.lock().unwrap();
        assert_eq!(disk_bodies.len(), 1);
        let disk_parsed: serde_json::Value = serde_json::from_str(&disk_bodies[0]).unwrap();
        assert_eq!(disk_parsed["id"], STATE_DISK_CH_ID);
        assert_eq!(disk_parsed["desired_size"], unified_state_disk_bytes(120));
        assert!(
            unified_state_disk_bytes(120) > 120_u64 * 1024 * 1024 * 1024,
            "unified state.raw size must include docker + root headroom for live checkpoint restore"
        );
        assert!(info_calls.load(Ordering::SeqCst) >= 2);

        server.abort();
    }

    #[tokio::test]
    async fn resize_standby_for_claim_fails_closed_when_guest_memory_never_onlines() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("ch-stuck.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("PUT /api/v1/vm.resize ") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("GET /api/v1/vm.info ") {
                            let payload = r#"{"state":"Running","memory_actual_size":1073741824}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let err = resize_standby_for_claim(
            &sock_path,
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            VmResources {
                vcpus: 4,
                memory_mib: 8_192,
                disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
            },
            Duration::from_millis(80),
        )
        .await
        .expect_err("stuck memory_actual_size must fail closed");
        assert!(
            err.to_string().contains("virtio-mem did not converge"),
            "unexpected error: {err}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn update_standby_cgroup_and_resize_raises_cgroup_before_vm_resize_and_overlaps_activate()
    {
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        use crate::cgroup::InMemoryCgroupManager;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("ch-parallel.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let events_srv = Arc::clone(&events);
        let cgroups = Arc::new(InMemoryCgroupManager::default());
        let standby_cg = cgroups
            .create(
                "warm-standby-7",
                VmResources {
                    vcpus: 1,
                    memory_mib: 1_024,
                    disk_gib: 120,
                },
            )
            .unwrap();
        let cgroups_srv = Arc::clone(&cgroups);
        let standby_cg_path_srv = standby_cg.path.clone();
        let initial_memory_max = standby_cg.memory_max_bytes;
        let initial_cpu_quota = standby_cg.cpu_quota_us;

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let events = Arc::clone(&events_srv);
                let cgroups = Arc::clone(&cgroups_srv);
                let standby_cg_path = standby_cg_path_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("PUT /api/v1/vm.resize ") {
                            // Verify cgroup memory_max was already raised BEFORE vm.resize arrived.
                            let updated = cgroups
                                .get(&standby_cg_path)
                                .expect("standby cgroup must still exist");
                            assert!(
                                updated.memory_max_bytes >= 8_192_u64 * 1024 * 1024
                                    && updated.memory_max_bytes > initial_memory_max,
                                "cgroup memory.max must be raised before vm.resize hotplugs RAM"
                            );
                            assert!(
                                updated.cpu_quota_us > initial_cpu_quota,
                                "cgroup cpu.max must be raised before vm.resize hotplugs vCPUs"
                            );
                            events.lock().unwrap().push("vm_resize");
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("PUT /api/v1/vm.resize-disk ") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("GET /api/v1/vm.info ") {
                            let payload = r#"{"state":"Running","memory_actual_size":8589934592}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let events_act = Arc::clone(&events);
        let activate_fut = async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            events_act.lock().unwrap().push("activate_done");
        };
        let resize_fut = trigger_standby_cgroup_and_resize_for_claim(
            Some(standby_cg.clone()),
            Some(Arc::clone(&cgroups) as Arc<dyn CgroupManager>),
            Some(sock_path.as_path()),
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            VmResources {
                vcpus: 4,
                memory_mib: 8_192,
                disk_gib: 120,
            },
            Duration::from_secs(2),
        );

        let ((), resize_res) = tokio::join!(activate_fut, resize_fut);
        let triggered = resize_res.expect("parallel cgroup update + vm_resize succeeds");
        assert_eq!(triggered.pending_ram_bytes, Some(8_192_u64 * 1024 * 1024));
        let adopted = triggered
            .updated_cgroup
            .expect("updated standby cgroup returned for adoption");
        assert_eq!(adopted.path, standby_cg.path);
        assert!(adopted.memory_max_bytes >= 8_192_u64 * 1024 * 1024);
        assert!(adopted.cpu_quota_us > initial_cpu_quota);

        let seen = events.lock().unwrap().clone();
        assert!(seen.contains(&"vm_resize"));
        assert!(seen.contains(&"activate_done"));

        // No-op resize returns the existing standby cgroup unchanged without calling vm.resize.
        let same = trigger_standby_cgroup_and_resize_for_claim(
            Some(standby_cg.clone()),
            Some(Arc::clone(&cgroups) as Arc<dyn CgroupManager>),
            Some(sock_path.as_path()),
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            VmResources {
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: UNIVERSAL_WARM_POOL_BASE_DISK_GIB,
            },
            Duration::from_secs(2),
        )
        .await
        .expect("no-op resize succeeds");
        assert_eq!(same.pending_ram_bytes, None);
        assert_eq!(
            same.updated_cgroup
                .expect("existing standby cgroup preserved for adoption"),
            standby_cg
        );

        server.abort();
    }

    #[tokio::test]
    async fn claim_standby_overlap_skips_activate_and_returns_standby_on_trigger_error() {
        let activate_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let wait_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let act_flag = Arc::clone(&activate_called);
        let wait_flag = Arc::clone(&wait_called);
        let err = claim_standby_trigger_then_overlap_activate(
            "standby-to-teardown",
            async { Err(WorkerError::Vmm("vm.resize failed".into())) },
            move |_standby| async move {
                act_flag.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            },
            move |_target_ram| async move {
                wait_flag.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            },
        )
        .await
        .expect_err("resize failure must abort claim");
        match err {
            ClaimStandbyOverlapError::Resize { standby, err } => {
                assert_eq!(standby, "standby-to-teardown");
                assert!(err.to_string().contains("vm.resize failed"));
            }
            other => panic!("expected Resize error, got {other:?}"),
        }
        assert!(
            !activate_called.load(std::sync::atomic::Ordering::Acquire),
            "activate must never run when resize trigger fails"
        );
        assert!(
            !wait_called.load(std::sync::atomic::Ordering::Acquire),
            "wait_mem must never run when resize trigger fails"
        );
    }

    #[tokio::test]
    async fn claim_standby_overlap_triggers_before_activate_and_overlaps_memory_convergence() {
        let events = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        // A 2-party barrier only releases if `activate` and `wait_mem` execute
        // concurrently; sequential execution would deadlock and hit the timeout.
        let overlap_barrier = Arc::new(tokio::sync::Barrier::new(2));

        let ev_t = Arc::clone(&events);
        let ev_a = Arc::clone(&events);
        let ev_m = Arc::clone(&events);
        let bar_a = Arc::clone(&overlap_barrier);
        let bar_m = Arc::clone(&overlap_barrier);

        let (cg, activated) = tokio::time::timeout(
            Duration::from_secs(2),
            claim_standby_trigger_then_overlap_activate(
                "standby-overlap",
                async move {
                    ev_t.lock().unwrap().push("trigger_done");
                    Ok(TriggeredStandbyResize {
                        updated_cgroup: None,
                        pending_ram_bytes: Some(16_384 * 1024 * 1024),
                    })
                },
                move |standby| async move {
                    assert_eq!(
                        *ev_a.lock().unwrap(),
                        vec!["trigger_done"],
                        "cgroup update + vm.resize must finish before Activate starts"
                    );
                    bar_a.wait().await;
                    Ok(format!("{standby}-ready"))
                },
                move |target_ram_bytes| async move {
                    assert_eq!(target_ram_bytes, 16_384 * 1024 * 1024);
                    bar_m.wait().await;
                    ev_m.lock().unwrap().push("mem_converged");
                    Ok(())
                },
            ),
        )
        .await
        .expect("Activate and wait_mem must overlap concurrently")
        .expect("overlapped claim succeeds");

        assert!(cg.is_none());
        assert_eq!(activated, "standby-overlap-ready");
        assert_eq!(
            *events.lock().unwrap(),
            vec!["trigger_done", "mem_converged"]
        );
    }

    #[tokio::test]
    async fn claim_standby_overlap_cancels_mem_wait_immediately_on_activate_error() {
        let started = tokio::time::Instant::now();
        let err = claim_standby_trigger_then_overlap_activate(
            "standby-act-fail",
            async {
                Ok(TriggeredStandbyResize {
                    updated_cgroup: None,
                    pending_ram_bytes: Some(16_384 * 1024 * 1024),
                })
            },
            |_standby| async { Err::<String, _>(WorkerError::Vmm("activate failed".into())) },
            |_target_ram_bytes| async {
                // Would stall for 5s if not dropped immediately on Activate error.
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            },
        )
        .await
        .expect_err("Activate error must fail claim");
        assert!(matches!(err, ClaimStandbyOverlapError::Activate(_)));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "wait_mem must be cancelled immediately when Activate fails"
        );
    }

    #[tokio::test]
    async fn claim_standby_overlap_preserves_activated_standby_when_mem_convergence_fails_first() {
        let err = claim_standby_trigger_then_overlap_activate(
            "standby-mem-fail",
            async {
                Ok(TriggeredStandbyResize {
                    updated_cgroup: None,
                    pending_ram_bytes: Some(16_384 * 1024 * 1024),
                })
            },
            |standby| async move {
                // Finish slightly after wait_mem returns Err to prove activate_fut
                // is awaited cleanly and never dropped while owning `standby`.
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(format!("{standby}-owned-for-teardown"))
            },
            |_target_ram_bytes| async {
                Err(WorkerError::Vmm("virtio-mem convergence timed out".into()))
            },
        )
        .await
        .expect_err("memory convergence failure must return MemoryConvergence");
        match err {
            ClaimStandbyOverlapError::MemoryConvergence {
                updated_cgroup,
                activated,
                err,
            } => {
                assert!(updated_cgroup.is_none());
                assert_eq!(activated, "standby-mem-fail-owned-for-teardown");
                assert!(err.to_string().contains("virtio-mem convergence timed out"));
            }
            other => panic!("expected MemoryConvergence, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn live_resize_waits_for_virtio_mem_on_grow_and_does_not_rollback_on_supervisor_sync_error()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-live-resize.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch socket");
        let vm_info_calls = Arc::new(AtomicUsize::new(0));
        let vm_info_srv = Arc::clone(&vm_info_calls);
        let vm_resize_calls = Arc::new(AtomicUsize::new(0));
        let vm_resize_srv = Arc::clone(&vm_resize_calls);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let info_calls = Arc::clone(&vm_info_srv);
                let resize_calls = Arc::clone(&vm_resize_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("PUT /api/v1/vm.resize ") {
                            resize_calls.fetch_add(1, Ordering::AcqRel);
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("GET /api/v1/vm.info ") {
                            let call = info_calls.fetch_add(1, Ordering::AcqRel);
                            // Call 0 (pre-resize): 1 GiB; Call 1 (post-resize poll 1): 2 GiB (still converging);
                            // Call 2+ (post-resize poll 2): 4 GiB (converged!).
                            let actual: u64 = match call {
                                0 => 1024 * 1024 * 1024,
                                1 => 2048 * 1024 * 1024,
                                _ => 4096 * 1024 * 1024,
                            };
                            let payload =
                                format!(r#"{{"state":"Running","memory_actual_size":{actual}}}"#);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        // Even when supervisor metadata sync fails AFTER ch_api::vm_resize committed,
        // resize_live_vm_and_sync_supervisor must return Ok(()) so manager_resize
        // never rolls back cgroup memory.max under an already-grown guest.
        resize_live_vm_and_sync_supervisor(
            "vm-live-grow",
            &sock_path,
            Some(4),
            Some(4096),
            Duration::from_secs(2),
            || async { Err(WorkerError::Vmm("supervisor pipe closed".into())) },
        )
        .await
        .expect("committed CH resize must not return Err on supervisor metadata sync failure");

        assert_eq!(vm_resize_calls.load(Ordering::Acquire), 1);
        assert!(
            vm_info_calls.load(Ordering::Acquire) >= 3,
            "live RAM grow must poll vm.info until memory_actual_size converges"
        );

        server.abort();
    }

    #[tokio::test]
    async fn refill_failure_backoff_keeps_in_flight_guard_alive_until_sleep_completes() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let flag_check = Arc::clone(&dropped);
        let handle = tokio::spawn(hold_guard_through_backoff(
            DropFlag(Arc::clone(&dropped)),
            Duration::from_millis(60),
        ));

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !flag_check.load(Ordering::Acquire),
            "in-flight guard must remain active throughout retry backoff sleep"
        );

        handle.await.expect("backoff task completes");
        assert!(
            flag_check.load(Ordering::Acquire),
            "in-flight guard must be released once retry backoff completes"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn holder_mode_warm_pool_claim_updates_holder_cgroup_before_vm_resize() {
        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::protocol::{CgroupLimits, ProcessSpec, SpawnVmRequest, VmRole};
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let holder_sock = dir.path().join("holder.sock");
        let holder_cgroup_root = dir.path().join("holder-cgroup");
        let worker_cgroup_root = dir.path().join("worker-cgroup");
        std::fs::create_dir_all(&holder_cgroup_root).expect("holder cgroup root");
        std::fs::create_dir_all(&worker_cgroup_root).expect("worker cgroup root");

        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: holder_sock.clone(),
            cgroup_root: Some(holder_cgroup_root.clone()),
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind holder server");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = std::thread::spawn(move || {
            let _ = server.run();
        });

        let bridge = Arc::new(
            crate::holder_client::HolderBridge::connect(holder_sock)
                .expect("connect holder bridge"),
        );

        let standby_holder_vm_id = "warm-standby-claim-42";
        let spawned = bridge
            .spawn_vm(SpawnVmRequest {
                vm_id: standby_holder_vm_id.to_owned(),
                role: VmRole::Standby,
                supervisor: ProcessSpec {
                    program: std::path::PathBuf::from("/bin/sleep"),
                    args: vec!["30".to_owned()],
                    env: Vec::new(),
                    working_dir: dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: Some(CgroupLimits {
                    cpu_quota_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
                    cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
                    memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(
                        UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib,
                    ),
                    memory_high_bytes: Some(crate::cgroup::cgroup_memory_high_bytes(
                        UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib,
                    )),
                    pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
                    io_weight: None,
                }),
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn standby in holder");
        let real_holder_cg_dir = spawned
            .cgroup_path
            .clone()
            .expect("holder must create standby cgroup");

        let holder_meta = crate::holder_client::HolderVmMetadata {
            holder_vm_id: Some(standby_holder_vm_id.to_owned()),
            holder_vm_token: spawned.holder_vm_token,
            supervisor_pid: spawned.supervisor_pid,
            supervisor_start_ticks: spawned.supervisor_start_ticks,
            launcher_pid: None,
            launcher_start_ticks: None,
            cgroup_path: spawned.cgroup_path,
        };
        let pre_standby_cgroup =
            standby_holder_cgroup_handle(Some(&holder_meta), UNIVERSAL_WARM_POOL_BASE_SHAPE);
        assert!(
            pre_standby_cgroup.is_some(),
            "holder-mode standby must derive pre_standby_cgroup from holder_metadata.cgroup_path"
        );

        let target = VmResources {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 120,
        };
        let expected_cpu_max = format!(
            "{} {}\n",
            4 * crate::cgroup::DEFAULT_CPU_PERIOD_US,
            crate::cgroup::DEFAULT_CPU_PERIOD_US
        );
        let expected_mem_max = format!("{}\n", crate::cgroup::cgroup_memory_max_bytes(8_192));
        let expected_mem_high = format!("{}\n", crate::cgroup::cgroup_memory_high_bytes(8_192));

        let sock_path = dir.path().join("ch.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock CH socket");
        let vm_resize_saw_updated_holder_cgroup = Arc::new(AtomicBool::new(false));
        let flag_srv = Arc::clone(&vm_resize_saw_updated_holder_cgroup);
        let cg_dir_srv = real_holder_cg_dir.clone();
        let expected_cpu_srv = expected_cpu_max.clone();
        let expected_mem_srv = expected_mem_max.clone();
        let expected_high_srv = expected_mem_high.clone();

        let mock_ch = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let flag = Arc::clone(&flag_srv);
                let cg_dir = cg_dir_srv.clone();
                let expected_cpu = expected_cpu_srv.clone();
                let expected_mem = expected_mem_srv.clone();
                let expected_high = expected_high_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("PUT /api/v1/vm.resize ") {
                            let cpu = std::fs::read_to_string(cg_dir.join("cpu.max")).unwrap();
                            let mem = std::fs::read_to_string(cg_dir.join("memory.max")).unwrap();
                            let high = std::fs::read_to_string(cg_dir.join("memory.high")).unwrap();
                            assert_eq!(
                                cpu, expected_cpu,
                                "holder cpu.max must be updated strictly before vm.resize"
                            );
                            assert_eq!(
                                mem, expected_mem,
                                "holder memory.max must be updated strictly before vm.resize"
                            );
                            assert_eq!(
                                high, expected_high,
                                "holder memory.high must be updated strictly before vm.resize"
                            );
                            flag.store(true, Ordering::Release);
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("PUT /api/v1/vm.resize-disk ") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else if req.starts_with("GET /api/v1/vm.info ") {
                            let payload = r#"{"state":"Running","memory_actual_size":8589934592}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let cgroups: Arc<dyn CgroupManager> = Arc::new(
            crate::cgroup::LinuxCgroupV2Manager::new(worker_cgroup_root)
                .with_holder(Arc::clone(&bridge)),
        );
        let triggered = trigger_standby_cgroup_and_resize_for_claim(
            pre_standby_cgroup,
            Some(cgroups),
            Some(&sock_path),
            UNIVERSAL_WARM_POOL_BASE_SHAPE,
            target,
            Duration::from_secs(2),
        )
        .await
        .expect("holder-mode standby claim resize must succeed");
        let target_ram = triggered
            .pending_ram_bytes
            .expect("RAM grow must return pending convergence target");
        ch_api::wait_for_memory_actual_size(&sock_path, target_ram, Duration::from_secs(2))
            .await
            .expect("virtio-mem convergence must succeed");
        let updated = triggered
            .updated_cgroup
            .expect("updated standby CgroupHandle must be returned");

        assert!(
            vm_resize_saw_updated_holder_cgroup.load(Ordering::Acquire),
            "PUT /api/v1/vm.resize must observe holder UpdateCgroup limits already applied"
        );
        assert_eq!(updated.path, real_holder_cg_dir);
        assert_eq!(
            updated.cpu_quota_us,
            4 * crate::cgroup::DEFAULT_CPU_PERIOD_US
        );
        assert_eq!(
            updated.memory_max_bytes,
            crate::cgroup::cgroup_memory_max_bytes(8_192)
        );

        mock_ch.abort();
        bridge
            .teardown_vm(standby_holder_vm_id, Some(1_000))
            .expect("teardown standby");
        let _ = shutdown.trigger();
        let _ = server_thread.join();
    }

    #[test]
    fn warm_pool_liveness_sweep_gate_throttles_burst_wakeups_to_interval() {
        let interval = Duration::from_secs(15);
        let mut gate = WarmPoolLivenessSweepGate::new(interval);
        let t0 = std::time::Instant::now();

        assert!(gate.is_due(t0), "initial sweep must run immediately");
        assert_eq!(gate.time_until_next(t0), Duration::ZERO);

        // Simulate 100 rapid refill_notify wakeups over 14 seconds: only the
        // initial sweep should fire.
        let mut sweep_count = 0_usize;
        for step in 0..100_u64 {
            let now = t0 + Duration::from_millis(step * 140);
            if gate.is_due(now) {
                sweep_count += 1;
                gate.record_sweep(now);
            }
        }
        assert_eq!(
            sweep_count, 1,
            "burst wakeups within 15s must not re-run liveness sweep"
        );
        assert_eq!(
            gate.time_until_next(t0 + Duration::from_secs(10)),
            Duration::from_secs(5)
        );
        assert!(!gate.is_due(t0 + Duration::from_millis(14_999)));

        // At exactly 15s, the next sweep becomes due and resets the window.
        let t15 = t0 + interval;
        assert!(gate.is_due(t15));
        assert_eq!(gate.time_until_next(t15), Duration::ZERO);
        gate.record_sweep(t15);

        assert!(!gate.is_due(t15 + Duration::from_secs(14)));
        assert!(gate.is_due(t15 + interval));
    }
}
