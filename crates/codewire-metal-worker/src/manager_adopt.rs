//! Zero-disruption startup re-adoption and graceful `SIGTERM` detach for
//! `cw-metal-worker` paired with `cw-metal-holder` (#8109).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use codewire_metal_holder::protocol::{AdoptedVmEntry, VmRole};
use futures::stream::{self, StreamExt as _};

use crate::api_proxy::host_api_proxy_socket_path;
use crate::cgroup::{
    CgroupHandle, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, cgroup_memory_max_bytes,
    validate_cgroup_v2_limits,
};
use crate::ch_api;
use crate::control_manifest::VmControlManifest;
use crate::credentials::ScopedVmCredentials;
use crate::direct_udp::MetalDirectUdpHandle;
use crate::error::WorkerError;
use crate::manager::{ManagedVm, MetalVmManager, ShardSlot};
use crate::memory_budget::vm_proportional_memory_footprint_mib;
use crate::netns::{GUEST_DAEMON_PORT, GUEST_SSH_PORT, NetnsHandle, guest_ip_for_slot};
use crate::types::{VmPhase, VmRecord};
use crate::uid_pool::UidSlot;
use crate::vmm::VmmHandle;

/// Maximum number of live VMs re-adopted concurrently during worker startup.
pub const ADOPT_MAX_CONCURRENCY: usize = 16;

/// Bounded per-VM Cloud Hypervisor `vm.info` timeout during startup adoption so
/// a single wedged VM never stalls startup past kubelet's liveness probe.
pub const DEFAULT_ADOPT_VM_INFO_TIMEOUT: Duration = Duration::from_secs(2);

/// Digest-matching warm standby VM adopted from `cw-metal-holder` on worker
/// startup so restarts avoid a cold-boot storm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptedStandby {
    pub vm_id: String,
    pub holder_vm_token: String,
    pub supervisor_pid: u32,
    pub supervisor_start_ticks: u64,
    pub cgroup_path: Option<PathBuf>,
    pub runtime_artifact_sha256: Option<String>,
    pub image_disk_build_id: Option<String>,
}

/// Summary returned by [`MetalVmManager::adopt_from_holder`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdoptionReport {
    /// Live workload VM IDs successfully re-adopted into `MetalVmManager`.
    pub adopted_vms: Vec<String>,
    /// Digest-matching warm standbys adopted from `cw-metal-holder`.
    pub adopted_standbys: Vec<String>,
    /// Digest-mismatched warm standbys queued for asynchronous drain/teardown.
    pub draining_mismatched_standbys: Vec<String>,
    /// Persisted manifests skipped during adoption with their rejection reason.
    pub skipped_manifests: Vec<(String, String)>,
    /// Workload VMs present in `cw-metal-holder` with no matching control manifest.
    pub orphan_holder_vms: Vec<String>,
}

impl MetalVmManager {
    /// Re-adopt live holder-owned VMs and digest-matching warm standbys from
    /// `cw-metal-holder` at startup before binding `:9443` (#8109).
    ///
    /// When no `HolderBridge` is configured (direct-spawn mode), returns an
    /// empty [`AdoptionReport`] without modifying state.
    #[tracing::instrument(
        name = "metal_worker.adopt_from_holder",
        level = "debug",
        skip_all,
        fields(node = %self.config.node_name)
    )]
    pub async fn adopt_from_holder(&self) -> Result<AdoptionReport, WorkerError> {
        self.adopt_from_holder_with_timeout(DEFAULT_ADOPT_VM_INFO_TIMEOUT)
            .await
    }

    /// Re-adopt live holder-owned VMs and digest-matching warm standbys with an
    /// explicit per-VM `vm.info` probe timeout.
    pub async fn adopt_from_holder_with_timeout(
        &self,
        vm_info_timeout: Duration,
    ) -> Result<AdoptionReport, WorkerError> {
        let Some(holder) = self.holder.as_ref().map(Arc::clone) else {
            return Ok(AdoptionReport::default());
        };

        let inventory = holder.adopt_inventory_async().await?;
        let mut workload_inventory: HashMap<String, AdoptedVmEntry> = HashMap::new();
        let mut standby_inventory: HashMap<String, AdoptedVmEntry> = HashMap::new();
        let mut live_holder_uids: HashSet<u32> = HashSet::new();
        for entry in inventory.vms {
            if let Some(uid) = entry.uid
                && uid > 0
            {
                live_holder_uids.insert(uid);
            }
            match entry.role {
                VmRole::Workload => {
                    workload_inventory.insert(entry.vm_id.clone(), entry);
                }
                VmRole::Standby => {
                    standby_inventory.insert(entry.vm_id.clone(), entry);
                }
            }
        }
        let egress_ifname = configured_holder_egress_ifname();

        let manifests = self.control_manifests.list_all()?;
        let mut report = AdoptionReport::default();
        let mut adopt_candidates: Vec<(VmControlManifest, AdoptedVmEntry)> = Vec::new();
        let mut crashed_manifests: Vec<(String, Vec<u32>)> = Vec::new();

        for manifest in manifests {
            if !manifest.is_live() {
                if let Err(err) = self.control_manifests.remove(&manifest.vm_id) {
                    tracing::warn!(
                        vm_id = %manifest.vm_id,
                        error = %err,
                        "failed removing non-live control manifest during holder adoption"
                    );
                }
                report.skipped_manifests.push((
                    manifest.vm_id.clone(),
                    format!("manifest phase {:?} is not live", manifest.phase),
                ));
                continue;
            }
            let holder_id = manifest.effective_holder_vm_id().to_owned();
            let Some(entry) = workload_inventory
                .remove(&holder_id)
                .or_else(|| standby_inventory.remove(&holder_id))
            else {
                if let Err(err) = self.control_manifests.remove(&manifest.vm_id) {
                    tracing::warn!(
                        vm_id = %manifest.vm_id,
                        error = %err,
                        "failed removing stale control manifest absent from holder inventory"
                    );
                }
                crashed_manifests.push((
                    manifest.vm_id.clone(),
                    manifest_candidate_uids(&manifest, self.config.uid_base, None),
                ));
                report.skipped_manifests.push((
                    manifest.vm_id.clone(),
                    "not present in holder inventory".to_owned(),
                ));
                continue;
            };
            for uid in manifest_candidate_uids(&manifest, self.config.uid_base, entry.uid) {
                live_holder_uids.insert(uid);
            }
            adopt_candidates.push((manifest, entry));
        }

        for (crashed_vm_id, candidate_uids) in crashed_manifests {
            let crashed_uids: Vec<u32> = candidate_uids
                .into_iter()
                .filter(|uid| !live_holder_uids.contains(uid))
                .collect();
            if !crashed_uids.is_empty() {
                let holder_for_tc = Arc::clone(&holder);
                let ifname_for_tc = egress_ifname.clone();
                tokio::spawn(async move {
                    clear_holder_tc_egress_for_uids(
                        &holder_for_tc,
                        &crashed_vm_id,
                        &crashed_uids,
                        ifname_for_tc,
                    )
                    .await;
                });
            }
        }

        // Adopt candidate workloads concurrently with bounded parallelism so
        // 200-500 VMs adopt well within kubelet's liveness window even when a
        // subset of VMs have wedged Cloud Hypervisor sockets.
        let outcomes: Vec<_> = stream::iter(adopt_candidates)
            .map(|(manifest, entry)| {
                let holder = Arc::clone(&holder);
                async move {
                    let holder_vm_id = entry.vm_id.clone();
                    let entry_uid = entry.uid;
                    let result = self
                        .adopt_single_workload(&holder, &manifest, &entry, vm_info_timeout)
                        .await;
                    (manifest, holder_vm_id, entry_uid, result)
                }
            })
            .buffer_unordered(ADOPT_MAX_CONCURRENCY)
            .collect()
            .await;

        for (manifest, holder_vm_id, entry_uid, result) in outcomes {
            match result {
                Ok(()) => {
                    report.adopted_vms.push(manifest.vm_id);
                }
                Err(reason) => {
                    tracing::warn!(
                        vm_id = %manifest.vm_id,
                        holder_vm_id = %holder_vm_id,
                        reason = %reason,
                        "skipping unadoptable workload manifest; quarantining UID and cleaning up stale manifest + holder VM"
                    );
                    // Never release a live holder VM's UID back to UidPool;
                    // quarantine all candidate UIDs (regular slot, persisted
                    // vmm_uid, manifest socket-path UID, and holder proc UID)
                    // so no new tenant or warm standby can collide with it.
                    self.uid_pool.quarantine_uid_if_in_range(manifest.uid);
                    if let Some(vmm_uid) = manifest.vmm_uid {
                        self.uid_pool.quarantine_uid_if_in_range(vmm_uid);
                        self.vmm.quarantine_standby_uid(vmm_uid);
                    }
                    for sock_uid in manifest_socket_uids(&manifest, self.config.uid_base) {
                        self.uid_pool.quarantine_uid_if_in_range(sock_uid);
                        self.vmm.quarantine_standby_uid(sock_uid);
                    }
                    if let Some(proc_uid) = entry_uid {
                        self.uid_pool.quarantine_uid_if_in_range(proc_uid);
                        self.vmm.quarantine_standby_uid(proc_uid);
                    }
                    if let Err(err) = self.control_manifests.remove(&manifest.vm_id) {
                        tracing::warn!(
                            vm_id = %manifest.vm_id,
                            error = %err,
                            "failed removing unadoptable control manifest"
                        );
                    }
                    let already_live_in_shard = self
                        .shard_for(&manifest.vm_id)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains_key(&manifest.vm_id);
                    let cleanup_uids = if already_live_in_shard {
                        Vec::new()
                    } else {
                        manifest_candidate_uids(&manifest, self.config.uid_base, entry_uid)
                    };
                    let netns_path_for_cleanup = manifest.netns_path.clone().unwrap_or_else(|| {
                        self.config
                            .state_root
                            .join("netns")
                            .join(format!("cw-vm-{}", manifest.vm_id))
                    });
                    spawn_holder_vm_cleanup(
                        Arc::clone(&holder),
                        holder_vm_id,
                        cleanup_uids,
                        egress_ifname.clone(),
                        Some(netns_path_for_cleanup),
                        "unadoptable workload VM",
                    );
                    report.skipped_manifests.push((manifest.vm_id, reason));
                }
            }
        }
        report.adopted_vms.sort();
        report.skipped_manifests.sort_by(|a, b| a.0.cmp(&b.0));

        // Adopt digest-matching warm standbys immediately and asynchronously
        // drain digest-mismatched standbys so the warm-pool refiller replaces
        // them cleanly without blocking worker startup. Always quarantine any
        // live standby's UID in `uid_pool` (and warm-pool UID pool) if it falls
        // in range so no cross-tenant UID collision can occur.
        let mut standby_entries: Vec<AdoptedVmEntry> = standby_inventory.into_values().collect();
        standby_entries.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        for standby in standby_entries {
            if let Some(proc_uid) = standby.uid {
                self.uid_pool.quarantine_uid_if_in_range(proc_uid);
                self.vmm.quarantine_standby_uid(proc_uid);
            }
            let digest_matches = match (
                self.runtime_artifact_sha256.as_deref(),
                standby.runtime_artifact_sha256.as_deref(),
            ) {
                (Some(expected), Some(actual)) => expected == actual,
                (None, _) => true,
                (Some(_), None) => false,
            };
            if digest_matches {
                let adopted = AdoptedStandby {
                    vm_id: standby.vm_id.clone(),
                    holder_vm_token: standby.holder_vm_token,
                    supervisor_pid: standby.supervisor_pid,
                    supervisor_start_ticks: standby.supervisor_start_ticks,
                    cgroup_path: standby.cgroup_path,
                    runtime_artifact_sha256: standby.runtime_artifact_sha256,
                    image_disk_build_id: standby.image_disk_build_id,
                };
                self.adopted_standbys
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(adopted);
                report.adopted_standbys.push(standby.vm_id);
            } else {
                let vm_id = standby.vm_id.clone();
                report.draining_mismatched_standbys.push(vm_id.clone());
                spawn_holder_vm_cleanup(
                    Arc::clone(&holder),
                    vm_id,
                    standby.uid.into_iter().collect(),
                    egress_ifname.clone(),
                    None,
                    "digest-mismatched warm standby",
                );
            }
        }

        let mut orphans: Vec<(String, Option<u32>)> = workload_inventory
            .into_iter()
            .map(|(id, entry)| (id, entry.uid))
            .collect();
        orphans.sort_by(|a, b| a.0.cmp(&b.0));
        let mut orphan_ids = Vec::with_capacity(orphans.len());
        for (orphan_id, orphan_uid) in orphans {
            if let Some(proc_uid) = orphan_uid {
                self.uid_pool.quarantine_uid_if_in_range(proc_uid);
                self.vmm.quarantine_standby_uid(proc_uid);
            }
            tracing::warn!(
                vm_id = %orphan_id,
                "holder reported orphan workload VM with no matching worker control manifest; quarantining UID and tearing down"
            );
            let orphan_netns_path = self
                .config
                .state_root
                .join("netns")
                .join(format!("cw-vm-{orphan_id}"));
            spawn_holder_vm_cleanup(
                Arc::clone(&holder),
                orphan_id.clone(),
                orphan_uid.into_iter().collect(),
                egress_ifname.clone(),
                Some(orphan_netns_path),
                "orphan workload VM",
            );
            orphan_ids.push(orphan_id);
        }
        report.orphan_holder_vms = orphan_ids;

        if !report.adopted_vms.is_empty() || !report.adopted_standbys.is_empty() {
            self.notify_capacity_changed();
        }
        Ok(report)
    }

    async fn adopt_single_workload(
        &self,
        holder: &Arc<crate::holder_client::HolderBridge>,
        manifest: &VmControlManifest,
        entry: &AdoptedVmEntry,
        vm_info_timeout: Duration,
    ) -> Result<(), String> {
        struct AdoptionSlotGuard<'a> {
            manager: &'a MetalVmManager,
            vm_id: String,
            armed: bool,
            reserved_standby_uid: Option<u32>,
        }
        impl Drop for AdoptionSlotGuard<'_> {
            fn drop(&mut self) {
                if let Some(standby_uid) = self.reserved_standby_uid.take() {
                    self.manager
                        .vmm
                        .quarantine_adopted_standby_uid(&self.vm_id, standby_uid);
                }
                if !self.armed {
                    return;
                }
                let mut shard = self
                    .manager
                    .shard_for(&self.vm_id)
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if matches!(shard.get(&self.vm_id), Some(ShardSlot::Provisioning)) {
                    shard.remove(&self.vm_id);
                }
            }
        }

        // Atomically reserve `manifest.vm_id` in its shard BEFORE touching UID
        // slots, capacity, eBPF, or VolumeStore so a duplicate or racing
        // adoption can never overwrite or detach an already-live VM's volumes.
        {
            let mut shard = self
                .shard_for(&manifest.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if shard.contains_key(&manifest.vm_id) {
                return Err(format!("vm_id {} already present in shard", manifest.vm_id));
            }
            shard.insert(manifest.vm_id.clone(), ShardSlot::Provisioning);
        }
        let mut adoption_slot = AdoptionSlotGuard {
            manager: self,
            vm_id: manifest.vm_id.clone(),
            armed: true,
            reserved_standby_uid: None,
        };

        if let Some(expected_token) = manifest.holder_vm_token.as_deref()
            && expected_token != entry.holder_vm_token
        {
            return Err(format!(
                "holder_vm_token mismatch: manifest={expected_token:?}, holder={:?}",
                entry.holder_vm_token
            ));
        }

        // PID liveness and anti-PID-reuse start_ticks verification in /proc are
        // performed by cw-metal-holder inside AdoptInventory (which runs in the
        // VMM's PID namespace). cw-metal-worker runs in a separate Pod with its
        // own PID namespace, so local /proc/<pid>/stat checks on holder PIDs
        // cannot work; verify_process_identity cross-checks the manifest against
        // the holder-verified inventory and ch_api::vm_info proves VMM liveness.
        let (live_pid, live_start_ticks) = verify_process_identity(manifest, entry)?;

        let cgroup_path = entry
            .cgroup_path
            .clone()
            .unwrap_or_else(|| manifest.cgroup_path.clone());
        if cgroup_path.join("cpu.max").exists() {
            validate_cgroup_v2_limits(&cgroup_path, manifest.resources)
                .map_err(|err| format!("cgroup v2 limit validation failed: {err}"))?;
        }

        let vm_state_dir = self.config.state_root.join("vms").join(&manifest.vm_id);
        let ch_api_socket = manifest
            .ch_api_socket
            .clone()
            .unwrap_or_else(|| vm_state_dir.join("ch.sock"));

        let (vm_info, ch_peer_uid) = ch_api::vm_info_with_peer_uid(&ch_api_socket, vm_info_timeout)
            .await
            .map_err(|err| {
                format!(
                    "Cloud Hypervisor vm.info probe on {} failed: {err}",
                    ch_api_socket.display()
                )
            })?;
        let adopted_phase = match vm_info
            .state
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("running") => VmPhase::Running,
            Some("paused") => VmPhase::Paused,
            other => {
                return Err(format!(
                    "Cloud Hypervisor vm.info reported non-adoptable state {other:?}"
                ));
            }
        };

        let uid_slot = UidSlot {
            slot_index: manifest.uid_slot,
            uid: manifest.uid,
            gid: manifest.gid,
        };
        #[cfg(target_os = "linux")]
        let enforce_peer_uid =
            crate::fs_guard::is_effective_root() && self.vmm.requires_existing_artifact_paths();
        #[cfg(not(target_os = "linux"))]
        let enforce_peer_uid = false;

        let (owner_uid, owner_gid) = match resolve_adopted_vmm_owner_uid(
            manifest,
            entry,
            uid_slot,
            self.config.uid_base,
            ch_peer_uid,
            enforce_peer_uid,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(peer_uid) = ch_peer_uid {
                    self.uid_pool.quarantine_uid_if_in_range(peer_uid);
                    self.vmm.quarantine_standby_uid(peer_uid);
                }
                return Err(err);
            }
        };

        // Re-reserve both the regular UID slot (owning guest_ip_for_slot and
        // vm_state_dir) and, when distinct, the warm-pool standby UID BEFORE
        // allocating network/FD resources or committing to the live registry so
        // neither regular VMs nor newly refilled standbys can collide with this
        // adopted VM's UID/GID.
        self.uid_pool
            .reserve_slot(uid_slot)
            .map_err(|err| format!("reserve adopted uid_slot {}: {err}", manifest.uid_slot))?;
        if owner_uid != uid_slot.uid {
            if let Err(err) = self
                .vmm
                .reserve_adopted_standby_uid(&manifest.vm_id, owner_uid)
            {
                self.uid_pool.quarantine(uid_slot);
                return Err(format!("reserve adopted standby uid {owner_uid}: {err}"));
            }
            adoption_slot.reserved_standby_uid = Some(owner_uid);
        }

        // Enforce AMD SEV-SNP confidential invariants unconditionally on
        // re-adoption: direct_udp = None, balloon_target_mib = 0, api_proxy = None.
        let is_confidential = manifest.confidential;
        let balloon_target_mib = if is_confidential {
            0
        } else {
            manifest.balloon_target_mib
        };

        let direct_udp = if is_confidential {
            None
        } else if let (Some(port), Some(pool)) = (
            entry.direct_udp_port.or(manifest.direct_udp_port),
            self.direct_udp_pool.as_ref(),
        ) {
            match pool.reserve_adopted(port) {
                Ok(lease) => Some(MetalDirectUdpHandle::from_lease(lease)),
                Err(err) => {
                    self.uid_pool.quarantine(uid_slot);
                    return Err(format!("reserve adopted direct-UDP port {port}: {err}"));
                }
            }
        } else {
            None
        };
        let direct_udp_endpoint = if is_confidential {
            None
        } else {
            direct_udp
                .as_ref()
                .map(|h| h.advertise_endpoint().to_owned())
        };

        let credentials =
            ScopedVmCredentials::from_persisted_hashes(&vm_state_dir, manifest.credentials.clone());

        let holder_vm_id_effective = entry.vm_id.clone();

        // Re-attach live holder-owned FDs (log pipes + vsock.sock_7785) via
        // SCM_RIGHTS without disrupting guest connections.
        let reattached = holder
            .reattach_fds_async(holder_vm_id_effective.clone())
            .await
            .map_err(|err| {
                self.uid_pool.quarantine(uid_slot);
                format!("holder ReattachFds failed: {err}")
            })?;

        let vsock_socket = manifest
            .vsock_socket
            .clone()
            .unwrap_or_else(|| vm_state_dir.join("vsock.sock"));

        #[cfg(target_os = "linux")]
        let (api_proxy, adopted_log_fds) = {
            let api_proxy = if is_confidential {
                // Confidential SEV-SNP VMs strictly forbid host-side api_proxy.
                None
            } else if let Some(proxy_cfg) = self.sandbox_api_proxy.as_ref() {
                let mut listener_fd = reattached.vsock_api_listener;
                if listener_fd.is_none() {
                    let api_socket_path =
                        crate::api_proxy::host_api_proxy_socket_path(&vsock_socket);
                    if holder
                        .bind_vsock_api_async(
                            codewire_metal_holder::protocol::BindVsockApiRequest {
                                vm_id: holder_vm_id_effective.clone(),
                                vsock_api_socket_path: api_socket_path,
                                uid: Some(owner_uid),
                                gid: Some(owner_gid),
                            },
                        )
                        .await
                        .is_ok()
                        && let Ok(rebound) = holder
                            .reattach_fds_async(holder_vm_id_effective.clone())
                            .await
                    {
                        listener_fd = rebound.vsock_api_listener;
                    }
                }
                if let Some(listener_fd) = listener_fd {
                    attach_reattached_api_proxy(
                        proxy_cfg,
                        &manifest.vm_id,
                        &vsock_socket,
                        listener_fd,
                        &credentials,
                        owner_uid,
                    )
                } else {
                    match credentials.read_sandbox_api_token() {
                        Ok(Some(token)) => crate::api_proxy::spawn_vm_api_proxy(
                            proxy_cfg,
                            &manifest.vm_id,
                            &vsock_socket,
                            owner_uid,
                            owner_gid,
                            token,
                        )
                        .ok(),
                        _ => None,
                    }
                }
            } else {
                None
            };
            let log_fds = crate::vm_logs::AdoptedLogDrains::from_reattached(
                reattached.supervisor_stdout,
                reattached.supervisor_stderr,
                Arc::new(crate::vm_logs::VmLogBuffer::new()),
            );
            (api_proxy, log_fds)
        };
        #[cfg(not(target_os = "linux"))]
        let api_proxy = None;

        // Re-hydrate WorkerMemoryBudget and capacity counters.
        let footprint_mib = vm_proportional_memory_footprint_mib(manifest.resources.memory_mib);
        self.active_vms.fetch_add(1, Ordering::AcqRel);
        self.used_vcpus
            .fetch_add(manifest.resources.vcpus, Ordering::AcqRel);
        self.used_memory_mib
            .fetch_add(footprint_mib, Ordering::AcqRel);

        let cgroup = CgroupHandle {
            path: cgroup_path,
            cpu_quota_us: manifest.baseline_cpu_quota_us,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(manifest.resources.memory_mib),
            pids_max: DEFAULT_VMM_PIDS_MAX,
        };
        let guest_ip = guest_ip_for_slot(uid_slot.slot_index)
            .unwrap_or_else(|_| manifest.virtual_ip.to_string());
        let guest_ip_v4: std::net::Ipv4Addr = guest_ip
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(100, 64, 1, 1));
        self.tap_ebpf
            .attach_vm(
                &manifest.vm_id,
                &manifest.organization_id,
                manifest.tenant_vni,
                guest_ip_v4,
                manifest.virtual_ip,
            )
            .map_err(|err| {
                self.release_capacity(manifest.resources.vcpus, manifest.resources.memory_mib);
                self.uid_pool.quarantine(uid_slot);
                format!("re-attach tap_ebpf isolation for adopted VM: {err}")
            })?;
        self.net_egress
            .attach_vm(&manifest.vm_id, manifest.resources)
            .map_err(|err| {
                self.net_egress.detach_vm(&manifest.vm_id);
                self.tap_ebpf.detach_vm(&manifest.vm_id);
                self.release_capacity(manifest.resources.vcpus, manifest.resources.memory_mib);
                self.uid_pool.quarantine(uid_slot);
                format!("re-attach net_egress shaping for adopted VM: {err}")
            })?;
        self.volumes
            .restore_adopted_attachments(&manifest.vm_id, &manifest.attached_volumes)
            .map_err(|err| {
                self.net_egress.detach_vm(&manifest.vm_id);
                self.tap_ebpf.detach_vm(&manifest.vm_id);
                self.release_capacity(manifest.resources.vcpus, manifest.resources.memory_mib);
                self.uid_pool.quarantine(uid_slot);
                format!("restore adopted attached_volumes: {err}")
            })?;
        let daemon_addr = format!("{guest_ip}:{GUEST_DAEMON_PORT}");
        let ssh_addr = format!("{guest_ip}:{GUEST_SSH_PORT}");
        let netns = manifest.netns_path.as_ref().map(|path| NetnsHandle {
            name: format!("cw-{}", manifest.vm_id),
            path: path.clone(),
            guest_ip: guest_ip.clone(),
            daemon_addr: daemon_addr.clone(),
            ssh_addr: ssh_addr.clone(),
        });

        let record = VmRecord {
            vm_id: manifest.vm_id.clone(),
            environment_id: manifest.environment_id.clone(),
            organization_id: manifest.organization_id.clone(),
            claim_uid: manifest.claim_uid.clone(),
            incarnation_uid: manifest.incarnation_uid.clone(),
            operation_generation: 0,
            node_name: self.config.node_name.clone(),
            phase: adopted_phase,
            resources: manifest.resources,
            desired_resources: None,
            burst_vcpus: None,
            uid: uid_slot.uid,
            gid: uid_slot.gid,
            cgroup_path: cgroup.path.to_string_lossy().into_owned(),
            netns_name: netns
                .as_ref()
                .map(|n| n.name.clone())
                .unwrap_or_else(|| "isolated".to_owned()),
            guest_ip,
            virtual_ip: manifest.virtual_ip,
            worker_ip: self.worker_ip,
            tenant_vni: manifest.tenant_vni,
            migration_epoch: manifest.migration_epoch,
            daemon_addr,
            ssh_addr,
            shared_memory_disabled: true,
            pagemap_verified: self.capacity().pagemap_verified,
            image_digest: None,
            image_ref: None,
            created_at: manifest.created_at,
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: adopted_phase == VmPhase::Running,
            restore_generation: None,
            confidential: is_confidential,
            nested_kvm: manifest.nested_kvm,
            vmm_backend: manifest.vmm_backend,
            transport_zone: self.transport_zone.clone(),
            direct_udp_endpoint,
        };

        let managed = ManagedVm {
            record,
            uid_slot,
            cgroup,
            baseline_cpu_quota_us: manifest.baseline_cpu_quota_us,
            throttled_cpu_percent: manifest.throttled_cpu_percent,
            quarantined: manifest.quarantined,
            netns,
            vmm: Some(VmmHandle {
                pid: live_pid,
                api_socket: ch_api_socket,
            }),
            credentials,
            vm_state_dir,
            launch_mode: manifest.launch_mode.clone(),
            pending_migration: None,
            uffd_session: None,
            restore_generation: None,
            stopping: false,
            replacing: false,
            dedicated_cpu: false,
            confidential: None,
            direct_sleep: crate::manager_sleep::DirectSleepTracker::default(),
            api_proxy,
            direct_udp,
            balloon_target_mib,
            last_fstrim_at: None,
            last_fstrim_io_sample: None,
            holder_vm_id: (entry.vm_id != manifest.vm_id).then(|| entry.vm_id.clone()),
            holder_vm_token: Some(entry.holder_vm_token.clone()),
            supervisor_pid: Some(entry.supervisor_pid),
            supervisor_start_ticks: Some(entry.supervisor_start_ticks),
            launcher_pid: entry.launcher_pid,
            launcher_start_ticks: entry.launcher_start_ticks,
            ch_start_ticks: live_start_ticks,
            runtime_dir_name: manifest.runtime_dir_name.clone(),
            #[cfg(target_os = "linux")]
            adopted_log_fds,
        };

        {
            let mut shard = self
                .shard_for(&manifest.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !matches!(shard.get(&manifest.vm_id), Some(ShardSlot::Provisioning)) {
                drop(shard);
                // Never call `volumes.detach_all_for_vm`, `net_egress.detach_vm`,
                // or `tap_ebpf.detach_vm` here: another live VM owns `vm_id`.
                self.release_capacity(manifest.resources.vcpus, manifest.resources.memory_mib);
                self.uid_pool.quarantine(uid_slot);
                return Err(format!("vm_id {} already present in shard", manifest.vm_id));
            }
            shard.insert(manifest.vm_id.clone(), ShardSlot::Ready(Box::new(managed)));
            adoption_slot.armed = false;
            adoption_slot.reserved_standby_uid = None;
        }
        // Register adopted VMM paths BEFORE attaching kernel TC egress shaping
        // and snapshotting the refreshed manifest so `self.vmm.tap_interface`
        // resolves the adopted `owner_uid` and `self.vmm.vsock_socket(&vm_id)`
        // preserves the real per-UID `vsock.sock` path across worker restarts.
        self.vmm.register_adopted_vm(
            &manifest.vm_id,
            crate::vmm::AdoptedVmmRegistration {
                metadata: crate::holder_client::HolderVmMetadata {
                    holder_vm_id: (entry.vm_id != manifest.vm_id).then(|| entry.vm_id.clone()),
                    holder_vm_token: entry.holder_vm_token.clone(),
                    supervisor_pid: entry.supervisor_pid,
                    supervisor_start_ticks: entry.supervisor_start_ticks,
                    launcher_pid: entry.launcher_pid,
                    launcher_start_ticks: entry.launcher_start_ticks,
                    cgroup_path: entry.cgroup_path.clone(),
                },
                vmm_pid: live_pid,
                vsock_socket,
                owner_uid,
                engine_root: manifest
                    .runtime_dir_name
                    .as_deref()
                    .map(|name| self.config.state_root.join("r").join(name)),
            },
        );
        if let Err(err) = self.attach_vm_net_egress_kernel_tap(&manifest.vm_id) {
            self.rollback_adopted_vm_after_commit(
                &manifest.vm_id,
                uid_slot,
                owner_uid,
                manifest.resources,
            );
            return Err(format!(
                "re-attach net_egress shaping for adopted VM: {err}"
            ));
        }
        let refreshed_manifest = {
            let shard = self
                .shard_for(&manifest.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            shard.get(&manifest.vm_id).and_then(|slot| match slot {
                ShardSlot::Ready(vm) => Some(self.snapshot_control_manifest(vm)),
                _ => None,
            })
        };
        if let Some(refreshed_manifest) = refreshed_manifest {
            self.persist_control_manifest(&refreshed_manifest);
        }
        Ok(())
    }

    fn rollback_adopted_vm_after_commit(
        &self,
        vm_id: &str,
        uid_slot: UidSlot,
        owner_uid: u32,
        resources: crate::types::VmResources,
    ) {
        let removed = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            shard.remove(vm_id)
        };
        if let Some(ShardSlot::Ready(mut managed)) = removed {
            if let Some(proxy) = managed.api_proxy.take() {
                proxy.shutdown();
            }
            if let Some(direct_udp) = managed.direct_udp.take() {
                direct_udp.shutdown();
            }
        }
        self.vmm.unregister_adopted_vm(vm_id);
        if owner_uid != uid_slot.uid {
            self.vmm.quarantine_adopted_standby_uid(vm_id, owner_uid);
        }
        self.volumes.detach_all_for_vm(vm_id);
        self.net_egress.detach_vm(vm_id);
        self.tap_ebpf.detach_vm(vm_id);
        self.release_capacity(resources.vcpus, resources.memory_mib);
        self.uid_pool.quarantine(uid_slot);
    }

    /// Return a snapshot of digest-matching warm standbys adopted from
    /// `cw-metal-holder` during startup.
    pub fn adopted_standbys(&self) -> Vec<AdoptedStandby> {
        self.adopted_standbys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Drain and return all adopted warm standbys so the caller can hand them
    /// off to the warm pool or tear down unclaimable standbys cleanly.
    pub fn take_adopted_standbys(&self) -> Vec<AdoptedStandby> {
        std::mem::take(
            &mut *self
                .adopted_standbys
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Consume any remaining [`AdoptedStandby`] entries that the warm pool
    /// could not re-attach and tear them down via `cw-metal-holder` (bounded
    /// concurrency, awaited to completion) so standby processes never leak
    /// across worker restarts before `start_warm_pool()` refills fresh ones.
    pub async fn drain_unclaimed_adopted_standbys(&self) -> usize {
        let standbys = self.take_adopted_standbys();
        let count = standbys.len();
        let Some(holder) = self.holder.as_ref().map(Arc::clone) else {
            return count;
        };
        stream::iter(standbys)
            .map(|standby| {
                let holder_for_drain = Arc::clone(&holder);
                async move {
                    let vm_id = standby.vm_id;
                    if let Err(err) = holder_for_drain
                        .teardown_vm_async(vm_id.clone(), Some(2_000))
                        .await
                    {
                        tracing::warn!(
                            vm_id = %vm_id,
                            error = %err,
                            "failed tearing down unclaimed adopted standby from holder"
                        );
                    }
                }
            })
            .buffer_unordered(ADOPT_MAX_CONCURRENCY)
            .collect::<Vec<()>>()
            .await;
        count
    }

    /// Graceful `SIGTERM` detach: mark worker shutting down (flipping
    /// `/v1/readyz` to `503`), atomically flush `control/vms/*.json` for every
    /// live VM, detach `vsock.sock_7785` proxy tasks WITHOUT unlinking the
    /// holder-owned socket files, and close `holder.sock` cleanly WITHOUT
    /// signaling or killing any holder-managed VMs (#8109).
    ///
    /// Returns the number of live VM manifests flushed.
    pub fn graceful_detach_from_holder(&self) -> usize {
        self.signal_shutdown();
        let mut flushed = 0_usize;
        for shard_arc in &self.shards {
            let manifests_to_flush: Vec<VmControlManifest> = {
                let mut shard = shard_arc.lock().unwrap_or_else(PoisonError::into_inner);
                let mut out = Vec::new();
                for slot in shard.values_mut() {
                    if let ShardSlot::Ready(vm) = slot {
                        out.push(self.snapshot_control_manifest(vm));
                        if let Some(proxy) = vm.api_proxy.take() {
                            // Stop serving without unlinking vsock.sock_7785 so
                            // the holder's listening FD buffers guest connects
                            // across the <2 s worker restart.
                            proxy.detach();
                        }
                        #[cfg(target_os = "linux")]
                        let _ = vm.adopted_log_fds.take();
                    }
                }
                out
            };
            for manifest in manifests_to_flush {
                self.persist_control_manifest(&manifest);
                flushed += 1;
            }
        }
        if let Some(holder) = &self.holder {
            holder.close();
        }
        flushed
    }
}

/// Parse the unprivileged per-VM UID from a hosted-guest socket path shaped
/// `<socket_base>/cw-<uid>/.../<socket>` (only considering parent directory
/// components so a socket filename can never match).
fn parse_uid_from_socket_path(path: &std::path::Path, uid_base: u32) -> Option<u32> {
    for ancestor in path.ancestors().skip(1) {
        let Some(name) = ancestor.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(raw_uid) = name.strip_prefix("cw-") else {
            continue;
        };
        if !raw_uid.is_empty() && raw_uid.bytes().all(|b| b.is_ascii_digit()) {
            let uid = raw_uid.parse::<u32>().ok()?;
            return (uid >= uid_base).then_some(uid);
        }
    }
    None
}

fn manifest_socket_uids(manifest: &VmControlManifest, uid_base: u32) -> Vec<u32> {
    let mut uids = Vec::new();
    for path in [
        manifest.vsock_socket.as_deref(),
        manifest.ch_api_socket.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(uid) = parse_uid_from_socket_path(path, uid_base)
            && !uids.contains(&uid)
        {
            uids.push(uid);
        }
    }
    uids
}

fn manifest_candidate_uids(
    manifest: &VmControlManifest,
    uid_base: u32,
    entry_uid: Option<u32>,
) -> Vec<u32> {
    let mut uids = Vec::new();
    let mut push_uid = |uid: u32| {
        if uid > 0 && !uids.contains(&uid) {
            uids.push(uid);
        }
    };
    if let Some(uid) = entry_uid {
        push_uid(uid);
    }
    if let Some(uid) = manifest.vmm_uid {
        push_uid(uid);
    }
    for uid in manifest_socket_uids(manifest, uid_base) {
        push_uid(uid);
    }
    push_uid(manifest.uid);
    uids
}

fn configured_holder_egress_ifname() -> Option<String> {
    std::env::var(crate::net_egress::CW_METAL_NET_EGRESS_IFACE_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn spawn_holder_vm_cleanup(
    holder: Arc<crate::holder_client::HolderBridge>,
    vm_id: String,
    cleanup_uids: Vec<u32>,
    egress_ifname: Option<String>,
    netns_path: Option<PathBuf>,
    kind: &'static str,
) {
    tokio::spawn(async move {
        if let Err(err) = holder.teardown_vm_async(vm_id.clone(), Some(2_000)).await {
            tracing::warn!(
                vm_id = %vm_id,
                error = %err,
                "failed tearing down {kind} from holder"
            );
        }
        if !cleanup_uids.is_empty() {
            clear_holder_tc_egress_for_uids(&holder, &vm_id, &cleanup_uids, egress_ifname).await;
        }
        if let Some(path) = netns_path {
            let _ = tokio::task::spawn_blocking(move || {
                // Best-effort cleanup of orphaned netns bind-mount.
                let _ = crate::netns::unmount_and_remove_netns_path(&path);
            })
            .await;
        }
    });
}

async fn clear_holder_tc_egress_for_uids(
    holder: &Arc<crate::holder_client::HolderBridge>,
    vm_id: &str,
    uids: &[u32],
    ifname: Option<String>,
) {
    for &uid in uids {
        if uid == 0 {
            continue;
        }
        if let Err(err) = holder
            .clear_vm_egress_shaping_async(uid, ifname.clone())
            .await
        {
            tracing::warn!(
                vm_id = %vm_id,
                owner_uid = uid,
                error = %err,
                "best-effort cleanup of holder TC egress filter failed"
            );
        }
    }
}

/// Fail-closed resolution of the actual `(owner_uid, owner_gid)` running the
/// adopted VMM process across `cw-metal-worker` restarts.
///
/// Cross-checks every available trusted signal:
/// - `manifest.vmm_uid` (worker-only `0600 root:root` control manifest),
/// - `entry.uid` (from `cw-metal-holder`'s `AdoptInventory`),
/// - `cw-<uid>` parent directory in tamper-isolated manifest socket paths
///   (backward-compatibility recovery for pre-fix manifests paired with older
///   `OnDelete` holders whose `AdoptInventory` omits `uid`), and
/// - kernel `SO_PEERCRED` UID observed on the live `ch_api_socket` when
///   running as root with real artifacts (`enforce_peer_uid == true`).
fn resolve_adopted_vmm_owner_uid(
    manifest: &VmControlManifest,
    entry: &AdoptedVmEntry,
    uid_slot: UidSlot,
    uid_base: u32,
    ch_peer_uid: Option<u32>,
    enforce_peer_uid: bool,
) -> Result<(u32, u32), String> {
    let is_standby_backed = entry.vm_id != manifest.vm_id
        || manifest.holder_vm_id.is_some()
        || entry.role == VmRole::Standby;

    if let Some(m_uid) = manifest.vmm_uid
        && m_uid < uid_base
    {
        return Err(format!(
            "manifest vmm_uid {m_uid} is below uid_base {uid_base}"
        ));
    }
    if let Some(m_gid) = manifest.vmm_gid {
        if manifest.vmm_uid.is_none() {
            return Err("manifest sets vmm_gid without vmm_uid".to_owned());
        }
        if m_gid < uid_base {
            return Err(format!(
                "manifest vmm_gid {m_gid} is below uid_base {uid_base}"
            ));
        }
    }

    if enforce_peer_uid
        && let Some(raw_holder_uid) = entry.uid
        && raw_holder_uid < uid_base
    {
        return Err(format!(
            "holder reported privileged or out-of-range uid {raw_holder_uid} (uid_base={uid_base})"
        ));
    }
    let holder_uid = entry.uid.filter(|&uid| uid >= uid_base);

    let ch_sock_uid = manifest
        .ch_api_socket
        .as_deref()
        .and_then(|p| parse_uid_from_socket_path(p, uid_base));
    let vsock_sock_uid = manifest
        .vsock_socket
        .as_deref()
        .and_then(|p| parse_uid_from_socket_path(p, uid_base));
    if let (Some(ch_u), Some(vsock_u)) = (ch_sock_uid, vsock_sock_uid)
        && ch_u != vsock_u
    {
        return Err(format!(
            "manifest ch_api_socket uid {ch_u} disagrees with vsock_socket uid {vsock_u}"
        ));
    }
    let manifest_sock_uid = vsock_sock_uid.or(ch_sock_uid);

    if let (Some(m_uid), Some(h_uid)) = (manifest.vmm_uid, holder_uid)
        && m_uid != h_uid
    {
        return Err(format!(
            "adopted VMM UID mismatch: manifest.vmm_uid={m_uid}, holder.uid={h_uid}"
        ));
    }
    if let (Some(m_uid), Some(s_uid)) = (manifest.vmm_uid, manifest_sock_uid)
        && m_uid != s_uid
    {
        return Err(format!(
            "adopted VMM UID mismatch: manifest.vmm_uid={m_uid}, socket_path_uid={s_uid}"
        ));
    }
    if let (Some(h_uid), Some(s_uid)) = (holder_uid, manifest_sock_uid)
        && h_uid != s_uid
    {
        return Err(format!(
            "adopted VMM UID mismatch: holder.uid={h_uid}, socket_path_uid={s_uid}"
        ));
    }

    let owner_uid = if let Some(resolved) = manifest.vmm_uid.or(holder_uid).or(manifest_sock_uid) {
        if !is_standby_backed && manifest.vmm_uid.is_none() && resolved != uid_slot.uid {
            return Err(format!(
                "non-standby adopted VMM UID mismatch: expected uid_slot.uid={}, got {resolved}",
                uid_slot.uid
            ));
        }
        resolved
    } else if is_standby_backed {
        if enforce_peer_uid {
            match ch_peer_uid {
                Some(peer_uid) if peer_uid >= uid_base => peer_uid,
                Some(peer_uid) => {
                    return Err(format!(
                        "claimed warm standby ch_api socket peer UID {peer_uid} is below uid_base {uid_base}"
                    ));
                }
                None => {
                    return Err(
                        "claimed warm standby missing verified VMM UID in manifest, holder inventory, and ch_api socket"
                            .to_owned(),
                    );
                }
            }
        } else {
            uid_slot.uid
        }
    } else {
        uid_slot.uid
    };

    if enforce_peer_uid {
        match ch_peer_uid {
            Some(peer_uid) if peer_uid == owner_uid => {}
            Some(peer_uid) => {
                return Err(format!(
                    "adopted VMM ch_api socket peer UID mismatch: expected {owner_uid}, got {peer_uid}"
                ));
            }
            None => {
                return Err("failed reading SO_PEERCRED from adopted VMM ch_api socket".to_owned());
            }
        }
    }

    let owner_gid = if let Some(m_gid) = manifest.vmm_gid {
        m_gid
    } else if owner_uid == uid_slot.uid {
        uid_slot.gid
    } else {
        owner_uid
    };
    Ok((owner_uid, owner_gid))
}

fn verify_process_identity(
    manifest: &VmControlManifest,
    entry: &AdoptedVmEntry,
) -> Result<(u32, Option<u64>), String> {
    if let Some(m_sup) = manifest.supervisor_pid
        && m_sup != entry.supervisor_pid
    {
        return Err(format!(
            "supervisor_pid mismatch: manifest={m_sup}, holder={}",
            entry.supervisor_pid
        ));
    }
    if let Some(m_sup_ticks) = manifest.supervisor_start_ticks
        && entry.supervisor_start_ticks != 0
        && m_sup_ticks != entry.supervisor_start_ticks
    {
        return Err(format!(
            "supervisor_start_ticks mismatch: manifest={m_sup_ticks}, holder={}",
            entry.supervisor_start_ticks
        ));
    }
    if let (Some(m_launch), Some(h_launch)) = (manifest.launcher_pid, entry.launcher_pid)
        && m_launch != h_launch
    {
        return Err(format!(
            "launcher_pid mismatch: manifest={m_launch}, holder={h_launch}"
        ));
    }
    if let (Some(m_lticks), Some(h_lticks)) =
        (manifest.launcher_start_ticks, entry.launcher_start_ticks)
        && h_lticks != 0
        && m_lticks != h_lticks
    {
        return Err(format!(
            "launcher_start_ticks mismatch: manifest={m_lticks}, holder={h_lticks}"
        ));
    }

    if let Some(ch_pid) = entry.ch_pid {
        if let Some(m_pid) = manifest.ch_pid
            && m_pid != ch_pid
        {
            return Err(format!(
                "ch_pid mismatch: manifest={m_pid}, holder={ch_pid}"
            ));
        }
        if let (Some(m_ticks), Some(h_ticks)) = (manifest.ch_start_ticks, entry.ch_start_ticks)
            && m_ticks != h_ticks
        {
            return Err(format!(
                "ch_start_ticks mismatch: manifest={m_ticks}, holder={h_ticks}"
            ));
        }
        return Ok((ch_pid, entry.ch_start_ticks.or(manifest.ch_start_ticks)));
    }

    if manifest.supervisor_pid.is_none()
        && let Some(m_ch) = manifest.ch_pid
        && m_ch != entry.supervisor_pid
    {
        return Err(format!(
            "ch_pid mismatch against holder supervisor_pid: manifest={m_ch}, holder={}",
            entry.supervisor_pid
        ));
    }
    if let Some(m_ticks) = manifest.ch_start_ticks
        && entry.supervisor_start_ticks != 0
        && m_ticks != entry.supervisor_start_ticks
    {
        return Err(format!(
            "start_ticks mismatch: manifest={m_ticks}, holder={}",
            entry.supervisor_start_ticks
        ));
    }
    let ticks = if entry.supervisor_start_ticks != 0 {
        Some(entry.supervisor_start_ticks)
    } else {
        manifest.ch_start_ticks
    };
    Ok((entry.supervisor_pid, ticks))
}

#[cfg(target_os = "linux")]
fn attach_reattached_api_proxy(
    proxy_cfg: &crate::api_proxy::MetalApiProxyConfig,
    vm_id: &str,
    vsock_socket: &std::path::Path,
    listener_fd: std::os::fd::OwnedFd,
    credentials: &ScopedVmCredentials,
    owner_uid: u32,
) -> Option<crate::api_proxy::MetalApiProxyHandle> {
    let token = match credentials.read_sandbox_api_token() {
        Ok(Some(token)) => token,
        Ok(None) => return None,
        Err(err) => {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed reading sandbox_api.token while reattaching vsock:7785 proxy"
            );
            return None;
        }
    };
    let std_listener = std::os::unix::net::UnixListener::from(listener_fd);
    if let Err(err) = std_listener.set_nonblocking(true) {
        tracing::warn!(
            vm_id,
            error = %err,
            "failed setting reattached vsock:7785 listener nonblocking"
        );
        return None;
    }
    let tokio_listener = match tokio::net::UnixListener::from_std(std_listener) {
        Ok(l) => l,
        Err(err) => {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed converting reattached vsock:7785 listener to Tokio"
            );
            return None;
        }
    };
    let socket_path = host_api_proxy_socket_path(vsock_socket);
    match crate::api_proxy::spawn_vm_api_proxy_from_listener(
        proxy_cfg,
        vm_id,
        tokio_listener,
        socket_path,
        token,
        false,
        Some(crate::api_proxy::ApiProxyPeerPolicy::OwnerOrRoot(
            crate::api_proxy::effective_api_proxy_peer_uid(owner_uid),
        )),
    ) {
        Ok(handle) => Some(handle),
        Err(err) => {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed spawning reattached vsock:7785 proxy"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    use codewire_metal_holder::protocol::{AdoptedVmEntry, VmRole};
    use time::OffsetDateTime;

    use super::{parse_uid_from_socket_path, resolve_adopted_vmm_owner_uid};
    use crate::control_manifest::{CONTROL_MANIFEST_SCHEMA_VERSION, VmControlManifest};
    use crate::credentials::{PersistedCredentialHashes, SaltedTokenHash};
    use crate::types::{LaunchMode, VmPhase, VmResources};
    use crate::uid_pool::UidSlot;

    fn standby_manifest(vmm_uid: Option<u32>, socket_uid: Option<u32>) -> VmControlManifest {
        let sock_prefix =
            socket_uid.map(|uid| format!("/var/lib/cw-metal-holder/s/cw-{uid}/h/vms/v"));
        VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-standby-1".to_owned(),
            environment_id: "env-1".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-1".to_owned(),
            pod_uid: "pod-1".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: Some("standby-abc123".to_owned()),
            holder_vm_token: Some("hvm-tok-1".to_owned()),
            supervisor_pid: Some(100),
            supervisor_start_ticks: Some(10),
            launcher_pid: Some(101),
            launcher_start_ticks: Some(11),
            ch_pid: Some(102),
            ch_start_ticks: Some(12),
            uid_slot: 12,
            uid: 200_012,
            gid: 200_012,
            vmm_uid,
            vmm_gid: vmm_uid,
            cgroup_path: PathBuf::from("/sys/fs/cgroup/vm-standby-abc123"),
            netns_path: None,
            ch_api_socket: sock_prefix
                .as_ref()
                .map(|p| PathBuf::from(format!("{p}/api.sock"))),
            vsock_socket: sock_prefix
                .as_ref()
                .map(|p| PathBuf::from(format!("{p}/vsock/vsock.sock"))),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: None,
            runtime_dir_name: Some("wabc123456789".to_owned()),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 32,
            },
            baseline_cpu_quota_us: 200_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 10,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 12),
            credentials: PersistedCredentialHashes {
                daemon_token: SaltedTokenHash::from_plaintext("daemon-tok"),
                egress_token: SaltedTokenHash::from_plaintext("egress-tok"),
                sandbox_api_token: None,
            },
        }
    }

    fn standby_entry(uid: Option<u32>) -> AdoptedVmEntry {
        AdoptedVmEntry {
            vm_id: "standby-abc123".to_owned(),
            holder_vm_token: "hvm-tok-1".to_owned(),
            role: VmRole::Standby,
            supervisor_pid: 100,
            supervisor_start_ticks: 10,
            launcher_pid: Some(101),
            launcher_start_ticks: Some(11),
            ch_pid: Some(102),
            ch_start_ticks: Some(12),
            uid,
            cgroup_path: None,
            direct_udp_port: None,
            has_vsock_api_fd: false,
            has_log_fds: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        }
    }

    #[test]
    fn parse_uid_from_socket_path_matches_only_cw_numeric_parent_dir() {
        assert_eq!(
            parse_uid_from_socket_path(
                std::path::Path::new(
                    "/var/lib/cw-metal-holder/s/cw-210025/abcd/vms/v/vsock/vsock.sock"
                ),
                200_000,
            ),
            Some(210_025)
        );
        assert_eq!(
            parse_uid_from_socket_path(
                std::path::Path::new("/var/lib/cw-metal-worker/netns/cw-vm-123/vsock.sock"),
                200_000,
            ),
            None
        );
        assert_eq!(
            parse_uid_from_socket_path(std::path::Path::new("/tmp/cw-0/vsock.sock"), 200_000,),
            None
        );
    }

    #[test]
    fn resolve_adopted_vmm_owner_uid_covers_persisted_legacy_and_fail_closed_cases() {
        let regular_slot = UidSlot {
            slot_index: 12,
            uid: 200_012,
            gid: 200_012,
        };

        // 1. Persisted vmm_uid succeeds even when an older OnDelete holder omits entry.uid.
        let m_persisted = standby_manifest(Some(210_025), Some(210_025));
        let e_old_holder = standby_entry(None);
        assert_eq!(
            resolve_adopted_vmm_owner_uid(
                &m_persisted,
                &e_old_holder,
                regular_slot,
                200_000,
                Some(210_025),
                true,
            ),
            Ok((210_025, 210_025))
        );

        // 2. Legacy pre-fix manifest (vmm_uid=None) + old holder (entry.uid=None)
        //    recovers 210025 from tamper-isolated cw-<uid> socket path and verifies SO_PEERCRED.
        let m_legacy = standby_manifest(None, Some(210_025));
        assert_eq!(
            resolve_adopted_vmm_owner_uid(
                &m_legacy,
                &e_old_holder,
                regular_slot,
                200_000,
                Some(210_025),
                true,
            ),
            Ok((210_025, 210_025))
        );

        // 3. Mismatched SO_PEERCRED fails closed (never accepts regular slot 200012 or wrong UID).
        let err = resolve_adopted_vmm_owner_uid(
            &m_persisted,
            &e_old_holder,
            regular_slot,
            200_000,
            Some(200_012),
            true,
        )
        .expect_err("SO_PEERCRED mismatch must fail closed");
        assert!(err.contains("peer UID mismatch"), "unexpected err: {err}");

        // 4. Conflicting manifest.vmm_uid vs holder entry.uid fails closed.
        let e_conflict = standby_entry(Some(210_099));
        let err = resolve_adopted_vmm_owner_uid(
            &m_persisted,
            &e_conflict,
            regular_slot,
            200_000,
            Some(210_025),
            true,
        )
        .expect_err("conflicting manifest and holder UIDs must fail closed");
        assert!(
            err.contains("manifest.vmm_uid=210025"),
            "unexpected err: {err}"
        );

        // 5. Privileged vmm_uid=0 fails closed.
        let m_root = standby_manifest(Some(0), None);
        let err = resolve_adopted_vmm_owner_uid(
            &m_root,
            &e_old_holder,
            regular_slot,
            200_000,
            Some(0),
            true,
        )
        .expect_err("privileged vmm_uid=0 must fail closed");
        assert!(err.contains("below uid_base"), "unexpected err: {err}");

        // 6. Conflicting ch_api_socket vs vsock_socket cw-<uid> paths fail closed.
        let mut m_split_socks = standby_manifest(None, Some(210_025));
        m_split_socks.vsock_socket = Some(PathBuf::from(
            "/var/lib/cw-metal-holder/s/cw-210099/h/vms/v/vsock/vsock.sock",
        ));
        let err = resolve_adopted_vmm_owner_uid(
            &m_split_socks,
            &e_old_holder,
            regular_slot,
            200_000,
            Some(210_025),
            true,
        )
        .expect_err("disagreeing ch_api_socket and vsock_socket UIDs must fail closed");
        assert!(err.contains("disagrees"), "unexpected err: {err}");

        // 7. Missing SO_PEERCRED on root enforcement fails closed.
        let err = resolve_adopted_vmm_owner_uid(
            &m_persisted,
            &e_old_holder,
            regular_slot,
            200_000,
            None,
            true,
        )
        .expect_err("missing SO_PEERCRED under root enforcement must fail closed");
        assert!(err.contains("SO_PEERCRED"), "unexpected err: {err}");
    }
}
