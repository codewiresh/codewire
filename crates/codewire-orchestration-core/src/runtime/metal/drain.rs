//! Bounded-parallel node cordon, live-migration drain, and uncordon workflow
//! for [`super::MetalDriver`] (#8109 Milestone 2 PR #3).
//!
//! Sequence before a Talos OS upgrade & reboot on a Metal V2 worker node:
//! 1. Cordon the source worker (`POST /v1/node/cordon`) so new creates fail
//!    over to peer nodes immediately.
//! 2. Discover all active VMs on the source worker (`GET /v1/vms`).
//! 3. Poll peer worker capacities (`GET /v1/capacity`), excluding the draining
//!    node and any other cordoned peer, and greedily assign each migratable VM
//!    to the peer with the most headroom.
//! 4. Run bounded-parallel `live_migrate_vm` executions (`1..=8`, default `2`).
//! 5. Re-query `GET /v1/vms` on the source worker to verify `0` active VMs
//!    remain before reporting `ready_for_reboot = true`.

use anyhow::{Context as _, anyhow};
use codewire_metal_worker::memory_budget::{PER_VM_MEMORY_OVERHEAD_MIB, vm_memory_footprint_mib};
use codewire_metal_worker::types::{NodeCapacity, NodeCordonResponse, VmPhase, VmRecord};
use futures_util::stream::{self, StreamExt as _};

use super::MetalDriver;
use super::migration::LiveMigrationReceipt;

/// Default per-node live migration concurrency during a Metal V2 node drain.
pub const DEFAULT_METAL_DRAIN_CONCURRENCY: usize = 2;
/// Hard upper bound on concurrent live migrations off a single Metal V2 node.
pub const MAX_METAL_DRAIN_CONCURRENCY: usize = 8;

/// Failure recorded for one VM during [`MetalDriver::drain_node`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalDrainMigrationFailure {
    pub vm_id: String,
    pub target_node: String,
    pub error: String,
}

/// Verifiable outcome returned by [`MetalDriver::drain_node`].
#[derive(Clone, Debug)]
pub struct MetalNodeDrainReport {
    pub node_name: String,
    pub cordoned: bool,
    pub migrated: Vec<LiveMigrationReceipt>,
    pub failed: Vec<MetalDrainMigrationFailure>,
    /// Confidential SEV-SNP VMs on the node that cannot be live-migrated.
    pub unmigratable_vms: Vec<String>,
    /// Non-confidential VMs that had no peer node with sufficient headroom.
    pub unplaced_vms: Vec<String>,
    /// Active VMs still present on `node_name` after drain completed.
    pub remaining_active_vms: usize,
    /// True ONLY when `remaining_active_vms == 0` and zero failures/blockers exist.
    pub ready_for_reboot: bool,
}

#[derive(Clone, Debug)]
struct PeerHeadroom {
    node_name: String,
    free_vcpus: u32,
    free_memory_mib: u32,
    free_vm_slots: u32,
}

impl PeerHeadroom {
    fn from_capacity(cap: &NodeCapacity) -> Self {
        // Idle warm-pool standbys are evictable on demand, matching scheduler.rs
        // so migratable VMs are not stranded when peers hold evictable standbys.
        let free_memory_mib = cap
            .total_memory_mib
            .saturating_sub(cap.used_memory_mib)
            .saturating_add(cap.warm_pool_memory_mib.unwrap_or(0));
        Self {
            node_name: cap.node_name.clone(),
            free_vcpus: cap.total_vcpus.saturating_sub(cap.used_vcpus),
            free_memory_mib,
            free_vm_slots: cap.max_vms.saturating_sub(cap.active_vms),
        }
    }
}

/// Pure greedy placement planner spreading migrating VMs across healthy,
/// uncordoned peer Metal V2 workers.
fn plan_peer_assignments(
    vms: &[VmRecord],
    peer_caps: &[NodeCapacity],
    source_node: &str,
) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    let mut peers: Vec<PeerHeadroom> = peer_caps
        .iter()
        .filter(|cap| cap.node_name != source_node && !cap.cordoned)
        .map(PeerHeadroom::from_capacity)
        .collect();

    let mut assignments = Vec::new();
    let mut unmigratable = Vec::new();
    let mut unplaced = Vec::new();

    for vm in vms {
        if vm.confidential || vm.nested_kvm {
            unmigratable.push(vm.vm_id.clone());
            continue;
        }
        let need_vcpus = vm.resources.vcpus;
        let need_mem = vm_memory_footprint_mib(vm.resources.memory_mib, PER_VM_MEMORY_OVERHEAD_MIB);
        let best = peers
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.free_vm_slots > 0 && p.free_vcpus >= need_vcpus && p.free_memory_mib >= need_mem
            })
            .max_by(|(_, a), (_, b)| {
                a.free_memory_mib
                    .cmp(&b.free_memory_mib)
                    .then_with(|| a.free_vcpus.cmp(&b.free_vcpus))
                    .then_with(|| b.node_name.cmp(&a.node_name))
            })
            .map(|(idx, _)| idx);

        if let Some(idx) = best {
            let peer = &mut peers[idx];
            peer.free_vcpus = peer.free_vcpus.saturating_sub(need_vcpus);
            peer.free_memory_mib = peer.free_memory_mib.saturating_sub(need_mem);
            peer.free_vm_slots = peer.free_vm_slots.saturating_sub(1);
            assignments.push((vm.vm_id.clone(), peer.node_name.clone()));
        } else {
            unplaced.push(vm.vm_id.clone());
        }
    }

    (assignments, unmigratable, unplaced)
}

fn is_active_vm_phase(phase: VmPhase) -> bool {
    matches!(
        phase,
        VmPhase::Creating | VmPhase::Running | VmPhase::Paused | VmPhase::Migrating
    )
}

impl MetalDriver {
    /// Whether `node_name` matches one of this driver's configured Metal V2
    /// worker endpoints.
    pub fn has_node(&self, node_name: &str) -> bool {
        self.config
            .endpoints
            .iter()
            .any(|ep| ep.node_name == node_name)
    }

    /// Fetch live `GET /v1/capacity` snapshots across all reachable Metal V2
    /// worker endpoints, skipping unreachable peers with a warning.
    pub async fn list_capacities(&self) -> Vec<NodeCapacity> {
        let mut caps = Vec::new();
        for ep in &self.config.endpoints {
            let url = format!("{}/v1/capacity", ep.base_url.trim_end_matches('/'));
            match self
                .client
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                Ok(resp) => {
                    if let Ok(cap) = resp.json::<NodeCapacity>().await {
                        caps.push(cap);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        peer = %ep.node_name,
                        error = %err,
                        "skipping unreachable peer during metal capacity inspection"
                    );
                }
            }
        }
        caps
    }

    /// Cordon `node_name` (`POST /v1/node/cordon`) so no new VMs are placed on it.
    pub async fn cordon_node(&self, node_name: &str) -> anyhow::Result<NodeCordonResponse> {
        let ep = self
            .config
            .endpoints
            .iter()
            .find(|ep| ep.node_name == node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} not found"))?;
        let url = format!("{}/v1/node/cordon", ep.base_url.trim_end_matches('/'));
        let resp: NodeCordonResponse = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))?;
        self.scheduler.invalidate_capacity_cache();
        Ok(resp)
    }

    /// Uncordon `node_name` (`POST /v1/node/uncordon`) after maintenance/reboot.
    pub async fn uncordon_node(&self, node_name: &str) -> anyhow::Result<NodeCordonResponse> {
        let ep = self
            .config
            .endpoints
            .iter()
            .find(|ep| ep.node_name == node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} not found"))?;
        let url = format!("{}/v1/node/uncordon", ep.base_url.trim_end_matches('/'));
        let resp: NodeCordonResponse = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))?;
        self.scheduler.invalidate_capacity_cache();
        Ok(resp)
    }

    /// List all VMs currently tracked on `node_name` (`GET /v1/vms`).
    pub async fn list_vms_on_node(&self, node_name: &str) -> anyhow::Result<Vec<VmRecord>> {
        let ep = self
            .config
            .endpoints
            .iter()
            .find(|ep| ep.node_name == node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} not found"))?;
        let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
        self.client
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))
    }

    /// Cordon `node_name`, live-migrate all running non-confidential VMs to
    /// healthy uncordoned peer nodes with bounded parallelism, and verify 0
    /// active VMs remain before reporting `ready_for_reboot = true`.
    pub async fn drain_node(
        &self,
        node_name: &str,
        max_concurrency: usize,
    ) -> anyhow::Result<MetalNodeDrainReport> {
        let cordon_resp = self.cordon_node(node_name).await?;
        let source_vms: Vec<VmRecord> = self
            .list_vms_on_node(node_name)
            .await?
            .into_iter()
            .filter(|vm| is_active_vm_phase(vm.phase))
            .collect();

        let peer_caps: Vec<NodeCapacity> = self
            .list_capacities()
            .await
            .into_iter()
            .filter(|cap| cap.node_name != node_name)
            .collect();

        let (assignments, unmigratable_vms, unplaced_vms) =
            plan_peer_assignments(&source_vms, &peer_caps, node_name);

        let concurrency = if max_concurrency == 0 {
            DEFAULT_METAL_DRAIN_CONCURRENCY
        } else {
            max_concurrency.min(MAX_METAL_DRAIN_CONCURRENCY)
        };

        let outcomes: Vec<Result<LiveMigrationReceipt, MetalDrainMigrationFailure>> =
            stream::iter(assignments)
                .map(|(vm_id, target_node)| async move {
                    match self.live_migrate_vm(&vm_id, &target_node).await {
                        Ok(receipt) => Ok(receipt),
                        Err(err) => Err(MetalDrainMigrationFailure {
                            vm_id,
                            target_node,
                            error: format!("{err:#}"),
                        }),
                    }
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;

        let mut migrated = Vec::new();
        let mut failed = Vec::new();
        for outcome in outcomes {
            match outcome {
                Ok(receipt) => migrated.push(receipt),
                Err(failure) => failed.push(failure),
            }
        }

        let remaining_active_vms = self
            .list_vms_on_node(node_name)
            .await?
            .into_iter()
            .filter(|vm| is_active_vm_phase(vm.phase))
            .count();

        let ready_for_reboot = remaining_active_vms == 0
            && failed.is_empty()
            && unmigratable_vms.is_empty()
            && unplaced_vms.is_empty();

        Ok(MetalNodeDrainReport {
            node_name: cordon_resp.node_name,
            cordoned: cordon_resp.cordoned,
            migrated,
            failed,
            unmigratable_vms,
            unplaced_vms,
            remaining_active_vms,
            ready_for_reboot,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use codewire_metal_worker::types::VmResources;
    use time::OffsetDateTime;

    use super::*;

    fn sample_cap(node_name: &str, free_mem: u32, cordoned: bool) -> NodeCapacity {
        NodeCapacity {
            node_name: node_name.to_owned(),
            total_vcpus: 64,
            used_vcpus: 0,
            total_memory_mib: 65_536,
            used_memory_mib: 65_536_u32.saturating_sub(free_mem),
            max_vms: 64,
            active_vms: 0,
            pagemap_verified: true,
            uffd_available: false,
            sev_snp_capable: false,
            inline_async_access: false,
            shared_memory_disabled: true,
            custom_kernel_modules: false,
            warm_pool: Vec::new(),
            warm_pool_memory_mib: None,
            warm_pool_slot_memory_mib: None,
            cached_oci_images: Vec::new(),
            active_vms_by_org: BTreeMap::new(),
            cordoned,
        }
    }

    fn sample_vm(vm_id: &str, mem_mib: u32, confidential: bool) -> VmRecord {
        VmRecord {
            vm_id: vm_id.to_owned(),
            environment_id: format!("env-{vm_id}"),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-1".to_owned(),
            incarnation_uid: None,
            operation_generation: 1,
            node_name: "node-a".to_owned(),
            phase: VmPhase::Running,
            resources: VmResources {
                vcpus: 2,
                memory_mib: mem_mib,
                disk_gib: 10,
            },
            burst_vcpus: None,
            uid: 200_000,
            gid: 200_000,
            cgroup_path: "/sys/fs/cgroup/test".to_owned(),
            netns_name: "ns-1".to_owned(),
            guest_ip: "100.64.0.2".to_owned(),
            virtual_ip: Ipv4Addr::new(100, 96, 0, 2),
            worker_ip: None,
            tenant_vni: 42,
            migration_epoch: 1,
            daemon_addr: "100.96.0.2:7777".to_owned(),
            ssh_addr: "100.96.0.2:2222".to_owned(),
            shared_memory_disabled: true,
            pagemap_verified: true,
            image_digest: None,
            image_ref: None,
            created_at: OffsetDateTime::now_utc(),
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: true,
            restore_generation: None,
            confidential,
            nested_kvm: false,
            desired_resources: None,
        }
    }

    #[test]
    fn planner_skips_cordoned_peers_flags_confidential_and_spreads_load() {
        let vms = vec![
            sample_vm("vm-1", 1024, false),
            sample_vm("vm-2", 1024, false),
            sample_vm("vm-snp", 1024, true),
            sample_vm("vm-huge", 32_768, false),
        ];
        let peers = vec![
            sample_cap("node-a", 32_768, true),
            sample_cap("node-b", 4096, false),
            sample_cap("node-c", 4096, false),
            sample_cap("node-cordoned", 65_536, true),
        ];

        let (assignments, unmigratable, unplaced) = plan_peer_assignments(&vms, &peers, "node-a");
        assert_eq!(assignments.len(), 2);
        assert_eq!(unmigratable, vec!["vm-snp"]);
        assert_eq!(unplaced, vec!["vm-huge"]);
        // Both uncordoned peers receive one VM; cordoned peer gets none.
        let targets: Vec<&str> = assignments.iter().map(|(_, n)| n.as_str()).collect();
        assert!(targets.contains(&"node-b"));
        assert!(targets.contains(&"node-c"));
        assert!(!targets.contains(&"node-cordoned"));
    }

    #[test]
    fn planner_counts_evictable_warm_pool_memory_toward_peer_headroom() {
        let vms = vec![sample_vm("vm-1", 2048, false)];

        // Without warm_pool_memory_mib, 512 MiB free cannot fit a 2048 MiB VM.
        let peers_without_credit = vec![sample_cap("node-b", 512, false)];
        let (assignments, unmigratable, unplaced) =
            plan_peer_assignments(&vms, &peers_without_credit, "node-a");
        assert!(assignments.is_empty());
        assert!(unmigratable.is_empty());
        assert_eq!(unplaced, vec!["vm-1"]);

        // With 4096 MiB of evictable warm-pool memory, effective free RAM is
        // 512 + 4096 = 4608 MiB >= 2048 + PER_VM_MEMORY_OVERHEAD_MIB.
        let mut peer_with_warm = sample_cap("node-b", 512, false);
        peer_with_warm.warm_pool_memory_mib = Some(4096);
        let (assignments, unmigratable, unplaced) =
            plan_peer_assignments(&vms, &[peer_with_warm], "node-a");
        assert_eq!(assignments, vec![("vm-1".to_owned(), "node-b".to_owned())]);
        assert!(unmigratable.is_empty());
        assert!(unplaced.is_empty());
    }
}
