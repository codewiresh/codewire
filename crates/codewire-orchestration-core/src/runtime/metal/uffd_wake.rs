//! Cross-node UFFD lazy cold-wake and fork coordinator for [`MetalDriver`]
//! (#8109 Milestone 3 Slice 2).
//!
//! Orchestrates sub-second cross-node CoW forks and cold R2 wakes behind the
//! existing `MetalV2OrgGate` without touching `KubernetesDriver` workloads:
//! 1. Enforces `MetalV2OrgGate` fail-closed.
//! 2. Resolves source peer worker URL (when forking across nodes) and selects
//!    the target `cw-metal-worker` node.
//! 3. Allocates a stable tenant-scoped `(tenant_vni, virtual_ip)` and boots a
//!    confined `LaunchMode::UffdLazyWake` VMM on the target worker, which
//!    fetches the tenant-scoped `ChunkManifest` and starts background prefetch.
//! 4. Installs the initial epoch-1 overlay route and returns a verifiable
//!    [`UffdLazyWakeReceipt`] including live [`UffdPagerStats`].

use std::net::Ipv4Addr;

use anyhow::{Context as _, anyhow};
use codewire_metal_worker::migration::INITIAL_MIGRATION_EPOCH;
use codewire_metal_worker::overlay::derive_tenant_vni;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmRecord, VmResources};
use codewire_metal_worker::uffd::UffdPagerStats;
use codewire_metal_worker::uffd_peer::{DemandFaultRequest, DemandFaultResponse};
use codewire_metal_worker::uffd_r2::R2WakeSource;
use uuid::Uuid;

use super::MetalDriver;

/// Parameters for launching a cross-node UFFD lazy fork or cold wake via
/// [`MetalDriver::uffd_lazy_wake_vm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UffdLazyWakeRequest {
    pub environment_id: String,
    pub organization_id: String,
    pub snapshot_id: String,
    pub resources: VmResources,
    /// Optional source worker node holding the sparse snapshot chunks. When
    /// set, its `base_url` is passed to the target worker as `peer_worker_url`.
    pub source_node_name: Option<String>,
    /// Optional explicit peer worker URL. Ignored when `source_node_name` is
    /// set.
    pub peer_worker_url: Option<String>,
    /// Optional cold R2 AEAD chunk wake configuration. When set, the target
    /// worker demand-pages encrypted RAM chunks directly from the R2 gateway.
    pub r2_source: Option<R2WakeSource>,
    /// Optional explicit target worker node name. When `None`, selects a node
    /// other than `source_node_name` (when available) or round-robins.
    pub target_node_name: Option<String>,
    pub operation_generation: i64,
    pub image_digest: Option<String>,
    pub claim_name_override: Option<String>,
}

/// Verifiable receipt returned by [`MetalDriver::uffd_lazy_wake_vm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UffdLazyWakeReceipt {
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub snapshot_id: String,
    pub target_node: String,
    pub peer_worker_url: Option<String>,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub record: VmRecord,
    pub uffd_stats: UffdPagerStats,
}

impl MetalDriver {
    /// Launch a confined `metal-v2` VM using `userfaultfd` lazy memory paging
    /// from a peer `cw-metal-worker` (cross-node fork) or local/R2 chunk store
    /// (cold wake), strictly gated behind [`MetalV2OrgGate`].
    pub async fn uffd_lazy_wake_vm(
        &self,
        req: UffdLazyWakeRequest,
    ) -> anyhow::Result<UffdLazyWakeReceipt> {
        self.require_org_allowed(&req.organization_id)?;
        req.resources
            .validate()
            .map_err(|msg| anyhow!("invalid UFFD lazy wake resources: {msg}"))?;

        let source_idx = match &req.source_node_name {
            Some(name) => Some(
                self.config
                    .endpoints
                    .iter()
                    .position(|ep| ep.node_name == *name)
                    .ok_or_else(|| anyhow!("source metal worker node {name:?} not found"))?,
            ),
            None => None,
        };
        let peer_worker_url = match source_idx {
            Some(idx) => Some(self.config.endpoints[idx].base_url.clone()),
            None => req.peer_worker_url.clone(),
        };

        let target_idx = match &req.target_node_name {
            Some(name) => self
                .config
                .endpoints
                .iter()
                .position(|ep| ep.node_name == *name)
                .ok_or_else(|| anyhow!("target metal worker node {name:?} not found"))?,
            None => self.pick_target_endpoint_avoiding(source_idx),
        };
        let target_ep = &self.config.endpoints[target_idx];

        let vm_id = req
            .claim_name_override
            .clone()
            .unwrap_or_else(|| Self::vm_id_for_env(&req.environment_id));
        let claim_uid = Uuid::new_v4().to_string();
        let tenant_vni = derive_tenant_vni(&req.organization_id);
        let virtual_ip = self
            .vip_allocator
            .allocate(tenant_vni)
            .context("allocate stable tenant-scoped virtual IP for UFFD lazy wake")?;

        let create_req = CreateVmRequest {
            vm_id: vm_id.clone(),
            environment_id: req.environment_id.clone(),
            organization_id: req.organization_id.clone(),
            claim_uid,
            operation_generation: req.operation_generation,
            resources: req.resources,
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: req.snapshot_id.clone(),
                peer_worker_url: peer_worker_url.clone(),
                r2_source: req.r2_source.clone().map(Box::new),
            },
            daemon_token: Uuid::new_v4().to_string(),
            egress_token: Uuid::new_v4().to_string(),
            image_digest: req.image_digest,
            image_ref: None,
            virtual_ip: Some(virtual_ip),
            tenant_vni: Some(tenant_vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
        };

        let url = format!("{}/v1/vms", target_ep.base_url.trim_end_matches('/'));
        let create_result = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&create_req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))
            .and_then(|resp| {
                resp.error_for_status()
                    .with_context(|| format!("POST {url} status"))
            });
        let resp = match create_result {
            Ok(resp) => resp,
            Err(err) => {
                self.vip_allocator.release(tenant_vni, virtual_ip);
                return Err(err);
            }
        };
        let record: VmRecord = match resp.json().await.with_context(|| format!("decode {url}")) {
            Ok(record) => record,
            Err(err) => {
                self.vip_allocator.release(tenant_vni, virtual_ip);
                return Err(err);
            }
        };

        self.register_initial_overlay_route(&record, target_idx)
            .await?;
        self.record_vm_endpoint(&record.vm_id, target_idx);

        let uffd_stats = self
            .fetch_vm_uffd_stats_on(target_idx, &record.vm_id)
            .await?
            .ok_or_else(|| {
                anyhow!(
                    "target worker {} did not expose UFFD stats for freshly woken VM {}",
                    target_ep.node_name,
                    record.vm_id
                )
            })?;

        Ok(UffdLazyWakeReceipt {
            vm_id: record.vm_id.clone(),
            environment_id: record.environment_id.clone(),
            organization_id: record.organization_id.clone(),
            snapshot_id: req.snapshot_id,
            target_node: target_ep.node_name.clone(),
            peer_worker_url,
            tenant_vni: record.tenant_vni,
            virtual_ip: record.virtual_ip,
            record,
            uffd_stats,
        })
    }

    /// Query live UFFD paging telemetry for `vm_id`, returning `Ok(None)` if
    /// the VM is not backed by an active UFFD lazy-wake session.
    pub async fn vm_uffd_stats(&self, vm_id: &str) -> anyhow::Result<Option<UffdPagerStats>> {
        let Some((idx, _)) = self.find_vm(vm_id).await? else {
            return Ok(None);
        };
        self.fetch_vm_uffd_stats_on(idx, vm_id).await
    }

    /// Trigger a demand-priority UFFD fault at `guest_offset` for `vm_id`.
    pub async fn trigger_vm_uffd_fault(
        &self,
        vm_id: &str,
        guest_offset: u64,
    ) -> anyhow::Result<DemandFaultResponse> {
        let (idx, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found for UFFD fault"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/vms/{vm_id}/uffd/fault",
            ep.base_url.trim_end_matches('/')
        );
        self.client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&DemandFaultRequest { guest_offset })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))
    }

    async fn fetch_vm_uffd_stats_on(
        &self,
        idx: usize,
        vm_id: &str,
    ) -> anyhow::Result<Option<UffdPagerStats>> {
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/vms/{vm_id}/uffd/stats",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let stats: UffdPagerStats = resp
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))?;
        Ok(Some(stats))
    }

    fn pick_target_endpoint_avoiding(&self, avoid_idx: Option<usize>) -> usize {
        let len = self.config.endpoints.len();
        let candidate = self.pick_endpoint_index();
        if len > 1 && avoid_idx == Some(candidate) {
            (candidate + 1) % len
        } else {
            candidate
        }
    }
}
