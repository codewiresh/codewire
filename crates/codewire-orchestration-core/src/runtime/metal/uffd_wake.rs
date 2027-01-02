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

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::migration::INITIAL_MIGRATION_EPOCH;
use codewire_metal_types::overlay::derive_tenant_vni;
use codewire_metal_types::types::{CreateVmRequest, LaunchMode, VmRecord, VmResources};
use codewire_metal_types::uffd::{SNAPSHOT_ORG_HEADER, UffdPagerStats};
use codewire_metal_types::uffd_peer::{DemandFaultRequest, DemandFaultResponse};
use codewire_metal_types::uffd_r2::UploadSnapshotR2Request;
pub use codewire_metal_types::uffd_r2::{R2WakeSource, UploadSnapshotR2Response};
use uuid::Uuid;

use super::MetalDriver;
use super::MetalTraceExt as _;
use super::config::CW_METAL_R2_GATEWAY_URL_ENV;

/// Parameters for streaming an indexed worker snapshot's AEAD-encrypted chunks
/// to the configured internal R2 gateway via
/// `POST /v1/snapshots/{snapshot_id}/upload-r2`.
#[derive(Clone, PartialEq, Eq)]
pub struct UploadSnapshotR2Params {
    pub organization_id: String,
    pub snapshot_id: String,
    /// Optional worker node holding the local snapshot. When `None`, probes
    /// configured workers for the snapshot manifest.
    pub source_node_name: Option<String>,
    /// Bucket/key prefix under which tenant chunks are stored.
    pub key_prefix: String,
    /// 64-character hex-encoded AES-256-GCM DEK (redacted in `Debug`).
    pub dek_hex: String,
}

impl std::fmt::Debug for UploadSnapshotR2Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadSnapshotR2Params")
            .field("organization_id", &self.organization_id)
            .field("snapshot_id", &self.snapshot_id)
            .field("source_node_name", &self.source_node_name)
            .field("key_prefix", &self.key_prefix)
            .field("dek_hex", &"[REDACTED]")
            .finish()
    }
}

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
    /// Preserve reserved 1:1 physical CPU allocation (`dedicated_cpu`) on the
    /// woken VM so 1.0x clamping is never dropped across UFFD wake.
    pub dedicated_cpu: bool,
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
    /// Configured internal R2 UFFD gateway base URL (`CW_METAL_R2_GATEWAY_URL`),
    /// if enabled.
    pub fn r2_gateway_url(&self) -> Option<&str> {
        self.config.r2_gateway_url.as_deref()
    }

    /// Whether R2 UFFD snapshot upload and cold lazy wake are enabled on this
    /// driver.
    pub fn r2_uffd_enabled(&self) -> bool {
        self.config.r2_gateway_url.is_some()
    }

    /// Construct an [`R2WakeSource`] pinned to this driver's configured
    /// `CW_METAL_R2_GATEWAY_URL` from a completed [`UploadSnapshotR2Response`].
    /// Fails closed when `CW_METAL_R2_GATEWAY_URL` is unconfigured.
    pub fn build_r2_wake_source(
        &self,
        upload: &UploadSnapshotR2Response,
        dek_hex: impl Into<String>,
    ) -> anyhow::Result<R2WakeSource> {
        let r2_gateway_url = self.config.r2_gateway_url.clone().ok_or_else(|| {
            anyhow!("R2 UFFD wake is disabled: {CW_METAL_R2_GATEWAY_URL_ENV} is not configured")
        })?;
        Ok(R2WakeSource {
            r2_gateway_url,
            key_prefix: upload.key_prefix.clone(),
            manifest: upload.manifest.clone(),
            dek_hex: dek_hex.into(),
        })
    }

    /// Stream an indexed worker snapshot's AEAD-encrypted RAM chunks to the
    /// configured R2 gateway (`POST /v1/snapshots/{snapshot_id}/upload-r2`).
    ///
    /// Enforces `MetalV2OrgGate` and fails closed when
    /// `CW_METAL_R2_GATEWAY_URL` is unconfigured.
    pub async fn upload_snapshot_to_r2(
        &self,
        req: UploadSnapshotR2Params,
    ) -> anyhow::Result<UploadSnapshotR2Response> {
        self.require_org_allowed(&req.organization_id)?;
        let r2_gateway_url = self
            .config
            .r2_gateway_url
            .clone()
            .ok_or_else(|| {
                anyhow!(
                    "R2 UFFD snapshot upload is disabled: {CW_METAL_R2_GATEWAY_URL_ENV} is not configured"
                )
            })?;
        anyhow::ensure!(
            !req.snapshot_id.trim().is_empty(),
            "snapshot_id must be non-empty"
        );
        anyhow::ensure!(
            !req.key_prefix.trim().is_empty(),
            "key_prefix must be non-empty"
        );
        anyhow::ensure!(!req.dek_hex.trim().is_empty(), "dek_hex must be non-empty");

        let ep = match req.source_node_name.as_deref() {
            Some(name) => self
                .endpoints
                .get(name)
                .ok_or_else(|| anyhow!("source metal worker node {name:?} not found"))?,
            None => {
                let node_name = self
                    .find_snapshot_endpoint(&req.organization_id, &req.snapshot_id)
                    .await?
                    .ok_or_else(|| {
                        anyhow!(
                            "snapshot {:?} for org {:?} not found on any metal worker",
                            req.snapshot_id,
                            req.organization_id
                        )
                    })?;
                self.endpoints
                    .get(&node_name)
                    .ok_or_else(|| anyhow!("source metal worker node {node_name:?} not active"))?
            }
        };

        let url = format!(
            "{}/v1/snapshots/{}/upload-r2",
            ep.base_url.trim_end_matches('/'),
            req.snapshot_id
        );
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .header(SNAPSHOT_ORG_HEADER, &req.organization_id)
            .json(&UploadSnapshotR2Request {
                r2_gateway_url,
                key_prefix: req.key_prefix,
                dek_hex: req.dek_hex,
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    async fn find_snapshot_endpoint(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> anyhow::Result<Option<String>> {
        for ep in self.endpoints.all_endpoints() {
            let url = format!(
                "{}/v1/snapshots/{snapshot_id}/manifest",
                ep.base_url.trim_end_matches('/')
            );
            let resp = self
                .control_client()
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .header(SNAPSHOT_ORG_HEADER, organization_id)
                .send()
                .await
                .with_context(|| format!("GET {url}"))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                continue;
            }
            resp.error_for_status()
                .with_context(|| format!("GET {url} status"))?;
            return Ok(Some(ep.node_name));
        }
        Ok(None)
    }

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

        let resolved_r2_source = match req.r2_source {
            Some(mut r2) => {
                let configured = self.config.r2_gateway_url.as_deref().ok_or_else(|| {
                    anyhow!(
                        "R2 UFFD wake is disabled: {CW_METAL_R2_GATEWAY_URL_ENV} is not configured"
                    )
                })?;
                let requested = r2.r2_gateway_url.trim().trim_end_matches('/');
                if requested.is_empty() {
                    r2.r2_gateway_url = configured.to_owned();
                } else if requested != configured {
                    bail!(
                        "R2 UFFD wake gateway URL {requested:?} does not match configured {CW_METAL_R2_GATEWAY_URL_ENV} {configured:?}"
                    );
                } else {
                    r2.r2_gateway_url = configured.to_owned();
                }
                Some(Box::new(r2))
            }
            None => None,
        };

        let source_ep = match &req.source_node_name {
            Some(name) => Some(
                self.endpoints
                    .get(name)
                    .ok_or_else(|| anyhow!("source metal worker node {name:?} not found"))?,
            ),
            None => None,
        };
        let peer_worker_url = match &source_ep {
            Some(ep) => Some(ep.base_url.clone()),
            None => req.peer_worker_url.clone(),
        };

        let target_ep = match &req.target_node_name {
            Some(name) => self
                .endpoints
                .get(name)
                .ok_or_else(|| anyhow!("target metal worker node {name:?} not found"))?,
            None => {
                let target_node = self
                    .pick_target_node_avoiding(source_ep.as_ref().map(|ep| ep.node_name.as_str()))
                    .ok_or_else(|| anyhow!("no active metal worker endpoints available"))?;
                self.endpoints
                    .get(&target_node)
                    .ok_or_else(|| anyhow!("target metal worker node {target_node:?} not active"))?
            }
        };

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
                r2_source: resolved_r2_source,
            },
            daemon_token: Uuid::new_v4().to_string(),
            egress_token: Uuid::new_v4().to_string(),
            sandbox_api_token: None,
            image_digest: req.image_digest,
            image_ref: None,
            virtual_ip: Some(virtual_ip),
            tenant_vni: Some(tenant_vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: req.dedicated_cpu,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: codewire_metal_types::types::VmmBackend::CloudHypervisor,
        };

        let url = format!("{}/v1/vms", target_ep.base_url.trim_end_matches('/'));
        let create_result = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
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

        self.register_initial_overlay_route(&record, &target_ep.node_name)
            .await?;
        self.record_vm_endpoint(&record.vm_id, &target_ep.node_name);
        self.record_env_vm(&record.environment_id, &record.vm_id);

        let uffd_stats = self
            .fetch_vm_uffd_stats_on(&target_ep.node_name, &record.vm_id)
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
        let Some((node_name, _)) = self.find_vm(vm_id).await? else {
            return Ok(None);
        };
        self.fetch_vm_uffd_stats_on(&node_name, vm_id).await
    }

    /// Trigger a demand-priority UFFD fault at `guest_offset` for `vm_id`.
    pub async fn trigger_vm_uffd_fault(
        &self,
        vm_id: &str,
        guest_offset: u64,
    ) -> anyhow::Result<DemandFaultResponse> {
        let (node_name, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found for UFFD fault"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/uffd/fault",
            ep.base_url.trim_end_matches('/')
        );
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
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
        node_name: &str,
        vm_id: &str,
    ) -> anyhow::Result<Option<UffdPagerStats>> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/uffd/stats",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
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

    pub(super) fn pick_target_node_avoiding(&self, avoid_node: Option<&str>) -> Option<String> {
        let snap = self.endpoints.snapshot();
        let len = snap.sorted_nodes.len();
        if len == 0 {
            return None;
        }
        let candidate_pos = self.pick_tie_break_cursor() % len;
        if len > 1 && avoid_node == Some(snap.sorted_nodes[candidate_pos].as_str()) {
            Some(snap.sorted_nodes[(candidate_pos + 1) % len].clone())
        } else {
            Some(snap.sorted_nodes[candidate_pos].clone())
        }
    }
}

#[cfg(test)]
#[path = "uffd_wake_tests.rs"]
mod tests;
