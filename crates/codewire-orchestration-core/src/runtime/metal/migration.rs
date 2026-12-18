//! Cryptographic epoch-fenced live migration coordinator for [`MetalDriver`]
//! (#8109 Milestone 2, Guardrail #4).
//!
//! Orchestrates zero-drop VM cutover between two `cw-metal-worker` nodes:
//! 1. Stage paused receiver VMM on target with identical `(tenant_vni, virtual_ip)`.
//! 2. Quiesce and permanently fence source VMM at `source_epoch`.
//! 3. Mint Ed25519-signed [`EpochCertificate`] for `source_epoch + 1`.
//! 4. Atomically cut over the [`OverlayDataplane`] route to `target_node`
//!    BEFORE unpausing the target VMM.
//! 5. Commit the signed certificate and source fence receipt on target to
//!    unpause the VMM and resume active TCP/SSH/egress sessions seamlessly.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, anyhow, bail};
use chrono::Utc;
use codewire_metal_worker::migration::{
    AbortMigrationRequest, CommitMigrationRequest, CommitMigrationResponse,
    DEFAULT_EPOCH_CERT_TTL_SECS, EpochCertificate, EpochIssueParams, EpochVerifier,
    INITIAL_MIGRATION_EPOCH, MigrationStartParams, MigrationStateMachine, PrepareMigrationRequest,
    PrepareMigrationResponse, QuiesceAndFenceRequest, SourceFenceReceipt,
};
use codewire_metal_worker::overlay::{
    DEFAULT_GENEVE_PORT, OverlayDataplane, OverlayRouteUpdate, SessionIdentity,
};
use codewire_metal_worker::types::{LaunchMode, VmRecord};
use uuid::Uuid;

use super::MetalDriver;

/// Verifiable receipt returned by [`MetalDriver::live_migrate_vm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveMigrationReceipt {
    pub migration_id: String,
    pub vm_id: String,
    pub source_node: String,
    pub target_node: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub previous_epoch: u64,
    pub new_epoch: u64,
    pub certificate: EpochCertificate,
    pub source_fence_receipt: SourceFenceReceipt,
    pub pause_duration_ms: u64,
    pub fenced_before_unpause: bool,
    pub target_record: VmRecord,
}

impl MetalDriver {
    /// Public-key-only [`EpochVerifier`] corresponding to this driver's
    /// control-plane [`EpochAuthority`]. Distributed to `cw-metal-worker` nodes
    /// so workers can verify certificates without being able to mint them.
    pub fn epoch_verifier(&self) -> EpochVerifier {
        self.epoch_authority.verifier()
    }

    /// Reference to the eBPF-ready overlay dataplane managing tenant-scoped
    /// virtual-IP routes and monotonic epoch fencing.
    pub fn overlay_dataplane(&self) -> &Arc<dyn OverlayDataplane> {
        &self.overlay
    }

    /// Resolve a VM's current stable [`SessionIdentity`] from the overlay
    /// dataplane (used by `cw-egress`, preview ingress, and SSH proxies).
    pub fn session_identity_for_vm(&self, vm_id: &str) -> Option<SessionIdentity> {
        self.overlay
            .lookup_by_vm(vm_id)
            .map(|entry| entry.session_identity())
    }

    pub(super) fn register_initial_overlay_route(
        &self,
        record: &VmRecord,
        node_idx: usize,
    ) -> anyhow::Result<OverlayRouteUpdate> {
        let now = Utc::now().timestamp();
        let cert = self
            .epoch_authority
            .issue_certificate(EpochIssueParams {
                vm_id: record.vm_id.clone(),
                organization_id: record.organization_id.clone(),
                tenant_vni: record.tenant_vni,
                virtual_ip: record.virtual_ip,
                epoch: record.migration_epoch.max(INITIAL_MIGRATION_EPOCH),
                owner_node: record.node_name.clone(),
                previous_owner_node: None,
                migration_id: format!("initial-{}", record.claim_uid),
                now_unix_secs: now,
                ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
            })
            .context("issue initial epoch-1 certificate")?;
        let owner_ip = node_overlay_ip(node_idx);
        self.overlay
            .upsert_route(&cert, owner_ip, DEFAULT_GENEVE_PORT, now)
            .context("install initial overlay route")
    }

    pub(super) fn remove_overlay_route_for_vm(&self, record: &VmRecord) {
        let now = Utc::now().timestamp();
        let Ok(cert) = self.epoch_authority.issue_certificate(EpochIssueParams {
            vm_id: record.vm_id.clone(),
            organization_id: record.organization_id.clone(),
            tenant_vni: record.tenant_vni,
            virtual_ip: record.virtual_ip,
            epoch: record.migration_epoch,
            owner_node: record.node_name.clone(),
            previous_owner_node: None,
            migration_id: format!("teardown-{}", Uuid::new_v4()),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        }) else {
            return;
        };
        // Best-effort overlay route removal during VM teardown.
        let _ = self.overlay.remove_route(&cert, now);
        self.vip_allocator
            .release(record.tenant_vni, record.virtual_ip);
    }

    /// Execute a zero-drop, cryptographically epoch-fenced live migration of
    /// `vm_id` onto `target_node_name`, preserving its stable tenant-scoped
    /// virtual IP and active SSH/egress session identity.
    pub async fn live_migrate_vm(
        &self,
        vm_id: &str,
        target_node_name: &str,
    ) -> anyhow::Result<LiveMigrationReceipt> {
        let (source_idx, source_record) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found for live migration"))?;
        let target_idx = self
            .config
            .endpoints
            .iter()
            .position(|ep| ep.node_name == target_node_name)
            .ok_or_else(|| anyhow!("target metal worker node {target_node_name:?} not found"))?;
        if target_idx == source_idx {
            bail!(
                "metal VM {vm_id} is already running on target node {:?}",
                source_record.node_name
            );
        }

        let source_ep = &self.config.endpoints[source_idx];
        let target_ep = &self.config.endpoints[target_idx];
        let migration_id = format!("mig-{}", Uuid::new_v4());
        let mut sm = MigrationStateMachine::start(MigrationStartParams {
            migration_id: migration_id.clone(),
            vm_id: source_record.vm_id.clone(),
            organization_id: source_record.organization_id.clone(),
            tenant_vni: source_record.tenant_vni,
            virtual_ip: source_record.virtual_ip,
            source_node: source_ep.node_name.clone(),
            target_node: target_ep.node_name.clone(),
            source_epoch: source_record.migration_epoch,
        })
        .context("initialize migration state machine")?;

        // Step 1: Stage paused receiver VMM on target with identical VIP + VNI.
        let launch_mode = match &self.config.default_golden_snapshot_id {
            Some(snapshot_id) => LaunchMode::GoldenSnapshotFork {
                snapshot_id: snapshot_id.clone(),
            },
            None => LaunchMode::ColdBoot,
        };
        let prepare_req = PrepareMigrationRequest {
            migration_id: migration_id.clone(),
            vm_id: source_record.vm_id.clone(),
            environment_id: source_record.environment_id.clone(),
            organization_id: source_record.organization_id.clone(),
            claim_uid: source_record.claim_uid.clone(),
            operation_generation: source_record.operation_generation,
            resources: source_record.resources,
            launch_mode,
            source_node: source_ep.node_name.clone(),
            source_epoch: sm.source_epoch,
            target_epoch: sm.target_epoch,
            tenant_vni: source_record.tenant_vni,
            virtual_ip: source_record.virtual_ip,
            daemon_token: Uuid::new_v4().to_string(),
            egress_token: Uuid::new_v4().to_string(),
            image_digest: source_record.image_digest.clone(),
        };
        let prepare_url = format!(
            "{}/v1/vms/{vm_id}/migrate/prepare",
            target_ep.base_url.trim_end_matches('/')
        );
        let prepared: PrepareMigrationResponse = self
            .client
            .post(&prepare_url)
            .bearer_auth(&self.config.auth_token)
            .json(&prepare_req)
            .send()
            .await
            .with_context(|| format!("POST {prepare_url}"))?
            .error_for_status()
            .with_context(|| format!("POST {prepare_url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {prepare_url}"))?;
        anyhow::ensure!(
            prepared.virtual_ip == source_record.virtual_ip
                && prepared.tenant_vni == source_record.tenant_vni
                && prepared.target_epoch == sm.target_epoch,
            "target prepare response drifted from source VM identity"
        );
        sm.mark_target_staged().context("mark target staged")?;

        // Step 2: Quiesce and permanently fence source VM at `source_epoch`.
        // If this fails before source fencing, abort the staged target cleanly.
        let pause_started = Instant::now();
        sm.begin_source_quiesce().context("begin source quiesce")?;
        let fence_url = format!(
            "{}/v1/vms/{vm_id}/migrate/quiesce-and-fence",
            source_ep.base_url.trim_end_matches('/')
        );
        let fence_result = self
            .client
            .post(&fence_url)
            .bearer_auth(&self.config.auth_token)
            .json(&QuiesceAndFenceRequest {
                migration_id: migration_id.clone(),
                expected_epoch: sm.source_epoch,
                target_node: target_ep.node_name.clone(),
            })
            .send()
            .await
            .with_context(|| format!("POST {fence_url}"))
            .and_then(|resp| {
                resp.error_for_status()
                    .with_context(|| format!("POST {fence_url} status"))
            });
        let source_fence_receipt: SourceFenceReceipt = match fence_result {
            Ok(resp) => resp
                .json()
                .await
                .with_context(|| format!("decode {fence_url}"))?,
            Err(err) => {
                let _ = sm.abort();
                self.best_effort_abort_target(&target_ep.base_url, vm_id, &migration_id)
                    .await;
                return Err(err);
            }
        };
        sm.record_source_fenced(source_fence_receipt.clone())
            .context("record source fence receipt")?;

        // Step 3 & 4 (Guardrail #4): Mint Ed25519 EpochCertificate(epoch + 1)
        // and atomically flip the overlay route to target BEFORE unpausing.
        let now = Utc::now().timestamp();
        let cert = self
            .epoch_authority
            .issue_certificate(EpochIssueParams {
                vm_id: source_record.vm_id.clone(),
                organization_id: source_record.organization_id.clone(),
                tenant_vni: source_record.tenant_vni,
                virtual_ip: source_record.virtual_ip,
                epoch: sm.target_epoch,
                owner_node: target_ep.node_name.clone(),
                previous_owner_node: Some(source_ep.node_name.clone()),
                migration_id: migration_id.clone(),
                now_unix_secs: now,
                ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
            })
            .context("mint target epoch certificate")?;
        let target_node_ip = node_overlay_ip(target_idx);
        self.overlay
            .upsert_route(&cert, target_node_ip, DEFAULT_GENEVE_PORT, now)
            .context("commit epoch-fenced overlay cutover")?;
        sm.record_overlay_cutover(cert.clone(), &self.epoch_authority.verifier(), now)
            .context("record overlay cutover in migration state machine")?;

        // Step 5: Commit signed certificate + fence receipt on target to unpause.
        anyhow::ensure!(
            sm.can_unpause_target(),
            "refusing target unpause before epoch fencing completes"
        );
        let commit_url = format!(
            "{}/v1/vms/{vm_id}/migrate/commit",
            target_ep.base_url.trim_end_matches('/')
        );
        let committed: CommitMigrationResponse = self
            .client
            .post(&commit_url)
            .bearer_auth(&self.config.auth_token)
            .json(&CommitMigrationRequest {
                migration_id: migration_id.clone(),
                certificate: cert.clone(),
                source_fence_receipt: source_fence_receipt.clone(),
            })
            .send()
            .await
            .with_context(|| format!("POST {commit_url}"))?
            .error_for_status()
            .with_context(|| format!("POST {commit_url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {commit_url}"))?;
        let pause_duration_ms =
            u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        sm.mark_target_unpaused().context("mark target unpaused")?;
        self.record_vm_endpoint(vm_id, target_idx);
        sm.mark_completed().context("mark migration completed")?;

        Ok(LiveMigrationReceipt {
            migration_id,
            vm_id: committed.record.vm_id.clone(),
            source_node: source_ep.node_name.clone(),
            target_node: target_ep.node_name.clone(),
            tenant_vni: committed.tenant_vni,
            virtual_ip: committed.virtual_ip,
            previous_epoch: sm.source_epoch,
            new_epoch: committed.active_epoch,
            certificate: cert,
            source_fence_receipt,
            pause_duration_ms,
            fenced_before_unpause: committed.fenced_before_unpause,
            target_record: committed.record,
        })
    }

    async fn best_effort_abort_target(&self, base_url: &str, vm_id: &str, migration_id: &str) {
        let abort_url = format!(
            "{}/v1/vms/{vm_id}/migrate/abort",
            base_url.trim_end_matches('/')
        );
        // Best-effort cleanup of staged target VM after pre-cutover failure.
        let _ = self
            .client
            .post(&abort_url)
            .bearer_auth(&self.config.auth_token)
            .json(&AbortMigrationRequest {
                migration_id: migration_id.to_owned(),
            })
            .send()
            .await;
    }
}

/// Deterministic underlay IPv4 address for worker endpoint `idx` in `10.240.0.0/16`
/// when Geneve peer underlay IPs are not explicitly configured.
fn node_overlay_ip(endpoint_idx: usize) -> Ipv4Addr {
    let idx = u32::try_from(endpoint_idx).unwrap_or(0);
    let octet3 = (idx / 250) % 255;
    let octet4 = (idx % 250) + 1;
    Ipv4Addr::new(
        10,
        240,
        u8::try_from(octet3).unwrap_or(0),
        u8::try_from(octet4).unwrap_or(1),
    )
}
