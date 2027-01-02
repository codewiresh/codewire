//! Cryptographic epoch-fenced live migration coordinator for [`MetalDriver`]
//! (#8109 Milestone 2, Guardrail #4).
//!
//! Orchestrates zero-drop VM cutover between two `cw-metal-worker` nodes:
//! 1. Stage paused receiver VMM on target (`vm.receive-migration`) with identical
//!    `(tenant_vni, virtual_ip)`.
//! 2. Stream live VM state from source to target (`vm.send-migration`), rolling
//!    back source to `Running` and aborting target if transfer fails.
//! 3. Quiesce and permanently fence source VMM at `source_epoch`.
//! 4. Mint Ed25519-signed [`EpochCertificate`] for `source_epoch + 1`, commit
//!    the control-plane [`OverlayDataplane`] cutover, and synchronize the signed
//!    route to every worker node BEFORE unpausing target.
//! 5. Commit the signed certificate and source fence receipt on target to
//!    unpause the VMM and resume active TCP/SSH/egress sessions seamlessly.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::migration::{
    AbortMigrationRequest, CommitMigrationRequest, CommitMigrationResponse,
    DEFAULT_EPOCH_CERT_TTL_SECS, EpochCertificate, EpochIssueParams, EpochVerifier,
    GcFencedSourceRequest, INITIAL_MIGRATION_EPOCH, MigrationStartParams, MigrationStateMachine,
    PrepareMigrationRequest, PrepareMigrationResponse, QuiesceAndFenceRequest,
    RemoveOverlayRouteRequest, SourceFenceReceipt, SyncOverlayRouteRequest,
    TransferMigrationRequest, TransferMigrationResponse,
};
use codewire_metal_types::migration_tunnel::MigrationStreamKey;
use codewire_metal_types::overlay::{
    DEFAULT_GENEVE_PORT, OverlayDataplane, OverlayRouteEntry, OverlayRouteUpdate, SessionIdentity,
};
use codewire_metal_types::session::SessionRegistry;
use codewire_metal_types::types::{LaunchMode, VmRecord};
use time::OffsetDateTime;
use uuid::Uuid;

use super::MetalDriver;
use super::MetalTraceExt as _;

enum SourceFenceError {
    /// Source explicitly rejected the fence request (HTTP 4xx), proving source
    /// did not fence this migration and target may be aborted safely.
    DefiniteRejection(anyhow::Error),
    /// Transport, timeout, decode, or HTTP 5xx error where source may have
    /// already fenced before the response was lost.
    Ambiguous(anyhow::Error),
}

struct MigratingVmGuard<'a> {
    driver: &'a MetalDriver,
    vm_id: String,
}

impl<'a> MigratingVmGuard<'a> {
    fn enter(driver: &'a MetalDriver, vm_id: &str) -> Self {
        driver
            .migrating_vms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(vm_id.to_owned());
        Self {
            driver,
            vm_id: vm_id.to_owned(),
        }
    }
}

impl Drop for MigratingVmGuard<'_> {
    fn drop(&mut self) {
        self.driver
            .migrating_vms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.vm_id);
    }
}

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
    pub bytes_transferred: u64,
    pub transfer_duration_ms: u64,
    pub sparse_pagemap_enabled: bool,
    pub synced_worker_nodes: usize,
    pub handed_off_sessions: usize,
    pub preserved_ssh_host_keys: usize,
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

    /// Reference to the session-preserving virtual-IP handoff registry for
    /// `cw-egress`, SSH/tailnet, preview ingress, and raw TCP sessions.
    pub fn session_registry(&self) -> &Arc<SessionRegistry> {
        &self.sessions
    }

    /// Resolve a VM's current stable [`SessionIdentity`] from the overlay
    /// dataplane (used by `cw-egress`, preview ingress, and SSH proxies).
    pub fn session_identity_for_vm(&self, vm_id: &str) -> Option<SessionIdentity> {
        self.overlay
            .lookup_by_vm(vm_id)
            .map(|entry| entry.session_identity())
    }

    pub(super) async fn register_initial_overlay_route(
        &self,
        record: &VmRecord,
        node_name: &str,
    ) -> anyhow::Result<OverlayRouteUpdate> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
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
        let base_url = self
            .endpoints
            .get(node_name)
            .map(|ep| ep.base_url)
            .unwrap_or_default();
        let owner_ip = resolve_worker_overlay_ip(record.worker_ip, &base_url, node_name);
        let update = self
            .overlay
            .upsert_route(&cert, owner_ip, DEFAULT_GENEVE_PORT, now)
            .context("install initial overlay route")?;
        self.record_committed_epoch(&record.vm_id, cert.epoch);
        // O(1) Valkey pub/sub publish (or async bounded HTTP fallback when
        // Valkey is not configured or unreachable) so create never blocks on
        // cross-fleet broadcasts. Live migration fences only source + target
        // synchronously before target unpause.
        self.spawn_initial_overlay_route_sync(cert, owner_ip, DEFAULT_GENEVE_PORT);
        Ok(update)
    }

    fn spawn_initial_overlay_route_sync(
        &self,
        cert: EpochCertificate,
        owner_node_ip: Ipv4Addr,
        geneve_port: u16,
    ) {
        let Ok(permit) = self.overlay_sync_semaphore.clone().try_acquire_owned() else {
            tracing::debug!(
                vm_id = %cert.vm_id,
                "deferring initial overlay route sync; background sync queue at capacity"
            );
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let publisher = self.overlay_publisher.clone();
        let endpoints = self.endpoints.all_endpoints();
        let client = self.control_client();
        let auth_token = self.config.auth_token.clone();
        let timeout = self.config.request_timeout;
        let req = SyncOverlayRouteRequest {
            certificate: cert,
            owner_node_ip,
            geneve_port,
        };
        handle.spawn(async move {
            let _permit = permit;
            if let Some(publisher) = publisher {
                match publisher.publish_upsert(&req).await {
                    Ok(receivers) if pubsub_publish_reached_fleet(receivers, endpoints.len()) => {
                        return;
                    }
                    Ok(receivers) => {
                        tracing::warn!(
                            vm_id = %req.certificate.vm_id,
                            epoch = req.certificate.epoch,
                            receivers,
                            expected_peers = endpoints.len(),
                            "Valkey overlay pub/sub publish reached fewer subscribers than fleet size; falling back to HTTP overlay sync"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %req.certificate.vm_id,
                            epoch = req.certificate.epoch,
                            error = %err,
                            "Valkey overlay pub/sub publish failed; falling back to HTTP overlay sync"
                        );
                    }
                }
            }
            let futures = endpoints.iter().map(|ep| {
                let url = format!("{}/v1/overlay/routes", ep.base_url.trim_end_matches('/'));
                let node_name = ep.node_name.clone();
                let client = client.clone();
                let auth_token = auth_token.clone();
                let req = req.clone();
                async move {
                    let res = client
                        .post(&url)
                        .timeout(timeout)
                        .bearer_auth(&auth_token)
                        .with_trace_context()
                        .json(&req)
                        .send()
                        .await;
                    if let Err(err) = res {
                        tracing::debug!(
                            vm_id = %req.certificate.vm_id,
                            node = %node_name,
                            error = %err,
                            "async initial overlay route sync did not reach worker"
                        );
                    }
                }
            });
            futures_util::future::join_all(futures).await;
        });
    }

    pub(super) async fn remove_overlay_route_for_vm(&self, record: &VmRecord) {
        self.sessions.close_vm_sessions(&record.vm_id);
        self.vm_credentials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&record.vm_id);
        let now = OffsetDateTime::now_utc().unix_timestamp();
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
        self.best_effort_remove_overlay_route_from_workers(&cert)
            .await;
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
        let (source_node, source_record) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found for live migration"))?;
        if source_record.confidential {
            bail!("live migration is forbidden for confidential SEV-SNP VM {vm_id}");
        }
        if source_record.nested_kvm {
            bail!("live migration is forbidden for nested KVM VM {vm_id}");
        }
        let target_ep = self
            .endpoints
            .get(target_node_name)
            .ok_or_else(|| anyhow!("target metal worker node {target_node_name:?} not found"))?;
        if target_ep.node_name == source_node {
            bail!(
                "metal VM {vm_id} is already running on target node {:?}",
                source_record.node_name
            );
        }

        let source_ep = self
            .endpoints
            .get(&source_node)
            .ok_or_else(|| anyhow!("source metal worker node {source_node:?} not active"))?;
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

        // Step 1: Stage paused receiver VMM on target with identical VIP + VNI
        // and a fresh per-migration 256-bit AEAD stream key.
        let stream_key = MigrationStreamKey::generate();
        let stream_key_hex = zeroize::Zeroizing::new(stream_key.to_hex());
        let prepared = self
            .prepare_target_worker(
                &target_ep.base_url,
                &source_ep.node_name,
                &source_record,
                &migration_id,
                sm.source_epoch,
                sm.target_epoch,
                &stream_key_hex,
            )
            .await?;
        anyhow::ensure!(
            prepared.virtual_ip == source_record.virtual_ip
                && prepared.tenant_vni == source_record.tenant_vni
                && prepared.target_epoch == sm.target_epoch
                && !prepared.receiver_url.trim().is_empty(),
            "target prepare response drifted from source VM identity or omitted receiver_url"
        );
        sm.mark_target_staged().context("mark target staged")?;

        // Step 2: Stream live VM memory & device state (`vm.send-migration`).
        // Any pre-fencing failure rolls back source to Running and aborts target.
        let _migrating_guard = MigratingVmGuard::enter(self, vm_id);
        sm.begin_state_transfer().context("begin state transfer")?;
        let transfer = match self
            .transfer_source_state(
                &source_ep.base_url,
                vm_id,
                &migration_id,
                sm.source_epoch,
                &prepared.receiver_url,
                prepared.disk_receiver_url.as_deref(),
                &stream_key_hex,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                // Pre-fencing rollback: source remains authoritative; discard staged target.
                let _ = sm.abort();
                self.best_effort_abort_target(&target_ep.base_url, vm_id, &migration_id)
                    .await;
                return Err(err);
            }
        };
        sm.record_state_transferred(transfer.clone())
            .context("record state transfer receipt")?;

        // Step 3: Quiesce and permanently fence source VM at `source_epoch`.
        let pause_started = Instant::now();
        let source_fence_receipt = match self
            .quiesce_and_fence_source_worker(
                &source_ep.base_url,
                vm_id,
                &migration_id,
                sm.source_epoch,
                &target_ep.node_name,
            )
            .await
        {
            Ok(receipt) => receipt,
            Err(SourceFenceError::DefiniteRejection(err)) => {
                let _ = sm.abort();
                self.best_effort_abort_target(&target_ep.base_url, vm_id, &migration_id)
                    .await;
                return Err(err);
            }
            Err(SourceFenceError::Ambiguous(err)) => {
                // On an ambiguous network/timeout error, query source fence
                // state BEFORE ever aborting target so a dropped HTTP 200
                // cannot destroy both source and target.
                match self
                    .query_source_fence_receipt(&source_ep.base_url, vm_id)
                    .await
                {
                    Ok(Some(receipt))
                        if receipt.migration_id == migration_id
                            && receipt.fenced_epoch == sm.source_epoch =>
                    {
                        tracing::warn!(
                            vm_id,
                            migration_id = %migration_id,
                            source_node = %source_ep.node_name,
                            error = %err,
                            "recovered source fence receipt after ambiguous quiesce-and-fence error; continuing cutover"
                        );
                        receipt
                    }
                    Ok(None) => {
                        let _ = sm.abort();
                        self.best_effort_abort_target(&target_ep.base_url, vm_id, &migration_id)
                            .await;
                        return Err(err);
                    }
                    Ok(Some(other)) => {
                        tracing::error!(
                            vm_id,
                            migration_id = %migration_id,
                            observed_migration_id = %other.migration_id,
                            observed_fenced_epoch = other.fenced_epoch,
                            "source reported unexpected fence receipt after ambiguous fence error; preserving staged target"
                        );
                        return Err(err.context(format!(
                            "source fence state mismatched ({}, epoch {}); target preserved",
                            other.migration_id, other.fenced_epoch
                        )));
                    }
                    Err(probe_err) => {
                        tracing::error!(
                            vm_id,
                            migration_id = %migration_id,
                            fence_error = %err,
                            probe_error = %probe_err,
                            "source fence state indeterminate after ambiguous error; refusing to abort target to prevent double-delete"
                        );
                        return Err(err.context(format!(
                            "source fence state indeterminate ({probe_err:#}); staged target preserved"
                        )));
                    }
                }
            }
        };
        sm.record_source_fenced(source_fence_receipt.clone())
            .context("record source fence receipt")?;
        // Immediately advance the authoritative epoch watermark and evict any
        // cached claim for the fenced source epoch before target unpause.
        self.record_committed_epoch(vm_id, sm.target_epoch);
        self.invalidate_verified_claim(vm_id);

        // Step 4 (Guardrail #4): Mint Ed25519 EpochCertificate(epoch + 1),
        // flip control-plane overlay route, and synchronously fence source +
        // target BEFORE unpausing target. Remaining fleet peers converge
        // asynchronously via Valkey pub/sub (or background HTTP fallback) so
        // cutover latency stays O(1) independent of fleet size.
        let now = OffsetDateTime::now_utc().unix_timestamp();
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
        let target_node_ip = resolve_worker_overlay_ip(
            prepared.worker_ip,
            &target_ep.base_url,
            &target_ep.node_name,
        );
        self.overlay
            .upsert_route(&cert, target_node_ip, DEFAULT_GENEVE_PORT, now)
            .context("commit epoch-fenced overlay cutover")?;
        let synced_worker_nodes = self
            .sync_overlay_route_for_migration(
                &cert,
                target_node_ip,
                DEFAULT_GENEVE_PORT,
                &source_ep.node_name,
                &target_ep.node_name,
            )
            .await?;
        let session_handoff = self
            .sessions
            .handoff_vm_sessions(&cert, target_node_ip, &self.epoch_authority.verifier(), now)
            .context("hand off active VIP sessions before target unpause")?;
        sm.record_overlay_cutover(cert.clone(), &self.epoch_authority.verifier(), now)
            .context("record overlay cutover in migration state machine")?;

        // Step 5: Commit signed certificate + fence receipt on target to unpause.
        anyhow::ensure!(
            sm.can_unpause_target(),
            "refusing target unpause before epoch fencing completes"
        );
        let committed = self
            .commit_target_worker(
                &target_ep.base_url,
                vm_id,
                &migration_id,
                &cert,
                &source_fence_receipt,
            )
            .await?;
        let pause_duration_ms =
            u64::try_from(pause_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Post-commit GC: target is now authoritative and running, so source
        // may safely remove its retained `vm_state_dir` and fence receipt.
        self.best_effort_gc_fenced_source(&source_ep.base_url, vm_id, &migration_id)
            .await;

        sm.mark_target_unpaused().context("mark target unpaused")?;
        self.record_vm_endpoint(vm_id, &target_ep.node_name);
        self.record_env_vm(&committed.record.environment_id, vm_id);
        self.invalidate_verified_claim(vm_id);
        drop(_migrating_guard);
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
            bytes_transferred: transfer.bytes_transferred,
            transfer_duration_ms: transfer.transfer_duration_ms,
            sparse_pagemap_enabled: transfer.sparse_pagemap_enabled,
            synced_worker_nodes,
            handed_off_sessions: session_handoff.handed_off_sessions,
            preserved_ssh_host_keys: session_handoff.preserved_ssh_host_keys,
            pause_duration_ms,
            fenced_before_unpause: committed.fenced_before_unpause,
            target_record: committed.record,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_target_worker(
        &self,
        target_base_url: &str,
        source_node: &str,
        source_record: &VmRecord,
        migration_id: &str,
        source_epoch: u64,
        target_epoch: u64,
        stream_key_hex: &str,
    ) -> anyhow::Result<PrepareMigrationResponse> {
        let (daemon_token, egress_token, sandbox_api_token) = {
            let creds = self
                .vm_credentials
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match creds.get(&source_record.vm_id) {
                Some(cached) => (
                    cached.daemon_token.as_str().to_owned(),
                    cached.egress_token.as_str().to_owned(),
                    cached
                        .sandbox_api_token
                        .as_ref()
                        .map(|t| t.as_str().to_owned()),
                ),
                None => (Uuid::new_v4().to_string(), Uuid::new_v4().to_string(), None),
            }
        };
        let prepare_req = PrepareMigrationRequest {
            migration_id: migration_id.to_owned(),
            vm_id: source_record.vm_id.clone(),
            environment_id: source_record.environment_id.clone(),
            organization_id: source_record.organization_id.clone(),
            claim_uid: source_record.claim_uid.clone(),
            operation_generation: source_record.operation_generation,
            resources: source_record.resources,
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: source_node.to_owned(),
            source_epoch,
            target_epoch,
            tenant_vni: source_record.tenant_vni,
            virtual_ip: source_record.virtual_ip,
            daemon_token,
            egress_token,
            sandbox_api_token,
            host_public_key_openssh: source_record.host_public_key_openssh.clone(),
            image_digest: source_record.image_digest.clone(),
            stream_key_hex: Some(stream_key_hex.to_owned()),
            sync_disk: true,
            dedicated_cpu: source_record.dedicated_cpu,
        };
        let url = format!(
            "{}/v1/vms/{}/migrate/prepare",
            target_base_url.trim_end_matches('/'),
            source_record.vm_id
        );
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&prepare_req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn transfer_source_state(
        &self,
        source_base_url: &str,
        vm_id: &str,
        migration_id: &str,
        expected_epoch: u64,
        destination_url: &str,
        disk_destination_url: Option<&str>,
        stream_key_hex: &str,
    ) -> anyhow::Result<TransferMigrationResponse> {
        let url = format!(
            "{}/v1/vms/{vm_id}/migrate/transfer",
            source_base_url.trim_end_matches('/')
        );
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&TransferMigrationRequest {
                migration_id: migration_id.to_owned(),
                expected_epoch,
                destination_url: destination_url.to_owned(),
                stream_key_hex: Some(stream_key_hex.to_owned()),
                disk_destination_url: disk_destination_url.map(ToOwned::to_owned),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))
    }

    async fn quiesce_and_fence_source_worker(
        &self,
        source_base_url: &str,
        vm_id: &str,
        migration_id: &str,
        expected_epoch: u64,
        target_node: &str,
    ) -> Result<SourceFenceReceipt, SourceFenceError> {
        let url = format!(
            "{}/v1/vms/{vm_id}/migrate/quiesce-and-fence",
            source_base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&QuiesceAndFenceRequest {
                migration_id: migration_id.to_owned(),
                expected_epoch,
                target_node: target_node.to_owned(),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))
            .map_err(SourceFenceError::Ambiguous)?;
        let status = resp.status();
        if status.is_client_error() {
            let err = resp.error_for_status().expect_err("client error status");
            return Err(SourceFenceError::DefiniteRejection(
                anyhow::Error::new(err).context(format!("POST {url} status {status}")),
            ));
        }
        if !status.is_success() {
            let err = resp.error_for_status().expect_err("non-success status");
            return Err(SourceFenceError::Ambiguous(
                anyhow::Error::new(err).context(format!("POST {url} status {status}")),
            ));
        }
        resp.json()
            .await
            .with_context(|| format!("decode {url}"))
            .map_err(SourceFenceError::Ambiguous)
    }

    async fn query_source_fence_receipt(
        &self,
        source_base_url: &str,
        vm_id: &str,
    ) -> anyhow::Result<Option<SourceFenceReceipt>> {
        let url = format!(
            "{}/v1/vms/{vm_id}/migrate/fence",
            source_base_url.trim_end_matches('/')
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
        resp.error_for_status()
            .with_context(|| format!("GET {url} status"))?
            .json()
            .await
            .map(Some)
            .with_context(|| format!("decode {url}"))
    }

    async fn best_effort_gc_fenced_source(
        &self,
        source_base_url: &str,
        vm_id: &str,
        migration_id: &str,
    ) {
        let gc_url = format!(
            "{}/v1/vms/{vm_id}/migrate/gc",
            source_base_url.trim_end_matches('/')
        );
        // Best-effort post-commit cleanup of retained source disk state.
        let _ = self
            .control_client()
            .post(&gc_url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&GcFencedSourceRequest {
                migration_id: migration_id.to_owned(),
            })
            .send()
            .await;
    }

    /// Synchronously fence only `source_node` and `target_node` before target
    /// unpause (O(1) cutover independent of fleet size), and propagate the new
    /// signed route to all remaining fleet peers asynchronously via Valkey
    /// pub/sub or background HTTP fallback.
    async fn sync_overlay_route_for_migration(
        &self,
        cert: &EpochCertificate,
        owner_node_ip: Ipv4Addr,
        geneve_port: u16,
        source_node: &str,
        target_node: &str,
    ) -> anyhow::Result<usize> {
        let req = SyncOverlayRouteRequest {
            certificate: cert.clone(),
            owner_node_ip,
            geneve_port,
        };
        let active_endpoints = self.endpoints.all_endpoints();
        let fleet_len = active_endpoints.len();
        let sync_futures = active_endpoints
            .iter()
            .filter(|ep| ep.node_name == source_node || ep.node_name == target_node)
            .map(|ep| {
                let url = format!("{}/v1/overlay/routes", ep.base_url.trim_end_matches('/'));
                let is_required = ep.node_name == target_node;
                let node_name = ep.node_name.clone();
                let client = self.control_client();
                let auth_token = self.config.auth_token.clone();
                let req = req.clone();
                async move {
                    let res: anyhow::Result<OverlayRouteEntry> = async {
                        client
                            .post(&url)
                            .bearer_auth(&auth_token)
                            .with_trace_context()
                            .json(&req)
                            .send()
                            .await
                            .with_context(|| format!("POST {url}"))?
                            .error_for_status()
                            .with_context(|| format!("POST {url} status"))?
                            .json()
                            .await
                            .with_context(|| format!("decode {url}"))
                    }
                    .await;
                    (node_name, is_required, res)
                }
            });
        let results = futures_util::future::join_all(sync_futures).await;
        let mut synced = 0usize;
        for (node_name, is_required, res) in results {
            match res {
                Ok(_) => synced = synced.saturating_add(1),
                Err(err) if is_required => return Err(err),
                Err(err) => {
                    tracing::warn!(
                        node = %node_name,
                        vm_id = %cert.vm_id,
                        epoch = cert.epoch,
                        error = %err,
                        "overlay route sync to fenced source peer failed; continuing cutover"
                    );
                }
            }
        }

        let remaining_peers: Vec<_> = active_endpoints
            .into_iter()
            .filter(|ep| ep.node_name != source_node && ep.node_name != target_node)
            .collect();
        if !remaining_peers.is_empty() || self.overlay_publisher.is_some() {
            self.spawn_peer_overlay_broadcast(req, remaining_peers, fleet_len);
        }
        Ok(synced)
    }

    fn spawn_peer_overlay_broadcast(
        &self,
        req: SyncOverlayRouteRequest,
        fallback_peers: Vec<super::config::MetalWorkerEndpoint>,
        expected_fleet_peers: usize,
    ) {
        let Ok(permit) = self.overlay_sync_semaphore.clone().try_acquire_owned() else {
            tracing::debug!(
                vm_id = %req.certificate.vm_id,
                epoch = req.certificate.epoch,
                "deferring background peer overlay broadcast; queue at capacity"
            );
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let publisher = self.overlay_publisher.clone();
        let client = self.control_client();
        let auth_token = self.config.auth_token.clone();
        let timeout = self.config.request_timeout;
        handle.spawn(async move {
            let _permit = permit;
            if let Some(publisher) = publisher {
                match publisher.publish_upsert(&req).await {
                    Ok(receivers)
                        if pubsub_publish_reached_fleet(receivers, expected_fleet_peers) =>
                    {
                        return;
                    }
                    Ok(receivers) => {
                        tracing::warn!(
                            vm_id = %req.certificate.vm_id,
                            epoch = req.certificate.epoch,
                            receivers,
                            expected_peers = expected_fleet_peers,
                            "Valkey overlay pub/sub broadcast reached fewer subscribers than fleet size; falling back to HTTP peers"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %req.certificate.vm_id,
                            epoch = req.certificate.epoch,
                            error = %err,
                            "Valkey overlay pub/sub broadcast failed after migration; falling back to HTTP peers"
                        );
                    }
                }
            }
            let futures = fallback_peers.iter().map(|ep| {
                let url = format!("{}/v1/overlay/routes", ep.base_url.trim_end_matches('/'));
                let node_name = ep.node_name.clone();
                let client = client.clone();
                let auth_token = auth_token.clone();
                let req = req.clone();
                async move {
                    if let Err(err) = client
                        .post(&url)
                        .timeout(timeout)
                        .bearer_auth(&auth_token)
                        .with_trace_context()
                        .json(&req)
                        .send()
                        .await
                    {
                        tracing::debug!(
                            vm_id = %req.certificate.vm_id,
                            node = %node_name,
                            epoch = req.certificate.epoch,
                            error = %err,
                            "background peer overlay sync failed"
                        );
                    }
                }
            });
            futures_util::future::join_all(futures).await;
        });
    }

    async fn best_effort_remove_overlay_route_from_workers(&self, cert: &EpochCertificate) {
        let req = RemoveOverlayRouteRequest {
            certificate: cert.clone(),
        };
        let active_endpoints = self.endpoints.all_endpoints();
        if let Some(publisher) = self.overlay_publisher.as_ref() {
            match publisher.publish_remove(&req).await {
                Ok(receivers)
                    if pubsub_publish_reached_fleet(receivers, active_endpoints.len()) =>
                {
                    return;
                }
                Ok(receivers) => {
                    tracing::warn!(
                        vm_id = %cert.vm_id,
                        epoch = cert.epoch,
                        receivers,
                        expected_peers = active_endpoints.len(),
                        "Valkey overlay pub/sub remove reached fewer subscribers than fleet size; falling back to HTTP remove"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        vm_id = %cert.vm_id,
                        epoch = cert.epoch,
                        error = %err,
                        "Valkey overlay pub/sub remove failed; falling back to HTTP remove"
                    );
                }
            }
        }
        let futures = active_endpoints.iter().map(|ep| {
            let url = format!(
                "{}/v1/overlay/routes/remove",
                ep.base_url.trim_end_matches('/')
            );
            let client = self.control_client();
            let auth_token = self.config.auth_token.clone();
            let req = req.clone();
            async move {
                // Best-effort worker overlay route removal during VM teardown.
                let _ = client
                    .post(&url)
                    .bearer_auth(&auth_token)
                    .with_trace_context()
                    .json(&req)
                    .send()
                    .await;
            }
        });
        futures_util::future::join_all(futures).await;
    }

    async fn commit_target_worker(
        &self,
        target_base_url: &str,
        vm_id: &str,
        migration_id: &str,
        certificate: &EpochCertificate,
        source_fence_receipt: &SourceFenceReceipt,
    ) -> anyhow::Result<CommitMigrationResponse> {
        let url = format!(
            "{}/v1/vms/{vm_id}/migrate/commit",
            target_base_url.trim_end_matches('/')
        );
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&CommitMigrationRequest {
                migration_id: migration_id.to_owned(),
                certificate: certificate.clone(),
                source_fence_receipt: source_fence_receipt.clone(),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))
    }

    async fn best_effort_abort_target(&self, base_url: &str, vm_id: &str, migration_id: &str) {
        let abort_url = format!(
            "{}/v1/vms/{vm_id}/migrate/abort",
            base_url.trim_end_matches('/')
        );
        // Best-effort cleanup of staged target VM after pre-cutover failure.
        let _ = self
            .control_client()
            .post(&abort_url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&AbortMigrationRequest {
                migration_id: migration_id.to_owned(),
            })
            .send()
            .await;
    }
}

/// Resolve the real IPv4 underlay address for a worker endpoint: prefers the
/// worker-reported `worker_ip`, then parses an IPv4 literal from `base_url`,
/// falling back to deterministic `10.240.0.0/16` when only a hostname is known.
pub(super) fn resolve_worker_overlay_ip(
    worker_ip: Option<Ipv4Addr>,
    base_url: &str,
    node_name: &str,
) -> Ipv4Addr {
    if let Some(ip) = worker_ip
        && !ip.is_unspecified()
    {
        return ip;
    }
    if let Ok(parsed) = reqwest::Url::parse(base_url)
        && let Some(url::Host::Ipv4(ip)) = parsed.host()
        && !ip.is_unspecified()
    {
        return ip;
    }
    node_overlay_ip(node_name)
}

/// Returns `true` when a Valkey `PUBLISH` reply reached at least every
/// configured worker peer (and at least one subscriber), so HTTP overlay
/// fallback can be skipped safely.
pub(super) fn pubsub_publish_reached_fleet(receivers: i64, expected_peers: usize) -> bool {
    let min_receivers = i64::try_from(expected_peers.max(1)).unwrap_or(i64::MAX);
    receivers >= min_receivers
}

/// Deterministic underlay IPv4 address for worker `node_name` in
/// `10.240.0.0/16` when Geneve peer underlay IPs are not explicitly configured.
fn node_overlay_ip(node_name: &str) -> Ipv4Addr {
    use sha2::{Digest as _, Sha256};
    let hash = Sha256::digest(node_name.as_bytes());
    let octet3 = hash[0];
    let octet4 = hash[1].max(1);
    Ipv4Addr::new(10, 240, octet3, octet4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_worker_overlay_ip_prefers_worker_ip_then_url_ip_then_fallback() {
        assert_eq!(
            resolve_worker_overlay_ip(
                Some(Ipv4Addr::new(10, 60, 240, 1)),
                "https://10.60.240.9:9443",
                "node-a",
            ),
            Ipv4Addr::new(10, 60, 240, 1)
        );
        assert_eq!(
            resolve_worker_overlay_ip(None, "https://10.60.240.2:9443", "node-a"),
            Ipv4Addr::new(10, 60, 240, 2)
        );
        let fallback_a = resolve_worker_overlay_ip(
            Some(Ipv4Addr::UNSPECIFIED),
            "https://worker-a.internal:9443",
            "node-a",
        );
        assert_eq!(fallback_a.octets()[0], 10);
        assert_eq!(fallback_a.octets()[1], 240);
        assert_ne!(fallback_a.octets()[3], 0);
        assert_eq!(
            fallback_a,
            resolve_worker_overlay_ip(None, "https://worker-a.internal:9443", "node-a")
        );
    }

    #[test]
    fn pubsub_publish_reached_fleet_rejects_zero_and_partial_subscribers() {
        assert!(!pubsub_publish_reached_fleet(0, 0));
        assert!(!pubsub_publish_reached_fleet(0, 1));
        assert!(!pubsub_publish_reached_fleet(0, 3));
        assert!(!pubsub_publish_reached_fleet(1, 3));
        assert!(!pubsub_publish_reached_fleet(2, 3));
        assert!(pubsub_publish_reached_fleet(3, 3));
        assert!(pubsub_publish_reached_fleet(5, 3));
    }

    #[tokio::test]
    async fn overlay_pubsub_zero_subscribers_falls_back_to_http_on_upsert_migrate_and_remove() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use axum::{Json, Router, routing::post};
        use codewire_metal_worker::overlay_pubsub::{
            OverlayPubSubEndpoint, OverlayPubSubPublisher,
        };
        use codewire_metal_worker::types::{VmPhase, VmResources};
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
        use tokio::net::TcpListener;

        use crate::runtime::metal::config::{MetalDriverConfig, MetalWorkerEndpoint};
        use crate::sandbox::template::MetalV2OrgGate;

        // Mock Valkey server that accepts PUBLISH and always replies `:0\r\n`
        // (zero subscribers received the publish).
        let vk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vk_port = vk_listener.local_addr().unwrap().port();
        let vk_publishes = Arc::new(AtomicUsize::new(0));
        let vk_publishes_task = Arc::clone(&vk_publishes);
        let vk_task = tokio::spawn(async move {
            while let Ok((stream, _)) = vk_listener.accept().await {
                let vk_publishes = Arc::clone(&vk_publishes_task);
                tokio::spawn(async move {
                    let (read_half, mut writer) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let Some(count) = line
                            .trim()
                            .strip_prefix('*')
                            .and_then(|s| s.parse::<usize>().ok())
                        else {
                            break;
                        };
                        for _ in 0..count {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let len: usize = line
                                .trim()
                                .strip_prefix('$')
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            let mut buf = vec![0_u8; len + 2];
                            if reader.read_exact(&mut buf).await.is_err() {
                                return;
                            }
                        }
                        vk_publishes.fetch_add(1, Ordering::SeqCst);
                        if writer.write_all(b":0\r\n").await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        async fn spawn_route_worker() -> (
            String,
            Arc<AtomicUsize>,
            Arc<AtomicUsize>,
            tokio::task::JoinHandle<()>,
        ) {
            let upserts = Arc::new(AtomicUsize::new(0));
            let removes = Arc::new(AtomicUsize::new(0));
            let upserts_c = Arc::clone(&upserts);
            let removes_c = Arc::clone(&removes);
            let app = Router::new()
                .route(
                    "/v1/overlay/routes",
                    post(move |Json(req): Json<SyncOverlayRouteRequest>| {
                        let upserts = Arc::clone(&upserts_c);
                        async move {
                            upserts.fetch_add(1, Ordering::SeqCst);
                            Json(OverlayRouteEntry {
                                vm_id: req.certificate.vm_id,
                                organization_id: req.certificate.organization_id,
                                tenant_vni: req.certificate.tenant_vni,
                                virtual_ip: req.certificate.virtual_ip,
                                active_epoch: req.certificate.epoch,
                                owner_node: req.certificate.owner_node,
                                owner_node_ip: req.owner_node_ip,
                                geneve_port: req.geneve_port,
                                flags: 0,
                                updated_at: OffsetDateTime::now_utc(),
                            })
                        }
                    }),
                )
                .route(
                    "/v1/overlay/routes/remove",
                    post(move |Json(_req): Json<RemoveOverlayRouteRequest>| {
                        let removes = Arc::clone(&removes_c);
                        async move {
                            removes.fetch_add(1, Ordering::SeqCst);
                            axum::http::StatusCode::NO_CONTENT
                        }
                    }),
                );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), upserts, removes, task)
        }

        let (url_a, upserts_a, removes_a, task_a) = spawn_route_worker().await;
        let (url_b, upserts_b, removes_b, task_b) = spawn_route_worker().await;
        let (url_c, upserts_c, removes_c, task_c) = spawn_route_worker().await;

        let config = MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "node-a".into(),
                    base_url: url_a,
                },
                MetalWorkerEndpoint {
                    node_name: "node-b".into(),
                    base_url: url_b,
                },
                MetalWorkerEndpoint {
                    node_name: "node-c".into(),
                    base_url: url_c,
                },
            ],
            discovery: None,
            auth_token: "tok".into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        };
        let publisher = OverlayPubSubPublisher::new(
            OverlayPubSubEndpoint::parse(&format!("valkey://127.0.0.1:{vk_port}"), None).unwrap(),
        );
        let driver = MetalDriver::new(config)
            .unwrap()
            .with_overlay_publisher(Some(Arc::new(publisher)));

        let record = VmRecord {
            vm_id: "vm-fallback-1".into(),
            environment_id: "env-fallback-1".into(),
            organization_id: "org-1".into(),
            claim_uid: "claim-1".into(),
            incarnation_uid: None,
            operation_generation: 1,
            node_name: "node-a".into(),
            phase: VmPhase::Running,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2_048,
                disk_gib: 10,
            },
            burst_vcpus: None,
            uid: 100_000,
            gid: 100_000,
            cgroup_path: "/sys/fs/cgroup/vm-fallback-1".into(),
            netns_name: "cw-vm-fallback-1".into(),
            guest_ip: "100.64.0.2".into(),
            virtual_ip: Ipv4Addr::new(100, 96, 0, 10),
            worker_ip: Some(Ipv4Addr::new(10, 60, 0, 1)),
            tenant_vni: codewire_metal_worker::overlay::derive_tenant_vni("org-1"),
            migration_epoch: 1,
            daemon_addr: "100.96.0.10:7777".into(),
            ssh_addr: "100.96.0.10:2222".into(),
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
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            desired_resources: None,
            transport_zone: None,
            direct_udp_endpoint: None,
        };

        // 1. Initial route sync: PUBLISH returns Ok(0) -> must fall back to HTTP on all 3 peers.
        driver
            .register_initial_overlay_route(&record, &record.node_name)
            .await
            .unwrap();
        for _ in 0..50 {
            if upserts_a.load(Ordering::SeqCst) >= 1
                && upserts_b.load(Ordering::SeqCst) >= 1
                && upserts_c.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(upserts_a.load(Ordering::SeqCst), 1);
        assert_eq!(upserts_b.load(Ordering::SeqCst), 1);
        assert_eq!(upserts_c.load(Ordering::SeqCst), 1);

        // 2. Migration peer broadcast: source (node-a) + target (node-b) synced synchronously,
        //    remaining peer (node-c) must receive HTTP fallback when PUBLISH returns Ok(0).
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mig_cert = driver
            .epoch_authority
            .issue_certificate(EpochIssueParams {
                vm_id: record.vm_id.clone(),
                organization_id: record.organization_id.clone(),
                tenant_vni: record.tenant_vni,
                virtual_ip: record.virtual_ip,
                epoch: 2,
                owner_node: "node-b".into(),
                previous_owner_node: Some("node-a".into()),
                migration_id: "mig-fallback".into(),
                now_unix_secs: now,
                ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
            })
            .unwrap();
        driver
            .sync_overlay_route_for_migration(
                &mig_cert,
                Ipv4Addr::new(10, 60, 0, 2),
                DEFAULT_GENEVE_PORT,
                "node-a",
                "node-b",
            )
            .await
            .unwrap();
        for _ in 0..50 {
            if upserts_c.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(upserts_c.load(Ordering::SeqCst), 2);

        // 3. Remove overlay route: PUBLISH returns Ok(0) -> must fall back to HTTP remove on all 3 peers.
        driver.remove_overlay_route_for_vm(&record).await;
        assert_eq!(removes_a.load(Ordering::SeqCst), 1);
        assert_eq!(removes_b.load(Ordering::SeqCst), 1);
        assert_eq!(removes_c.load(Ordering::SeqCst), 1);
        assert!(vk_publishes.load(Ordering::SeqCst) >= 3);

        task_a.abort();
        task_b.abort();
        task_c.abort();
        vk_task.abort();
    }

    #[tokio::test]
    async fn live_migrate_ambiguous_fence_error_recovers_or_preserves_target_without_double_delete()
    {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use axum::{
            Json, Router,
            extract::Path,
            http::StatusCode,
            response::IntoResponse,
            routing::{get, post},
        };
        use codewire_metal_worker::types::{VmPhase, VmResources};
        use tokio::net::TcpListener;

        use crate::runtime::metal::config::{MetalDriverConfig, MetalWorkerEndpoint};
        use crate::sandbox::template::MetalV2OrgGate;

        #[derive(Clone, Copy)]
        enum FenceProbeMode {
            Fenced,
            Unreachable,
            NotFenced,
        }

        async fn run_case(
            mode: FenceProbeMode,
        ) -> (anyhow::Result<LiveMigrationReceipt>, usize, usize) {
            let vm_id = "vm-ambig-fence-1".to_owned();
            let tenant_vni = codewire_metal_worker::overlay::derive_tenant_vni("org-1");
            let virtual_ip = Ipv4Addr::new(100, 96, 0, 42);
            let source_record = VmRecord {
                vm_id: vm_id.clone(),
                environment_id: "env-ambig-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "claim-1".into(),
                incarnation_uid: None,
                operation_generation: 1,
                node_name: "node-src".into(),
                phase: VmPhase::Running,
                resources: VmResources {
                    vcpus: 2,
                    memory_mib: 1024,
                    disk_gib: 10,
                },
                burst_vcpus: None,
                uid: 100_000,
                gid: 100_000,
                cgroup_path: "/sys/fs/cgroup/vm-ambig-fence-1".into(),
                netns_name: "cw-vm-ambig-fence-1".into(),
                guest_ip: "100.64.0.2".into(),
                virtual_ip,
                worker_ip: Some(Ipv4Addr::new(10, 60, 0, 1)),
                tenant_vni,
                migration_epoch: 1,
                daemon_addr: "100.96.0.42:7777".into(),
                ssh_addr: "100.96.0.42:2222".into(),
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
                confidential: false,
                dedicated_cpu: false,
                nested_kvm: false,
                vmm_backend: Default::default(),
                desired_resources: None,
                transport_zone: None,
                direct_udp_endpoint: None,
            };

            let stored_receipt: Arc<Mutex<Option<SourceFenceReceipt>>> = Arc::new(Mutex::new(None));
            let gc_calls = Arc::new(AtomicUsize::new(0));
            let abort_calls = Arc::new(AtomicUsize::new(0));

            let src_rec_for_get = source_record.clone();
            let stored_for_fence = Arc::clone(&stored_receipt);
            let stored_for_query = Arc::clone(&stored_receipt);
            let gc_calls_srv = Arc::clone(&gc_calls);
            let src_app = Router::new()
                .route(
                    "/v1/vms/{vm_id}",
                    get(move |Path(id): Path<String>| {
                        let rec = src_rec_for_get.clone();
                        async move {
                            if id == rec.vm_id {
                                (StatusCode::OK, Json(rec)).into_response()
                            } else {
                                StatusCode::NOT_FOUND.into_response()
                            }
                        }
                    }),
                )
                .route(
                    "/v1/vms/{vm_id}/migrate/transfer",
                    post(
                        move |Path(id): Path<String>, Json(req): Json<TransferMigrationRequest>| async move {
                            Json(TransferMigrationResponse {
                                migration_id: req.migration_id,
                                vm_id: id,
                                source_epoch: req.expected_epoch,
                                bytes_transferred: 4096,
                                transfer_duration_ms: 5,
                                sparse_pagemap_enabled: true,
                                state_digest_sha256: "abc".into(),
                                disk_bytes_transferred: 0,
                                disk_pass1_bytes: 0,
                                disk_pass2_dirty_bytes: 0,
                            })
                        },
                    ),
                )
                .route(
                    "/v1/vms/{vm_id}/migrate/quiesce-and-fence",
                    post(
                        move |Path(id): Path<String>, Json(req): Json<QuiesceAndFenceRequest>| {
                            let stored = Arc::clone(&stored_for_fence);
                            async move {
                                if matches!(mode, FenceProbeMode::Fenced) {
                                    *stored.lock().unwrap() = Some(SourceFenceReceipt {
                                        vm_id: id,
                                        migration_id: req.migration_id,
                                        source_node: "node-src".into(),
                                        fenced_epoch: req.expected_epoch,
                                        state_digest_sha256: "digest".into(),
                                        fenced_at: OffsetDateTime::now_utc(),
                                    });
                                }
                                // Simulate an ambiguous 502 / dropped response
                                // after fencing may have completed on source.
                                StatusCode::BAD_GATEWAY
                            }
                        },
                    ),
                )
                .route(
                    "/v1/vms/{vm_id}/migrate/fence",
                    get(move || {
                        let stored = Arc::clone(&stored_for_query);
                        async move {
                            match mode {
                                FenceProbeMode::Fenced => {
                                    if let Some(receipt) = stored.lock().unwrap().clone() {
                                        (StatusCode::OK, Json(receipt)).into_response()
                                    } else {
                                        StatusCode::NOT_FOUND.into_response()
                                    }
                                }
                                FenceProbeMode::Unreachable => {
                                    StatusCode::SERVICE_UNAVAILABLE.into_response()
                                }
                                FenceProbeMode::NotFenced => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    }),
                )
                .route(
                    "/v1/vms/{vm_id}/migrate/gc",
                    post(move |Json(_req): Json<GcFencedSourceRequest>| {
                        let gc = Arc::clone(&gc_calls_srv);
                        async move {
                            gc.fetch_add(1, Ordering::SeqCst);
                            StatusCode::NO_CONTENT
                        }
                    }),
                )
                .route(
                    "/v1/overlay/routes",
                    post(move |Json(req): Json<SyncOverlayRouteRequest>| async move {
                        Json(OverlayRouteEntry {
                            vm_id: req.certificate.vm_id,
                            organization_id: req.certificate.organization_id,
                            tenant_vni: req.certificate.tenant_vni,
                            virtual_ip: req.certificate.virtual_ip,
                            active_epoch: req.certificate.epoch,
                            owner_node: req.certificate.owner_node,
                            owner_node_ip: req.owner_node_ip,
                            geneve_port: req.geneve_port,
                            flags: 0,
                            updated_at: OffsetDateTime::now_utc(),
                        })
                    }),
                );

            let dst_record = VmRecord {
                node_name: "node-dst".into(),
                migration_epoch: 2,
                worker_ip: Some(Ipv4Addr::new(10, 60, 0, 2)),
                ..source_record.clone()
            };
            let abort_calls_srv = Arc::clone(&abort_calls);
            let dst_app = Router::new()
                .route("/v1/vms/{vm_id}", get(|| async { StatusCode::NOT_FOUND }))
                .route(
                    "/v1/vms/{vm_id}/migrate/prepare",
                    post(move |Json(req): Json<PrepareMigrationRequest>| async move {
                        (
                            StatusCode::CREATED,
                            Json(PrepareMigrationResponse {
                                migration_id: req.migration_id,
                                vm_id: req.vm_id,
                                target_node: "node-dst".into(),
                                target_epoch: req.target_epoch,
                                tenant_vni: req.tenant_vni,
                                virtual_ip: req.virtual_ip,
                                staged_phase: VmPhase::Paused,
                                receiver_url: "cwmig://127.0.0.1:9444".into(),
                                disk_receiver_url: None,
                                worker_ip: Some(Ipv4Addr::new(10, 60, 0, 2)),
                            }),
                        )
                    }),
                )
                .route(
                    "/v1/vms/{vm_id}/migrate/commit",
                    post(move |Json(req): Json<CommitMigrationRequest>| {
                        let rec = dst_record.clone();
                        async move {
                            Json(CommitMigrationResponse {
                                active_epoch: req.certificate.epoch,
                                tenant_vni: rec.tenant_vni,
                                virtual_ip: rec.virtual_ip,
                                record: rec,
                                fenced_before_unpause: true,
                            })
                        }
                    }),
                )
                .route(
                    "/v1/vms/{vm_id}/migrate/abort",
                    post(move |Json(_req): Json<AbortMigrationRequest>| {
                        let aborts = Arc::clone(&abort_calls_srv);
                        async move {
                            aborts.fetch_add(1, Ordering::SeqCst);
                            StatusCode::NO_CONTENT
                        }
                    }),
                )
                .route(
                    "/v1/overlay/routes",
                    post(move |Json(req): Json<SyncOverlayRouteRequest>| async move {
                        Json(OverlayRouteEntry {
                            vm_id: req.certificate.vm_id,
                            organization_id: req.certificate.organization_id,
                            tenant_vni: req.certificate.tenant_vni,
                            virtual_ip: req.certificate.virtual_ip,
                            active_epoch: req.certificate.epoch,
                            owner_node: req.certificate.owner_node,
                            owner_node_ip: req.owner_node_ip,
                            geneve_port: req.geneve_port,
                            flags: 0,
                            updated_at: OffsetDateTime::now_utc(),
                        })
                    }),
                );

            let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let src_addr = src_listener.local_addr().unwrap();
            let src_task = tokio::spawn(async move {
                let _ = axum::serve(src_listener, src_app).await;
            });
            let dst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dst_addr = dst_listener.local_addr().unwrap();
            let dst_task = tokio::spawn(async move {
                let _ = axum::serve(dst_listener, dst_app).await;
            });

            let driver = MetalDriver::new(MetalDriverConfig {
                endpoints: vec![
                    MetalWorkerEndpoint {
                        node_name: "node-src".into(),
                        base_url: format!("http://{src_addr}"),
                    },
                    MetalWorkerEndpoint {
                        node_name: "node-dst".into(),
                        base_url: format!("http://{dst_addr}"),
                    },
                ],
                discovery: None,
                auth_token: "tok".into(),
                default_golden_snapshot_id: None,
                org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
                request_timeout: Duration::from_secs(5),
                tls: None,
                epoch_authority: None,
                default_igvm_path: None,
                r2_gateway_url: None,
                confidential_render: None,
            })
            .unwrap();

            let res = driver.live_migrate_vm(&vm_id, "node-dst").await;
            src_task.abort();
            dst_task.abort();
            (
                res,
                abort_calls.load(Ordering::SeqCst),
                gc_calls.load(Ordering::SeqCst),
            )
        }

        // Case 1: Source fenced before response dropped -> recovers receipt,
        // never aborts target, completes commit, and invokes post-commit GC.
        let (res, aborts, gcs) = run_case(FenceProbeMode::Fenced).await;
        let receipt = res.expect("migration must recover from dropped fence HTTP 200");
        assert_eq!(receipt.new_epoch, 2);
        assert_eq!(
            aborts, 0,
            "must never abort target when source already fenced"
        );
        assert_eq!(gcs, 1, "must invoke post-commit GC after target commits");

        // Case 2: Source fence probe is unreachable -> refuses to abort target
        // so both source and target can never be double-deleted.
        let (res, aborts, gcs) = run_case(FenceProbeMode::Unreachable).await;
        assert!(res.is_err());
        assert_eq!(
            aborts, 0,
            "must NOT abort target when source fence state is indeterminate"
        );
        assert_eq!(gcs, 0);

        // Case 3: Source confirms 404 (not fenced) -> safe to abort target.
        let (res, aborts, gcs) = run_case(FenceProbeMode::NotFenced).await;
        assert!(res.is_err());
        assert_eq!(
            aborts, 1,
            "must abort target when source confirms not fenced"
        );
        assert_eq!(gcs, 0);
    }
}
