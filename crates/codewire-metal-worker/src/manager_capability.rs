//! Local zero-RTT capability token verification against [`MetalVmManager`]
//! shard state (#9266).

use std::sync::PoisonError;

use codewire_metal_types::capability::{
    CapabilityAudience, CapabilityClaims, CapabilityExpectation, CapabilityVerifier,
    CapabilityVerifyError, constant_time_str_eq,
};
use codewire_metal_types::types::VmPhase;
use time::OffsetDateTime;

use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};

impl MetalVmManager {
    /// Configure or replace the public-key-only Ed25519 [`CapabilityVerifier`]
    /// used for zero-RTT local data-plane capability token checks.
    pub fn with_capability_verifier(mut self, verifier: Option<CapabilityVerifier>) -> Self {
        self.capability_verifier = verifier;
        self
    }

    /// Return the configured [`CapabilityVerifier`], if any.
    pub fn capability_verifier(&self) -> Option<&CapabilityVerifier> {
        self.capability_verifier.as_ref()
    }

    /// Verify a short-lived Ed25519 capability token locally against this
    /// worker's verifying keys, node identity, live VM shard record, epoch
    /// watermarks, overlay route table, and single-use replay guard.
    ///
    /// Executes purely in memory with zero network RTT and MUST run before
    /// waking a paused VM or opening any guest vsock socket.
    pub fn authorize_capability_tunnel(
        &self,
        token: &str,
        vm_id: &str,
        target: &str,
    ) -> Result<CapabilityClaims, WorkerError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.authorize_capability_tunnel_at(token, vm_id, target, now)
    }

    /// Deterministic-clock entry point for [`Self::authorize_capability_tunnel`].
    pub fn authorize_capability_tunnel_at(
        &self,
        token: &str,
        vm_id: &str,
        target: &str,
        now_unix_secs: i64,
    ) -> Result<CapabilityClaims, WorkerError> {
        let verifier = self
            .capability_verifier
            .as_ref()
            .ok_or_else(|| CapabilityVerifyError::VerifierUnconfigured.into_worker_error(vm_id))?;

        let claims = verifier
            .verify_for_tunnel(
                token,
                &CapabilityExpectation {
                    audience: CapabilityAudience::MetalWorkerDataPlane,
                    node_id: &self.config.node_name,
                    vm_id,
                    tunnel_target: target,
                    now_unix_secs,
                },
            )
            .map_err(|err| err.into_worker_error(vm_id))?;

        {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => {
                    if let Some(fenced_epoch) = self.fenced_epoch_for(vm_id) {
                        return Err(WorkerError::StaleEpoch {
                            vm_id: vm_id.to_owned(),
                            active_epoch: fenced_epoch.saturating_add(1),
                            presented_epoch: claims.migration_epoch,
                        });
                    }
                    return Err(WorkerError::NotFound(vm_id.to_owned()));
                }
            };

            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is staged for migration and not yet epoch-committed"
                )));
            }
            if vm.quarantined {
                return Err(WorkerError::Forbidden(format!(
                    "VM {vm_id} is quarantined and cannot accept data-plane capability tunnels"
                )));
            }
            if vm.confidential.is_some() {
                return Err(WorkerError::Forbidden(
                    "direct data-plane capability tokens are disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"
                        .into(),
                ));
            }
            if !matches!(vm.record.phase, VmPhase::Running | VmPhase::Paused) {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "capability_tunnel",
                });
            }
            if !constant_time_str_eq(&claims.org_id, &vm.record.organization_id) {
                return Err(CapabilityVerifyError::OrgMismatch.into_worker_error(vm_id));
            }
            if !constant_time_str_eq(&claims.environment_id, &vm.record.environment_id) {
                return Err(CapabilityVerifyError::EnvironmentMismatch.into_worker_error(vm_id));
            }
            if !constant_time_str_eq(&claims.vm_id, &vm.record.vm_id) {
                return Err(CapabilityVerifyError::VmMismatch.into_worker_error(vm_id));
            }
            if claims.migration_epoch < vm.record.migration_epoch {
                return Err(CapabilityVerifyError::StaleEpoch {
                    active_epoch: vm.record.migration_epoch,
                    presented_epoch: claims.migration_epoch,
                }
                .into_worker_error(vm_id));
            }
            if let Some(fenced_epoch) = self.fenced_epoch_for(vm_id)
                && claims.migration_epoch <= fenced_epoch
            {
                return Err(CapabilityVerifyError::StaleEpoch {
                    active_epoch: fenced_epoch.saturating_add(1),
                    presented_epoch: claims.migration_epoch,
                }
                .into_worker_error(vm_id));
            }
            if let Some(overlay) = &self.overlay
                && let Some(route) = overlay.lookup_by_vm(vm_id)
                && (route.active_epoch > claims.migration_epoch
                    || route.owner_node != self.config.node_name)
            {
                return Err(CapabilityVerifyError::StaleEpoch {
                    active_epoch: route.active_epoch,
                    presented_epoch: claims.migration_epoch,
                }
                .into_worker_error(vm_id));
            }
        }

        if claims.single_use {
            self.capability_replay_cache
                .check_and_record(&claims.jti, claims.exp, now_unix_secs)
                .map_err(|err| err.into_worker_error(vm_id))?;
        }

        Ok(claims)
    }
}
