use std::collections::BTreeSet;

use super::super::template::{
    direct_udp_service_name, warm_member_daemon_bridge_name, workspace_daemon_network_policy_name,
    workspace_daemon_service_name,
};
use super::{SandboxClient, dynamic_exists};

/// Tracks resources already proven absent — or narrowed to a fixed remaining
/// set after upstream controller objects (`SandboxClaim`, `Sandbox`) are proven
/// absent — across retry poll ticks inside
/// [`SandboxClient::delete_environment_resources_with_recorded_storage`] (#7140).
///
/// Safety invariants:
/// - Standalone `environment_residue` / `environment_residue_with_recorded_storage`
///   pass `None`, so they always run a complete live scan of every resource class.
/// - A class is only marked absent after an explicit live K8s API call returns
///   empty or 404 NotFound; transient API errors return `Err` without mutating
///   absent flags.
/// - Upstream controller dependency order is strictly respected:
///   - `Sandbox`es are marked absent only after `SandboxClaim`s are proven absent.
///   - `Pod`s and `PVC`s switch from full `LIST` scans to targeted point `GET`
///     polling of only their remaining names after BOTH `SandboxClaim`s and
///     `Sandbox`es are proven absent.
///   - Confidential `PersistentVolume`s are marked absent only after `PVC`s are
///     proven absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct TeardownResidueState {
    pub(super) claims_absent: bool,
    pub(super) sandboxes_absent: bool,
    pub(super) discovered_sandbox_names: BTreeSet<String>,
    pub(super) frozen_sandbox_names: Option<BTreeSet<String>>,
    pub(super) remaining_pods: Option<BTreeSet<String>>,
    pub(super) remaining_pvcs: Option<BTreeSet<String>>,
    pub(super) confidential_pvs_absent: bool,
    pub(super) access: ProvenAbsentAccessResources,
    pub(super) templates_absent: bool,
    pub(super) warm_pools_absent: bool,
}

impl TeardownResidueState {
    pub(super) fn with_discovered_sandbox_names(
        discovered_sandbox_names: BTreeSet<String>,
    ) -> Self {
        Self {
            discovered_sandbox_names,
            ..Self::default()
        }
    }

    pub(super) fn seed_and_maybe_freeze_sandbox_names(
        &mut self,
        sandbox_names: &mut BTreeSet<String>,
        any_sandbox_found: bool,
    ) {
        sandbox_names.extend(self.discovered_sandbox_names.iter().cloned());
        if !any_sandbox_found && self.claims_absent {
            self.sandboxes_absent = true;
            self.frozen_sandbox_names = Some(sandbox_names.clone());
        }
    }

    pub(super) fn controllers_absent(&self) -> bool {
        self.claims_absent && self.sandboxes_absent
    }

    pub(super) fn pvcs_proven_absent(&self) -> bool {
        self.remaining_pvcs.as_ref().is_some_and(BTreeSet::is_empty)
    }
}

/// Tracks access Services and NetworkPolicies already proven absent (HTTP 404
/// NotFound) across retry poll ticks inside
/// [`SandboxClient::delete_environment_resources_with_recorded_storage`].
///
/// Only marked `true` when `dynamic_exists` explicitly returns `Ok(false)` (404);
/// existing objects (`Ok(true)`) and transient API errors (`Err`) are never
/// marked absent, so every object is verified gone at least once after delete
/// while avoiding ~17 redundant 404 GETs per object while Terminating Pods exit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ProvenAbsentAccessResources {
    daemon_service: bool,
    direct_udp_service: bool,
    daemon_network_policy: bool,
    warm_member_bridge: bool,
}

impl ProvenAbsentAccessResources {
    pub(super) async fn collect_access_residue(
        client: &SandboxClient,
        env_id: &str,
        mut proven_absent: Option<&mut Self>,
        resources: &mut Vec<String>,
    ) -> anyhow::Result<()> {
        let services = client.services();
        let network_policies = client.network_policies();
        let checks = [
            (
                AccessResourceSlot::DaemonService,
                "Service",
                &services,
                workspace_daemon_service_name(env_id),
            ),
            (
                AccessResourceSlot::DirectUdpService,
                "Service",
                &services,
                direct_udp_service_name(env_id),
            ),
            (
                AccessResourceSlot::DaemonNetworkPolicy,
                "NetworkPolicy",
                &network_policies,
                workspace_daemon_network_policy_name(env_id),
            ),
            (
                AccessResourceSlot::WarmMemberBridge,
                "NetworkPolicy",
                &network_policies,
                warm_member_daemon_bridge_name(env_id),
            ),
        ];
        for (slot, kind, api, name) in checks {
            if proven_absent
                .as_deref()
                .is_some_and(|absent| absent.is_absent(slot))
            {
                continue;
            }
            if dynamic_exists(api, &name).await? {
                resources.push(format!("{kind}/{name}"));
            } else if let Some(absent) = proven_absent.as_deref_mut() {
                absent.mark_absent(slot);
            }
        }
        Ok(())
    }

    fn is_absent(&self, slot: AccessResourceSlot) -> bool {
        match slot {
            AccessResourceSlot::DaemonService => self.daemon_service,
            AccessResourceSlot::DirectUdpService => self.direct_udp_service,
            AccessResourceSlot::DaemonNetworkPolicy => self.daemon_network_policy,
            AccessResourceSlot::WarmMemberBridge => self.warm_member_bridge,
        }
    }

    fn mark_absent(&mut self, slot: AccessResourceSlot) {
        match slot {
            AccessResourceSlot::DaemonService => self.daemon_service = true,
            AccessResourceSlot::DirectUdpService => self.direct_udp_service = true,
            AccessResourceSlot::DaemonNetworkPolicy => self.daemon_network_policy = true,
            AccessResourceSlot::WarmMemberBridge => self.warm_member_bridge = true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessResourceSlot {
    DaemonService,
    DirectUdpService,
    DaemonNetworkPolicy,
    WarmMemberBridge,
}
