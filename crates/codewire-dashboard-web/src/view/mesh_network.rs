use buffa::EnumValue;
use codewire_proto::codewire::v1::{
    MeshNetworkAccess, NetworkAttachmentFailure, NetworkAttachmentState,
};

use super::EnvironmentRow;

/// How far a Sandbox has come joining its hosted Mesh Network (`Environment.network`,
/// `network_state`, `network_failure`, `network_access`, #5115, #7478).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnvironmentMeshNetworkView {
    pub(crate) network: String,
    pub(crate) state: MeshAttachmentStateView,
    /// Optional per-Sandbox access cap (`ports` | `managed` | `commands`).
    pub(crate) network_access: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MeshAttachmentStateView {
    Unspecified,
    Pending,
    Attached,
    Revoked,
    Failed(MeshAttachmentFailureView),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MeshAttachmentFailureView {
    MeshUnreachable,
    NetworkNotFound,
    NotAMember,
    NodeNameTaken,
    Refused,
}

impl MeshAttachmentFailureView {
    /// Matches `cw info` (`crates/codewire-cli/src/output/summary.rs`) verbatim.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::MeshUnreachable => "Mesh is unreachable; it retries",
            Self::NetworkNotFound => "the network does not exist",
            Self::NotAMember => "its creator is not a member of the network",
            Self::NodeNameTaken => "another node in the network has its name",
            Self::Refused => "Mesh refused it",
        }
    }
}

impl EnvironmentMeshNetworkView {
    pub(crate) fn from_proto(
        network: &str,
        state: EnumValue<NetworkAttachmentState>,
        failure: EnumValue<NetworkAttachmentFailure>,
        network_access: EnumValue<MeshNetworkAccess>,
    ) -> Option<Self> {
        let network = network.trim();
        if network.is_empty() {
            return None;
        }
        let state = match state.as_known() {
            Some(NetworkAttachmentState::Pending) => MeshAttachmentStateView::Pending,
            Some(NetworkAttachmentState::Attached) => MeshAttachmentStateView::Attached,
            Some(NetworkAttachmentState::Revoked) => MeshAttachmentStateView::Revoked,
            Some(NetworkAttachmentState::Failed) => {
                let failure = match failure.as_known() {
                    Some(NetworkAttachmentFailure::MeshUnreachable) => {
                        MeshAttachmentFailureView::MeshUnreachable
                    }
                    Some(NetworkAttachmentFailure::NetworkNotFound) => {
                        MeshAttachmentFailureView::NetworkNotFound
                    }
                    Some(NetworkAttachmentFailure::NotAMember) => {
                        MeshAttachmentFailureView::NotAMember
                    }
                    Some(NetworkAttachmentFailure::NodeNameTaken) => {
                        MeshAttachmentFailureView::NodeNameTaken
                    }
                    _ => MeshAttachmentFailureView::Refused,
                };
                MeshAttachmentStateView::Failed(failure)
            }
            _ => MeshAttachmentStateView::Unspecified,
        };
        let network_access = match network_access.as_known() {
            Some(MeshNetworkAccess::Ports) => Some("ports"),
            Some(MeshNetworkAccess::Managed) => Some("managed"),
            Some(MeshNetworkAccess::Commands) => Some("commands"),
            _ => None,
        };
        Some(Self {
            network: network.to_owned(),
            state,
            network_access,
        })
    }

    /// Plain-words Mesh Network line for Sandbox details, matching `cw info`
    /// (`docs/journeys/mesh.md` `mesh-sandbox-network`).
    pub(crate) fn details_label(&self) -> String {
        let base = match self.state {
            MeshAttachmentStateView::Unspecified => self.network.clone(),
            MeshAttachmentStateView::Attached => format!("{} · attached", self.network),
            MeshAttachmentStateView::Pending => format!("{} · joining", self.network),
            MeshAttachmentStateView::Revoked => {
                format!("{} · revoked by a network owner", self.network)
            }
            MeshAttachmentStateView::Failed(failure) => {
                format!("{} · not joined: {}", self.network, failure.reason())
            }
        };
        match self.network_access {
            Some(cap) => format!("{base} · cap: {cap}"),
            None => base,
        }
    }
}

impl EnvironmentRow {
    pub(crate) fn has_mesh_network(&self) -> bool {
        self.mesh_network.is_some()
    }

    pub(crate) fn mesh_network_name(&self) -> &str {
        self.mesh_network
            .as_ref()
            .map_or("", |mesh| mesh.network.as_str())
    }

    pub(crate) fn mesh_network_label(&self) -> String {
        self.mesh_network.as_ref().map_or_else(
            || "Not on a Mesh Network".to_owned(),
            EnvironmentMeshNetworkView::details_label,
        )
    }

    pub(crate) fn mesh_network_readiness(&self) -> Option<String> {
        self.mesh_network
            .as_ref()
            .map(EnvironmentMeshNetworkView::details_label)
    }
}
