//! Mapping a guest's terminal pre-readiness failure stage to its runner error.

use codewire_vmm_guest_probe::GuestBootStage;

use super::RunnerError;

/// The error for a terminal guest failure reported before network readiness
/// (#3322, #6501). Each names the guest's own failure, never the network
/// worker, which has not started yet. When the guest recorded a closed
/// network-agent failure stage, that stage name is preserved as runtime text.
pub(crate) fn guest_readiness_failure(stage: GuestBootStage) -> RunnerError {
    match stage {
        GuestBootStage::DockerToolingMissing => RunnerError::GuestDockerToolingMissing,
        GuestBootStage::SetupFailed => RunnerError::GuestSetupFailed,
        other => match other.network_failure_stage() {
            Some(stage_name) => RunnerError::GuestWorkspaceStageFailed(stage_name),
            None => RunnerError::GuestWorkspaceFailed,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_agent_failure_stages_are_named_in_runner_error_text() {
        let error = guest_readiness_failure(GuestBootStage::WorkspaceNetTopologyFailed);
        assert_eq!(error.variant_name(), "guest_workspace_failed");
        assert!(
            error.to_string().contains("workspace-net-topology-failed"),
            "unexpected error display: {error}"
        );
        let fallback = guest_readiness_failure(GuestBootStage::WorkspaceNetStartFailed);
        assert!(
            fallback.to_string().contains("workspace-net-start-failed"),
            "unexpected fallback display: {fallback}"
        );
        let generic = guest_readiness_failure(GuestBootStage::WorkspaceFailed);
        assert!(matches!(generic, RunnerError::GuestWorkspaceFailed));
    }
}
