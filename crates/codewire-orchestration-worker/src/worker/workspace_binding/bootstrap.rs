//! Whether a bound workspace Pod's bootstrap is still current (design §12).

use super::EnvironmentBinding;
use super::checks::credential_scope;
use crate::lifecycle::RestartCause;
use crate::runtime::{Placement, RenderingIntent, RuntimeDriver};
use crate::sandbox::client::WorkspacePodIdentity;
use crate::worker::environment_auth::WorkspaceCredentialScope;

/// Stale-bootstrap check for the observed Pod (design §12). Returns `None`
/// when the Pod's bootstrap is still current, or `Some(reason)` naming why it
/// must be restarted. A legacy environment-scope Pod is never current; a Pod
/// that is not bound yet is current by construction, because its binding
/// captures the current environment row under the same fence.
pub(crate) async fn workspace_bootstrap_stale_reason(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    intent: &RenderingIntent,
    pod: &WorkspacePodIdentity,
    binding: Option<&EnvironmentBinding>,
) -> anyhow::Result<Option<BootstrapStaleReason>> {
    let live = runtime
        .observe_member(placement, &pod.name)
        .await?
        .filter(|live| live.uid.as_deref() == Some(pod.uid.as_str()))
        .ok_or_else(|| anyhow::anyhow!("workspace bootstrap Pod was replaced"))?;
    match credential_scope(&live) {
        // A Pod rendered before claim-time binding is never current: recovery
        // restarts it onto the binding rendering (no legacy compatibility).
        Some(WorkspaceCredentialScope::Environment) => Ok(Some(BootstrapStaleReason::LegacyScope)),
        Some(WorkspaceCredentialScope::Pod) => {
            let Some(binding) = binding.filter(|binding| binding.pod_uid == pod.uid) else {
                return Ok(None);
            };
            match binding_bootstrap_check(binding, &intent.identity) {
                BootstrapCheck::Current => Ok(None),
                BootstrapCheck::EarlierReservedNames => {
                    tracing::info!(
                        environment_id = %intent.identity.environment_id,
                        pod_uid = %pod.uid,
                        "workspace bootstrap keeps the reserved names it was bound with until its next start"
                    );
                    Ok(None)
                }
                BootstrapCheck::Stale(reason) => {
                    tracing::info!(
                        environment_id = %intent.identity.environment_id,
                        pod_uid = %pod.uid,
                        differs = reason.as_str(),
                        restart_cause = reason.restart_cause().as_str(),
                        "workspace bootstrap is stale"
                    );
                    Ok(Some(reason))
                }
            }
        }
        None => anyhow::bail!("workspace credential scope is ambiguous"),
    }
}

#[cfg(test)]
pub(crate) async fn workspace_bootstrap_current(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    intent: &RenderingIntent,
    pod: &WorkspacePodIdentity,
    binding: Option<&EnvironmentBinding>,
) -> anyhow::Result<bool> {
    Ok(
        workspace_bootstrap_stale_reason(runtime, placement, intent, pod, binding)
            .await?
            .is_none(),
    )
}

/// Why a bound Pod's bootstrap no longer matches the environment, and the
/// user-visible restart cause it records (#6105).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootstrapStaleReason {
    /// Credential selection or settings changed.
    ProjectionSelection,
    /// The operation generation moved on without a projection change.
    Generation,
    /// A Pod rendered before claim-time binding is updated by a release.
    LegacyScope,
}

impl BootstrapStaleReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ProjectionSelection => "projection selection",
            Self::Generation => "generation",
            Self::LegacyScope => "legacy environment scope",
        }
    }

    pub(crate) fn restart_cause(self) -> RestartCause {
        match self {
            Self::ProjectionSelection => RestartCause::ConfigurationChanged,
            Self::Generation => RestartCause::PlatformRestart,
            Self::LegacyScope => RestartCause::PlatformRelease,
        }
    }
}

/// How a bound Pod's captured bootstrap compares with the environment now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootstrapCheck {
    Current,
    /// Only a release's reserved names differ: the environment did not
    /// change, so the Pod keeps its bootstrap until its next start (#6005).
    EarlierReservedNames,
    /// What the environment changed: the projection selection or the
    /// generation.
    Stale(BootstrapStaleReason),
}

/// Stale-bootstrap comparison for a bound Pod-scope runtime (design §12): the
/// binding row's captured generation and projection digest against the
/// environment's current rendering identity, with the same rule as the
/// rendered environment check: the generation only matters while a projection
/// is selected. The managed clients are not compared: a running Pod keeps the
/// ones its binding captured, and its next start applies the current ones
/// (#6093, #6092). The credential service serves the captured ones and
/// refuses a revoked or failed credential at its next use.
#[cfg(test)]
pub(crate) fn binding_bootstrap_current(
    binding: &EnvironmentBinding,
    identity: &crate::runtime::RenderingIdentity,
) -> bool {
    !matches!(
        binding_bootstrap_check(binding, identity),
        BootstrapCheck::Stale(_)
    )
}

/// [`binding_bootstrap_current`], saying what differs. A digest the same
/// selection has under an earlier shipped version of the reserved names is
/// not a change to the environment (#6005).
pub(crate) fn binding_bootstrap_check(
    binding: &EnvironmentBinding,
    identity: &crate::runtime::RenderingIdentity,
) -> BootstrapCheck {
    let hex = |digest: &[u8; 32]| {
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let digest = identity.projection_selection_sha256.as_ref().map(hex);
    let earlier = binding
        .projection_selection_sha256
        .as_ref()
        .is_some_and(|bound| {
            identity
                .earlier_projection_selection_sha256
                .iter()
                .any(|digest| hex(digest) == *bound)
        });
    let matches_current = binding.projection_selection_sha256 == digest;
    if !matches_current && !earlier {
        BootstrapCheck::Stale(BootstrapStaleReason::ProjectionSelection)
    } else if digest.is_some() && binding.operation_generation != identity.operation_generation {
        BootstrapCheck::Stale(BootstrapStaleReason::Generation)
    } else if matches_current {
        BootstrapCheck::Current
    } else {
        BootstrapCheck::EarlierReservedNames
    }
}
