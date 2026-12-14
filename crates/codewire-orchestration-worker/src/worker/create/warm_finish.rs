//! Fresh warm-bind tracking across `CreateClaim` -> `MarkRunning` (#3627).

use super::super::env_data::BackendRow;
use super::super::workspace_binding::EarlyBind;
use super::ReconciledRuntime;
use crate::runtime::VerifiedChain;
use crate::start_metrics::StartPath;

/// A warm-pool member this create attempt itself just bound and reached
/// (#3627): during the `access_ready` wait of its own `create_claim` pass the
/// early bind recorded the binding of exactly this Pod, with every check of
/// [`record_workspace_binding`](super::super::workspace_binding::record_workspace_binding),
/// and the wait's pinned-key exchange with that bound daemon then succeeded.
///
/// The first ready action that observes exactly this runtime (the same
/// environment row the bind captured, the same Claim, the same Pod name, UID
/// and address) with the backend still naming the Pod as bound needs only
/// what that bind and wait did not prove: `confirm_fresh_warm_bind`. Any
/// other observation, and every Start, retry, replacement or recovery, runs
/// the full `reconcile_or_refresh_runtime_identity`.
#[derive(Debug, PartialEq)]
pub(in crate::worker) struct FreshWarmBind {
    pub(super) runtime: ReconciledRuntime,
    pub(super) chain: VerifiedChain,
}

impl FreshWarmBind {
    /// Only a warm bind of a Pod with a known address qualifies. A cold bind,
    /// a legacy Pod and a Pod some earlier attempt bound record nothing here.
    pub(in crate::worker) fn from_early_bind(early: EarlyBind) -> Option<Self> {
        if early.recorded.path != StartPath::Warm || early.pod_ip.is_empty() {
            return None;
        }
        let pod = early.chain.member();
        let runtime = ReconciledRuntime {
            environment: early.environment,
            namespace: early.backend.namespace,
            claim_name: early.backend.claim_name,
            claim_uid: early.backend.claim_uid,
            pod_name: pod.name.clone(),
            pod_uid: pod.uid.clone(),
            pod_ip: early.pod_ip,
        };
        Some(Self {
            runtime,
            chain: early.chain,
        })
    }

    /// The ready action observes exactly the runtime this bind checked, and
    /// the backend's bound-Pod pointer, which a release clears, still names
    /// its Pod.
    pub(super) fn matches(&self, observed: &ReconciledRuntime, backend: &BackendRow) -> bool {
        self.runtime == *observed && backend.pod_uid.as_deref() == Some(observed.pod_uid.as_str())
    }
}
