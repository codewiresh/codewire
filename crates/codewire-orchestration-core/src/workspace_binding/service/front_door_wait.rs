//! Bounded wait for an intercepted Pod's first-bind front-door host report.
//!
//! During a sandbox burst, the guest daemon's first `BindWorkspace` can arrive
//! slightly before `cw-egress`'s `Admit` commits `front_door_hosts`. Polling
//! briefly here avoids a transient `503 UNAVAILABLE` without blocking `Admit`
//! (which records `front_door_hosts` before waiting on `BindWorkspace`).

use std::time::Duration;

use tokio::time::Instant;

use super::{BindError, WorkspaceBindingState, still_valid};
use crate::egress::front_door_hosts::FrontDoorReport;
use crate::workspace_binding::store::BindingStoreUnavailable;
use codewire_server_core::pod_identity::VerifiedPodIdentity;

/// Maximum time `BindWorkspace` waits for `Admit` to record `front_door_hosts`
/// before failing closed with `UNAVAILABLE`.
pub(super) const FRONT_DOOR_HOSTS_WAIT: Duration = Duration::from_secs(2);
const FRONT_DOOR_HOSTS_POLL: Duration = Duration::from_millis(100);

impl WorkspaceBindingState {
    pub(super) async fn wait_for_front_door_hosts(
        &self,
        identity: &VerifiedPodIdentity,
        pod_uid: &str,
        prefetched: Option<Result<Option<FrontDoorReport>, BindingStoreUnavailable>>,
    ) -> Result<FrontDoorReport, BindError> {
        let initial = match prefetched {
            Some(result) => result.map_err(|_| BindError::Unavailable)?,
            None => self
                .store
                .front_door_hosts(pod_uid)
                .await
                .map_err(|_| BindError::Unavailable)?,
        };
        if let Some(report) = initial {
            return Ok(report);
        }
        let deadline = Instant::now() + FRONT_DOOR_HOSTS_WAIT;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(BindError::Unavailable);
            }
            tokio::time::sleep(FRONT_DOOR_HOSTS_POLL.min(deadline - now)).await;
            still_valid(identity)?;
            if let Some(report) = self
                .store
                .front_door_hosts(pod_uid)
                .await
                .map_err(|_| BindError::Unavailable)?
            {
                return Ok(report);
            }
        }
    }
}
