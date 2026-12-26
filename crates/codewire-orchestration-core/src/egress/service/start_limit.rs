//! Per-VM authenticated start-rate limiting and per-peer unauthenticated
//! failure limiting for `EgressService::Admit` (#4000, #8577).

use std::net::IpAddr;
use std::sync::PoisonError;

use codewire_egress_node::replacement::{AdmissionLimiter, starts_per_window_from_env};
use codewire_server_core::pod_identity::PodIdentityError;
use connectrpc::ConnectError;

use super::{EgressServiceState, GuestPod, denied, unavailable};

impl EgressServiceState {
    fn pre_admit_allow(&self, node: &str, peer: IpAddr, guest_token: &str) -> bool {
        let limit = starts_per_window_from_env();
        self.starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(node.to_owned())
            .or_insert_with(|| AdmissionLimiter::with_limit(limit))
            .pre_admit_allow(peer, guest_token, std::time::Instant::now())
    }

    fn allow_authenticated_start(
        &self,
        node: &str,
        peer: IpAddr,
        pod_uid: &str,
        guest_token: &str,
    ) -> bool {
        let limit = starts_per_window_from_env();
        self.starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(node.to_owned())
            .or_insert_with(|| AdmissionLimiter::with_limit(limit))
            .allow_authenticated(
                peer,
                pod_uid.to_owned(),
                guest_token,
                std::time::Instant::now(),
            )
    }

    fn record_unauthenticated_start_failure(&self, node: &str, peer: IpAddr, guest_token: &str) {
        let limit = starts_per_window_from_env();
        self.starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(node.to_owned())
            .or_insert_with(|| AdmissionLimiter::with_limit(limit))
            .record_unauthenticated_failure(peer, guest_token, std::time::Instant::now());
    }

    /// Authenticates `guest_token` and enforces per-VM start limiting keyed by
    /// the attested `pod_uid` / `claim_uid`, with separate per-peer limiting
    /// for unauthenticated failures.
    pub(super) async fn review_and_rate_limit_guest(
        &self,
        node: &str,
        peer: IpAddr,
        guest_token: &str,
    ) -> Result<GuestPod, ConnectError> {
        if !self.pre_admit_allow(node, peer, guest_token) {
            tracing::info!(%peer, %node, "egress stream starts limited");
            return Err(ConnectError::resource_exhausted(
                "egress stream starts are limited; retry shortly",
            ));
        }
        let identity = match self
            .attestation
            .review_egress_guest(guest_token, &self.sandbox_namespace)
            .await
        {
            Ok(identity) => identity,
            Err(PodIdentityError::Unavailable) => {
                return Err(unavailable("review the guest", "TokenReview"));
            }
            Err(_) => {
                self.record_unauthenticated_start_failure(node, peer, guest_token);
                return Err(denied());
            }
        };
        let guest = GuestPod {
            namespace: identity.namespace().to_owned(),
            name: identity.pod_name().to_owned(),
            uid: identity.pod_uid().to_owned(),
        };
        tracing::Span::current().record("pod_uid", guest.uid.as_str());
        if !self.allow_authenticated_start(node, peer, &guest.uid, guest_token) {
            tracing::info!(pod_uid = %guest.uid, %peer, %node, "egress stream starts limited");
            return Err(ConnectError::resource_exhausted(
                "egress stream starts are limited; retry shortly",
            ));
        }
        Ok(guest)
    }
}
