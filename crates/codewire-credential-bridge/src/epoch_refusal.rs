//! An epoch the broker refused to admit, for a named reason (#6406): a
//! Sandbox whose creator left its organization or was disabled. The relay
//! sends the refusal in place of Open, and the guest keeps it until the next
//! admitted epoch, for at most [`EPOCH_REFUSAL_LIFETIME`], each refused retry
//! renewing it. While it holds, a request without an epoch is answered with
//! it and a login is denied, so the daemon removes its delivered login.

use std::time::Duration;

use codewire_access::Refusal;

use crate::login::LoginFailure;
use crate::{BridgeFailure, BridgeState, PreparedBridgeConnection};

/// How long a refused admission is kept without a newer one.
pub(crate) const EPOCH_REFUSAL_LIFETIME: Duration = Duration::from_secs(60);

impl BridgeState {
    /// The broker's refusal of the last epoch, while it is fresh.
    pub(crate) fn epoch_refusal(&self) -> Option<Refusal> {
        self.refused
            .filter(|(_, at)| at.elapsed() < EPOCH_REFUSAL_LIFETIME)
            .map(|(refusal, _)| refusal)
    }

    /// A request's failure when no epoch is active.
    pub(crate) fn no_epoch_failure(&self) -> BridgeFailure {
        self.epoch_refusal()
            .map_or(BridgeFailure::Unavailable, BridgeFailure::Refused)
    }

    /// A login's failure when no epoch is active: a refused epoch is a
    /// denial, so the daemon removes the login it wrote.
    pub(crate) fn no_epoch_login_failure(&self) -> LoginFailure {
        if self.epoch_refusal().is_some() {
            LoginFailure::Denied
        } else {
            LoginFailure::Unavailable
        }
    }
}

impl PreparedBridgeConnection {
    /// Keep the broker's refusal of this connection's epoch in place of
    /// activating it, retiring any epoch still held for this identity so
    /// requests and delivered logins fail closed at once (#6406). A refusal for
    /// an identity the bridge has since rotated away from is dropped.
    pub async fn refuse(self, refusal: Refusal) {
        let (closed, lost) = {
            let mut state = self.bridge.inner.lock().await;
            if self.bridge.identity() != self.identity {
                return;
            }
            state.refused = Some((refusal, tokio::time::Instant::now()));
            let closed = state
                .active
                .take()
                .into_iter()
                .chain(state.draining.take())
                .collect::<Vec<_>>();
            (closed, state.take_all())
        };
        for host in closed {
            let _ = host.cancel.send(());
        }
        lost.fail();
        self.bridge.host_admitted.notify_waiters();
        self.bridge.refusals.send_modify(|count| {
            *count = count.wrapping_add(1);
        });
    }
}

#[cfg(test)]
mod tests {
    use tokio_stream::wrappers::ReceiverStream;
    use uuid::Uuid;

    use super::*;
    use crate::CredentialBridge;
    use codewire_daemon_proto::codewire::bridge::v1;

    fn bridge() -> CredentialBridge {
        CredentialBridge::new(Uuid::new_v4(), 7).unwrap()
    }

    async fn request(bridge: &CredentialBridge) -> Result<(), BridgeFailure> {
        bridge
            .submit(v1::CredentialBridgeRequest::default(), None)
            .await
            .map(|_| ())
    }

    /// A refused epoch answers with its refusal and denies a login, so the
    /// daemon removes the one it wrote, for 60 seconds; then, as before, an
    /// unadmitted bridge is unavailable (#6406).
    #[tokio::test(start_paused = true)]
    async fn a_refused_epoch_answers_with_its_refusal_until_it_lapses() {
        let bridge = bridge();
        let (prepared, _output) = bridge.prepare_connection().unwrap();
        prepared.refuse(Refusal::CredentialOwnerDeparted).await;
        assert!(matches!(
            request(&bridge).await,
            Err(BridgeFailure::Refused(Refusal::CredentialOwnerDeparted))
        ));
        assert_eq!(
            bridge.codex_login().await.unwrap_err(),
            LoginFailure::Denied
        );

        tokio::time::advance(EPOCH_REFUSAL_LIFETIME).await;
        assert!(matches!(
            request(&bridge).await,
            Err(BridgeFailure::Unavailable)
        ));
        assert_eq!(
            bridge.codex_login().await.unwrap_err(),
            LoginFailure::Unavailable
        );
    }

    /// Each refused retry renews it, and the next admitted epoch clears it.
    #[tokio::test(start_paused = true)]
    async fn a_retry_renews_the_refusal_and_an_admitted_epoch_clears_it() {
        let bridge = bridge();
        let (prepared, _output) = bridge.prepare_connection().unwrap();
        prepared.refuse(Refusal::CredentialOwnerDisabled).await;
        tokio::time::advance(EPOCH_REFUSAL_LIFETIME / 2).await;
        let (prepared, _output) = bridge.prepare_connection().unwrap();
        prepared.refuse(Refusal::CredentialOwnerDisabled).await;
        tokio::time::advance(EPOCH_REFUSAL_LIFETIME / 2).await;
        assert!(matches!(
            request(&bridge).await,
            Err(BridgeFailure::Refused(Refusal::CredentialOwnerDisabled))
        ));

        let (prepared, _output) = bridge.prepare_connection().unwrap();
        let (_input, receiver) = tokio::sync::mpsc::channel(1);
        let _connection = prepared
            .activate(ReceiverStream::new(receiver))
            .await
            .unwrap();
        assert!(bridge.inner.lock().await.refused.is_none());
    }

    /// A refused successor retires any active epoch at once and wakes waiting
    /// callers without spending `SUCCESSOR_EPOCH_WAIT` (#6406).
    #[tokio::test(start_paused = true)]
    async fn a_refused_successor_ends_the_active_epoch_and_skips_successor_wait() {
        let bridge = bridge();
        let t0 = tokio::time::Instant::now();

        // Before the first epoch, a refusal ends `wait_for_first_epoch` at once.
        let waiter_bridge = bridge.clone();
        let first_waiter = tokio::spawn(async move {
            waiter_bridge
                .wait_for_first_epoch(t0 + Duration::from_secs(30))
                .await
        });
        tokio::task::yield_now().await;
        let (prepared0, _output0) = bridge.prepare_connection().unwrap();
        prepared0.refuse(Refusal::CredentialOwnerDeparted).await;
        assert!(!first_waiter.await.unwrap());
        assert_eq!(tokio::time::Instant::now(), t0);

        // Admit epoch 1 so `next_epoch > 0` and an epoch is active.
        let (prepared1, _output1) = bridge.prepare_connection().unwrap();
        let (_input1, receiver1) = tokio::sync::mpsc::channel(1);
        let _conn1 = prepared1
            .activate_with_capabilities(
                ReceiverStream::new(receiver1),
                &[codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN.to_owned()],
            )
            .await
            .unwrap();

        // Refusing successor epoch 2 closes epoch 1 and answers HTTP + login
        // calls immediately without advancing the clock by 10 s.
        let (prepared2, _output2) = bridge.prepare_connection().unwrap();
        prepared2.refuse(Refusal::CredentialOwnerDisabled).await;

        let req = crate::Request::builder()
            .method("GET")
            .uri("/v1/models")
            .header("host", "api.openai.com")
            .body(crate::Body::empty())
            .unwrap();
        let resp = bridge.respond(req).await;
        assert_eq!(resp.status(), crate::StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()[codewire_access::REFUSAL_HEADER],
            "credential_owner_disabled"
        );
        assert_eq!(
            bridge.codex_login().await.unwrap_err(),
            LoginFailure::Denied
        );
        assert_eq!(
            tokio::time::Instant::now(),
            t0,
            "refused epoch must not block for SUCCESSOR_EPOCH_WAIT"
        );
    }
}
