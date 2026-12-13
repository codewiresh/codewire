//! The placeholder-only sealed Codex login (#3999, #4002).
//!
//! Real Codex ChatGPT tokens never leave the broker: `codex_login` is admitted
//! only when the broker is paired with the environment's front door
//! (`LoginDelivery::Placeholder`), and seals only the environment's `cwp1_`
//! placeholder alongside an unsigned ID token of allow-listed claims, the
//! account ID and the refresh timestamp.

use codewire_daemon_proto::codewire::bridge::v1;
use codewire_workload_secrets::{CodexLogin, seal_codex_login};
use zeroize::Zeroizing;

use super::{
    BrokerLeaseProvider, BrokerRequestError, BrokerUpstreamTransport,
    CODEX_LOGIN_MINIMUM_VALIDITY_SECONDS, LoginRequest, OAuthPurpose, OpenAiBroker,
    current_unix_time, current_unix_time_ms, refresh_generation, timing,
};
use crate::BrokerCredentialLease as _;

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// Seal a placeholder-backed Codex login to the recipient key of a hosted
    /// Sandbox's workspace daemon or a local VM's guest daemon (#3999, #4002).
    ///
    /// The placement's `lease_codex_login` decides delivery. The stored access
    /// token is refreshed first, through the same serialized path proxied
    /// requests use, unless it stays valid for thirty minutes (capped at half
    /// its lifetime). The sealed plaintext carries the lease's placeholder in
    /// place of the access token, an ID token holding only allow-listed claims,
    /// the account ID and the refresh time, and is bound to this environment
    /// and generation, the request, the recipient, its deadline and the exact
    /// credential version. Neither the sign-in's real tokens nor the refresh
    /// token ever leave the broker; a lease with no placeholder delivers
    /// nothing.
    pub(crate) async fn codex_login(
        &self,
        request: v1::CodexLoginRequest,
    ) -> Result<Vec<u8>, BrokerRequestError> {
        let login = LoginRequest::parse(
            &request.request_id,
            &request.recipient_public_key,
            request.deadline_unix_ms,
            timing::codex_login_refused,
        )?;
        if let Some(reason) = self.login_delivery.refusal() {
            timing::codex_login_refused(reason);
            return Err(BrokerRequestError::Denied);
        }
        let purpose = OAuthPurpose::CodexLogin;
        let lease = self.lease_oauth(login.request_id, &purpose).await?;
        // Beside the front door the environment gets this placeholder in
        // place of the tokens, and nothing without one (#3999, #4002).
        let placeholder = lease.placeholder().cloned().ok_or_else(|| {
            timing::codex_login_refused("no_placeholder_beside_front_door");
            BrokerRequestError::Denied
        })?;
        let admitted_grant = lease.grant().clone();
        let wire_coordinates = lease.wire_coordinates();
        let generation = refresh_generation(&lease);
        let credential = self.codex_oauth_credential(lease, &purpose)?;
        let (credential, generation) = if credential
            .should_refresh_within(current_unix_time()?, CODEX_LOGIN_MINIMUM_VALIDITY_SECONDS)
        {
            drop(credential);
            self.fresh_oauth_credential(
                login.request_id,
                &purpose,
                |lease| self.codex_oauth_credential(lease, &purpose),
                None,
                &admitted_grant,
                CODEX_LOGIN_MINIMUM_VALIDITY_SECONDS,
            )
            .await?
        } else {
            (credential, generation)
        };

        let access_token = Zeroizing::new(placeholder.as_str().to_owned());
        let id_token = credential
            .placeholder_id_token()
            .map_err(|_| BrokerRequestError::Denied)?;
        let codex = CodexLogin::new(
            access_token,
            id_token,
            credential.account_id().to_owned(),
            credential.refreshed_at_unix(),
        )
        .map_err(|_| BrokerRequestError::Denied)?;
        drop(credential);
        let (binding, context) = login.bind(&admitted_grant, &generation, wire_coordinates)?;
        seal_codex_login(
            &codex,
            &binding,
            &context,
            login.recipient,
            current_unix_time_ms()?,
        )
        .map_err(|error| match error {
            codewire_workload_secrets::CodexLoginError::InvalidContext => {
                timing::codex_login_refused("deadline_passed_before_seal");
                BrokerRequestError::AuthorityUnavailable
            }
            _ => BrokerRequestError::Denied,
        })
    }
}
