//! The placeholder-only sealed Claude login (#3999, #4002).
//!
//! Real Claude sign-in tokens never leave the broker: `claude_login` is
//! admitted only when the broker is paired with the environment's front door
//! (`LoginDelivery::Placeholder`), and seals only the environment's
//! `sk-ant-oat01-cwp1_...` placeholder alongside the sign-in's expiry, scopes,
//! plan, rate-limit tier and refresh timestamp.

use super::*;

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// Seal a placeholder-backed Claude login to the recipient key of a hosted
    /// Sandbox's workspace daemon or a local VM's guest daemon, which writes it
    /// as `claudeAiOauth` in Claude Code's `~/.claude/.credentials.json`
    /// (#3999, #4002). The front door swaps the placeholder for the sign-in's
    /// real access token on its way to Anthropic.
    ///
    /// The placement's `lease_claude_login` decides delivery: never an API key
    /// or a Claude subscription token. The stored sign-in is refreshed first,
    /// through the same serialized path proxied requests use, unless it stays
    /// valid for thirty minutes (capped at half its lifetime). The sealed
    /// plaintext carries the environment's prefixed placeholder, the sign-in's
    /// expiry, the granted scopes, the plan, the rate-limit tier and the
    /// refresh time, bound as the Codex login is. Neither the real access token
    /// nor the refresh token ever leaves the broker.
    pub(crate) async fn claude_login(
        &self,
        request: v1::ClaudeLoginRequest,
    ) -> Result<Vec<u8>, BrokerRequestError> {
        let login = LoginRequest::parse(
            &request.request_id,
            &request.recipient_public_key,
            request.deadline_unix_ms,
            timing::claude_login_refused,
        )?;
        if let Some(reason) = self.login_delivery.refusal() {
            timing::claude_login_refused(reason);
            return Err(BrokerRequestError::Denied);
        }
        let purpose = OAuthPurpose::ClaudeLogin;
        let lease = self.lease_oauth(login.request_id, &purpose).await?;
        // Beside the front door the login's access token is this
        // environment's placeholder, and there is no login without one
        // (#3999, #4002): the front door swaps it for the sign-in's token on
        // its way to Anthropic. Everything else is the sign-in's own, so
        // Claude Code shows its plan and refreshes at its expiry.
        let placeholder = lease.placeholder().cloned().ok_or_else(|| {
            timing::claude_login_refused("no_placeholder_beside_front_door");
            BrokerRequestError::Denied
        })?;
        let admitted_grant = lease.grant().clone();
        let wire_coordinates = lease.wire_coordinates();
        let generation = refresh_generation(&lease);
        let credential = self.claude_oauth_credential(lease, &purpose)?;
        let (credential, generation) = if credential
            .should_refresh_within(current_unix_time()?, CLAUDE_LOGIN_MINIMUM_VALIDITY_SECONDS)
        {
            drop(credential);
            self.fresh_oauth_credential(
                login.request_id,
                &purpose,
                |lease| self.claude_oauth_credential(lease, &purpose),
                None,
                &admitted_grant,
                CLAUDE_LOGIN_MINIMUM_VALIDITY_SECONDS,
            )
            .await?
        } else {
            (credential, generation)
        };

        // Deliver only the scopes the sign-in asks for: a refresh may replace
        // the stored set, and a scope Claude adds later must not widen the
        // login.
        if !crate::claude_oauth::within_sign_in_scopes(credential.scopes()) {
            timing::claude_login_refused("scopes_outside_sign_in");
            return Err(BrokerRequestError::Denied);
        }
        let access_token =
            placeholder.with_anthropic_prefix(codewire_access::AnthropicPlaceholderPrefix::OAuth);
        let claude = ClaudeLogin::new(
            Zeroizing::new(access_token),
            credential
                .expires_at_unix()
                .checked_mul(1_000)
                .ok_or(BrokerRequestError::Denied)?,
            credential.scopes().to_vec(),
            credential
                .subscription_type()
                .map(|plan| plan.as_str().to_owned()),
            credential.rate_limit_tier().map(str::to_owned),
            credential.refreshed_at_unix(),
        )
        .map_err(|_| BrokerRequestError::Denied)?;
        drop(credential);
        let (binding, context) = login.bind(&admitted_grant, &generation, wire_coordinates)?;
        seal_claude_login(
            &claude,
            &binding,
            &context,
            login.recipient,
            current_unix_time_ms()?,
        )
        .map_err(|error| match error {
            codewire_workload_secrets::ClaudeLoginError::InvalidContext => {
                timing::claude_login_refused("deadline_passed_before_seal");
                BrokerRequestError::AuthorityUnavailable
            }
            _ => BrokerRequestError::Denied,
        })
    }
}
