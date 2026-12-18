//! The local credential authority as the broker's lease provider: a local
//! VM's operations, logins and refreshes, decided by the host's authority.

use codewire_access::{CredentialId, EpochBoundCredential, EpochBoundSecret, FirstBindSecret};

use super::*;
use crate::bound_credential::BoundCredentialLeaseError;
use crate::bound_secret::{BoundSecretLeaseError, BoundSecretRow};

#[async_trait]
impl<S> BrokerLeaseProvider for codewire_local_credentials::LocalCredentialBrokerLeaseClient<S>
where
    S: codewire_protected_store::ProtectedStore + Clone + 'static,
{
    type Lease = codewire_local_credentials::CredentialOperationLease;
    type RefreshReservation = codewire_local_credentials::BrokerCredentialRefreshReservation;
    type StartedRefresh = codewire_local_credentials::StartedBrokerCredentialRefresh;

    async fn ssh_operation(
        &self,
        request: v1::CredentialSshRequest,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<v1::credential_ssh_response::Result, BrokerLeaseError> {
        if cancellation.is_cancelled() {
            return Err(BrokerLeaseError::Denied);
        }
        // Ordinary guest cancellation does not drop this unary call: retain
        // the broker slot until the authority finishes the original bounded
        // operation and its agent drain. The dispatcher suppresses the result.
        // Transport loss instead ends the epoch and relies on channel drain,
        // never on a local cancellation acknowledgement as remote proof.
        let mut client = self.clone();
        let response = codewire_local_credentials::LocalCredentialBrokerLeaseClient::ssh_operation(
            &mut client,
            request,
        )
        .await
        .map_err(map_local_unrefused_error)?;
        response.result.ok_or(BrokerLeaseError::InvalidResponse)
    }

    async fn project_environment(
        &self,
        request: v1::EnvironmentProjectionRequest,
    ) -> Result<Vec<u8>, BrokerLeaseError> {
        let request_id =
            Uuid::parse_str(&request.request_id).map_err(|_| BrokerLeaseError::InvalidRequest)?;
        if request_id.is_nil()
            || request_id.to_string() != request.request_id
            || !request.local_inventories.is_empty()
        {
            return Err(BrokerLeaseError::InvalidRequest);
        }
        let recipient = request
            .recipient_public_key
            .try_into()
            .map_err(|_| BrokerLeaseError::InvalidRequest)?;
        let selection = request
            .selection_sha256
            .try_into()
            .map_err(|_| BrokerLeaseError::InvalidRequest)?;
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::project_environment(
            self,
            request_id,
            recipient,
            selection,
            request.deadline_unix_ms,
        )
        .await
        .map_err(map_local_unrefused_error)
    }

    /// The boot's recorded bound secrets its selection holds, as the
    /// authority granted them when this broker started (#4003).
    fn bound_secrets(&self) -> Result<&[EpochBoundSecret], BoundSecretLeaseError> {
        self.bound_secret_grants()
            .ok_or(BoundSecretLeaseError::Unavailable)
    }

    async fn lease_bound_secret_row(
        &self,
        secret: &FirstBindSecret,
        host: &str,
    ) -> Result<BoundSecretRow, BoundSecretLeaseError> {
        let leased = local_bound_lease(self, secret, host, false).await?;
        Ok(BoundSecretRow {
            binding: leased.0,
            value_version: leased.1,
        })
    }

    /// The value is read for this lease alone, under the same checks as its
    /// row; nothing is kept past it.
    async fn lease_bound_secret_value(
        &self,
        secret: &FirstBindSecret,
        host: &str,
        _row: &BoundSecretRow,
    ) -> Result<Zeroizing<Vec<u8>>, BoundSecretLeaseError> {
        local_bound_lease(self, secret, host, true)
            .await?
            .2
            .ok_or(BoundSecretLeaseError::Denied)
    }

    /// This local VM profile's generic host-bound credential grants (#5043),
    /// both active and lifecycle-withheld, as the authority derived them when
    /// this broker connected.
    fn bound_credentials(&self) -> Result<&[EpochBoundCredential], BoundCredentialLeaseError> {
        self.bound_credential_grants()
            .ok_or(BoundCredentialLeaseError::Unavailable)
    }

    /// Admit one swap for `credential_id` on `host` against the live local
    /// authority, then read the admitted protected-store generation directly.
    async fn lease_bound_credential_value(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BoundCredentialLeaseError> {
        local_bound_credential_lease(self, credential_id, host).await
    }

    async fn lease_operation(
        &self,
        request_id: Uuid,
        capability_slot: CapabilitySlot,
        operation: BrokerOperationId,
        route: BrokerRouteId,
    ) -> Result<Self::Lease, BrokerLeaseError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::lease_operation(
            &mut client,
            request_id,
            capability_slot,
            operation,
            route,
        )
        .await
        .map_err(map_local_lease_error)
    }

    /// The listed direct delivery exceptions on a local VM: the local
    /// authority admits only the host owner's own Active Codex ChatGPT login
    /// or Claude sign-in (docs/dev/SECRETS-AND-CREDENTIALS.md, "Direct
    /// delivery exceptions").
    async fn lease_codex_login(&self, request_id: Uuid) -> Result<Self::Lease, BrokerLeaseError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::lease_codex_login(
            &mut client,
            request_id,
        )
        .await
        .map_err(map_local_lease_error)
    }

    async fn lease_claude_login(&self, request_id: Uuid) -> Result<Self::Lease, BrokerLeaseError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::lease_claude_login(
            &mut client,
            request_id,
        )
        .await
        .map_err(map_local_lease_error)
    }

    async fn lease_antigravity_login(
        &self,
        request_id: Uuid,
    ) -> Result<Self::Lease, BrokerLeaseError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::lease_antigravity_login(
            &mut client,
            request_id,
        )
        .await
        .map_err(map_local_lease_error)
    }

    async fn begin_credential_refresh(
        &self,
        request: BrokerCredentialRefreshRequest,
    ) -> Result<BrokerRefreshAdmission<Self::RefreshReservation>, BrokerRefreshError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::begin_credential_refresh(
            &mut client,
            request.refresh_id,
            request.request_id,
            request.grant,
            request.operation,
            request.route,
            request.material_generation,
        )
        .await
        .map(|admission| match admission {
            codewire_local_credentials::BrokerCredentialRefreshAdmission::Reserved(reservation) => {
                BrokerRefreshAdmission::Reserved(reservation)
            }
            codewire_local_credentials::BrokerCredentialRefreshAdmission::Recovered => {
                BrokerRefreshAdmission::Recovered
            }
        })
        .map_err(map_local_refresh_error)
    }

    async fn start_credential_refresh(
        &self,
        reservation: Self::RefreshReservation,
    ) -> Result<Self::StartedRefresh, BrokerRefreshError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::start_credential_refresh(
            &mut client,
            reservation,
        )
        .await
        .map_err(map_local_refresh_error)
    }

    async fn commit_credential_refresh(
        &self,
        permit: Self::StartedRefresh,
        material: CanonicalCodexOAuthBundle,
    ) -> Result<(), CommitFailure<Self::StartedRefresh>> {
        commit_local_refresh(self, permit, material.into_bytes()).await
    }

    /// A rotated App bundle publishes through the same local journal as Codex:
    /// the next material generation, then the authority's promotion.
    async fn commit_github_app_refresh(
        &self,
        permit: Self::StartedRefresh,
        material: GitHubAppUserOAuthBundle,
    ) -> Result<(), CommitFailure<Self::StartedRefresh>> {
        commit_local_refresh(self, permit, material.into_bytes()).await
    }

    /// A rotated Claude sign-in publishes through the same local journal.
    async fn commit_claude_oauth_refresh(
        &self,
        permit: Self::StartedRefresh,
        material: CanonicalClaudeOAuthBundle,
    ) -> Result<(), CommitFailure<Self::StartedRefresh>> {
        commit_local_refresh(self, permit, material.into_bytes()).await
    }

    /// A rotated Antigravity sign-in publishes through the same local journal.
    async fn commit_antigravity_oauth_refresh(
        &self,
        permit: Self::StartedRefresh,
        material: CanonicalAntigravityOAuthBundle,
    ) -> Result<(), CommitFailure<Self::StartedRefresh>> {
        commit_local_refresh(self, permit, material.into_bytes()).await
    }

    async fn abort_credential_refresh(
        &self,
        permit: Self::RefreshReservation,
    ) -> Result<(), BrokerRefreshError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::abort_credential_refresh(
            &mut client,
            permit,
        )
        .await
        .map_err(map_local_refresh_error)
    }

    async fn fail_credential_refresh(
        &self,
        permit: Self::StartedRefresh,
    ) -> Result<(), BrokerRefreshError> {
        let mut client = self.clone();
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::fail_credential_refresh(
            &mut client,
            permit,
        )
        .await
        .map_err(map_local_refresh_error)
    }

    async fn abort_not_sent_credential_refresh(
        &self,
        permit: Self::StartedRefresh,
    ) -> Result<(), BrokerRefreshError> {
        let mut client = self.clone();
        // Any refusal (including an older authority without the RPC) leaves
        // the attempt started: fail it closed rather than stranding it (#5290).
        match codewire_local_credentials::LocalCredentialBrokerLeaseClient::abort_not_sent_credential_refresh(
            &mut client,
            &permit,
        )
        .await
        {
            Ok(()) => Ok(()),
            Err(_) => self.fail_credential_refresh(permit).await,
        }
    }

    async fn rate_limit_credential_refresh(
        &self,
        permit: Self::StartedRefresh,
        wait_seconds: u64,
    ) -> Result<RateLimitClose, BrokerRefreshError> {
        let mut client = self.clone();
        // Any refusal leaves the attempt started (an older authority, or the
        // one retry after a wait): it is failed, which is terminal (#4975).
        match codewire_local_credentials::LocalCredentialBrokerLeaseClient::rate_limit_credential_refresh(
            &mut client,
            &permit,
            wait_seconds,
        )
        .await
        {
            Ok(()) => Ok(RateLimitClose::Waiting),
            Err(_) => self
                .fail_credential_refresh(permit)
                .await
                .map(|()| RateLimitClose::Failed),
        }
    }

    async fn wait_for_active_operations(&self) -> Result<(), BrokerRefreshError> {
        codewire_local_credentials::LocalCredentialBrokerLeaseClient::wait_for_protected_store_operations(
            self,
        )
        .await
        .map_err(map_local_refresh_error)
    }
}

/// One lease of a granted bound secret through the local authority: its
/// binding now, its value's version, and with `value` the value. A refusal
/// by name is the swap's refusal; any other failure denies or is
/// unavailable, as every lease.
async fn local_bound_lease<S>(
    client: &codewire_local_credentials::LocalCredentialBrokerLeaseClient<S>,
    secret: &FirstBindSecret,
    host: &str,
    value: bool,
) -> Result<
    (
        codewire_access::HostBinding,
        u64,
        Option<Zeroizing<Vec<u8>>>,
    ),
    BoundSecretLeaseError,
>
where
    S: codewire_protected_store::ProtectedStore + Clone + 'static,
{
    use codewire_local_credentials::BoundSecretLeaseRefusal as Refusal;
    let leased = client
        .lease_bound_secret(secret, host, value)
        .await
        .map_err(|error| match error {
            codewire_local_credentials::BrokerLeaseChannelError::Unavailable => {
                BoundSecretLeaseError::Unavailable
            }
            _ => BoundSecretLeaseError::Denied,
        })?
        .map_err(|refusal| match refusal {
            Refusal::NotBoundToHost => BoundSecretLeaseError::NotBoundToHost,
            Refusal::BindingChanged => BoundSecretLeaseError::BindingChanged,
            Refusal::Deleted => BoundSecretLeaseError::Deleted,
        })?;
    let binding = leased
        .binding
        .parse(&codewire_access::ReservedHosts::default())
        .map_err(|_| BoundSecretLeaseError::Denied)?;
    if !binding.names(host) || !secret.names(host) {
        return Err(BoundSecretLeaseError::NotBoundToHost);
    }
    Ok((binding, leased.value_version, leased.value))
}

/// One live lease of a generic host-bound credential through the local
/// authority: rechecks profile selection, status, expiry, and host binding,
/// then reads the admitted protected-store generation directly.
async fn local_bound_credential_lease<S>(
    client: &codewire_local_credentials::LocalCredentialBrokerLeaseClient<S>,
    credential_id: &CredentialId,
    host: &str,
) -> Result<Zeroizing<Vec<u8>>, BoundCredentialLeaseError>
where
    S: codewire_protected_store::ProtectedStore + Clone + 'static,
{
    use codewire_local_credentials::BoundCredentialLeaseRefusal as Refusal;
    client
        .lease_bound_credential_value(credential_id, host)
        .await
        .map_err(|error| match error {
            codewire_local_credentials::BrokerLeaseChannelError::Unavailable => {
                BoundCredentialLeaseError::Unavailable
            }
            _ => BoundCredentialLeaseError::Denied,
        })?
        .map_err(|refusal| match refusal {
            Refusal::NotBoundToHost => BoundCredentialLeaseError::NotBoundToHost,
            Refusal::Revoked => BoundCredentialLeaseError::Revoked,
            Refusal::Expired => BoundCredentialLeaseError::Expired,
            Refusal::NotSelected => BoundCredentialLeaseError::NotSelected,
        })
}

/// The authority stages the bundle (#5539); an unpublished one hands its
/// started refresh back, so the runtime can still record its failure.
async fn commit_local_refresh<S>(
    client: &codewire_local_credentials::LocalCredentialBrokerLeaseClient<S>,
    permit: codewire_local_credentials::StartedBrokerCredentialRefresh,
    mut bytes: Zeroizing<Vec<u8>>,
) -> Result<(), CommitFailure<codewire_local_credentials::StartedBrokerCredentialRefresh>>
where
    S: codewire_protected_store::ProtectedStore + Clone + 'static,
{
    let value = match codewire_protected_store::ProtectedValue::new(std::mem::take(&mut *bytes)) {
        Ok(value) => value,
        Err(_) => {
            return Err(CommitFailure::returned(
                permit,
                BrokerRefreshError::InvalidRequest,
            ));
        }
    };
    let mut client = client.clone();
    codewire_local_credentials::LocalCredentialBrokerLeaseClient::commit_credential_refresh(
        &mut client,
        permit,
        value,
    )
    .await
    .map_err(|unpublished| CommitFailure {
        started: unpublished.started,
        error: map_local_refresh_error(unpublished.error),
    })
}

fn map_local_refresh_error(
    error: codewire_local_credentials::BrokerLeaseChannelError,
) -> BrokerRefreshError {
    match error {
        codewire_local_credentials::BrokerLeaseChannelError::InvalidRequest => {
            BrokerRefreshError::InvalidRequest
        }
        // A withheld or unselected slot is not refreshed.
        codewire_local_credentials::BrokerLeaseChannelError::Denied
        | codewire_local_credentials::BrokerLeaseChannelError::Withheld(_)
        | codewire_local_credentials::BrokerLeaseChannelError::NotSelected => {
            BrokerRefreshError::Denied
        }
        codewire_local_credentials::BrokerLeaseChannelError::Unavailable => {
            BrokerRefreshError::Unavailable
        }
        // Never a denial: the sign-in is kept while the provider's wait runs.
        codewire_local_credentials::BrokerLeaseChannelError::RateLimited {
            retry_after_seconds,
        } => BrokerRefreshError::RateLimited {
            wait_seconds: retry_after_seconds,
        },
        codewire_local_credentials::BrokerLeaseChannelError::InvalidResponse => {
            BrokerRefreshError::InvalidResponse
        }
        codewire_local_credentials::BrokerLeaseChannelError::RefreshInProgress => {
            BrokerRefreshError::InProgress
        }
        codewire_local_credentials::BrokerLeaseChannelError::StaleRefresh => {
            BrokerRefreshError::Stale
        }
    }
}

/// An SSH operation's or a projection's lease failure. Neither answers with
/// a refusal body to carry a withheld credential's reason, and a retry would
/// not change it, so it is a plain denial, never a retryable unavailable
/// (#5593).
fn map_local_unrefused_error(
    error: codewire_local_credentials::BrokerLeaseChannelError,
) -> BrokerLeaseError {
    match error {
        codewire_local_credentials::BrokerLeaseChannelError::InvalidRequest => {
            BrokerLeaseError::InvalidRequest
        }
        codewire_local_credentials::BrokerLeaseChannelError::Denied
        | codewire_local_credentials::BrokerLeaseChannelError::Withheld(_)
        | codewire_local_credentials::BrokerLeaseChannelError::NotSelected => {
            BrokerLeaseError::Denied
        }
        codewire_local_credentials::BrokerLeaseChannelError::InvalidResponse => {
            BrokerLeaseError::InvalidResponse
        }
        _ => BrokerLeaseError::Unavailable,
    }
}

fn map_local_lease_error(
    error: codewire_local_credentials::BrokerLeaseChannelError,
) -> BrokerLeaseError {
    match error {
        codewire_local_credentials::BrokerLeaseChannelError::InvalidRequest => {
            BrokerLeaseError::InvalidRequest
        }
        codewire_local_credentials::BrokerLeaseChannelError::Denied => BrokerLeaseError::Denied,
        codewire_local_credentials::BrokerLeaseChannelError::Withheld(reason) => {
            BrokerLeaseError::ReconnectRequired(reason)
        }
        codewire_local_credentials::BrokerLeaseChannelError::NotSelected => {
            BrokerLeaseError::NotSelected
        }
        codewire_local_credentials::BrokerLeaseChannelError::RefreshInProgress => {
            BrokerLeaseError::Denied
        }
        codewire_local_credentials::BrokerLeaseChannelError::StaleRefresh => {
            BrokerLeaseError::Denied
        }
        codewire_local_credentials::BrokerLeaseChannelError::Unavailable
        | codewire_local_credentials::BrokerLeaseChannelError::RateLimited { .. } => {
            BrokerLeaseError::Unavailable
        }
        codewire_local_credentials::BrokerLeaseChannelError::InvalidResponse => {
            BrokerLeaseError::InvalidResponse
        }
    }
}

#[cfg(test)]
mod bound_credential_tests;
#[cfg(test)]
mod multi_vm_refresh_tests;

#[cfg(test)]
mod tests {
    use codewire_access::WithheldReason;
    use codewire_local_credentials::BrokerLeaseChannelError;

    use super::*;

    /// The local authority's refusal of a refresh during a rate-limit wait
    /// keeps its seconds and reads as the wait, never a denial (#4975).
    #[test]
    fn a_local_rate_limit_refusal_is_the_wait_never_a_denial() {
        let refusal = map_local_refresh_error(BrokerLeaseChannelError::RateLimited {
            retry_after_seconds: 240,
        });
        assert_eq!(
            refusal,
            BrokerRefreshError::RateLimited { wait_seconds: 240 }
        );
        assert_eq!(
            map_refresh_error(refusal),
            BrokerRequestError::RefreshRateLimited { wait_seconds: 240 }
        );
    }

    /// A local VM's withheld credential reaches the agent as the same
    /// refusal a hosted Sandbox gives it, is never refreshed, and is a plain
    /// denial where no refusal body can carry it (#5593).
    #[test]
    fn a_withheld_lease_is_the_reconnect_refusal_and_never_refreshes() {
        for reason in [
            WithheldReason::Revoked,
            WithheldReason::Expired,
            WithheldReason::NeedsReconnect,
        ] {
            assert_eq!(
                map_local_lease_error(BrokerLeaseChannelError::Withheld(reason)),
                BrokerLeaseError::ReconnectRequired(reason)
            );
            assert_eq!(
                map_local_refresh_error(BrokerLeaseChannelError::Withheld(reason)),
                BrokerRefreshError::Denied
            );
            assert_eq!(
                map_local_unrefused_error(BrokerLeaseChannelError::Withheld(reason)),
                BrokerLeaseError::Denied
            );
        }
        assert_eq!(
            map_local_lease_error(BrokerLeaseChannelError::NotSelected),
            BrokerLeaseError::NotSelected
        );
        assert_eq!(
            map_local_refresh_error(BrokerLeaseChannelError::NotSelected),
            BrokerRefreshError::Denied
        );
        assert_eq!(
            map_local_unrefused_error(BrokerLeaseChannelError::NotSelected),
            BrokerLeaseError::Denied
        );
        assert_eq!(
            map_local_lease_error(BrokerLeaseChannelError::Denied),
            BrokerLeaseError::Denied
        );
    }
}
