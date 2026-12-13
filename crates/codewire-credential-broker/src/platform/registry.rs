//! An epoch's host-bound Docker/OCI registry credentials (#5967;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Registry (Docker/OCI) credentials (#5967)").
//!
//! Grants come from the bound profile's `bound/<credential_id>` entries at epoch
//! admission, each carrying only non-secret binding metadata and its derived
//! static per-environment `cwp1_` placeholder. Every lease rechecks authority,
//! credential status, revocation generation, hard expiry, and bound host before
//! releasing or reusing KEK-unwrapped material within the epoch.

use codewire_access::{
    CredentialId, CredentialStatus, DerivedRegistryGrant, RegistryPlaceholder, ReservedHosts,
};
use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use codewire_platform_credentials::{PlatformCredentialError, PlatformProfileError};
use zeroize::Zeroizing;

use super::{PlatformBrokerLeaseProvider, PlatformRuntimeAuthority, RuntimeIdentity};
use crate::BrokerLeaseError;
use crate::registry::{EpochRegistryCredential, RegistryCredentialLeaseError};
use crate::timing::{self, Phase};

/// What an epoch admitted of its host-bound registry credentials.
pub(crate) enum EpochRegistryCredentials {
    /// Its active registry grants, each paired with its derived static placeholder.
    Granted(Vec<EpochRegistryCredential>),
    /// Grants exist, but the environment's placeholder key couldn't be read:
    /// fail closed on every registry swap rather than forwarding.
    KeyUnavailable,
}

impl EpochRegistryCredentials {
    pub(crate) fn none() -> Self {
        Self::Granted(Vec::new())
    }

    pub(crate) fn granted(
        &self,
    ) -> Result<&[EpochRegistryCredential], RegistryCredentialLeaseError> {
        match self {
            Self::Granted(entries) => Ok(entries),
            Self::KeyUnavailable => Err(RegistryCredentialLeaseError::Unavailable),
        }
    }

    /// Project the epoch's active registry grants into `CredentialBridgeOpen`
    /// entries (hosts, non-secret username, and static `cwp1_` placeholder —
    /// never the real password or an issued bearer token).
    pub(crate) fn bridge_entries(&self) -> Vec<bridge_v1::CredentialBridgeRegistryCredential> {
        let Self::Granted(entries) = self else {
            return Vec::new();
        };
        entries
            .iter()
            .map(|entry| bridge_v1::CredentialBridgeRegistryCredential {
                registry_hosts: entry
                    .binding
                    .registry_hosts()
                    .map(|host| host.as_str().to_owned())
                    .collect(),
                username: entry.binding.username().to_owned(),
                placeholder: entry.placeholder.as_str().to_owned(),
            })
            .collect()
    }
}

fn lease_error(error: BrokerLeaseError) -> RegistryCredentialLeaseError {
    match error {
        BrokerLeaseError::CreatorDeparted => RegistryCredentialLeaseError::OwnerDeparted,
        BrokerLeaseError::CreatorDisabled => RegistryCredentialLeaseError::OwnerDisabled,
        BrokerLeaseError::Unavailable => RegistryCredentialLeaseError::Unavailable,
        _ => RegistryCredentialLeaseError::Denied,
    }
}

fn profile_lease_error(error: PlatformProfileError) -> BrokerLeaseError {
    match error {
        PlatformProfileError::DatabaseUnavailable | PlatformProfileError::ClockUnavailable => {
            BrokerLeaseError::Unavailable
        }
        _ => BrokerLeaseError::Denied,
    }
}

impl<A: PlatformRuntimeAuthority> PlatformBrokerLeaseProvider<A> {
    /// Read and derive placeholders for the bound profile's active registry
    /// credentials once at epoch admission. Delegated front-door epochs always
    /// read their grants from the delegation authority rather than hosted
    /// environment rows, mirroring [`Self::admitted_bound_secrets`].
    pub(crate) async fn admitted_registry_credentials(
        &self,
        delegated_front_door: bool,
    ) -> Result<EpochRegistryCredentials, BrokerLeaseError> {
        if self.placeholders.is_none() {
            return Ok(EpochRegistryCredentials::none());
        }
        let grants = if delegated_front_door {
            timing::timed(
                Phase::Grants,
                self.authority.owner_local_registry_grants(&self.session),
            )
            .await
            .map_err(super::runtime_error)?
            .grants
        } else {
            self.evaluate_epoch_registry_grants().await?
        };
        if grants.is_empty() {
            return Ok(EpochRegistryCredentials::none());
        }
        let Some(key) = self.environment_placeholder_key().await else {
            return Ok(EpochRegistryCredentials::KeyUnavailable);
        };
        let environment = &self.session.context.environment_id;
        let mut admitted = Vec::with_capacity(grants.len());
        for grant in grants {
            let placeholder = RegistryPlaceholder::derive(&key, environment, &grant.credential_id);
            admitted.push(EpochRegistryCredential {
                credential_id: grant.credential_id,
                environment_id: environment.clone(),
                binding: grant.binding,
                placeholder,
            });
        }
        Ok(EpochRegistryCredentials::Granted(admitted))
    }

    async fn evaluate_epoch_registry_grants(
        &self,
    ) -> Result<Vec<DerivedRegistryGrant>, BrokerLeaseError> {
        match &self.session.identity {
            RuntimeIdentity::Hosted { .. } => {
                let available = timing::timed(
                    Phase::Grants,
                    self.profiles
                        .evaluate_registry_grants(&self.session.context, &ReservedHosts::default()),
                )
                .await
                .map_err(profile_lease_error)?;
                Ok(available.grants)
            }
            RuntimeIdentity::Host { .. } => {
                let available = timing::timed(
                    Phase::Grants,
                    self.profiles.evaluate_host_registry_grants(
                        &self.session.context,
                        &ReservedHosts::default(),
                    ),
                )
                .await
                .map_err(profile_lease_error)?;
                Ok(available.grants)
            }
            RuntimeIdentity::OwnerLocal { .. } => {
                let available = timing::timed(
                    Phase::Grants,
                    self.authority.owner_local_registry_grants(&self.session),
                )
                .await
                .map_err(super::runtime_error)?;
                Ok(available.grants)
            }
        }
    }

    fn granted_registry(
        &self,
        credential_id: &CredentialId,
    ) -> Result<&EpochRegistryCredential, RegistryCredentialLeaseError> {
        let granted = self
            .registry
            .as_ref()
            .ok_or(RegistryCredentialLeaseError::Denied)?
            .granted()?;
        granted
            .iter()
            .find(|entry| entry.credential_id == *credential_id)
            .ok_or(RegistryCredentialLeaseError::Denied)
    }

    async fn current_registry_authority(&self) -> Result<(), RegistryCredentialLeaseError> {
        match &self.decision {
            Some(epoch) => self.authority_holds(epoch).await,
            None => self.session().await.map(drop),
        }
        .map_err(lease_error)
    }

    async fn registry_budget(
        &self,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, RegistryCredentialLeaseError> {
        match &self.leases {
            Some(leases) => leases
                .acquire(self.session.identity_expires_at_unix)
                .await
                .map(Some)
                .map_err(lease_error),
            None => Ok(None),
        }
    }

    /// Re-verify live credential status, hard expiry, revocation generation,
    /// and host binding without decrypting material.
    async fn recheck_registry_record(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<codewire_platform_credentials::CredentialRecord, RegistryCredentialLeaseError> {
        let grant = self.granted_registry(credential_id)?;
        if !grant.binding.names_any_host(host) {
            return Err(RegistryCredentialLeaseError::NotBoundToHost);
        }
        let owner = codewire_access::Owner::User(self.session.context.user_id.clone());
        let record = match timing::timed(
            Phase::Record,
            self.credentials.record(&owner, credential_id),
        )
        .await
        {
            Ok(record) => record,
            Err(PlatformCredentialError::NotFound) => {
                // Retry under organization owner when the environment belongs
                // to an organization and the registry credential is org-owned.
                if let Some(org_id) = &self.session.context.organization_id {
                    let org_owner = codewire_access::Owner::Organization(org_id.clone());
                    timing::timed(
                        Phase::Record,
                        self.credentials.record(&org_owner, credential_id),
                    )
                    .await
                    .map_err(map_record_error)?
                } else {
                    return Err(RegistryCredentialLeaseError::Deleted);
                }
            }
            Err(error) => return Err(map_record_error(error)),
        };
        let now = super::unix_now().map_err(|_| RegistryCredentialLeaseError::Unavailable)?;
        match record.metadata.status {
            CredentialStatus::Active => {}
            CredentialStatus::Revoked | CredentialStatus::RefreshFailed => {
                return Err(RegistryCredentialLeaseError::Revoked);
            }
            CredentialStatus::Expired => return Err(RegistryCredentialLeaseError::Expired),
        }
        if record
            .metadata
            .expires_at_unix
            .is_some_and(|expiry| expiry <= now)
        {
            return Err(RegistryCredentialLeaseError::Expired);
        }
        let stored_binding = record
            .metadata
            .registry_binding
            .as_ref()
            .ok_or(RegistryCredentialLeaseError::Denied)?;
        let parsed = stored_binding
            .parse(&ReservedHosts::default())
            .map_err(|_| RegistryCredentialLeaseError::Denied)?;
        if !parsed.names_any_host(host) {
            return Err(RegistryCredentialLeaseError::NotBoundToHost);
        }
        Ok(record)
    }

    pub(super) async fn registry_credential_active(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<(), RegistryCredentialLeaseError> {
        let _budget = self.registry_budget().await?;
        self.current_registry_authority().await?;
        let record = self.recheck_registry_record(credential_id, host).await?;
        if let Err(error) = self.current_registry_authority().await {
            if let Some(material) = &self.material {
                material.evict(&record.metadata.id);
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) async fn registry_credential_value(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<Zeroizing<Vec<u8>>, RegistryCredentialLeaseError> {
        let _budget = self.registry_budget().await?;
        self.current_registry_authority().await?;
        let record = self.recheck_registry_record(credential_id, host).await?;
        let (cache, reused) = self.reusable(&record, true);
        if let Some(value) = reused {
            return Ok(Zeroizing::new(value.expose_secret().to_vec()));
        }
        let material = match self.read_material(&record).await {
            Ok(value) => value,
            Err(error) => {
                if let Some(cache) = &self.material {
                    cache.evict(&record.metadata.id);
                }
                return Err(map_record_error(error));
            }
        };
        // Recheck authority after the KEK unwrap.
        if let Err(error) = self.current_registry_authority().await {
            if let Some(cache) = &self.material {
                cache.evict(&record.metadata.id);
            }
            return Err(error);
        }
        if let Some(cache) = cache {
            cache.fill(&record, &material);
        }
        Ok(Zeroizing::new(material.expose_secret().to_vec()))
    }
}

fn map_record_error(error: PlatformCredentialError) -> RegistryCredentialLeaseError {
    match error {
        PlatformCredentialError::NotFound => RegistryCredentialLeaseError::Deleted,
        PlatformCredentialError::Inactive => RegistryCredentialLeaseError::Revoked,
        PlatformCredentialError::Expired => RegistryCredentialLeaseError::Expired,
        PlatformCredentialError::DatabaseUnavailable
        | PlatformCredentialError::ProviderUnavailable
        | PlatformCredentialError::ProviderTimedOut
        | PlatformCredentialError::ClockUnavailable => RegistryCredentialLeaseError::Unavailable,
        _ => RegistryCredentialLeaseError::Denied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_error_preserves_departed_and_disabled_creator_refusals() {
        assert_eq!(
            lease_error(BrokerLeaseError::CreatorDeparted),
            RegistryCredentialLeaseError::OwnerDeparted
        );
        assert_eq!(
            lease_error(BrokerLeaseError::CreatorDisabled),
            RegistryCredentialLeaseError::OwnerDisabled
        );
        assert_eq!(
            lease_error(BrokerLeaseError::Unavailable),
            RegistryCredentialLeaseError::Unavailable
        );
        assert_eq!(
            lease_error(BrokerLeaseError::Denied),
            RegistryCredentialLeaseError::Denied
        );
    }
}
