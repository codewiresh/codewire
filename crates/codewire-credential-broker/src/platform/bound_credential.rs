//! An epoch's generic host-bound `header` and `basic` credentials (#5043;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound credentials: generic
//! bearer and basic (#5043)").
//!
//! Grants come from the bound profile's `bound/<credential_id>` entries at epoch
//! admission, each carrying only non-secret binding metadata and its derived
//! per-environment `cwp1_` placeholder. Every lease rechecks authority,
//! credential status, hard expiry, and host binding before releasing or reusing
//! KEK-unwrapped material within the epoch.

use std::collections::BTreeMap;

use codewire_access::{
    BoundCredentialPlaceholder, CredentialId, CredentialStatus, DerivedBoundCredentialGrant, Owner,
    ReservedHosts,
};
use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use codewire_platform_credentials::{PlatformCredentialError, PlatformProfileError};
use zeroize::Zeroizing;

use super::{PlatformBrokerLeaseProvider, PlatformRuntimeAuthority, RuntimeIdentity};
use crate::BrokerLeaseError;
use crate::bound_credential::{BoundCredentialLeaseError, EpochBoundCredential};
use crate::timing::{self, Phase};

/// What an epoch admitted of its generic host-bound credentials.
pub(crate) enum EpochBoundCredentials {
    /// Its active bound credential grants, paired with their derived
    /// placeholders and owning principals (`User` or `Organization`).
    Granted {
        entries: Vec<EpochBoundCredential>,
        owners: BTreeMap<CredentialId, Owner>,
    },
    /// Grants exist, but the environment's placeholder key couldn't be read:
    /// fail closed on every bound credential swap rather than forwarding.
    KeyUnavailable,
}

impl EpochBoundCredentials {
    pub(crate) fn none() -> Self {
        Self::Granted {
            entries: Vec::new(),
            owners: BTreeMap::new(),
        }
    }

    pub(crate) fn granted(&self) -> Result<&[EpochBoundCredential], BoundCredentialLeaseError> {
        match self {
            Self::Granted { entries, .. } => Ok(entries),
            Self::KeyUnavailable => Err(BoundCredentialLeaseError::Unavailable),
        }
    }

    pub(crate) fn owner_for(&self, credential_id: &CredentialId) -> Option<&Owner> {
        let Self::Granted { owners, .. } = self else {
            return None;
        };
        owners.get(credential_id)
    }

    /// Project the epoch's active bound credential grants into
    /// `CredentialBridgeOpen` entries (canonical hosts, presentation, env var
    /// or username, and `cwp1_` placeholder — never the real token value).
    pub(crate) fn bridge_entries(&self) -> Vec<bridge_v1::CredentialBridgeBoundCredential> {
        let Self::Granted { entries, .. } = self else {
            return Vec::new();
        };
        entries
            .iter()
            .map(|entry| {
                let username = match entry.binding.presentation() {
                    codewire_access::Presentation::Basic { username } => Some(username.clone()),
                    _ => None,
                };
                bridge_v1::CredentialBridgeBoundCredential {
                    hosts: entry
                        .binding
                        .hosts()
                        .map(|host| host.as_str().to_owned())
                        .collect(),
                    presentation: entry.binding.presentation_name().to_owned(),
                    env_var: entry.binding.env_var().map(|var| var.as_str().to_owned()),
                    username,
                    prefix: entry.binding.prefix().map(|p| p.as_str().to_owned()),
                    placeholder: entry.placeholder.as_str().to_owned(),
                }
            })
            .collect()
    }
}

fn lease_error(error: BrokerLeaseError) -> BoundCredentialLeaseError {
    match error {
        BrokerLeaseError::Unavailable => BoundCredentialLeaseError::Unavailable,
        _ => BoundCredentialLeaseError::Denied,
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
    /// Read and derive placeholders for the bound profile's active generic
    /// host-bound credentials once at epoch admission. Delegated front-door
    /// epochs read their grants from the delegation authority rather than
    /// hosted environment rows, mirroring [`Self::admitted_registry_credentials`].
    pub(crate) async fn admitted_bound_credentials(
        &self,
        delegated_front_door: bool,
    ) -> Result<EpochBoundCredentials, BrokerLeaseError> {
        if self.placeholders.is_none() {
            return Ok(EpochBoundCredentials::none());
        }
        let grants = if delegated_front_door {
            timing::timed(
                Phase::Grants,
                self.authority.owner_local_bound_grants(&self.session),
            )
            .await
            .map_err(super::runtime_error)?
            .grants
        } else {
            self.evaluate_epoch_bound_grants().await?
        };
        if grants.is_empty() {
            return Ok(EpochBoundCredentials::none());
        }
        let Some(key) = self.environment_placeholder_key().await else {
            return Ok(EpochBoundCredentials::KeyUnavailable);
        };
        let environment = &self.session.context.environment_id;
        let mut entries = Vec::with_capacity(grants.len());
        let mut owners = BTreeMap::new();
        for grant in grants {
            let placeholder = BoundCredentialPlaceholder::derive(
                &key,
                environment,
                &grant.credential_id,
                grant.binding.prefix(),
            );
            owners.insert(grant.credential_id.clone(), grant.owner);
            entries.push(EpochBoundCredential {
                credential_id: grant.credential_id,
                environment_id: environment.clone(),
                binding: grant.binding,
                placeholder,
            });
        }
        Ok(EpochBoundCredentials::Granted { entries, owners })
    }

    async fn evaluate_epoch_bound_grants(
        &self,
    ) -> Result<Vec<DerivedBoundCredentialGrant>, BrokerLeaseError> {
        match &self.session.identity {
            RuntimeIdentity::Hosted { .. } => {
                let available = timing::timed(
                    Phase::Grants,
                    self.profiles.evaluate_bound_credential_grants(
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
                    self.authority.owner_local_bound_grants(&self.session),
                )
                .await
                .map_err(super::runtime_error)?;
                Ok(available.grants)
            }
        }
    }

    fn granted_bound_credential(
        &self,
        credential_id: &CredentialId,
    ) -> Result<(&EpochBoundCredential, &Owner), BoundCredentialLeaseError> {
        let holder = self
            .bound_creds
            .as_ref()
            .ok_or(BoundCredentialLeaseError::NotSelected)?;
        let granted = holder.granted()?;
        let entry = granted
            .iter()
            .find(|entry| entry.credential_id == *credential_id)
            .ok_or(BoundCredentialLeaseError::NotSelected)?;
        let owner = holder
            .owner_for(credential_id)
            .ok_or(BoundCredentialLeaseError::Denied)?;
        Ok((entry, owner))
    }

    async fn current_bound_authority(&self) -> Result<(), BoundCredentialLeaseError> {
        match &self.decision {
            Some(epoch) => self.authority_holds(epoch).await,
            None => self.session().await.map(drop),
        }
        .map_err(lease_error)
    }

    async fn bound_budget(
        &self,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, BoundCredentialLeaseError> {
        match &self.leases {
            Some(leases) => leases
                .acquire(self.session.identity_expires_at_unix)
                .await
                .map(Some)
                .map_err(lease_error),
            None => Ok(None),
        }
    }

    /// Re-verify live credential status, hard expiry, and host binding
    /// against the credential's owning principal (`User` or `Organization`).
    async fn recheck_bound_record(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<codewire_platform_credentials::CredentialRecord, BoundCredentialLeaseError> {
        let (grant, owner) = self.granted_bound_credential(credential_id)?;
        if !grant.binding.names(host) {
            return Err(BoundCredentialLeaseError::NotBoundToHost);
        }
        let record = timing::timed(Phase::Record, self.credentials.record(owner, credential_id))
            .await
            .map_err(map_record_error)?;
        let now = super::unix_now().map_err(|_| BoundCredentialLeaseError::Unavailable)?;
        match record.metadata.status {
            CredentialStatus::Active => {}
            CredentialStatus::Revoked | CredentialStatus::RefreshFailed => {
                return Err(BoundCredentialLeaseError::Revoked);
            }
            CredentialStatus::Expired => return Err(BoundCredentialLeaseError::Expired),
        }
        if record
            .metadata
            .expires_at_unix
            .is_some_and(|expiry| expiry <= now)
        {
            return Err(BoundCredentialLeaseError::Expired);
        }
        let stored_binding = record
            .metadata
            .bound_binding
            .as_ref()
            .ok_or(BoundCredentialLeaseError::Denied)?;
        let parsed = stored_binding
            .parse(&ReservedHosts::default())
            .map_err(|_| BoundCredentialLeaseError::Denied)?;
        if !parsed.names(host) {
            return Err(BoundCredentialLeaseError::NotBoundToHost);
        }
        Ok(record)
    }

    pub(super) async fn bound_credential_value(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BoundCredentialLeaseError> {
        let _budget = self.bound_budget().await?;
        self.current_bound_authority().await?;
        let record = self.recheck_bound_record(credential_id, host).await?;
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
        if let Err(error) = self.current_bound_authority().await {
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

fn map_record_error(error: PlatformCredentialError) -> BoundCredentialLeaseError {
    match error {
        PlatformCredentialError::NotFound => BoundCredentialLeaseError::NotSelected,
        PlatformCredentialError::Inactive => BoundCredentialLeaseError::Revoked,
        PlatformCredentialError::Expired => BoundCredentialLeaseError::Expired,
        PlatformCredentialError::DatabaseUnavailable
        | PlatformCredentialError::ProviderUnavailable
        | PlatformCredentialError::ProviderTimedOut
        | PlatformCredentialError::ClockUnavailable => BoundCredentialLeaseError::Unavailable,
        _ => BoundCredentialLeaseError::Denied,
    }
}
