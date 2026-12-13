//! An epoch's generic host-bound `header` and `basic` credentials (#5043;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound credentials: generic
//! bearer and basic (#5043)").
//!
//! Grants come from the bound profile's `bound/<credential_id>` entries at epoch
//! admission, each carrying only non-secret binding metadata and its derived
//! per-environment `cwp1_` placeholder. Every lease rechecks authority,
//! credential status, hard expiry, and host binding before releasing or reusing
//! KEK-unwrapped material within the epoch.

use std::collections::{BTreeMap, BTreeSet};

use codewire_access::{
    AvailableBoundCredentialGrants, BoundCredentialPlaceholder, CredentialId, CredentialStatus,
    Owner, ReservedHosts,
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
    /// Its bound credential entries (active and lifecycle-withheld), paired
    /// with their derived placeholders and owning principals (`User` or
    /// `Organization`). Only IDs in `projected` are sent to the guest daemon in
    /// `CredentialBridgeOpen.bound_credentials`; withheld IDs remain recognized
    /// at the front door so stale placeholders fail closed with
    /// `credential_revoked` or `credential_expired` across epoch rollovers.
    Granted {
        entries: Vec<EpochBoundCredential>,
        owners: BTreeMap<CredentialId, Owner>,
        projected: BTreeSet<CredentialId>,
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
            projected: BTreeSet::new(),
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

    /// Project only the epoch's active bound credential grants into
    /// `CredentialBridgeOpen` entries (canonical hosts, presentation, env var
    /// or username, and `cwp1_` placeholder — never the real token value).
    pub(crate) fn bridge_entries(&self) -> Vec<bridge_v1::CredentialBridgeBoundCredential> {
        let Self::Granted {
            entries, projected, ..
        } = self
        else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|entry| projected.contains(&entry.credential_id))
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
        BrokerLeaseError::CreatorDeparted => BoundCredentialLeaseError::OwnerDeparted,
        BrokerLeaseError::CreatorDisabled => BoundCredentialLeaseError::OwnerDisabled,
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
        let available = if delegated_front_door {
            timing::timed(
                Phase::Grants,
                self.authority.owner_local_bound_grants(&self.session),
            )
            .await
            .map_err(super::runtime_error)?
        } else {
            self.evaluate_epoch_bound_grants().await?
        };
        if available.grants.is_empty() && available.withheld_bindings.is_empty() {
            return Ok(EpochBoundCredentials::none());
        }
        let Some(key) = self.environment_placeholder_key().await else {
            return Ok(EpochBoundCredentials::KeyUnavailable);
        };
        let environment = &self.session.context.environment_id;
        Ok(build_epoch_bound_credentials(&key, environment, available))
    }

    async fn evaluate_epoch_bound_grants(
        &self,
    ) -> Result<AvailableBoundCredentialGrants, BrokerLeaseError> {
        match &self.session.identity {
            RuntimeIdentity::Hosted { .. } => timing::timed(
                Phase::Grants,
                self.profiles.evaluate_bound_credential_grants(
                    &self.session.context,
                    &ReservedHosts::default(),
                ),
            )
            .await
            .map_err(profile_lease_error),
            RuntimeIdentity::Host { .. } => timing::timed(
                Phase::Grants,
                self.profiles.evaluate_host_bound_credential_grants(
                    &self.session.context,
                    &ReservedHosts::default(),
                ),
            )
            .await
            .map_err(profile_lease_error),
            RuntimeIdentity::OwnerLocal { .. } => timing::timed(
                Phase::Grants,
                self.authority.owner_local_bound_grants(&self.session),
            )
            .await
            .map_err(super::runtime_error),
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
        if let Err(error) = self.current_bound_authority().await {
            if let Some(cache) = &self.material {
                cache.evict(credential_id);
            }
            return Err(error);
        }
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

fn build_epoch_bound_credentials(
    key: &codewire_access::PlaceholderKey,
    environment: &codewire_access::EnvironmentId,
    available: AvailableBoundCredentialGrants,
) -> EpochBoundCredentials {
    let mut entries =
        Vec::with_capacity(available.grants.len() + available.withheld_bindings.len());
    let mut owners = BTreeMap::new();
    let mut projected = BTreeSet::new();
    for grant in available.grants {
        let placeholder = BoundCredentialPlaceholder::derive(
            key,
            environment,
            &grant.credential_id,
            grant.binding.prefix(),
        );
        projected.insert(grant.credential_id.clone());
        owners.insert(grant.credential_id.clone(), grant.owner);
        entries.push(EpochBoundCredential {
            credential_id: grant.credential_id,
            environment_id: environment.clone(),
            binding: grant.binding,
            placeholder,
        });
    }
    for withheld in available.withheld_bindings {
        let placeholder = BoundCredentialPlaceholder::derive(
            key,
            environment,
            &withheld.credential_id,
            withheld.binding.prefix(),
        );
        owners.insert(withheld.credential_id.clone(), withheld.owner);
        entries.push(EpochBoundCredential {
            credential_id: withheld.credential_id,
            environment_id: environment.clone(),
            binding: withheld.binding,
            placeholder,
        });
    }
    EpochBoundCredentials::Granted {
        entries,
        owners,
        projected,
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

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_access::{
        AccessProfileId, BoundCredentialSlot, EnvironmentId, GrantProfile, OwnerId, PlaceholderKey,
        StoredBoundCredentialBinding, StoredPresentation, Withheld, WithheldBoundCredential,
        WithheldReason,
    };

    #[test]
    fn epoch_bound_credentials_omits_withheld_from_bridge_but_retains_placeholder_recognition() {
        let key = PlaceholderKey::from_slice(&[0x42; 32]).unwrap();
        let env = EnvironmentId::parse("env-1").unwrap();
        let owner = Owner::User(OwnerId::parse("user-1").unwrap());
        let active_id = CredentialId::parse("cred-active").unwrap();
        let revoked_id = CredentialId::parse("cred-revoked").unwrap();
        let active_binding = StoredBoundCredentialBinding {
            hosts: vec!["api.vendor.example.com".into()],
            presentation: StoredPresentation::Header {
                headers: vec!["authorization".into()],
                scheme: Some("Bearer".into()),
            },
            prefix: Some("vt_".into()),
            env_var: Some("VENDOR_TOKEN".into()),
        }
        .parse(&ReservedHosts::default())
        .unwrap();
        let revoked_binding = StoredBoundCredentialBinding {
            hosts: vec!["git.vendor.example.com".into()],
            presentation: StoredPresentation::Basic {
                username: "git-bot".into(),
            },
            prefix: None,
            env_var: None,
        }
        .parse(&ReservedHosts::default())
        .unwrap();

        let available = AvailableBoundCredentialGrants {
            grants: vec![codewire_access::DerivedBoundCredentialGrant {
                environment_id: env.clone(),
                environment_generation: 1,
                profile: GrantProfile {
                    id: AccessProfileId::parse("prof-1").unwrap(),
                    revision: 1,
                },
                slot: BoundCredentialSlot::new(active_id.clone()),
                credential_id: active_id.clone(),
                owner: owner.clone(),
                display_name: "Active".into(),
                credential_revocation_generation: 0,
                expires_at_unix: None,
                binding: active_binding,
            }],
            withheld: BTreeMap::from([(
                BoundCredentialSlot::new(revoked_id.clone()),
                Withheld {
                    credential: revoked_id.clone(),
                    reason: WithheldReason::Revoked,
                },
            )]),
            withheld_bindings: vec![WithheldBoundCredential {
                slot: BoundCredentialSlot::new(revoked_id.clone()),
                credential_id: revoked_id.clone(),
                owner: owner.clone(),
                binding: revoked_binding,
                reason: WithheldReason::Revoked,
            }],
        };

        let epoch = build_epoch_bound_credentials(&key, &env, available);

        // Only the active credential is projected to the guest daemon.
        let bridge = epoch.bridge_entries();
        assert_eq!(bridge.len(), 1);
        assert_eq!(bridge[0].hosts, vec!["api.vendor.example.com"]);

        // Both active and revoked placeholders remain recognized on the front
        // door so stale placeholders still hit `recheck_bound_record` ->
        // `credential_revoked` after an epoch rollover.
        let granted = epoch.granted().unwrap();
        assert_eq!(granted.len(), 2);
        assert_eq!(epoch.owner_for(&active_id), Some(&owner));
        assert_eq!(epoch.owner_for(&revoked_id), Some(&owner));
        let expected_revoked_ph = BoundCredentialPlaceholder::derive(&key, &env, &revoked_id, None);
        assert!(granted.iter().any(|entry| {
            entry.credential_id == revoked_id
                && entry
                    .placeholder
                    .ct_eq(expected_revoked_ph.as_str().as_bytes())
        }));
    }

    #[test]
    fn lease_error_preserves_departed_and_disabled_creator_refusals() {
        assert_eq!(
            lease_error(BrokerLeaseError::CreatorDeparted),
            BoundCredentialLeaseError::OwnerDeparted
        );
        assert_eq!(
            lease_error(BrokerLeaseError::CreatorDisabled),
            BoundCredentialLeaseError::OwnerDisabled
        );
        assert_eq!(
            lease_error(BrokerLeaseError::Unavailable),
            BoundCredentialLeaseError::Unavailable
        );
        assert_eq!(
            lease_error(BrokerLeaseError::Denied),
            BoundCredentialLeaseError::Denied
        );
    }
}
