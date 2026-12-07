//! Local runtime evaluation, placeholder derivation, and live lease admission
//! for generic host-bound (`header` and `basic`) credentials (#5043).
//!
//! Mirrors hosted `PlatformBrokerLeaseProvider` parity:
//! - Both active and lifecycle-withheld bound credentials are derived into
//!   epoch grants so revoked or expired credentials remain recognized at the
//!   front door and fail closed with `credential_revoked` / `credential_expired`
//!   instead of passing through untouched (#7251).
//! - Only active grants are marked `projected` for `CredentialBridgeOpen`.
//! - Every swap rechecks the live environment binding, profile revision
//!   selection, credential status, hard expiry, and host binding before
//!   returning the admitted protected-store `material_generation` — raw token
//!   bytes never cross the authority lease channel.

use std::collections::BTreeSet;

use codewire_access::{
    AvailableBoundCredentialGrants, BoundCredentialPlaceholder, BoundCredentialSlot, CredentialId,
    CredentialStatus, EnvironmentAccessBinding, EnvironmentId, EpochBoundCredential, GrantContext,
    GrantPlacement, ReservedHosts, derive_bound_credential_grants,
};
use codewire_protected_store::ProtectedStore;

use crate::placeholder::placeholder_key_entry;
use crate::profile_rows::load_profile_revision;
use crate::{
    LocalCredentialAuthority, LocalCredentialError, MaterialState,
    check_selected_environment_binding, load_internal_credential, load_ready_credential_metadata,
    unix_seconds,
};

/// Why a live generic host-bound credential lease was refused by the authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundCredentialLeaseRefusal {
    NotBoundToHost,
    Revoked,
    Expired,
    NotSelected,
}

/// Metadata-only admission for one generic host-bound credential swap.
/// The broker reads the exact protected value from the OS store by
/// `(credential_id, material_generation)`; no raw value crosses the RPC wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundCredentialLeaseAdmission {
    pub credential_id: CredentialId,
    pub material_generation: u64,
    pub revocation_generation: u64,
}

/// What a local broker channel admitted of its profile's generic host-bound
/// credentials at connect time.
#[derive(Clone, Debug)]
pub(crate) enum LocalEpochBoundCredentials {
    /// Active and lifecycle-withheld entries with derived placeholders. Only
    /// IDs in `projected` are active and forwarded in `CredentialBridgeOpen`.
    Granted {
        entries: Vec<EpochBoundCredential>,
        projected: BTreeSet<CredentialId>,
    },
    /// Grants exist, but the root placeholder key could not be loaded: fail
    /// closed on every bound credential request.
    KeyUnavailable,
}

impl<S: ProtectedStore> LocalCredentialAuthority<S> {
    /// Evaluate the generic host-bound credentials (`header` and `basic`)
    /// selected by `expected`'s profile revision for `environment_id`.
    ///
    /// Returns both active `grants` and lifecycle-withheld `withheld_bindings`
    /// so callers can keep withheld hosts intercepted while projecting only
    /// active credentials.
    pub fn evaluate_selected_bound_credential_grants(
        &self,
        environment_id: &EnvironmentId,
        environment_generation: u64,
        expected: Option<&EnvironmentAccessBinding>,
    ) -> Result<AvailableBoundCredentialGrants, LocalCredentialError> {
        let connection = self.connection()?;
        check_selected_environment_binding(&connection, environment_id, expected)?;
        let Some(binding) = expected else {
            return Ok(AvailableBoundCredentialGrants::default());
        };
        let profile =
            load_profile_revision(&connection, &binding.profile_id, binding.profile_revision)?
                .profile;
        if profile.bound_entries.is_empty() {
            return Ok(AvailableBoundCredentialGrants::default());
        }
        let credentials = load_ready_credential_metadata(&connection)?;
        let context = GrantContext {
            environment_id: binding.environment_id.clone(),
            environment_generation,
            placement: GrantPlacement::Local,
            user_id: self.owner_id.clone(),
            organization_id: None,
            allow_personal_credentials: true,
            authorized_credentials: credentials.keys().cloned().collect(),
        };
        let now = unix_seconds()?;
        Ok(derive_bound_credential_grants(
            &context,
            binding,
            &profile,
            &credentials,
            &self.catalog,
            &ReservedHosts::default(),
            now,
        )?)
    }

    /// Canonical sorted deduplicated hosts of every generic host-bound
    /// credential (active or lifecycle-withheld) selected by `expected`'s
    /// profile revision, for binding at local VM boot.
    pub fn boot_bound_credential_hosts(
        &self,
        environment_id: &EnvironmentId,
        environment_generation: u64,
        expected: &EnvironmentAccessBinding,
    ) -> Result<Vec<String>, LocalCredentialError> {
        let available = self.evaluate_selected_bound_credential_grants(
            environment_id,
            environment_generation,
            Some(expected),
        )?;
        let hosts: BTreeSet<String> = available.all_hosts().map(str::to_owned).collect();
        Ok(hosts.into_iter().collect())
    }

    /// Derive epoch bound credential grants and placeholders once when a local
    /// broker connects to its lease channel.
    pub(crate) fn bound_credential_grants_for_channel(
        &self,
        environment_id: &EnvironmentId,
        environment_generation: u64,
        expected: Option<&EnvironmentAccessBinding>,
    ) -> Result<LocalEpochBoundCredentials, LocalCredentialError> {
        let available = self.evaluate_selected_bound_credential_grants(
            environment_id,
            environment_generation,
            expected,
        )?;
        if available.grants.is_empty() && available.withheld_bindings.is_empty() {
            return Ok(LocalEpochBoundCredentials::Granted {
                entries: Vec::new(),
                projected: BTreeSet::new(),
            });
        }
        let key_entry = {
            let connection = self.connection()?;
            placeholder_key_entry(&connection)?
        };
        let Ok(key) = self.load_placeholder_key(&key_entry) else {
            return Ok(LocalEpochBoundCredentials::KeyUnavailable);
        };
        let mut entries =
            Vec::with_capacity(available.grants.len() + available.withheld_bindings.len());
        let mut projected = BTreeSet::new();
        for grant in available.grants {
            let placeholder = BoundCredentialPlaceholder::derive(
                key,
                environment_id,
                &grant.credential_id,
                grant.binding.prefix(),
            );
            projected.insert(grant.credential_id.clone());
            entries.push(EpochBoundCredential {
                credential_id: grant.credential_id,
                environment_id: environment_id.clone(),
                binding: grant.binding,
                placeholder,
            });
        }
        for withheld in available.withheld_bindings {
            let placeholder = BoundCredentialPlaceholder::derive(
                key,
                environment_id,
                &withheld.credential_id,
                withheld.binding.prefix(),
            );
            entries.push(EpochBoundCredential {
                credential_id: withheld.credential_id,
                environment_id: environment_id.clone(),
                binding: withheld.binding,
                placeholder,
            });
        }
        Ok(LocalEpochBoundCredentials::Granted { entries, projected })
    }

    /// Re-verify live environment binding, profile selection, credential
    /// status, hard expiry, and host binding for one swap on `host`.
    pub(crate) fn admit_bound_credential_lease(
        &self,
        environment_id: &EnvironmentId,
        expected: Option<&EnvironmentAccessBinding>,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<
        Result<BoundCredentialLeaseAdmission, BoundCredentialLeaseRefusal>,
        LocalCredentialError,
    > {
        let connection = self.connection()?;
        check_selected_environment_binding(&connection, environment_id, expected)?;
        let Some(binding) = expected else {
            return Ok(Err(BoundCredentialLeaseRefusal::NotSelected));
        };
        let profile =
            load_profile_revision(&connection, &binding.profile_id, binding.profile_revision)?
                .profile;
        let slot = BoundCredentialSlot::new(credential_id.clone());
        if profile.bound_entries.get(&slot) != Some(credential_id) {
            return Ok(Err(BoundCredentialLeaseRefusal::NotSelected));
        }
        let record = match load_internal_credential(
            &connection,
            credential_id,
            Some(MaterialState::Ready),
        ) {
            Ok(record) => record,
            Err(LocalCredentialError::CredentialNotFound) => {
                return Ok(Err(BoundCredentialLeaseRefusal::Revoked));
            }
            Err(error) => return Err(error),
        };
        let meta = &record.public.metadata;
        if meta.provider.as_str() != "bound"
            || meta.authentication_kind != codewire_access::CredentialAuthKind::AccessToken
        {
            return Err(LocalCredentialError::CredentialOperationLeaseDenied);
        }
        if record.public.persistence != self.protected_store.persistence()
            || record.material_generation == 0
        {
            return Err(LocalCredentialError::ProtectedStoreMismatch);
        }
        let now = unix_seconds()?;
        match meta.status {
            CredentialStatus::Active => {}
            CredentialStatus::Revoked | CredentialStatus::RefreshFailed => {
                return Ok(Err(BoundCredentialLeaseRefusal::Revoked));
            }
            CredentialStatus::Expired => return Ok(Err(BoundCredentialLeaseRefusal::Expired)),
        }
        if meta.expires_at_unix.is_some_and(|expiry| expiry <= now) {
            return Ok(Err(BoundCredentialLeaseRefusal::Expired));
        }
        let stored_binding = meta
            .bound_binding
            .as_ref()
            .ok_or(LocalCredentialError::CorruptMetadata)?;
        let parsed = stored_binding
            .parse(&ReservedHosts::default())
            .map_err(|_| LocalCredentialError::CorruptMetadata)?;
        if !parsed.names(host) {
            return Ok(Err(BoundCredentialLeaseRefusal::NotBoundToHost));
        }
        Ok(Ok(BoundCredentialLeaseAdmission {
            credential_id: credential_id.clone(),
            material_generation: record.material_generation,
            revocation_generation: meta.revocation_generation,
        }))
    }
}
