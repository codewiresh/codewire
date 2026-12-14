use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    AccessError, AccessProfile, AccessProfileId, BoundCredentialBinding, BoundCredentialSlot,
    BoundHost, BoundHostConflict, BoundHostTable, CapabilitySlot, CredentialId, CredentialMetadata,
    CredentialStatus, EnvironmentAccessBinding, EnvironmentId, GrantPermission, Owner, OwnerId,
    Placement, ProviderCatalog, RegistryBinding, ReservedHosts,
};

/// Closed credential-storage and execution-target combinations. This describes
/// a grant context, not authority to use it: placement entrypoints must admit
/// their exact variant using the corresponding authenticated runtime identity.
/// Local credentials cannot target platform execution.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GrantPlacement {
    /// Local authority and local execution.
    Local,
    /// Platform authority and platform execution.
    Platform,
    /// Platform authority and explicitly authorized local execution.
    PlatformToLocal,
}

impl GrantPlacement {
    /// Placement that owns the profile and its credential metadata.
    pub const fn credential_storage(self) -> Placement {
        match self {
            Self::Local => Placement::Local,
            Self::Platform | Self::PlatformToLocal => Placement::Platform,
        }
    }

    /// Placement running the environment named by this grant context.
    pub const fn execution_target(self) -> Placement {
        match self {
            Self::Local | Self::PlatformToLocal => Placement::Local,
            Self::Platform => Placement::Platform,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantContext {
    pub environment_id: EnvironmentId,
    pub environment_generation: u64,
    pub placement: GrantPlacement,
    pub user_id: OwnerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<OwnerId>,
    pub allow_personal_credentials: bool,
    pub authorized_credentials: BTreeSet<CredentialId>,
}

impl GrantContext {
    fn validate(&self) -> Result<(), AccessError> {
        if self.environment_generation == 0 {
            return Err(AccessError::ZeroGeneration {
                field: "environment generation",
            });
        }
        if self.placement.credential_storage() == Placement::Local && self.organization_id.is_some()
        {
            return Err(AccessError::LocalOrganizationUnsupported);
        }
        Ok(())
    }
}

/// The exact profile revision a grant was derived from.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantProfile {
    pub id: AccessProfileId,
    pub revision: u64,
}

/// Material-free grant evaluated for one exact environment and, when the
/// environment has one, its profile revision. The account's one GitHub
/// connection needs no profile: without a binding its grant names none. The
/// broker resolves the credential ID inside its own trust boundary and applies
/// the named route/operation policy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DerivedGrant {
    pub environment_id: EnvironmentId,
    pub environment_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<GrantProfile>,
    pub capability_slot: CapabilitySlot,
    pub credential_id: CredentialId,
    pub credential_revocation_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    pub permissions: BTreeSet<GrantPermission>,
}

/// Validate one profile revision against material-free credential metadata.
///
/// This is the shared edit-time policy used by local and platform authorities.
/// Environment-specific authorization, expiry, and personal-credential policy
/// are deliberately rechecked by [`derive_grants`] when the profile is bound.
/// No profile, personal or organizational, may select an organization's OAuth
/// credential: OAuth logins are personal ([`Owner::may_hold`]).
pub fn validate_profile_entries(
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
) -> Result<(), AccessError> {
    validate_profile_entries_inner(profile, credentials, catalog, false)
}

/// Validates profile entries, optionally skipping credentials that have been
/// deleted since an immutable profile revision was bound (#7819).
fn validate_profile_entries_inner(
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    allow_missing: bool,
) -> Result<(), AccessError> {
    profile.validate()?;
    if profile.placement == Placement::Local && profile.owner.is_organization() {
        return Err(AccessError::LocalOrganizationUnsupported);
    }

    for (slot, credential_id) in &profile.entries {
        let Some(credential) = credentials.get(credential_id) else {
            if allow_missing {
                continue;
            }
            return Err(AccessError::CredentialMissing {
                credential: credential_id.clone(),
            });
        };
        if &credential.id != credential_id {
            return Err(AccessError::CredentialIdentityMismatch {
                credential: credential_id.clone(),
            });
        }
        credential.validate()?;
        if credential.placement != profile.placement {
            return Err(AccessError::PlacementMismatch {
                subject: "credential",
            });
        }
        validate_profile_entry_owner(profile, credential)?;
        if !credential.owner.may_hold(credential.authentication_kind) {
            return Err(AccessError::OrganizationOAuthUnsupported);
        }

        let provider =
            catalog
                .get(&credential.provider)
                .ok_or_else(|| AccessError::ProviderUnavailable {
                    provider: credential.provider.clone(),
                })?;
        let policy =
            provider
                .capabilities
                .get(slot)
                .ok_or_else(|| AccessError::UnsupportedCapability {
                    provider: credential.provider.clone(),
                    slot: slot.clone(),
                })?;
        if !policy
            .authentication_kinds
            .contains(&credential.authentication_kind)
        {
            return Err(AccessError::UnsupportedCapability {
                provider: credential.provider.clone(),
                slot: slot.clone(),
            });
        }
    }

    let mut host_table = BoundHostTable::new();
    for (slot, credential_id) in &profile.bound_entries {
        if slot.credential_id() != credential_id {
            return Err(AccessError::CredentialIdentityMismatch {
                credential: credential_id.clone(),
            });
        }
        let Some(credential) = credentials.get(credential_id) else {
            if allow_missing {
                continue;
            }
            return Err(AccessError::CredentialMissing {
                credential: credential_id.clone(),
            });
        };
        if &credential.id != credential_id {
            return Err(AccessError::CredentialIdentityMismatch {
                credential: credential_id.clone(),
            });
        }
        credential.validate()?;
        if credential.placement != profile.placement {
            return Err(AccessError::PlacementMismatch {
                subject: "credential",
            });
        }
        validate_profile_entry_owner(profile, credential)?;
        if !credential.owner.may_hold(credential.authentication_kind) {
            return Err(AccessError::OrganizationOAuthUnsupported);
        }
        if let Some(stored_registry) = credential.registry_binding.as_ref() {
            let parsed = stored_registry
                .parse(&ReservedHosts::default())
                .map_err(|_| AccessError::InvalidField {
                    field: "registry binding metadata",
                })?;
            host_table
                .insert_registry(&parsed)
                .map_err(|conflict| match conflict {
                    BoundHostConflict::OverlappingHost { .. } => AccessError::InvalidField {
                        field: "overlapping bound credential hosts",
                    },
                    BoundHostConflict::TooManyHosts => AccessError::InvalidField {
                        field: "bound credential host limit",
                    },
                })?;
        } else if let Some(stored_bound) = credential.bound_binding.as_ref() {
            let parsed = stored_bound.parse(&ReservedHosts::default()).map_err(|_| {
                AccessError::InvalidField {
                    field: "bound credential metadata",
                }
            })?;
            host_table
                .insert_bound_credential(&parsed)
                .map_err(|conflict| match conflict {
                    BoundHostConflict::OverlappingHost { .. } => AccessError::InvalidField {
                        field: "overlapping bound credential hosts",
                    },
                    BoundHostConflict::TooManyHosts => AccessError::InvalidField {
                        field: "bound credential host limit",
                    },
                })?;
        } else {
            return Err(AccessError::InvalidField {
                field: "bound credential entry",
            });
        }
    }
    Ok(())
}

/// Material-free grant for one host-bound Docker/OCI registry credential
/// selected by an environment's profile (#5967).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedRegistryGrant {
    pub environment_id: EnvironmentId,
    pub environment_generation: u64,
    pub profile: GrantProfile,
    pub slot: BoundCredentialSlot,
    pub credential_id: CredentialId,
    pub credential_revocation_generation: u64,
    pub expires_at_unix: Option<u64>,
    pub binding: RegistryBinding,
}

/// Admitted registry grants and lifecycle-withheld bound entries for one
/// profile revision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvailableRegistryGrants {
    pub grants: Vec<DerivedRegistryGrant>,
    pub withheld: BTreeMap<BoundCredentialSlot, Withheld>,
}

/// Evaluate the host-bound Docker/OCI registry credentials selected by
/// `profile.bound_entries` under `context` and `binding` (#5967).
///
/// Mirrors [`derive_available_grants`]: structural, owner, authorization, and
/// host-binding failures reject the selection; credential lifecycle (revoked or
/// expired) withholds only that registry entry.
pub fn derive_registry_grants(
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    reserved: &ReservedHosts,
    now_unix: u64,
) -> Result<AvailableRegistryGrants, AccessError> {
    context.validate()?;
    binding.validate()?;
    validate_profile_entries_inner(profile, credentials, catalog, true)?;
    if binding.environment_id != context.environment_id
        || binding.profile_id != profile.id
        || binding.profile_revision != profile.revision
    {
        return Err(AccessError::BindingMismatch);
    }
    if profile.placement != context.placement.credential_storage() {
        return Err(AccessError::PlacementMismatch {
            subject: "access profile",
        });
    }
    validate_profile_owner(context, &profile.owner)?;

    let mut grants = Vec::with_capacity(profile.bound_entries.len());
    let mut withheld = BTreeMap::new();
    for (slot, credential_id) in &profile.bound_entries {
        let Some(credential) = credentials.get(credential_id) else {
            continue;
        };
        if !context.authorized_credentials.contains(credential_id) {
            return Err(AccessError::CredentialNotAuthorized {
                credential: credential_id.clone(),
            });
        }
        if credential.provider.as_str() != "registry" {
            continue;
        }
        validate_credential_owner(context, &profile.owner, credential)?;
        match credential.status {
            CredentialStatus::Active => {}
            CredentialStatus::Expired => {
                withheld.insert(
                    slot.clone(),
                    Withheld {
                        credential: credential_id.clone(),
                        reason: WithheldReason::Expired,
                    },
                );
                continue;
            }
            CredentialStatus::Revoked => {
                withheld.insert(
                    slot.clone(),
                    Withheld {
                        credential: credential_id.clone(),
                        reason: WithheldReason::Revoked,
                    },
                );
                continue;
            }
            CredentialStatus::RefreshFailed => {
                withheld.insert(
                    slot.clone(),
                    Withheld {
                        credential: credential_id.clone(),
                        reason: WithheldReason::NeedsReconnect,
                    },
                );
                continue;
            }
        }
        if credential
            .expires_at_unix
            .is_some_and(|expires_at| expires_at <= now_unix)
        {
            withheld.insert(
                slot.clone(),
                Withheld {
                    credential: credential_id.clone(),
                    reason: WithheldReason::Expired,
                },
            );
            continue;
        }
        let stored_binding =
            credential
                .registry_binding
                .as_ref()
                .ok_or(AccessError::InvalidField {
                    field: "registry binding metadata",
                })?;
        let parsed = stored_binding
            .parse(reserved)
            .map_err(|_| AccessError::InvalidField {
                field: "registry binding metadata",
            })?;
        grants.push(DerivedRegistryGrant {
            environment_id: context.environment_id.clone(),
            environment_generation: context.environment_generation,
            profile: GrantProfile {
                id: profile.id.clone(),
                revision: profile.revision,
            },
            slot: slot.clone(),
            credential_id: credential_id.clone(),
            credential_revocation_generation: credential.revocation_generation,
            expires_at_unix: credential.expires_at_unix,
            binding: parsed,
        });
    }
    Ok(AvailableRegistryGrants { grants, withheld })
}

/// Material-free grant for one generic host-bound credential (`header` or
/// `basic`) selected by an environment's profile (#5043).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedBoundCredentialGrant {
    pub environment_id: EnvironmentId,
    pub environment_generation: u64,
    pub profile: GrantProfile,
    pub slot: BoundCredentialSlot,
    pub credential_id: CredentialId,
    pub owner: Owner,
    pub display_name: String,
    pub credential_revocation_generation: u64,
    pub expires_at_unix: Option<u64>,
    pub binding: BoundCredentialBinding,
}

/// A selected generic host-bound credential withheld by its lifecycle
/// (revoked, expired, or refresh-failed) (#5043). Kept separate from active
/// `grants` so new epochs stop projecting it to guests while the front door
/// keeps intercepting its hosts, signing its leaves, and refusing stale
/// placeholders with `credential_revoked` or `credential_expired`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithheldBoundCredential {
    pub slot: BoundCredentialSlot,
    pub credential_id: CredentialId,
    pub owner: Owner,
    pub binding: BoundCredentialBinding,
    pub reason: WithheldReason,
}

/// Admitted generic host-bound credential grants and lifecycle-withheld bound
/// entries for one profile revision (#5043).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvailableBoundCredentialGrants {
    pub grants: Vec<DerivedBoundCredentialGrant>,
    pub withheld: BTreeMap<BoundCredentialSlot, Withheld>,
    pub withheld_bindings: Vec<WithheldBoundCredential>,
}

impl AvailableBoundCredentialGrants {
    /// Every canonical host named by either an active or lifecycle-withheld
    /// bound credential in this profile revision.
    pub fn all_hosts(&self) -> impl Iterator<Item = &str> {
        self.grants
            .iter()
            .flat_map(|grant| grant.binding.hosts().map(BoundHost::as_str))
            .chain(
                self.withheld_bindings
                    .iter()
                    .flat_map(|entry| entry.binding.hosts().map(BoundHost::as_str)),
            )
    }
}

/// Evaluate the generic host-bound credentials (`header` and `basic`) selected
/// by `profile.bound_entries` under `context` and `binding` (#5043).
pub fn derive_bound_credential_grants(
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    reserved: &ReservedHosts,
    now_unix: u64,
) -> Result<AvailableBoundCredentialGrants, AccessError> {
    context.validate()?;
    binding.validate()?;
    validate_profile_entries_inner(profile, credentials, catalog, true)?;
    if binding.environment_id != context.environment_id
        || binding.profile_id != profile.id
        || binding.profile_revision != profile.revision
    {
        return Err(AccessError::BindingMismatch);
    }
    if profile.placement != context.placement.credential_storage() {
        return Err(AccessError::PlacementMismatch {
            subject: "access profile",
        });
    }
    validate_profile_owner(context, &profile.owner)?;

    let mut grants = Vec::with_capacity(profile.bound_entries.len());
    let mut withheld = BTreeMap::new();
    let mut withheld_bindings = Vec::new();
    for (slot, credential_id) in &profile.bound_entries {
        let Some(credential) = credentials.get(credential_id) else {
            continue;
        };
        if !context.authorized_credentials.contains(credential_id) {
            return Err(AccessError::CredentialNotAuthorized {
                credential: credential_id.clone(),
            });
        }
        if credential.provider.as_str() != "bound" {
            continue;
        }
        validate_credential_owner(context, &profile.owner, credential)?;
        let stored_binding =
            credential
                .bound_binding
                .as_ref()
                .ok_or(AccessError::InvalidField {
                    field: "bound credential metadata",
                })?;
        let parsed = stored_binding
            .parse(reserved)
            .map_err(|_| AccessError::InvalidField {
                field: "bound credential metadata",
            })?;
        let withheld_reason = match credential.status {
            CredentialStatus::Active
                if credential
                    .expires_at_unix
                    .is_some_and(|expires_at| expires_at <= now_unix) =>
            {
                Some(WithheldReason::Expired)
            }
            CredentialStatus::Active => None,
            CredentialStatus::Expired => Some(WithheldReason::Expired),
            CredentialStatus::Revoked => Some(WithheldReason::Revoked),
            CredentialStatus::RefreshFailed => Some(WithheldReason::NeedsReconnect),
        };
        if let Some(reason) = withheld_reason {
            withheld.insert(
                slot.clone(),
                Withheld {
                    credential: credential_id.clone(),
                    reason,
                },
            );
            withheld_bindings.push(WithheldBoundCredential {
                slot: slot.clone(),
                credential_id: credential_id.clone(),
                owner: credential.owner.clone(),
                binding: parsed,
                reason,
            });
            continue;
        }
        grants.push(DerivedBoundCredentialGrant {
            environment_id: context.environment_id.clone(),
            environment_generation: context.environment_generation,
            profile: GrantProfile {
                id: profile.id.clone(),
                revision: profile.revision,
            },
            slot: slot.clone(),
            credential_id: credential_id.clone(),
            owner: credential.owner.clone(),
            display_name: credential.display_name.clone(),
            credential_revocation_generation: credential.revocation_generation,
            expires_at_unix: credential.expires_at_unix,
            binding: parsed,
        });
    }
    Ok(AvailableBoundCredentialGrants {
        grants,
        withheld,
        withheld_bindings,
    })
}

/// Grants for one bound profile revision, admitted one capability at a time.
///
/// A selected credential whose lifecycle withholds it now (refresh failed,
/// revoked or expired) withholds only its own capability: the slot is listed
/// in `reconnect_required`, with the credential that needs Reconnect and why,
/// and receives no grant. Every structural, owner, authorization and catalog
/// failure still rejects the whole selection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvailableGrants {
    pub grants: Vec<DerivedGrant>,
    pub reconnect_required: BTreeMap<CapabilitySlot, Withheld>,
    /// Why the bound profile's GitHub choice has no grant, when it has one.
    pub ungranted_github: UngrantedGitHub,
}

/// A personal profile chooses GitHub without naming a credential. When that
/// choice has no grant, this says why.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UngrantedGitHub {
    /// GitHub is granted, withheld, or not chosen.
    #[default]
    None,
    /// The account has no current GitHub connection: the fix is
    /// reconnecting GitHub, not the profile.
    NotConnected,
    /// A current connection exists that this runtime isn't authorized to
    /// use: a denial, which names no cause.
    NotAuthorized,
}

/// A selected credential whose lifecycle withholds its capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withheld {
    pub credential: CredentialId,
    pub reason: WithheldReason,
}

/// Why a selected credential can't be used until its owner reconnects it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithheldReason {
    Revoked,
    Expired,
    /// Its refresh failed, or the provider refused it.
    NeedsReconnect,
}

/// Admit every profile entry, or fail the whole selection. Platform-to-local
/// admission of one exact selection uses this form; a local profile, like a
/// hosted one, uses [`derive_available_grants`] (#5545).
pub fn derive_grants(
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    now_unix: u64,
) -> Result<Vec<DerivedGrant>, AccessError> {
    derive_profile_grants(
        context,
        binding,
        profile,
        credentials,
        catalog,
        now_unix,
        None,
    )
}

/// Admit each capability of a hosted environment's bound profile separately,
/// so that one credential needing Reconnect never withholds the others. This
/// relaxes only credential lifecycle; it grants nothing [`derive_grants`] would
/// refuse for any other reason.
pub fn derive_available_grants(
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    now_unix: u64,
) -> Result<AvailableGrants, AccessError> {
    let mut reconnect_required = BTreeMap::new();
    let grants = derive_profile_grants(
        context,
        binding,
        profile,
        credentials,
        catalog,
        now_unix,
        Some(&mut reconnect_required),
    )?;
    let github = CapabilitySlot::github();
    let ungranted_github = if !profile.includes_github()
        || reconnect_required.contains_key(&github)
        || grants.iter().any(|grant| grant.capability_slot == github)
    {
        UngrantedGitHub::None
    } else {
        ungranted_github(&profile.owner, credentials)
    };
    Ok(AvailableGrants {
        grants,
        reconnect_required,
        ungranted_github,
    })
}

fn derive_profile_grants(
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    now_unix: u64,
    mut reconnect_required: Option<&mut BTreeMap<CapabilitySlot, Withheld>>,
) -> Result<Vec<DerivedGrant>, AccessError> {
    context.validate()?;
    binding.validate()?;
    let allow_missing = reconnect_required.is_some();
    validate_profile_entries_inner(profile, credentials, catalog, allow_missing)?;

    if binding.environment_id != context.environment_id
        || binding.profile_id != profile.id
        || binding.profile_revision != profile.revision
    {
        return Err(AccessError::BindingMismatch);
    }
    if profile.placement != context.placement.credential_storage() {
        return Err(AccessError::PlacementMismatch {
            subject: "access profile",
        });
    }
    validate_profile_owner(context, &profile.owner)?;

    // Only credential lifecycle is per capability. Without a withheld set,
    // as for derive_grants, every failure still rejects the whole selection.
    let mut withhold = |slot: &CapabilitySlot, error: AccessError| match (
        reconnect_required.as_deref_mut(),
        error,
    ) {
        (Some(withheld), AccessError::CredentialExpired { credential }) => {
            withheld.insert(
                slot.clone(),
                Withheld {
                    credential,
                    reason: WithheldReason::Expired,
                },
            );
            Ok(())
        }
        (Some(withheld), AccessError::CredentialInactive { credential }) => {
            // Inactive is revoked or refresh failed; the status read just now
            // says which.
            let reason = match credentials.get(&credential).map(|record| record.status) {
                Some(CredentialStatus::Revoked) => WithheldReason::Revoked,
                _ => WithheldReason::NeedsReconnect,
            };
            withheld.insert(slot.clone(), Withheld { credential, reason });
            Ok(())
        }
        (_, error) => Err(error),
    };
    let mut grants =
        Vec::with_capacity(profile.entries.len() + usize::from(profile.includes_github()));
    if profile.includes_github() {
        match derive_github_singleton_grant(context, profile, credentials, catalog, now_unix) {
            Ok(Some(grant)) => grants.push(grant),
            Ok(None) => {}
            Err(error) => withhold(&CapabilitySlot::github(), error)?,
        }
    }
    for (slot, credential_id) in &profile.entries {
        if allow_missing && !credentials.contains_key(credential_id) {
            continue;
        }
        match profile_entry_grant(
            context,
            profile,
            slot,
            credential_id,
            credentials,
            catalog,
            now_unix,
        ) {
            Ok(grant) => grants.push(grant),
            Err(error) => withhold(slot, error)?,
        }
    }
    Ok(grants)
}

fn profile_entry_grant(
    context: &GrantContext,
    profile: &AccessProfile,
    slot: &CapabilitySlot,
    credential_id: &CredentialId,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    now_unix: u64,
) -> Result<DerivedGrant, AccessError> {
    if !context.authorized_credentials.contains(credential_id) {
        return Err(AccessError::CredentialNotAuthorized {
            credential: credential_id.clone(),
        });
    }
    let credential =
        credentials
            .get(credential_id)
            .ok_or_else(|| AccessError::CredentialMissing {
                credential: credential_id.clone(),
            })?;
    if &credential.id != credential_id {
        return Err(AccessError::CredentialIdentityMismatch {
            credential: credential_id.clone(),
        });
    }
    credential.validate()?;
    if credential.placement != context.placement.credential_storage() {
        return Err(AccessError::PlacementMismatch {
            subject: "credential",
        });
    }
    validate_credential_owner(context, &profile.owner, credential)?;
    match credential.status {
        CredentialStatus::Active => {}
        CredentialStatus::Expired => {
            return Err(AccessError::CredentialExpired {
                credential: credential_id.clone(),
            });
        }
        CredentialStatus::RefreshFailed | CredentialStatus::Revoked => {
            return Err(AccessError::CredentialInactive {
                credential: credential_id.clone(),
            });
        }
    }
    if credential
        .expires_at_unix
        .is_some_and(|expires_at| expires_at <= now_unix)
    {
        return Err(AccessError::CredentialExpired {
            credential: credential_id.clone(),
        });
    }

    let provider =
        catalog
            .get(&credential.provider)
            .ok_or_else(|| AccessError::ProviderUnavailable {
                provider: credential.provider.clone(),
            })?;
    let policy =
        provider
            .capabilities
            .get(slot)
            .ok_or_else(|| AccessError::UnsupportedCapability {
                provider: credential.provider.clone(),
                slot: slot.clone(),
            })?;
    if !policy
        .authentication_kinds
        .contains(&credential.authentication_kind)
    {
        return Err(AccessError::UnsupportedCapability {
            provider: credential.provider.clone(),
            slot: slot.clone(),
        });
    }

    Ok(DerivedGrant {
        environment_id: context.environment_id.clone(),
        environment_generation: context.environment_generation,
        profile: Some(GrantProfile {
            id: profile.id.clone(),
            revision: profile.revision,
        }),
        capability_slot: slot.clone(),
        credential_id: credential_id.clone(),
        credential_revocation_generation: credential.revocation_generation,
        expires_at_unix: credential.expires_at_unix,
        permissions: policy.permissions.clone(),
    })
}

/// The account GitHub grant for a platform environment with no profile
/// binding. Selecting a GitHub repository needs no profile: launch authority
/// authorizes the creator's one connection only when the environment was
/// rendered with the GitHub client, the creator's recorded choice. This is the
/// creator's own connection, not a profile's personal-credential policy. A
/// missing connection is omitted, never fabricated.
pub fn derive_account_github_grant(
    context: &GrantContext,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    now_unix: u64,
) -> Result<Option<DerivedGrant>, AccessError> {
    context.validate()?;
    if context.placement != GrantPlacement::Platform {
        return Err(AccessError::PlacementMismatch {
            subject: "account GitHub connection",
        });
    }
    let owner = Owner::User(context.user_id.clone());
    let Some(credential) = authorized_github_connection(context, &owner, credentials) else {
        return Ok(None);
    };
    github_grant(context, credential, None, catalog, now_unix).map(Some)
}

fn derive_github_singleton_grant(
    context: &GrantContext,
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    catalog: &ProviderCatalog,
    now_unix: u64,
) -> Result<Option<DerivedGrant>, AccessError> {
    // The profile choice remains stable while GitHub is disconnected. A later
    // reconnect restores it without creating a profile revision.
    let Some(credential) = authorized_github_connection(context, &profile.owner, credentials)
    else {
        return Ok(None);
    };
    validate_credential_owner(context, &profile.owner, credential)?;
    github_grant(context, credential, Some(profile), catalog, now_unix).map(Some)
}

/// Launch authority resolves and authorizes the account's one current
/// connection. Any other GitHub row (revoked, expired, or absent) is simply
/// not selected: the choice is omitted, never fabricated.
fn authorized_github_connection<'a>(
    context: &GrantContext,
    owner: &Owner,
    credentials: &'a BTreeMap<CredentialId, CredentialMetadata>,
) -> Option<&'a CredentialMetadata> {
    credentials.values().find(|credential| {
        is_github_connection(credential, owner)
            && context.authorized_credentials.contains(&credential.id)
    })
}

/// Why `owner`'s GitHub choice, which has no grant, has none: a current
/// connection this runtime may not use, or no current connection at all.
/// Shared by profile and account GitHub admission, so both read it the same.
pub fn ungranted_github(
    owner: &Owner,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
) -> UngrantedGitHub {
    if credentials.values().any(|credential| {
        is_github_connection(credential, owner) && credential.status == CredentialStatus::Active
    }) {
        UngrantedGitHub::NotAuthorized
    } else {
        UngrantedGitHub::NotConnected
    }
}

/// One of `owner`'s GitHub connections, in any state.
fn is_github_connection(credential: &CredentialMetadata, owner: &Owner) -> bool {
    credential.provider.as_str() == "github"
        && credential.authentication_kind == crate::CredentialAuthKind::OAuth
        && &credential.owner == owner
}

fn github_grant(
    context: &GrantContext,
    credential: &CredentialMetadata,
    profile: Option<&AccessProfile>,
    catalog: &ProviderCatalog,
    now_unix: u64,
) -> Result<DerivedGrant, AccessError> {
    credential.validate()?;
    if credential.placement != context.placement.credential_storage() {
        return Err(AccessError::PlacementMismatch {
            subject: "credential",
        });
    }
    match credential.status {
        CredentialStatus::Active => {}
        CredentialStatus::Expired => {
            return Err(AccessError::CredentialExpired {
                credential: credential.id.clone(),
            });
        }
        CredentialStatus::RefreshFailed | CredentialStatus::Revoked => {
            return Err(AccessError::CredentialInactive {
                credential: credential.id.clone(),
            });
        }
    }
    if credential
        .expires_at_unix
        .is_some_and(|expires_at| expires_at <= now_unix)
    {
        return Err(AccessError::CredentialExpired {
            credential: credential.id.clone(),
        });
    }
    let slot = CapabilitySlot::github();
    let provider =
        catalog
            .get(&credential.provider)
            .ok_or_else(|| AccessError::ProviderUnavailable {
                provider: credential.provider.clone(),
            })?;
    let policy =
        provider
            .capabilities
            .get(&slot)
            .ok_or_else(|| AccessError::UnsupportedCapability {
                provider: credential.provider.clone(),
                slot: slot.clone(),
            })?;
    if !policy
        .authentication_kinds
        .contains(&credential.authentication_kind)
    {
        return Err(AccessError::UnsupportedCapability {
            provider: credential.provider.clone(),
            slot,
        });
    }
    Ok(DerivedGrant {
        environment_id: context.environment_id.clone(),
        environment_generation: context.environment_generation,
        profile: profile.map(|profile| GrantProfile {
            id: profile.id.clone(),
            revision: profile.revision,
        }),
        capability_slot: slot,
        credential_id: credential.id.clone(),
        credential_revocation_generation: credential.revocation_generation,
        expires_at_unix: credential.expires_at_unix,
        permissions: policy.permissions.clone(),
    })
}

fn validate_profile_owner(context: &GrantContext, owner: &Owner) -> Result<(), AccessError> {
    match owner {
        Owner::Organization(owner_id) => {
            if context.placement.credential_storage() == Placement::Local {
                return Err(AccessError::LocalOrganizationUnsupported);
            }
            if context.organization_id.as_ref() != Some(owner_id) {
                return Err(AccessError::ProfileOwnerMismatch);
            }
        }
        Owner::User(owner_id) => {
            if owner_id != &context.user_id {
                return Err(AccessError::ProfileOwnerMismatch);
            }
        }
    }
    Ok(())
}

fn validate_profile_entry_owner(
    profile: &AccessProfile,
    credential: &CredentialMetadata,
) -> Result<(), AccessError> {
    if profile.placement == Placement::Local && credential.owner.is_organization() {
        return Err(AccessError::LocalOrganizationUnsupported);
    }
    let compatible = match (&profile.owner, &credential.owner) {
        (Owner::User(profile_user), Owner::User(credential_user)) => {
            profile_user == credential_user
        }
        (Owner::User(_), Owner::Organization(_)) => profile.placement == Placement::Platform,
        (Owner::Organization(profile_org), Owner::Organization(credential_org)) => {
            profile_org == credential_org
        }
        (Owner::Organization(_), Owner::User(_)) => false,
    };
    if !compatible {
        return Err(AccessError::CredentialOwnerMismatch {
            credential: credential.id.clone(),
        });
    }
    Ok(())
}

fn validate_credential_owner(
    context: &GrantContext,
    profile_owner: &Owner,
    credential: &CredentialMetadata,
) -> Result<(), AccessError> {
    if context.placement.credential_storage() == Placement::Local
        && credential.owner.is_organization()
    {
        return Err(AccessError::LocalOrganizationUnsupported);
    }
    let compatible = match (profile_owner, &credential.owner) {
        (Owner::User(profile_user), Owner::User(credential_user)) => {
            if context.organization_id.is_some() && !context.allow_personal_credentials {
                return Err(AccessError::PersonalCredentialsForbidden);
            }
            profile_user == credential_user
        }
        (Owner::User(_), Owner::Organization(credential_org)) => {
            context.placement.credential_storage() == Placement::Platform
                && context.organization_id.as_ref() == Some(credential_org)
        }
        (Owner::Organization(profile_org), Owner::Organization(credential_org)) => {
            profile_org == credential_org
                && context.organization_id.as_ref() == Some(credential_org)
        }
        (Owner::Organization(_), Owner::User(_)) => false,
    };
    if !compatible {
        return Err(AccessError::CredentialOwnerMismatch {
            credential: credential.id.clone(),
        });
    }
    Ok(())
}
