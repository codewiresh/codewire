//! Profile rows: one revision written, and a profile or one of its revisions
//! read with its entries.

use codewire_access::BoundCredentialSlot;

use super::*;

/// Environments reached by one committed local profile edit (#6339).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalProfileEditReach {
    /// Running local VMs whose brokers advanced live.
    pub applied: u32,
    /// Stopped local VMs bound to the profile that pick it up when they start.
    pub stopped: u32,
}

/// Result of committing a local profile revision, with the bound environments
/// and prior entries observed inside the same transaction (#6339).
pub(crate) struct LocalProfileUpdate {
    pub(crate) record: AccessProfileRecord,
    pub(crate) previous_entries: BTreeMap<CapabilitySlot, CredentialId>,
    pub(crate) previous_bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
    pub(crate) bound_environments: BTreeSet<EnvironmentId>,
}

pub(crate) fn create_profile_with_bound(
    connection: &mut Connection,
    owner_id: &OwnerId,
    catalog: &ProviderCatalog,
    name: AccessProfileName,
    entries: BTreeMap<CapabilitySlot, CredentialId>,
    bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
) -> Result<AccessProfileRecord, LocalCredentialError> {
    let profile = AccessProfile {
        id: AccessProfileId::parse(Uuid::new_v4().to_string())?,
        placement: Placement::Local,
        owner: Owner::User(owner_id.clone()),
        name,
        revision: 1,
        entries,
        bound_entries,
    };
    let now = unix_millis()?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database_error)?;
    validate_profile_entries(
        &profile,
        &load_ready_credential_metadata(&transaction)?,
        catalog,
    )?;
    if let Err(error) = transaction.execute(
        "INSERT INTO profiles(id, owner_id, name, current_revision, created_at_unix_ms, updated_at_unix_ms)
         VALUES (?1, ?2, ?3, 1, ?4, ?4)",
        params![
            profile.id.as_str(),
            owner_id.as_str(),
            profile.name.as_str(),
            i64::try_from(now).map_err(|_| LocalCredentialError::InvalidTime)?
        ],
    ) {
        return Err(map_insert_error(error));
    }
    insert_profile_revision(&transaction, &profile, now)?;
    make_first_profile_default(&transaction, owner_id, &profile.id)?;
    let record = load_profile(&transaction, &profile.id)?;
    transaction.commit().map_err(database_error)?;
    Ok(record)
}

pub(crate) fn update_profile_with_bindings(
    connection: &mut Connection,
    catalog: &ProviderCatalog,
    id: &AccessProfileId,
    expected_revision: u64,
    entries: BTreeMap<CapabilitySlot, CredentialId>,
    bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
) -> Result<LocalProfileUpdate, LocalCredentialError> {
    let now = unix_millis()?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database_error)?;
    let current = load_profile(&transaction, id)?;
    if current.profile.revision != expected_revision {
        return Err(LocalCredentialError::StaleProfileRevision);
    }
    let revision = expected_revision
        .checked_add(1)
        .ok_or(LocalCredentialError::CorruptMetadata)?;
    let previous_entries = current.profile.entries.clone();
    let previous_bound_entries = current.profile.bound_entries.clone();
    let profile = AccessProfile {
        revision,
        entries,
        bound_entries,
        ..current.profile
    };
    validate_profile_entries(
        &profile,
        &load_ready_credential_metadata(&transaction)?,
        catalog,
    )?;
    let changed = transaction
        .execute(
            "UPDATE profiles SET current_revision = ?3, updated_at_unix_ms = ?4
             WHERE id = ?1 AND current_revision = ?2",
            params![
                id.as_str(),
                i64::try_from(expected_revision)
                    .map_err(|_| LocalCredentialError::CorruptMetadata)?,
                i64::try_from(revision).map_err(|_| LocalCredentialError::CorruptMetadata)?,
                i64::try_from(now).map_err(|_| LocalCredentialError::InvalidTime)?
            ],
        )
        .map_err(database_error)?;
    if changed != 1 {
        return Err(LocalCredentialError::StaleProfileRevision);
    }
    insert_profile_revision(&transaction, &profile, now)?;
    transaction
        .execute(
            "UPDATE environment_access_bindings
             SET profile_revision = ?2, updated_at_unix_ms = ?3
             WHERE profile_id = ?1 AND profile_revision < ?2",
            params![
                id.as_str(),
                i64::try_from(revision).map_err(|_| LocalCredentialError::CorruptMetadata)?,
                i64::try_from(now).map_err(|_| LocalCredentialError::InvalidTime)?
            ],
        )
        .map_err(database_error)?;
    let bound_environments = load_profile_bound_environments(&transaction, id)?;
    let record = load_profile(&transaction, id)?;
    transaction.commit().map_err(database_error)?;
    Ok(LocalProfileUpdate {
        record,
        previous_entries,
        previous_bound_entries,
        bound_environments,
    })
}

fn load_profile_bound_environments(
    transaction: &rusqlite::Transaction<'_>,
    profile_id: &AccessProfileId,
) -> Result<BTreeSet<EnvironmentId>, LocalCredentialError> {
    let mut statement = transaction
        .prepare("SELECT environment_id FROM environment_access_bindings WHERE profile_id = ?1")
        .map_err(database_error)?;
    let rows = statement
        .query_map([profile_id.as_str()], |row| row.get::<_, String>(0))
        .map_err(database_error)?;
    let mut environments = BTreeSet::new();
    for row in rows {
        let id = EnvironmentId::parse(row.map_err(database_error)?)
            .map_err(|_| LocalCredentialError::CorruptMetadata)?;
        environments.insert(id);
    }
    Ok(environments)
}

pub(crate) fn insert_profile_revision(
    transaction: &rusqlite::Transaction<'_>,
    profile: &AccessProfile,
    now: u64,
) -> Result<(), LocalCredentialError> {
    transaction
        .execute(
            "INSERT INTO profile_revisions(profile_id, revision, created_at_unix_ms)
             VALUES (?1, ?2, ?3)",
            params![
                profile.id.as_str(),
                i64::try_from(profile.revision)
                    .map_err(|_| LocalCredentialError::CorruptMetadata)?,
                i64::try_from(now).map_err(|_| LocalCredentialError::InvalidTime)?
            ],
        )
        .map_err(database_error)?;
    for (slot, credential_id) in &profile.entries {
        transaction
            .execute(
                "INSERT INTO profile_entries(profile_id, revision, capability_slot, credential_id)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    profile.id.as_str(),
                    i64::try_from(profile.revision)
                        .map_err(|_| LocalCredentialError::CorruptMetadata)?,
                    slot.to_string(),
                    credential_id.as_str()
                ],
            )
            .map_err(database_error)?;
    }
    for (slot, credential_id) in &profile.bound_entries {
        transaction
            .execute(
                "INSERT INTO profile_entries(profile_id, revision, capability_slot, credential_id)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    profile.id.as_str(),
                    i64::try_from(profile.revision)
                        .map_err(|_| LocalCredentialError::CorruptMetadata)?,
                    slot.to_string(),
                    credential_id.as_str()
                ],
            )
            .map_err(database_error)?;
    }
    Ok(())
}

pub(crate) fn load_profile(
    connection: &Connection,
    id: &AccessProfileId,
) -> Result<AccessProfileRecord, LocalCredentialError> {
    let raw = connection
        .query_row(
            "SELECT owner_id, name, current_revision, created_at_unix_ms, updated_at_unix_ms
             FROM profiles WHERE id = ?1",
            [id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(database_error)?
        .ok_or(LocalCredentialError::ProfileNotFound)?;
    let owner = OwnerId::parse(raw.0).map_err(|_| LocalCredentialError::CorruptMetadata)?;
    if owner.as_str() != LOCAL_OWNER_ID {
        return Err(LocalCredentialError::OwnerMismatch);
    }
    let revision = u64::try_from(raw.2).map_err(|_| LocalCredentialError::CorruptMetadata)?;
    let (entries, bound_entries) = load_profile_entries(connection, id, revision)?;
    let profile = AccessProfile {
        id: id.clone(),
        placement: Placement::Local,
        owner: Owner::User(owner),
        name: AccessProfileName::parse(raw.1).map_err(|_| LocalCredentialError::CorruptMetadata)?,
        revision,
        entries,
        bound_entries,
    };
    profile
        .validate()
        .map_err(|_| LocalCredentialError::CorruptMetadata)?;
    Ok(AccessProfileRecord {
        is_default: profile_is_default(connection, id)?,
        profile,
        created_at_unix_ms: u64::try_from(raw.3)
            .map_err(|_| LocalCredentialError::CorruptMetadata)?,
        updated_at_unix_ms: u64::try_from(raw.4)
            .map_err(|_| LocalCredentialError::CorruptMetadata)?,
    })
}

pub(crate) fn profile_is_default(
    connection: &Connection,
    id: &AccessProfileId,
) -> Result<bool, LocalCredentialError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM default_profiles WHERE profile_id = ?1)",
            [id.as_str()],
            |row| row.get(0),
        )
        .map_err(database_error)
}

pub(crate) fn profile_exists(
    connection: &Connection,
    id: &AccessProfileId,
) -> Result<bool, LocalCredentialError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE id = ?1)",
            [id.as_str()],
            |row| row.get(0),
        )
        .map_err(database_error)
}

pub(crate) fn load_profile_revision(
    connection: &Connection,
    id: &AccessProfileId,
    revision: u64,
) -> Result<AccessProfileRevisionRecord, LocalCredentialError> {
    if revision == 0 {
        return Err(LocalCredentialError::ProfileRevisionNotFound);
    }
    let raw = connection
        .query_row(
            "SELECT p.owner_id, p.name, p.created_at_unix_ms, r.created_at_unix_ms
             FROM profiles p
             JOIN profile_revisions r ON r.profile_id = p.id
             WHERE p.id = ?1 AND r.revision = ?2",
            params![
                id.as_str(),
                i64::try_from(revision).map_err(|_| LocalCredentialError::CorruptMetadata)?
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(database_error)?;
    let Some(raw) = raw else {
        return if profile_exists(connection, id)? {
            Err(LocalCredentialError::ProfileRevisionNotFound)
        } else {
            Err(LocalCredentialError::ProfileNotFound)
        };
    };
    let owner = OwnerId::parse(raw.0).map_err(|_| LocalCredentialError::CorruptMetadata)?;
    if owner.as_str() != LOCAL_OWNER_ID {
        return Err(LocalCredentialError::OwnerMismatch);
    }
    let (entries, bound_entries) = load_profile_entries(connection, id, revision)?;
    let profile = AccessProfile {
        id: id.clone(),
        placement: Placement::Local,
        owner: Owner::User(owner),
        name: AccessProfileName::parse(raw.1).map_err(|_| LocalCredentialError::CorruptMetadata)?,
        revision,
        entries,
        bound_entries,
    };
    profile
        .validate()
        .map_err(|_| LocalCredentialError::CorruptMetadata)?;
    Ok(AccessProfileRevisionRecord {
        is_default: profile_is_default(connection, id)?,
        profile,
        profile_created_at_unix_ms: u64::try_from(raw.2)
            .map_err(|_| LocalCredentialError::CorruptMetadata)?,
        revision_created_at_unix_ms: u64::try_from(raw.3)
            .map_err(|_| LocalCredentialError::CorruptMetadata)?,
    })
}

type LoadedProfileEntries = (
    BTreeMap<CapabilitySlot, CredentialId>,
    BTreeMap<BoundCredentialSlot, CredentialId>,
);

fn load_profile_entries(
    connection: &Connection,
    id: &AccessProfileId,
    revision: u64,
) -> Result<LoadedProfileEntries, LocalCredentialError> {
    let mut statement = connection
        .prepare(
            "SELECT capability_slot, credential_id FROM profile_entries
             WHERE profile_id = ?1 AND revision = ?2 ORDER BY capability_slot",
        )
        .map_err(database_error)?;
    let rows = statement
        .query_map(
            params![
                id.as_str(),
                i64::try_from(revision).map_err(|_| LocalCredentialError::CorruptMetadata)?
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .map_err(database_error)?;
    let mut entries = BTreeMap::new();
    let mut bound_entries = BTreeMap::new();
    for row in rows {
        let (slot, credential_id) = row.map_err(database_error)?;
        let credential_id = CredentialId::parse(credential_id)
            .map_err(|_| LocalCredentialError::CorruptMetadata)?;
        if let Ok(bound_slot) = BoundCredentialSlot::parse(&slot) {
            if bound_slot.credential_id() != &credential_id
                || bound_entries.insert(bound_slot, credential_id).is_some()
            {
                return Err(LocalCredentialError::CorruptMetadata);
            }
        } else {
            let slot =
                CapabilitySlot::parse(slot).map_err(|_| LocalCredentialError::CorruptMetadata)?;
            if entries.insert(slot, credential_id).is_some() {
                return Err(LocalCredentialError::CorruptMetadata);
            }
        }
    }
    Ok((entries, bound_entries))
}
