//! Revoking a local credential: its status, never its material, which stays
//! until the credential is deleted.

use rusqlite::params;

use super::*;

impl<S: ProtectedStore> LocalCredentialAuthority<S> {
    pub fn revoke_credential(
        &self,
        id: &CredentialId,
    ) -> Result<CredentialRecord, LocalCredentialError> {
        let connection = self.connection()?;
        revoke_on(&connection, id)
    }

    /// Revokes the credential for a provider revocation (#4717), under one
    /// hold of the authority's connection: the record after the revoke, the
    /// material generation a revocation executor may read (revoking keeps
    /// the material until delete), and whether the credential was active
    /// before. There is no generation to read when a refresh had started, or
    /// its marker can't be read: its exchange may have rotated the stored
    /// token, so the provider's answer would not be about the live one.
    pub(crate) fn revoke_for_provider(
        &self,
        id: &CredentialId,
    ) -> Result<(CredentialRecord, Option<u64>, bool), LocalCredentialError> {
        let connection = self.connection()?;
        let current = load_internal_credential(&connection, id, Some(MaterialState::Ready))?;
        let was_active = current.public.metadata.status == CredentialStatus::Active;
        let unrotated = matches!(
            load_credential_refresh_marker(&connection, id),
            Ok(None)
                | Ok(Some(CredentialRefreshJournal {
                    phase: CredentialRefreshPhase::Reserved,
                    ..
                }))
        );
        let record = revoke_on(&connection, id)?;
        Ok((
            record,
            unrotated.then_some(current.material_generation),
            was_active,
        ))
    }

    /// Revokes `id` for its delete (#6128, #7263), refused before any change
    /// while a local VM binding selects it. One immediate transaction checks
    /// the bound-environment rule, detaches `id` from any unbound profiles
    /// (advancing each to a new revision without it), revokes `id`, and moves
    /// its material out of `ready`, so no profile or binding can take it up
    /// before [`Self::delete_credential`] finishes. Anything that fails after
    /// that leaves it revoked and pending delete, and a delete finishes it.
    /// Answers as [`Self::revoke_for_provider`].
    pub(crate) fn revoke_for_delete(
        &self,
        id: &CredentialId,
    ) -> Result<(CredentialRecord, Option<u64>, bool), LocalCredentialError> {
        // As delete does: no refresh is admitted while the mark is made.
        let active_refreshes = self
            .active_refreshes
            .lock()
            .map_err(|_| LocalCredentialError::DatabaseUnavailable)?;
        if active_refreshes.contains_key(id) {
            return Err(LocalCredentialError::CredentialRefreshInProgress);
        }
        let connection = self.material_connection()?;
        let transaction = immediate(&connection)?;
        if binding_references_credential(&transaction, id)? {
            return Err(LocalCredentialError::CredentialInUse);
        }
        let current = load_internal_credential(&transaction, id, Some(MaterialState::Ready))?;
        let was_active = current.public.metadata.status == CredentialStatus::Active;
        let unrotated = matches!(
            load_credential_refresh_marker(&transaction, id),
            Ok(None)
                | Ok(Some(CredentialRefreshJournal {
                    phase: CredentialRefreshPhase::Reserved,
                    ..
                }))
        );
        let now = i64::try_from(unix_millis()?).map_err(|_| LocalCredentialError::InvalidTime)?;
        detach_credential_from_profiles(&transaction, id, now)?;
        let record = revoke_on(&transaction, id)?;
        let changed = transaction
            .execute(
                "UPDATE credentials SET material_state = 'pending_delete', updated_at_unix_ms = ?2
                 WHERE id = ?1 AND material_state = 'ready'",
                params![id.as_str(), now],
            )
            .map_err(database_error)?;
        if changed != 1 {
            return Err(LocalCredentialError::CorruptMetadata);
        }
        transaction.commit().map_err(database_error)?;
        drop(active_refreshes);
        Ok((
            record,
            unrotated.then_some(current.material_generation),
            was_active,
        ))
    }
}

fn revoke_on(
    connection: &Connection,
    id: &CredentialId,
) -> Result<CredentialRecord, LocalCredentialError> {
    let current = load_internal_credential(connection, id, Some(MaterialState::Ready))?;
    if current.public.metadata.status == CredentialStatus::Revoked {
        return Ok(current.public);
    }
    let generation = current
        .public
        .metadata
        .revocation_generation
        .checked_add(1)
        .ok_or(LocalCredentialError::CorruptMetadata)?;
    let changed = connection
        .execute(
            "UPDATE credentials
             SET status = 'revoked', revocation_generation = ?2, updated_at_unix_ms = ?3
             WHERE id = ?1 AND material_state = 'ready'",
            params![
                id.as_str(),
                i64::try_from(generation).map_err(|_| LocalCredentialError::CorruptMetadata)?,
                i64::try_from(unix_millis()?).map_err(|_| LocalCredentialError::InvalidTime)?
            ],
        )
        .map_err(database_error)?;
    if changed != 1 {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    load_internal_credential(connection, id, Some(MaterialState::Ready)).map(|record| record.public)
}

pub(crate) fn binding_references_credential(
    connection: &Connection,
    id: &CredentialId,
) -> Result<bool, LocalCredentialError> {
    connection
        .query_row(
            "SELECT EXISTS(
               SELECT 1 FROM environment_access_bindings b
               JOIN profile_entries e
                 ON e.profile_id = b.profile_id AND e.revision = b.profile_revision
               WHERE e.credential_id = ?1
             )",
            [id.as_str()],
            |row| row.get(0),
        )
        .map_err(database_error)
}

/// Atomically advance every profile whose `current_revision` selects `id` to
/// `current_revision + 1` without `id`, leaving earlier revisions immutable.
pub(crate) fn detach_credential_from_profiles(
    transaction: &Connection,
    id: &CredentialId,
    now: i64,
) -> Result<(), LocalCredentialError> {
    let mut statement = transaction
        .prepare(
            "SELECT p.id, p.current_revision
             FROM profiles p
             WHERE EXISTS(
               SELECT 1 FROM profile_entries e
               WHERE e.profile_id = p.id
                 AND e.revision = p.current_revision
                 AND e.credential_id = ?1
             )
             ORDER BY p.id",
        )
        .map_err(database_error)?;
    let affected: Vec<(String, i64)> = statement
        .query_map([id.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(database_error)?
        .collect::<Result<_, _>>()
        .map_err(database_error)?;
    drop(statement);

    for (profile_id, current_revision) in affected {
        let next_revision = current_revision
            .checked_add(1)
            .ok_or(LocalCredentialError::CorruptMetadata)?;
        transaction
            .execute(
                "INSERT INTO profile_revisions(profile_id, revision, created_at_unix_ms)
                 VALUES (?1, ?2, ?3)",
                params![profile_id, next_revision, now],
            )
            .map_err(database_error)?;
        transaction
            .execute(
                "INSERT INTO profile_entries(profile_id, revision, capability_slot, credential_id)
                 SELECT profile_id, ?3, capability_slot, credential_id
                 FROM profile_entries
                 WHERE profile_id = ?1 AND revision = ?2 AND credential_id <> ?4",
                params![profile_id, current_revision, next_revision, id.as_str()],
            )
            .map_err(database_error)?;
        let changed = transaction
            .execute(
                "UPDATE profiles
                 SET current_revision = ?3, updated_at_unix_ms = ?4
                 WHERE id = ?1 AND current_revision = ?2",
                params![profile_id, current_revision, next_revision, now],
            )
            .map_err(database_error)?;
        if changed != 1 {
            return Err(LocalCredentialError::CorruptMetadata);
        }
    }
    Ok(())
}
