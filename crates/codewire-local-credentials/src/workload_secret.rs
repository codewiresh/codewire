//! Local workload-secret metadata and protected-value lifecycle.
//!
//! Values enter only as [`ProtectedValue`] and remain in the protected store.
//! SQLite contains stable IDs, keys, scope metadata, and exact cleanup journal
//! entries; public records and resolution previews never contain values or
//! protected-store references.

mod binding;
mod environments;
#[cfg(test)]
mod held_store_tests;
mod projection;
mod schema;
pub use binding::BindingWrite;
use binding::WrittenBinding;
pub use environments::LocalSecretProjectEnvironment;
use environments::{
    list_project_environment_ids, load_project_environment_by_name, require_project_environment,
    validate_project_environment_name,
};
pub(crate) use projection::BoundSecretLease;
pub use projection::BoundSecretLeaseRefusal;
pub use projection::LocalLaunchSecretSelection;
pub(crate) use schema::{
    has_project_environments_schema, has_secret_binding_columns,
    upgrade_project_environments_schema, upgrade_secret_bindings_schema, workload_secrets_schema,
};

use std::collections::BTreeSet;

use codewire_access::StoredBinding;
use codewire_protected_store::{
    ProtectedEntryId, ProtectedStore, ProtectedStorePersistence, ProtectedValue,
};
pub use codewire_workload_secrets::{ResolvedWorkloadSecretMetadata, WorkloadSecretSource};
use codewire_workload_secrets::{
    resolve_workload_secret_metadata, validate_workload_secret_key, validate_workload_secret_value,
};
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use crate::material::MaterialStore;
use crate::{
    JournalOperation, LOCAL_OWNER_ID, LocalCredentialAuthority, LocalCredentialError,
    MaterialState, database_error, map_insert_error, unix_millis,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadSecretMetadata {
    pub key: String,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    /// A retired protected-store generation still needs exact deletion. The
    /// active value is already committed and remains usable while this is true.
    pub protected_store_cleanup_pending: bool,
    /// The hosts it is sent to and how; `None` for a plain secret (#4003).
    pub binding: Option<StoredBinding>,
    /// Moves with every change to the binding but to its hosts.
    pub binding_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSecretProject {
    pub id: Uuid,
    pub name: String,
    pub secret_count: u64,
    pub environment_count: u64,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkloadSecretSelection {
    pub organization: bool,
    pub project: Option<String>,
    pub project_environment: Option<String>,
    pub user: bool,
    pub explicit_environment_keys: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecretScope<'a> {
    User,
    Project(&'a Uuid),
    ProjectEnvironment {
        project_id: &'a Uuid,
        environment_id: &'a Uuid,
    },
}

impl SecretScope<'_> {
    fn kind(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project(_) => "project",
            Self::ProjectEnvironment { .. } => "project_environment",
        }
    }

    fn id(self) -> String {
        match self {
            Self::User => LOCAL_OWNER_ID.to_owned(),
            Self::Project(id) => id.to_string(),
            Self::ProjectEnvironment { environment_id, .. } => environment_id.to_string(),
        }
    }

    fn project_id(self) -> Option<String> {
        match self {
            Self::User => None,
            Self::Project(id) => Some(id.to_string()),
            Self::ProjectEnvironment { project_id, .. } => Some(project_id.to_string()),
        }
    }

    fn project_environment_id(self) -> Option<String> {
        match self {
            Self::User | Self::Project(_) => None,
            Self::ProjectEnvironment { environment_id, .. } => Some(environment_id.to_string()),
        }
    }
}

struct InternalWorkloadSecret {
    id: Uuid,
    metadata: WorkloadSecretMetadata,
    /// The value's version: it moves with every new value.
    material_generation: u64,
    protected_entry_id: ProtectedEntryId,
    material_state: MaterialState,
    /// Made at the first bind and kept until the secret is deleted.
    binding_id: Option<Uuid>,
}

struct WorkloadSecretJournal {
    operation: JournalOperation,
    protected_entry_id: ProtectedEntryId,
}

impl<S: ProtectedStore> LocalCredentialAuthority<S> {
    pub fn create_secret_project(
        &self,
        name: &str,
    ) -> Result<LocalSecretProject, LocalCredentialError> {
        validate_project_name(name)?;
        let id = Uuid::new_v4();
        let now = unix_millis()?;
        let connection = self.connection()?;
        connection
            .execute(
                "INSERT INTO secret_projects(id, owner_id, name, created_at_unix_ms, updated_at_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![id.to_string(), LOCAL_OWNER_ID, name, to_i64(now)?],
            )
            .map_err(map_insert_error)?;
        load_project(&connection, &id)
    }

    pub fn list_secret_projects(&self) -> Result<Vec<LocalSecretProject>, LocalCredentialError> {
        let connection = self.connection()?;
        snapshot(&connection, |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id FROM secret_projects WHERE owner_id = ?1
                     ORDER BY name COLLATE NOCASE, id",
                )
                .map_err(database_error)?;
            let ids = statement
                .query_map([LOCAL_OWNER_ID], |row| row.get::<_, String>(0))
                .map_err(database_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(database_error)?;
            ids.into_iter()
                .map(|id| {
                    let id = parse_uuid(&id)?;
                    load_project(connection, &id)
                })
                .collect()
        })
    }

    pub fn delete_secret_project(&self, id: Uuid) -> Result<(), LocalCredentialError> {
        self.with_secret_material(|material| {
            let connection = material.connection();
            require_project(connection, &id)?;
            for environment_id in list_project_environment_ids(connection, &id)? {
                let scope = SecretScope::ProjectEnvironment {
                    project_id: &id,
                    environment_id: &environment_id,
                };
                for secret_id in list_secret_ids(connection, scope)? {
                    delete_secret(material, secret_id)?;
                }
            }
            connection
                .execute(
                    "DELETE FROM secret_project_environments WHERE project_id = ?1",
                    [id.to_string()],
                )
                .map_err(database_error)?;
            for secret_id in list_secret_ids(connection, SecretScope::Project(&id))? {
                delete_secret(material, secret_id)?;
            }
            let changed = connection
                .execute(
                    "DELETE FROM secret_projects WHERE id = ?1 AND owner_id = ?2",
                    params![id.to_string(), LOCAL_OWNER_ID],
                )
                .map_err(database_error)?;
            if changed != 1 {
                return Err(LocalCredentialError::SecretProjectNotFound);
            }
            Ok(())
        })
    }

    pub fn list_user_workload_secrets(
        &self,
    ) -> Result<Vec<WorkloadSecretMetadata>, LocalCredentialError> {
        let connection = self.connection()?;
        snapshot(&connection, |connection| {
            list_secret_metadata(connection, SecretScope::User)
        })
    }

    /// Set a new value, keeping the secret's binding.
    pub fn set_user_workload_secret(
        &self,
        key: &str,
        value: ProtectedValue,
    ) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
        self.write_user_workload_secret(key, Some(value), BindingWrite::Keep, false)
    }

    pub fn delete_user_workload_secret(&self, key: &str) -> Result<(), LocalCredentialError> {
        validate_secret_key(key)?;
        self.with_secret_material(|material| {
            let secret = load_secret_by_key(material.connection(), SecretScope::User, key)?
                .ok_or(LocalCredentialError::WorkloadSecretNotFound)?;
            delete_secret(material, secret.id)
        })
    }

    pub fn rename_user_workload_secret(
        &self,
        key: &str,
        new_key: &str,
    ) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
        validate_secret_key(key)?;
        validate_secret_key(new_key)?;
        let connection = self.connection()?;
        rename_secret(&connection, SecretScope::User, key, new_key)
    }

    pub fn list_project_workload_secrets(
        &self,
        project_id: Uuid,
    ) -> Result<Vec<WorkloadSecretMetadata>, LocalCredentialError> {
        let connection = self.connection()?;
        snapshot(&connection, |connection| {
            require_project(connection, &project_id)?;
            list_secret_metadata(connection, SecretScope::Project(&project_id))
        })
    }

    /// Set a new value, keeping the secret's binding.
    pub fn set_project_workload_secret(
        &self,
        project_id: Uuid,
        key: &str,
        value: ProtectedValue,
    ) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
        self.write_project_workload_secret(project_id, key, Some(value), BindingWrite::Keep, false)
    }

    pub fn delete_project_workload_secret(
        &self,
        project_id: Uuid,
        key: &str,
    ) -> Result<(), LocalCredentialError> {
        validate_secret_key(key)?;
        self.with_secret_material(|material| {
            let connection = material.connection();
            require_project(connection, &project_id)?;
            let secret = load_secret_by_key(connection, SecretScope::Project(&project_id), key)?
                .ok_or(LocalCredentialError::WorkloadSecretNotFound)?;
            delete_secret(material, secret.id)
        })
    }

    pub fn rename_project_workload_secret(
        &self,
        project_id: Uuid,
        key: &str,
        new_key: &str,
    ) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
        validate_secret_key(key)?;
        validate_secret_key(new_key)?;
        let connection = self.connection()?;
        require_project(&connection, &project_id)?;
        rename_secret(&connection, SecretScope::Project(&project_id), key, new_key)
    }

    pub fn resolve_workload_secret_metadata(
        &self,
        selection: &WorkloadSecretSelection,
    ) -> Result<Vec<ResolvedWorkloadSecretMetadata>, LocalCredentialError> {
        validate_selection(selection)?;
        if selection.organization {
            return Err(LocalCredentialError::OrganizationSecretsUnsupported);
        }
        let connection = self.connection()?;
        let metadata_sources = snapshot(&connection, |connection| {
            let mut metadata_sources = Vec::<(WorkloadSecretSource, String)>::new();
            if let Some(project_name) = selection.project.as_deref() {
                let project = load_project_by_name(connection, project_name)?
                    .ok_or(LocalCredentialError::SecretProjectNotFound)?;
                for secret in list_internal_secrets(connection, SecretScope::Project(&project.id))?
                {
                    metadata_sources
                        .push((WorkloadSecretSource::Project, secret.metadata.key.clone()));
                }
                if let Some(environment_name) = selection.project_environment.as_deref() {
                    let environment = load_project_environment_by_name(
                        connection,
                        &project.id,
                        environment_name,
                    )?
                    .ok_or(LocalCredentialError::SecretProjectEnvironmentNotFound)?;
                    for secret in list_internal_secrets(
                        connection,
                        SecretScope::ProjectEnvironment {
                            project_id: &project.id,
                            environment_id: &environment.id,
                        },
                    )? {
                        metadata_sources.push((
                            WorkloadSecretSource::ProjectEnvironment,
                            secret.metadata.key.clone(),
                        ));
                    }
                }
            }
            if selection.user {
                for secret in list_internal_secrets(connection, SecretScope::User)? {
                    metadata_sources
                        .push((WorkloadSecretSource::User, secret.metadata.key.clone()));
                }
            }
            Ok(metadata_sources)
        })?;
        let mut metadata_sources = metadata_sources;
        for key in &selection.explicit_environment_keys {
            metadata_sources.push((WorkloadSecretSource::ExplicitEnvironment, key.clone()));
        }

        resolve_workload_secret_metadata(
            metadata_sources
                .iter()
                .map(|(source, key)| (*source, key.as_str())),
        )
        .map_err(|_| LocalCredentialError::InvalidWorkloadSecret)
    }

    /// Start-up recovery: every secret, its material checked, before any RPC.
    pub(crate) fn reconcile_workload_secrets(&self) -> Result<(), LocalCredentialError> {
        let connection = self.material_connection()?;
        let material = MaterialStore::new(&connection, &self.protected_store);
        let ids = list_workload_secret_ids(&connection, false)?;
        reconcile_secret_ids(&material, ids)
    }

    /// Runs a secret write on the material connection, after finishing what
    /// an earlier one left. Holding that connection orders secret writers and
    /// projections among themselves; metadata requests never wait on it, since
    /// its store calls run outside any transaction (#5413).
    fn with_secret_material<T>(
        &self,
        write: impl FnOnce(&MaterialStore<'_, S>) -> Result<T, LocalCredentialError>,
    ) -> Result<T, LocalCredentialError> {
        let connection = self.material_connection()?;
        let material = MaterialStore::new(&connection, &self.protected_store);
        let ids = list_workload_secret_ids(&connection, true)?;
        reconcile_secret_ids(&material, ids)?;
        write(&material)
    }
}

/// Runs `read` in one read-only transaction, so its several statements see
/// one committed state while a writer works on the other connection. It
/// never writes, so it never needs the write lock (#5413).
fn snapshot<T>(
    connection: &Connection,
    read: impl FnOnce(&Connection) -> Result<T, LocalCredentialError>,
) -> Result<T, LocalCredentialError> {
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Deferred)
        .map_err(database_error)?;
    let result = read(&transaction)?;
    transaction.commit().map_err(database_error)?;
    Ok(result)
}

fn list_workload_secret_ids(
    connection: &Connection,
    pending_only: bool,
) -> Result<Vec<String>, LocalCredentialError> {
    let query = if pending_only {
        "SELECT s.id FROM workload_secrets s
         LEFT JOIN workload_secret_journal j ON j.secret_id = s.id
         WHERE s.material_state <> 'ready' OR j.secret_id IS NOT NULL
         ORDER BY s.id"
    } else {
        "SELECT id FROM workload_secrets ORDER BY id"
    };
    let mut statement = connection.prepare(query).map_err(database_error)?;
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(database_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(database_error)
}

fn reconcile_secret_ids<S: ProtectedStore>(
    material: &MaterialStore<'_, S>,
    ids: Vec<String>,
) -> Result<(), LocalCredentialError> {
    for id in ids {
        reconcile_secret(material, parse_uuid(&id)?)?;
    }
    Ok(())
}

/// Store a new value for `key`, with the binding columns `binding`, and
/// retire the previous value's protected-store entry.
fn set_secret<S: ProtectedStore>(
    material: &MaterialStore<'_, S>,
    scope: SecretScope<'_>,
    key: &str,
    value: ProtectedValue,
    binding: &WrittenBinding,
) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
    let connection = material.connection();
    validate_secret_key(key)?;
    validate_secret_value(value.expose_secret())?;
    let now = unix_millis()?;
    match load_secret_by_key(connection, scope, key)? {
        None => {
            let id = Uuid::new_v4();
            let entry = secret_entry_id(id, 1)?;
            ensure_entry_absent(material, &entry)?;
            let transaction = crate::immediate(connection)?;
            transaction
                .execute(
                    "INSERT INTO workload_secrets(
                       id, scope_kind, scope_id, project_id, project_environment_id, key,
                       material_generation, protected_entry_id, material_state,
                       created_at_unix_ms, updated_at_unix_ms,
                       binding, binding_id, binding_generation
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, 'pending_write', ?8, ?8, ?9, ?10, ?11)",
                    params![
                        id.to_string(),
                        scope.kind(),
                        scope.id(),
                        scope.project_id(),
                        scope.project_environment_id(),
                        key,
                        entry.expose_reference(),
                        to_i64(now)?,
                        binding.json()?,
                        binding.id(),
                        to_i64(binding.generation)?,
                    ],
                )
                .map_err(map_insert_error)?;
            insert_journal(
                &transaction,
                id,
                JournalOperation::RollbackWrite,
                &entry,
                now,
            )?;
            transaction.commit().map_err(database_error)?;
            material.put(&entry, &value)?;
            let transaction = crate::immediate(connection)?;
            let changed = transaction
                .execute(
                    "UPDATE workload_secrets SET material_state = 'ready', updated_at_unix_ms = ?2
                     WHERE id = ?1 AND material_state = 'pending_write'",
                    params![id.to_string(), to_i64(unix_millis()?)?],
                )
                .map_err(database_error)?;
            delete_journal(&transaction, id, JournalOperation::RollbackWrite, &entry)?;
            if changed != 1 {
                return Err(LocalCredentialError::CorruptMetadata);
            }
            transaction.commit().map_err(database_error)?;
            Ok(load_secret_by_id(connection, id)?.metadata)
        }
        Some(current) => {
            if current.material_state != MaterialState::Ready {
                return Err(LocalCredentialError::CorruptMetadata);
            }
            let next_generation = current
                .material_generation
                .checked_add(1)
                .ok_or(LocalCredentialError::CorruptMetadata)?;
            let next_entry = secret_entry_id(current.id, next_generation)?;
            ensure_entry_absent(material, &next_entry)?;
            insert_journal(
                connection,
                current.id,
                JournalOperation::RollbackWrite,
                &next_entry,
                now,
            )?;
            material.put(&next_entry, &value)?;
            let transaction = crate::immediate(connection)?;
            let changed = transaction
                .execute(
                    "UPDATE workload_secrets
                     SET material_generation = ?2, protected_entry_id = ?3, updated_at_unix_ms = ?4,
                         binding = ?7, binding_id = ?8, binding_generation = ?9
                     WHERE id = ?1 AND material_generation = ?5 AND protected_entry_id = ?6
                       AND material_state = 'ready' AND binding_generation = ?10",
                    params![
                        current.id.to_string(),
                        to_i64(next_generation)?,
                        next_entry.expose_reference(),
                        to_i64(unix_millis()?)?,
                        to_i64(current.material_generation)?,
                        current.protected_entry_id.expose_reference(),
                        binding.json()?,
                        binding.id(),
                        to_i64(binding.generation)?,
                        to_i64(current.metadata.binding_generation)?,
                    ],
                )
                .map_err(database_error)?;
            let journal_changed = transaction
                .execute(
                    "UPDATE workload_secret_journal
                     SET operation = 'delete_retired', protected_entry_id = ?2
                     WHERE secret_id = ?1 AND operation = 'rollback_write' AND protected_entry_id = ?3",
                    params![
                        current.id.to_string(),
                        current.protected_entry_id.expose_reference(),
                        next_entry.expose_reference(),
                    ],
                )
                .map_err(database_error)?;
            if changed != 1 || journal_changed != 1 {
                return Err(LocalCredentialError::CorruptMetadata);
            }
            transaction.commit().map_err(database_error)?;
            if material.delete(&current.protected_entry_id).is_ok() {
                delete_journal(
                    connection,
                    current.id,
                    JournalOperation::DeleteRetired,
                    &current.protected_entry_id,
                )?;
            }
            Ok(load_secret_by_id(connection, current.id)?.metadata)
        }
    }
}

fn delete_secret<S: ProtectedStore>(
    material: &MaterialStore<'_, S>,
    id: Uuid,
) -> Result<(), LocalCredentialError> {
    let connection = material.connection();
    let current = load_secret_by_id(connection, id)?;
    if current.material_state != MaterialState::Ready {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    let transaction = crate::immediate(connection)?;
    let changed = transaction
        .execute(
            "UPDATE workload_secrets SET material_state = 'pending_delete', updated_at_unix_ms = ?2
             WHERE id = ?1 AND material_state = 'ready'",
            params![id.to_string(), to_i64(unix_millis()?)?],
        )
        .map_err(database_error)?;
    insert_journal(
        &transaction,
        id,
        JournalOperation::DeleteRetired,
        &current.protected_entry_id,
        unix_millis()?,
    )?;
    if changed != 1 {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    transaction.commit().map_err(database_error)?;
    material.delete(&current.protected_entry_id)?;
    let changed = connection
        .execute(
            "DELETE FROM workload_secrets WHERE id = ?1",
            [id.to_string()],
        )
        .map_err(database_error)?;
    if changed != 1 {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    Ok(())
}

/// A rename is metadata only. A row that isn't `ready` is a write in flight
/// on the material connection, so it reads as not found, in the check and in
/// the guarded update alike (#5413).
fn rename_secret(
    connection: &Connection,
    scope: SecretScope<'_>,
    key: &str,
    new_key: &str,
) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
    validate_secret_key(key)?;
    validate_secret_key(new_key)?;
    let current = load_secret_by_key(connection, scope, key)?
        .filter(|current| current.material_state == MaterialState::Ready)
        .ok_or(LocalCredentialError::WorkloadSecretNotFound)?;
    if current.metadata.binding.is_some() {
        return Err(LocalCredentialError::BoundSecretRename);
    }
    // A bind that commits between the check and the update leaves the row
    // unchanged, and the rename reads as not found.
    let changed = connection
        .execute(
            "UPDATE workload_secrets SET key = ?2, updated_at_unix_ms = ?3
             WHERE id = ?1 AND material_state = 'ready' AND binding IS NULL",
            params![current.id.to_string(), new_key, to_i64(unix_millis()?)?],
        )
        .map_err(map_insert_error)?;
    if changed != 1 {
        return Err(LocalCredentialError::WorkloadSecretNotFound);
    }
    Ok(load_secret_by_id(connection, current.id)?.metadata)
}

fn reconcile_secret<S: ProtectedStore>(
    material: &MaterialStore<'_, S>,
    id: Uuid,
) -> Result<(), LocalCredentialError> {
    let connection = material.connection();
    let current = load_secret_by_id(connection, id)?;
    let journal = load_journal(connection, id)?;
    match (current.material_state, journal) {
        (MaterialState::Ready, None) => {
            if material.get(&current.protected_entry_id)?.is_none() {
                if material.persistence() == ProtectedStorePersistence::ProcessLifetime {
                    connection
                        .execute(
                            "DELETE FROM workload_secrets WHERE id = ?1",
                            [id.to_string()],
                        )
                        .map_err(database_error)?;
                } else {
                    return Err(LocalCredentialError::WorkloadSecretMaterialMissing);
                }
            }
        }
        (MaterialState::PendingWrite, Some(journal))
            if journal.operation == JournalOperation::RollbackWrite
                && journal.protected_entry_id == current.protected_entry_id =>
        {
            material.delete(&journal.protected_entry_id)?;
            connection
                .execute(
                    "DELETE FROM workload_secrets WHERE id = ?1",
                    [id.to_string()],
                )
                .map_err(database_error)?;
        }
        (MaterialState::Ready, Some(journal))
            if journal.operation == JournalOperation::RollbackWrite
                && journal.protected_entry_id != current.protected_entry_id =>
        {
            material.delete(&journal.protected_entry_id)?;
            delete_journal(
                connection,
                id,
                JournalOperation::RollbackWrite,
                &journal.protected_entry_id,
            )?;
        }
        (MaterialState::Ready, Some(journal))
            if journal.operation == JournalOperation::DeleteRetired
                && journal.protected_entry_id != current.protected_entry_id =>
        {
            material.delete(&journal.protected_entry_id)?;
            delete_journal(
                connection,
                id,
                JournalOperation::DeleteRetired,
                &journal.protected_entry_id,
            )?;
        }
        (MaterialState::PendingDelete, Some(journal))
            if journal.operation == JournalOperation::DeleteRetired
                && journal.protected_entry_id == current.protected_entry_id =>
        {
            material.delete(&journal.protected_entry_id)?;
            connection
                .execute(
                    "DELETE FROM workload_secrets WHERE id = ?1",
                    [id.to_string()],
                )
                .map_err(database_error)?;
        }
        _ => return Err(LocalCredentialError::CorruptMetadata),
    }
    Ok(())
}

fn load_project(
    connection: &Connection,
    id: &Uuid,
) -> Result<LocalSecretProject, LocalCredentialError> {
    connection
        .query_row(
            "SELECT p.name, p.created_at_unix_ms, p.updated_at_unix_ms,
                    (SELECT COUNT(*) FROM workload_secrets s
                     WHERE s.scope_kind = 'project' AND s.scope_id = p.id AND s.material_state = 'ready'),
                    (SELECT COUNT(*) FROM secret_project_environments e
                     WHERE e.project_id = p.id)
             FROM secret_projects p WHERE p.id = ?1 AND p.owner_id = ?2",
            params![id.to_string(), LOCAL_OWNER_ID],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(database_error)?
        .ok_or(LocalCredentialError::SecretProjectNotFound)
        .and_then(|(name, created, updated, count, environment_count)| {
            Ok(LocalSecretProject {
                id: *id,
                name,
                secret_count: from_i64(count)?,
                environment_count: from_i64(environment_count)?,
                created_at_unix_ms: from_i64(created)?,
                updated_at_unix_ms: from_i64(updated)?,
            })
        })
}

fn load_project_by_name(
    connection: &Connection,
    name: &str,
) -> Result<Option<LocalSecretProject>, LocalCredentialError> {
    validate_project_name(name)?;
    let id = connection
        .query_row(
            "SELECT id FROM secret_projects WHERE owner_id = ?1 AND name = ?2 COLLATE NOCASE",
            params![LOCAL_OWNER_ID, name],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(database_error)?;
    id.map(|id| load_project(connection, &parse_uuid(&id)?))
        .transpose()
}

fn require_project(connection: &Connection, id: &Uuid) -> Result<(), LocalCredentialError> {
    load_project(connection, id).map(|_| ())
}

fn list_secret_metadata(
    connection: &Connection,
    scope: SecretScope<'_>,
) -> Result<Vec<WorkloadSecretMetadata>, LocalCredentialError> {
    Ok(list_internal_secrets(connection, scope)?
        .into_iter()
        .map(|secret| secret.metadata)
        .collect())
}

fn list_internal_secrets(
    connection: &Connection,
    scope: SecretScope<'_>,
) -> Result<Vec<InternalWorkloadSecret>, LocalCredentialError> {
    let mut statement = connection
        .prepare(
            "SELECT id FROM workload_secrets
             WHERE scope_kind = ?1 AND scope_id = ?2 AND material_state = 'ready'
             ORDER BY key, id",
        )
        .map_err(database_error)?;
    let ids = statement
        .query_map(params![scope.kind(), scope.id()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(database_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(database_error)?;
    ids.into_iter()
        .map(|id| load_secret_by_id(connection, parse_uuid(&id)?))
        .collect()
}

fn list_secret_ids(
    connection: &Connection,
    scope: SecretScope<'_>,
) -> Result<Vec<Uuid>, LocalCredentialError> {
    let mut statement = connection
        .prepare(
            "SELECT id FROM workload_secrets WHERE scope_kind = ?1 AND scope_id = ?2 ORDER BY id",
        )
        .map_err(database_error)?;
    statement
        .query_map(params![scope.kind(), scope.id()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(database_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(database_error)?
        .into_iter()
        .map(|id| parse_uuid(&id))
        .collect()
}

fn load_secret_by_key(
    connection: &Connection,
    scope: SecretScope<'_>,
    key: &str,
) -> Result<Option<InternalWorkloadSecret>, LocalCredentialError> {
    validate_secret_key(key)?;
    let id = connection
        .query_row(
            "SELECT id FROM workload_secrets WHERE scope_kind = ?1 AND scope_id = ?2 AND key = ?3",
            params![scope.kind(), scope.id(), key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(database_error)?;
    id.map(|id| load_secret_by_id(connection, parse_uuid(&id)?))
        .transpose()
}

fn load_secret_by_id(
    connection: &Connection,
    id: Uuid,
) -> Result<InternalWorkloadSecret, LocalCredentialError> {
    let row = connection
        .query_row(
            "SELECT key, material_generation, protected_entry_id, material_state,
                    created_at_unix_ms, updated_at_unix_ms, binding, binding_id, binding_generation
             FROM workload_secrets WHERE id = ?1",
            [id.to_string()],
            |row| {
                Ok(SecretRow {
                    key: row.get(0)?,
                    material_generation: row.get(1)?,
                    protected_entry_id: row.get(2)?,
                    material_state: row.get(3)?,
                    created_at_unix_ms: row.get(4)?,
                    updated_at_unix_ms: row.get(5)?,
                    binding: row.get(6)?,
                    binding_id: row.get(7)?,
                    binding_generation: row.get(8)?,
                })
            },
        )
        .optional()
        .map_err(database_error)?
        .ok_or(LocalCredentialError::WorkloadSecretNotFound)?;
    validate_secret_key(&row.key)?;
    let generation = from_i64(row.material_generation)?;
    let entry = ProtectedEntryId::parse(row.protected_entry_id)?;
    let material_state = MaterialState::parse(&row.material_state)?;
    let binding = row
        .binding
        .map(|json| serde_json::from_str::<StoredBinding>(&json))
        .transpose()
        .map_err(|_| LocalCredentialError::CorruptMetadata)?;
    let binding_id = row.binding_id.as_deref().map(parse_uuid).transpose()?;
    if entry != secret_entry_id(id, generation)? {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    let protected_store_cleanup_pending = matches!(
        (material_state, load_journal(connection, id)?),
        (
            MaterialState::Ready,
            Some(WorkloadSecretJournal {
                operation: JournalOperation::DeleteRetired,
                protected_entry_id,
            })
        ) if protected_entry_id != entry
    );
    Ok(InternalWorkloadSecret {
        id,
        metadata: WorkloadSecretMetadata {
            key: row.key,
            created_at_unix_ms: from_i64(row.created_at_unix_ms)?,
            updated_at_unix_ms: from_i64(row.updated_at_unix_ms)?,
            protected_store_cleanup_pending,
            binding,
            binding_generation: from_i64(row.binding_generation)?,
        },
        material_generation: generation,
        protected_entry_id: entry,
        material_state,
        binding_id,
    })
}

/// One `workload_secrets` row as stored, before it is checked.
struct SecretRow {
    key: String,
    material_generation: i64,
    protected_entry_id: String,
    material_state: String,
    created_at_unix_ms: i64,
    updated_at_unix_ms: i64,
    binding: Option<String>,
    binding_id: Option<String>,
    binding_generation: i64,
}

fn insert_journal(
    connection: &Connection,
    id: Uuid,
    operation: JournalOperation,
    entry: &ProtectedEntryId,
    now: u64,
) -> Result<(), LocalCredentialError> {
    let changed = connection
        .execute(
            "INSERT INTO workload_secret_journal(secret_id, operation, protected_entry_id, created_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                id.to_string(),
                operation.as_str(),
                entry.expose_reference(),
                to_i64(now)?,
            ],
        )
        .map_err(database_error)?;
    if changed != 1 {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    Ok(())
}

fn load_journal(
    connection: &Connection,
    id: Uuid,
) -> Result<Option<WorkloadSecretJournal>, LocalCredentialError> {
    connection
        .query_row(
            "SELECT operation, protected_entry_id FROM workload_secret_journal WHERE secret_id = ?1",
            [id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(database_error)?
        .map(|(operation, entry)| {
            Ok(WorkloadSecretJournal {
                operation: JournalOperation::parse(&operation)?,
                protected_entry_id: ProtectedEntryId::parse(entry)?,
            })
        })
        .transpose()
}

fn delete_journal(
    connection: &Connection,
    id: Uuid,
    operation: JournalOperation,
    entry: &ProtectedEntryId,
) -> Result<(), LocalCredentialError> {
    let changed = connection
        .execute(
            "DELETE FROM workload_secret_journal
             WHERE secret_id = ?1 AND operation = ?2 AND protected_entry_id = ?3",
            params![id.to_string(), operation.as_str(), entry.expose_reference()],
        )
        .map_err(database_error)?;
    if changed != 1 {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    Ok(())
}

fn ensure_entry_absent<S: ProtectedStore>(
    material: &MaterialStore<'_, S>,
    entry: &ProtectedEntryId,
) -> Result<(), LocalCredentialError> {
    if material.get(entry)?.is_some() {
        return Err(LocalCredentialError::ProtectedEntryCollision);
    }
    Ok(())
}

fn secret_entry_id(id: Uuid, generation: u64) -> Result<ProtectedEntryId, LocalCredentialError> {
    Ok(ProtectedEntryId::parse(format!(
        "local/workload-secrets/{id}/material-v{generation}"
    ))?)
}

fn validate_selection(selection: &WorkloadSecretSelection) -> Result<(), LocalCredentialError> {
    if let Some(project) = &selection.project {
        validate_project_name(project)?;
    } else if selection.project_environment.is_some() {
        return Err(LocalCredentialError::InvalidWorkloadSecret);
    }
    if let Some(environment) = &selection.project_environment {
        validate_project_environment_name(environment)?;
    }
    for key in &selection.explicit_environment_keys {
        validate_secret_key(key)?;
    }
    Ok(())
}

fn validate_project_name(name: &str) -> Result<(), LocalCredentialError> {
    codewire_workload_secrets::validate_secret_project_name(name)
        .map_err(|_| LocalCredentialError::InvalidWorkloadSecret)
}

fn validate_secret_key(key: &str) -> Result<(), LocalCredentialError> {
    validate_workload_secret_key(key).map_err(|_| LocalCredentialError::InvalidWorkloadSecret)
}

fn validate_secret_value(value: &[u8]) -> Result<(), LocalCredentialError> {
    validate_workload_secret_value(value).map_err(|_| LocalCredentialError::InvalidWorkloadSecret)
}

fn parse_uuid(value: &str) -> Result<Uuid, LocalCredentialError> {
    let id = Uuid::parse_str(value).map_err(|_| LocalCredentialError::CorruptMetadata)?;
    if id.is_nil() || id.to_string() != value {
        return Err(LocalCredentialError::CorruptMetadata);
    }
    Ok(id)
}

fn to_i64(value: u64) -> Result<i64, LocalCredentialError> {
    i64::try_from(value).map_err(|_| LocalCredentialError::InvalidTime)
}

fn from_i64(value: i64) -> Result<u64, LocalCredentialError> {
    u64::try_from(value).map_err(|_| LocalCredentialError::CorruptMetadata)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use codewire_access::builtin_provider_catalog;
    use codewire_protected_store::EphemeralProtectedStore;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn local_secret_keys_use_the_canonical_workload_grammar() {
        let maximum = format!(
            "A{}",
            "_".repeat(codewire_workload_secrets::MAX_WORKLOAD_SECRET_KEY_BYTES - 1)
        );
        let too_long = format!(
            "A{}",
            "_".repeat(codewire_workload_secrets::MAX_WORKLOAD_SECRET_KEY_BYTES)
        );

        assert!(validate_secret_key(&maximum).is_ok());
        assert_eq!(
            validate_secret_key(&too_long),
            Err(LocalCredentialError::InvalidWorkloadSecret)
        );
        assert!(validate_secret_key("_UNDERSCORE_FIRST").is_ok());
        assert_eq!(
            validate_secret_key("1DIGIT_FIRST"),
            Err(LocalCredentialError::InvalidWorkloadSecret)
        );
    }

    fn authority_root(temp: &TempDir) -> std::path::PathBuf {
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        temp.path().join("authority")
    }

    fn value(value: &str) -> ProtectedValue {
        ProtectedValue::from_slice(value.as_bytes()).unwrap()
    }

    #[test]
    fn local_workload_secret_crud_returns_metadata_only() {
        let temp = TempDir::new().unwrap();
        let authority = LocalCredentialAuthority::open(
            &authority_root(&temp),
            EphemeralProtectedStore::default(),
            builtin_provider_catalog(),
        )
        .unwrap();

        let created = authority
            .set_user_workload_secret("DATABASE_URL", value("synthetic-user-one"))
            .unwrap();
        assert_eq!(created.key, "DATABASE_URL");
        assert_eq!(
            authority.list_user_workload_secrets().unwrap(),
            vec![created.clone()]
        );

        let rotated = authority
            .set_user_workload_secret("DATABASE_URL", value("synthetic-user-two"))
            .unwrap();
        assert_eq!(rotated.created_at_unix_ms, created.created_at_unix_ms);
        assert!(rotated.updated_at_unix_ms >= created.updated_at_unix_ms);
        let renamed = authority
            .rename_user_workload_secret("DATABASE_URL", "DATABASE_DSN")
            .unwrap();
        assert_eq!(renamed.key, "DATABASE_DSN");
        authority
            .delete_user_workload_secret("DATABASE_DSN")
            .unwrap();
        assert!(authority.list_user_workload_secrets().unwrap().is_empty());
    }

    #[test]
    fn project_user_and_explicit_environment_metadata_is_deterministic() {
        let temp = TempDir::new().unwrap();
        let authority = LocalCredentialAuthority::open(
            &authority_root(&temp),
            EphemeralProtectedStore::default(),
            builtin_provider_catalog(),
        )
        .unwrap();
        let project = authority.create_secret_project("development").unwrap();
        authority
            .set_project_workload_secret(project.id, "PROJECT_ONLY", value("project"))
            .unwrap();
        authority
            .set_project_workload_secret(project.id, "SHARED", value("project-shared"))
            .unwrap();
        authority
            .set_user_workload_secret("SHARED", value("user-shared"))
            .unwrap();
        authority
            .set_user_workload_secret("EXPLICIT", value("user-explicit"))
            .unwrap();

        let selection = WorkloadSecretSelection {
            organization: false,
            project: Some("development".into()),
            project_environment: None,
            user: true,
            explicit_environment_keys: BTreeSet::from(["EXPLICIT".into()]),
        };
        let resolved = authority
            .resolve_workload_secret_metadata(&selection)
            .unwrap();
        assert_eq!(
            resolved,
            vec![
                ResolvedWorkloadSecretMetadata {
                    key: "EXPLICIT".into(),
                    source: WorkloadSecretSource::ExplicitEnvironment,
                    overridden_sources: vec![WorkloadSecretSource::User],
                },
                ResolvedWorkloadSecretMetadata {
                    key: "PROJECT_ONLY".into(),
                    source: WorkloadSecretSource::Project,
                    overridden_sources: vec![],
                },
                ResolvedWorkloadSecretMetadata {
                    key: "SHARED".into(),
                    source: WorkloadSecretSource::User,
                    overridden_sources: vec![WorkloadSecretSource::Project],
                },
            ]
        );
        assert_eq!(format!("{resolved:?}").matches("synthetic").count(), 0);
    }

    #[test]
    fn organization_selection_is_typed_unsupported_and_missing_selection_loads_nothing() {
        let temp = TempDir::new().unwrap();
        let authority = LocalCredentialAuthority::open(
            &authority_root(&temp),
            EphemeralProtectedStore::default(),
            builtin_provider_catalog(),
        )
        .unwrap();
        authority
            .set_user_workload_secret("TOKEN", value("synthetic"))
            .unwrap();
        assert!(
            authority
                .resolve_workload_secret_metadata(&WorkloadSecretSelection::default())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            authority.resolve_workload_secret_metadata(&WorkloadSecretSelection {
                organization: true,
                ..WorkloadSecretSelection::default()
            }),
            Err(LocalCredentialError::OrganizationSecretsUnsupported)
        );
        assert_eq!(
            authority.resolve_workload_secret_metadata(&WorkloadSecretSelection {
                explicit_environment_keys: BTreeSet::from(["1DIGIT_FIRST".into()]),
                ..WorkloadSecretSelection::default()
            }),
            Err(LocalCredentialError::InvalidWorkloadSecret)
        );
    }

    #[test]
    fn process_lifetime_secret_metadata_is_removed_after_store_loss() {
        let temp = TempDir::new().unwrap();
        let root = authority_root(&temp);
        let authority = LocalCredentialAuthority::open(
            &root,
            EphemeralProtectedStore::default(),
            builtin_provider_catalog(),
        )
        .unwrap();
        authority
            .set_user_workload_secret("EPHEMERAL", value("synthetic"))
            .unwrap();
        drop(authority);

        let reopened = LocalCredentialAuthority::open(
            &root,
            EphemeralProtectedStore::default(),
            builtin_provider_catalog(),
        )
        .unwrap();
        assert!(reopened.list_user_workload_secrets().unwrap().is_empty());
    }
}
