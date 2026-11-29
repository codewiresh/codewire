//! Secret project environments and their scoped workload secrets (#6314).

use codewire_protected_store::{ProtectedStore, ProtectedValue};
use rusqlite::{Connection, OptionalExtension as _, params};
use uuid::Uuid;

use super::{
    BindingWrite, SecretScope, delete_secret, from_i64, list_secret_ids, list_secret_metadata,
    load_secret_by_key, parse_uuid, rename_secret, require_project, snapshot, to_i64,
    validate_secret_key,
};
use crate::{
    LOCAL_OWNER_ID, LocalCredentialAuthority, LocalCredentialError, WorkloadSecretMetadata,
    database_error, map_insert_error, unix_millis,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSecretProjectEnvironment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub secret_count: u64,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

impl<S: ProtectedStore> LocalCredentialAuthority<S> {
    pub fn create_secret_project_environment(
        &self,
        project_id: Uuid,
        name: &str,
    ) -> Result<LocalSecretProjectEnvironment, LocalCredentialError> {
        validate_project_environment_name(name)?;
        let id = Uuid::new_v4();
        let now = unix_millis()?;
        let connection = self.connection()?;
        require_project(&connection, &project_id)?;
        connection
            .execute(
                "INSERT INTO secret_project_environments(id, project_id, name, created_at_unix_ms, updated_at_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![id.to_string(), project_id.to_string(), name, to_i64(now)?],
            )
            .map_err(map_insert_error)?;
        load_project_environment(&connection, &project_id, &id)
    }

    pub fn list_secret_project_environments(
        &self,
        project_id: Uuid,
    ) -> Result<Vec<LocalSecretProjectEnvironment>, LocalCredentialError> {
        let connection = self.connection()?;
        snapshot(&connection, |connection| {
            require_project(connection, &project_id)?;
            let ids = list_project_environment_ids(connection, &project_id)?;
            ids.into_iter()
                .map(|id| load_project_environment(connection, &project_id, &id))
                .collect()
        })
    }

    pub fn rename_secret_project_environment(
        &self,
        project_id: Uuid,
        environment_id: Uuid,
        new_name: &str,
    ) -> Result<LocalSecretProjectEnvironment, LocalCredentialError> {
        validate_project_environment_name(new_name)?;
        let now = unix_millis()?;
        let connection = self.connection()?;
        require_project(&connection, &project_id)?;
        require_project_environment(&connection, &project_id, &environment_id)?;
        let changed = connection
            .execute(
                "UPDATE secret_project_environments
                 SET name = ?3, updated_at_unix_ms = ?4
                 WHERE id = ?1 AND project_id = ?2",
                params![
                    environment_id.to_string(),
                    project_id.to_string(),
                    new_name,
                    to_i64(now)?,
                ],
            )
            .map_err(map_insert_error)?;
        if changed != 1 {
            return Err(LocalCredentialError::SecretProjectEnvironmentNotFound);
        }
        load_project_environment(&connection, &project_id, &environment_id)
    }

    pub fn delete_secret_project_environment(
        &self,
        project_id: Uuid,
        environment_id: Uuid,
    ) -> Result<(), LocalCredentialError> {
        self.with_secret_material(|material| {
            let connection = material.connection();
            require_project(connection, &project_id)?;
            require_project_environment(connection, &project_id, &environment_id)?;
            let scope = SecretScope::ProjectEnvironment {
                project_id: &project_id,
                environment_id: &environment_id,
            };
            for secret_id in list_secret_ids(connection, scope)? {
                delete_secret(material, secret_id)?;
            }
            let changed = connection
                .execute(
                    "DELETE FROM secret_project_environments WHERE id = ?1 AND project_id = ?2",
                    params![environment_id.to_string(), project_id.to_string()],
                )
                .map_err(database_error)?;
            if changed != 1 {
                return Err(LocalCredentialError::SecretProjectEnvironmentNotFound);
            }
            Ok(())
        })
    }

    pub fn list_project_environment_workload_secrets(
        &self,
        project_id: Uuid,
        environment_id: Uuid,
    ) -> Result<Vec<WorkloadSecretMetadata>, LocalCredentialError> {
        let connection = self.connection()?;
        snapshot(&connection, |connection| {
            require_project(connection, &project_id)?;
            require_project_environment(connection, &project_id, &environment_id)?;
            list_secret_metadata(
                connection,
                SecretScope::ProjectEnvironment {
                    project_id: &project_id,
                    environment_id: &environment_id,
                },
            )
        })
    }

    /// Set a new value, keeping the secret's binding.
    pub fn set_project_environment_workload_secret(
        &self,
        project_id: Uuid,
        environment_id: Uuid,
        key: &str,
        value: ProtectedValue,
    ) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
        self.write_project_environment_workload_secret(
            project_id,
            environment_id,
            key,
            Some(value),
            BindingWrite::Keep,
            false,
        )
    }

    pub fn delete_project_environment_workload_secret(
        &self,
        project_id: Uuid,
        environment_id: Uuid,
        key: &str,
    ) -> Result<(), LocalCredentialError> {
        validate_secret_key(key)?;
        self.with_secret_material(|material| {
            let connection = material.connection();
            require_project(connection, &project_id)?;
            require_project_environment(connection, &project_id, &environment_id)?;
            let scope = SecretScope::ProjectEnvironment {
                project_id: &project_id,
                environment_id: &environment_id,
            };
            let secret = load_secret_by_key(connection, scope, key)?
                .ok_or(LocalCredentialError::WorkloadSecretNotFound)?;
            delete_secret(material, secret.id)
        })
    }

    pub fn rename_project_environment_workload_secret(
        &self,
        project_id: Uuid,
        environment_id: Uuid,
        key: &str,
        new_key: &str,
    ) -> Result<WorkloadSecretMetadata, LocalCredentialError> {
        validate_secret_key(key)?;
        validate_secret_key(new_key)?;
        let connection = self.connection()?;
        require_project(&connection, &project_id)?;
        require_project_environment(&connection, &project_id, &environment_id)?;
        rename_secret(
            &connection,
            SecretScope::ProjectEnvironment {
                project_id: &project_id,
                environment_id: &environment_id,
            },
            key,
            new_key,
        )
    }
}

pub(super) fn list_project_environment_ids(
    connection: &Connection,
    project_id: &Uuid,
) -> Result<Vec<Uuid>, LocalCredentialError> {
    let mut statement = connection
        .prepare(
            "SELECT e.id FROM secret_project_environments e
             INNER JOIN secret_projects p ON p.id = e.project_id
             WHERE e.project_id = ?1 AND p.owner_id = ?2
             ORDER BY e.name COLLATE NOCASE, e.id",
        )
        .map_err(database_error)?;
    statement
        .query_map(params![project_id.to_string(), LOCAL_OWNER_ID], |row| {
            row.get::<_, String>(0)
        })
        .map_err(database_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(database_error)?
        .into_iter()
        .map(|id| parse_uuid(&id))
        .collect()
}

pub(super) fn load_project_environment(
    connection: &Connection,
    project_id: &Uuid,
    environment_id: &Uuid,
) -> Result<LocalSecretProjectEnvironment, LocalCredentialError> {
    connection
        .query_row(
            "SELECT e.name, e.created_at_unix_ms, e.updated_at_unix_ms,
                    (SELECT COUNT(*) FROM workload_secrets s
                     WHERE s.scope_kind = 'project_environment'
                       AND s.scope_id = e.id
                       AND s.material_state = 'ready')
             FROM secret_project_environments e
             INNER JOIN secret_projects p ON p.id = e.project_id
             WHERE e.id = ?1 AND e.project_id = ?2 AND p.owner_id = ?3",
            params![
                environment_id.to_string(),
                project_id.to_string(),
                LOCAL_OWNER_ID,
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(database_error)?
        .ok_or(LocalCredentialError::SecretProjectEnvironmentNotFound)
        .and_then(|(name, created, updated, count)| {
            Ok(LocalSecretProjectEnvironment {
                id: *environment_id,
                project_id: *project_id,
                name,
                secret_count: from_i64(count)?,
                created_at_unix_ms: from_i64(created)?,
                updated_at_unix_ms: from_i64(updated)?,
            })
        })
}

pub(super) fn load_project_environment_by_name(
    connection: &Connection,
    project_id: &Uuid,
    name: &str,
) -> Result<Option<LocalSecretProjectEnvironment>, LocalCredentialError> {
    validate_project_environment_name(name)?;
    let id = connection
        .query_row(
            "SELECT e.id FROM secret_project_environments e
             INNER JOIN secret_projects p ON p.id = e.project_id
             WHERE e.project_id = ?1 AND p.owner_id = ?2 AND e.name = ?3 COLLATE NOCASE",
            params![project_id.to_string(), LOCAL_OWNER_ID, name],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(database_error)?;
    id.map(|id| load_project_environment(connection, project_id, &parse_uuid(&id)?))
        .transpose()
}

pub(super) fn require_project_environment(
    connection: &Connection,
    project_id: &Uuid,
    environment_id: &Uuid,
) -> Result<(), LocalCredentialError> {
    load_project_environment(connection, project_id, environment_id).map(|_| ())
}

pub(super) fn validate_project_environment_name(name: &str) -> Result<(), LocalCredentialError> {
    codewire_workload_secrets::validate_secret_project_environment_name(name)
        .map_err(|_| LocalCredentialError::InvalidWorkloadSecret)
}
