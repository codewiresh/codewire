//! The workload-secret tables, as a new store creates them, schema 8's
//! upgrade adding secret bindings (#4003), and schema 9's upgrade adding
//! project environments (#6314).

use rusqlite::{Connection, OptionalExtension as _};

use crate::{LocalCredentialError, database_error};

/// Project environments under `secret_projects` (#6314).
const SECRET_PROJECT_ENVIRONMENTS_SCHEMA: &str = "
    CREATE TABLE secret_project_environments(
      id TEXT PRIMARY KEY NOT NULL,
      project_id TEXT NOT NULL,
      name TEXT NOT NULL COLLATE NOCASE,
      created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms >= 0),
      updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms >= created_at_unix_ms),
      UNIQUE(project_id, name),
      UNIQUE(id, project_id),
      FOREIGN KEY(project_id) REFERENCES secret_projects(id) ON DELETE RESTRICT
    ) STRICT;
    CREATE INDEX secret_project_environments_project
      ON secret_project_environments(project_id, name COLLATE NOCASE);";

/// `workload_secrets` columns and constraints after `CREATE TABLE name(`.
const WORKLOAD_SECRETS_TABLE_BODY: &str = "
      id TEXT PRIMARY KEY NOT NULL,
      scope_kind TEXT NOT NULL CHECK(scope_kind IN ('user', 'project', 'project_environment')),
      scope_id TEXT NOT NULL,
      project_id TEXT NULL,
      project_environment_id TEXT NULL,
      key TEXT NOT NULL,
      material_generation INTEGER NOT NULL CHECK(material_generation > 0),
      protected_entry_id TEXT NOT NULL UNIQUE,
      material_state TEXT NOT NULL CHECK(material_state IN ('pending_write', 'ready', 'pending_delete')),
      created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms >= 0),
      updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms >= created_at_unix_ms),
      binding_id TEXT NULL,
      binding_generation INTEGER NOT NULL DEFAULT 0 CHECK(binding_generation >= 0),
      binding TEXT NULL CHECK(binding IS NULL OR binding_id IS NOT NULL),
      UNIQUE(scope_kind, scope_id, key),
      CHECK((scope_kind = 'user' AND project_id IS NULL AND project_environment_id IS NULL) OR
            (scope_kind = 'project' AND project_id = scope_id AND project_environment_id IS NULL) OR
            (scope_kind = 'project_environment' AND project_id IS NOT NULL AND project_environment_id = scope_id)),
      FOREIGN KEY(project_id) REFERENCES secret_projects(id) ON DELETE RESTRICT,
      FOREIGN KEY(project_environment_id, project_id)
        REFERENCES secret_project_environments(id, project_id) ON DELETE RESTRICT
    ) STRICT;";

const WORKLOAD_SECRETS_INDEX: &str = "
    CREATE INDEX workload_secrets_scope
      ON workload_secrets(scope_kind, scope_id, key);";

/// Schema 8 columns copied when rebuilding `workload_secrets` for schema 9.
const SCHEMA_EIGHT_WORKLOAD_SECRET_COLUMNS: &str = "id, scope_kind, scope_id, project_id, key,
    material_generation, protected_entry_id, material_state, created_at_unix_ms,
    updated_at_unix_ms, binding_id, binding_generation, binding";

/// `secret_project_environments`, `workload_secrets`, and its cleanup journal.
/// Values are never here: a row names the protected-store entry that holds its
/// value.
pub(crate) fn workload_secrets_schema() -> String {
    format!(
        "{SECRET_PROJECT_ENVIRONMENTS_SCHEMA}
         CREATE TABLE workload_secrets({WORKLOAD_SECRETS_TABLE_BODY}
         {WORKLOAD_SECRETS_INDEX}
         CREATE TABLE workload_secret_journal(
           secret_id TEXT PRIMARY KEY NOT NULL,
           operation TEXT NOT NULL CHECK(operation IN ('rollback_write', 'delete_retired')),
           protected_entry_id TEXT NOT NULL UNIQUE,
           created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms >= 0),
           FOREIGN KEY(secret_id) REFERENCES workload_secrets(id) ON DELETE CASCADE
         ) STRICT;"
    )
}

/// The binding columns, as schema 8 adds them to an older store's table.
/// `binding` is a `StoredBinding` as JSON, absent for a plain secret.
/// `binding_id` is made at the first bind and kept until the secret is
/// deleted, so a plain secret that was bound keeps it. A secret's value
/// version is its `material_generation`, which moves with every new value.
/// Each is a column constraint, never a table one, so a column can be
/// dropped again (SQLite refuses to drop one a table constraint names).
const SECRET_BINDING_COLUMNS: &str = "
    ALTER TABLE workload_secrets ADD COLUMN binding_id TEXT NULL;
    ALTER TABLE workload_secrets ADD COLUMN binding_generation INTEGER NOT NULL DEFAULT 0
      CHECK(binding_generation >= 0);
    ALTER TABLE workload_secrets ADD COLUMN binding TEXT NULL
      CHECK(binding IS NULL OR binding_id IS NOT NULL);";

/// Version 7 to 8: every secret plain, as it was. One atomic step.
pub(crate) fn upgrade_secret_bindings_schema(
    connection: &Connection,
) -> Result<(), LocalCredentialError> {
    let transaction = crate::immediate(connection)?;
    transaction
        .execute_batch(SECRET_BINDING_COLUMNS)
        .map_err(database_error)?;
    transaction
        .pragma_update(
            None,
            "user_version",
            crate::SECRET_BINDINGS_DATABASE_SCHEMA_VERSION,
        )
        .map_err(database_error)?;
    transaction.commit().map_err(database_error)
}

/// Version 8 to 9: add `secret_project_environments` and rebuild
/// `workload_secrets` so it admits `project_environment` rows (#6314).
///
/// Foreign keys go off outside the transaction so dropping `workload_secrets`
/// does not cascade into `workload_secret_journal`; the transaction runs
/// `pragma_foreign_key_check` before commit so any failure leaves schema 8
/// untouched.
pub(crate) fn upgrade_project_environments_schema(
    connection: &Connection,
) -> Result<(), LocalCredentialError> {
    connection
        .pragma_update(None, "foreign_keys", false)
        .map_err(database_error)?;
    let rebuilt = rebuild_workload_secrets_table(connection);
    let restored = connection
        .pragma_update(None, "foreign_keys", true)
        .map_err(database_error);
    rebuilt.and(restored)
}

fn rebuild_workload_secrets_table(connection: &Connection) -> Result<(), LocalCredentialError> {
    let foreign_keys: bool = connection
        .pragma_query_value(None, "foreign_keys", |row| row.get(0))
        .map_err(database_error)?;
    if foreign_keys {
        return Err(LocalCredentialError::InvalidDatabase);
    }
    let transaction = crate::immediate(connection)?;
    transaction
        .execute_batch(&format!(
            "{SECRET_PROJECT_ENVIRONMENTS_SCHEMA}
             CREATE TABLE workload_secrets_schema_9({WORKLOAD_SECRETS_TABLE_BODY}
             INSERT INTO workload_secrets_schema_9({SCHEMA_EIGHT_WORKLOAD_SECRET_COLUMNS})
               SELECT {SCHEMA_EIGHT_WORKLOAD_SECRET_COLUMNS} FROM workload_secrets;
             DROP TABLE workload_secrets;
             ALTER TABLE workload_secrets_schema_9 RENAME TO workload_secrets;
             {WORKLOAD_SECRETS_INDEX}"
        ))
        .map_err(database_error)?;
    let violation = transaction
        .query_row("SELECT 1 FROM pragma_foreign_key_check LIMIT 1", [], |_| {
            Ok(())
        })
        .optional()
        .map_err(database_error)?
        .is_some();
    if violation {
        return Err(LocalCredentialError::InvalidDatabase);
    }
    transaction
        .pragma_update(
            None,
            "user_version",
            crate::PROJECT_ENVIRONMENTS_DATABASE_SCHEMA_VERSION,
        )
        .map_err(database_error)?;
    transaction.commit().map_err(database_error)
}

/// Whether `workload_secrets` has schema 8's binding columns.
pub(crate) fn has_secret_binding_columns(
    connection: &Connection,
) -> Result<bool, LocalCredentialError> {
    let columns: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('workload_secrets')
             WHERE name IN ('binding_id', 'binding_generation', 'binding')",
            [],
            |row| row.get(0),
        )
        .map_err(database_error)?;
    Ok(columns == 3)
}

/// Whether the store has schema 9's `secret_project_environments` table and
/// `workload_secrets.project_environment_id` column.
pub(crate) fn has_project_environments_schema(
    connection: &Connection,
) -> Result<bool, LocalCredentialError> {
    let table_present = connection
        .query_row(
            "SELECT 1 FROM sqlite_schema
             WHERE type = 'table' AND name = 'secret_project_environments'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map_err(database_error)?
        .is_some();
    if !table_present {
        return Ok(false);
    }
    let column_present = connection
        .query_row(
            "SELECT 1 FROM pragma_table_info('workload_secrets')
             WHERE name = 'project_environment_id'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map_err(database_error)?
        .is_some();
    Ok(column_present)
}
