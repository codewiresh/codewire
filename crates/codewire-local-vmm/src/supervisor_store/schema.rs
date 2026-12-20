//! The store's schema: creating it, upgrading an older one in place, and
//! admitting only the exact shapes this supervisor knows. Schema 11 is the
//! shared codec's tables; 12 adds the runtime binding column, 13 adds an
//! environment's labels (#5804), and 14 moves `engine/` and `logs/` to
//! `engine.noindex/` and `logs.noindex/` and rewrites `owned_objects`
//! prefixes (#5830).

use codewire_project::labels::{Labels, validate_labels};

use super::*;

pub(super) fn initialize_schema(connection: &Connection) -> Result<(), SupervisorStoreError> {
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    transaction.execute_batch(crate::supervisor_store_codec::SCHEMA_SQL)?;
    add_runtime_binding_column(&transaction)?;
    add_labels_column(&transaction)?;
    transaction.pragma_update(None, "application_id", DATABASE_APPLICATION_ID)?;
    transaction.pragma_update(None, "user_version", DATABASE_SCHEMA_VERSION)?;
    validate_schema(&transaction)?;
    validate_database(&transaction)?;
    validate_authority_rows(&transaction)?;
    load_state(&transaction)?;
    transaction.commit()?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MigrationCheckpoint {
    AfterAlter,
    BeforeCommit,
}

pub(super) fn upgrade_schema(connection: &Connection) -> Result<(), SupervisorStoreError> {
    upgrade_schema_with_checkpoint(connection, |_, _| Ok(()))
}

pub(super) fn upgrade_schema_with_checkpoint(
    connection: &Connection,
    checkpoint: impl Fn(MigrationCheckpoint, &Connection) -> Result<(), SupervisorStoreError>,
) -> Result<(), SupervisorStoreError> {
    // The writer lock fences the version, prior schema and prior state together.
    // No authority metadata or boot reconciliation runs before this commits.
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    let version = readable_schema_version(&transaction)?;
    let upgrade = version != DATABASE_SCHEMA_VERSION;
    if upgrade {
        validate_schema_version(&transaction, version)?;
        validate_database(&transaction)?;
        validate_authority_rows(&transaction)?;
        load_state(&transaction)?;
        if version == LEGACY_DATABASE_SCHEMA_VERSION {
            add_runtime_binding_column(&transaction)?;
        }
        if version < LABELS_SCHEMA_VERSION {
            add_labels_column(&transaction)?;
        }
        rewrite_owned_object_prefixes(&transaction)?;
        checkpoint(MigrationCheckpoint::AfterAlter, &transaction)?;
        transaction.pragma_update(None, "user_version", DATABASE_SCHEMA_VERSION)?;
    }
    validate_schema(&transaction)?;
    validate_database(&transaction)?;
    validate_authority_rows(&transaction)?;
    load_state(&transaction)?;
    if upgrade {
        checkpoint(MigrationCheckpoint::BeforeCommit, &transaction)?;
    }
    transaction.commit()?;
    Ok(())
}

pub(super) fn add_runtime_binding_column(
    connection: &Connection,
) -> Result<(), SupervisorStoreError> {
    connection.execute_batch(&format!(
        "ALTER TABLE environments ADD COLUMN {RUNTIME_BINDING_COLUMN_SQL};"
    ))?;
    connection.execute(
        "INSERT OR IGNORE INTO supervisor_metadata(key, value) VALUES ('platform', ?1)",
        [LINUX_PLATFORM],
    )?;
    Ok(())
}

/// Every environment starts with no labels; the default is `{}`, so an
/// upgrade gives each existing row that.
fn add_labels_column(connection: &Connection) -> Result<(), SupervisorStoreError> {
    connection.execute_batch(&format!(
        "ALTER TABLE environments ADD COLUMN {LABELS_COLUMN_SQL};"
    ))?;
    Ok(())
}

pub(super) fn readable_schema_version(
    connection: &Connection,
) -> Result<i64, SupervisorStoreError> {
    let application_id: i64 =
        connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let schema_version: i64 =
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if application_id != DATABASE_APPLICATION_ID
        || ![
            LEGACY_DATABASE_SCHEMA_VERSION,
            RUNTIME_BINDING_SCHEMA_VERSION,
            LABELS_SCHEMA_VERSION,
            DATABASE_SCHEMA_VERSION,
        ]
        .contains(&schema_version)
    {
        return Err(SupervisorStoreError::UnsupportedSchema {
            application_id,
            schema_version,
        });
    }
    Ok(schema_version)
}

pub(super) fn validate_readable_schema(
    connection: &Connection,
) -> Result<(), SupervisorStoreError> {
    let version = readable_schema_version(connection)?;
    validate_schema_version(connection, version)
}

pub(super) fn validate_schema(connection: &Connection) -> Result<(), SupervisorStoreError> {
    validate_schema_version(connection, DATABASE_SCHEMA_VERSION)
}

#[cfg(test)]
pub(super) fn validate_legacy_schema(connection: &Connection) -> Result<(), SupervisorStoreError> {
    validate_schema_version(connection, LEGACY_DATABASE_SCHEMA_VERSION)
}

#[cfg(test)]
pub(super) fn validate_schema_version_for_test(
    connection: &Connection,
    version: i64,
) -> Result<(), SupervisorStoreError> {
    validate_schema_version(connection, version)
}

/// Admits a database at exactly `version`. Only a schema 11 database may lack
/// the platform row, which the upgrade to 12 added.
fn validate_schema_version(
    connection: &Connection,
    version: i64,
) -> Result<(), SupervisorStoreError> {
    let schema_version = readable_schema_version(connection)?;
    if schema_version != version {
        return Err(SupervisorStoreError::UnsupportedSchema {
            application_id: DATABASE_APPLICATION_ID,
            schema_version,
        });
    }
    validate_schema_shape(connection, version)?;
    let platform = metadata_value(connection, "platform")?;
    let platform_known = match version {
        LEGACY_DATABASE_SCHEMA_VERSION => platform.as_deref().is_none_or(|p| p == LINUX_PLATFORM),
        _ => platform.as_deref() == Some(LINUX_PLATFORM),
    };
    if !platform_known {
        return Err(SupervisorStoreError::InvalidDatabase);
    }
    Ok(())
}

pub(super) fn validate_schema_shape(
    connection: &Connection,
    version: i64,
) -> Result<(), SupervisorStoreError> {
    // Admission pins every old column, CHECK, foreign key and STRICT table. The
    // only deltas from schema 11 are the columns each later version added.
    let added: &[&str] = match version {
        LEGACY_DATABASE_SCHEMA_VERSION => &[],
        RUNTIME_BINDING_SCHEMA_VERSION => &[RUNTIME_BINDING_COLUMN_SQL],
        _ => &[RUNTIME_BINDING_COLUMN_SQL, LABELS_COLUMN_SQL],
    };
    let mut expected: BTreeMap<_, _> = crate::supervisor_store_codec::SCHEMA_SQL
        .split(';')
        .map(str::trim)
        .filter_map(|sql| {
            let tail = sql.strip_prefix("CREATE TABLE ")?;
            Some((tail.split_whitespace().next()?, sql))
        })
        .collect();
    let mut statement = connection
        .prepare("SELECT type, name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    for row in rows {
        let (kind, name, sql) = row?;
        let Some(expected_sql) = expected.remove(name.as_str()) else {
            return Err(SupervisorStoreError::InvalidDatabase);
        };
        let mut sql = sql.ok_or(SupervisorStoreError::InvalidDatabase)?;
        if kind != "table" {
            return Err(SupervisorStoreError::InvalidDatabase);
        }
        for column in added.iter().filter(|_| name == "environments") {
            let addition = format!(", {column}");
            if sql.matches(addition.as_str()).count() != 1 {
                return Err(SupervisorStoreError::InvalidDatabase);
            }
            sql = sql.replacen(addition.as_str(), "", 1);
        }
        if sql != expected_sql {
            return Err(SupervisorStoreError::InvalidDatabase);
        }
    }
    if !expected.is_empty() {
        return Err(SupervisorStoreError::InvalidDatabase);
    }
    let runtime_binding = ("BLOB".to_owned(), 0, None, 0, 0);
    if version >= RUNTIME_BINDING_SCHEMA_VERSION
        && column_shape(connection, "cw_runtime_binding_json")? != Some(runtime_binding)
    {
        return Err(SupervisorStoreError::InvalidDatabase);
    }
    let labels = ("BLOB".to_owned(), 1, Some("X'7B7D'".to_owned()), 0, 0);
    if version >= LABELS_SCHEMA_VERSION && column_shape(connection, "labels_json")? != Some(labels)
    {
        return Err(SupervisorStoreError::InvalidDatabase);
    }
    Ok(())
}

type ColumnShape = (String, i64, Option<String>, i64, i64);

/// An `environments` column's type, NOT NULL, default, key and hidden flags.
fn column_shape(
    connection: &Connection,
    column: &str,
) -> Result<Option<ColumnShape>, SupervisorStoreError> {
    Ok(connection
        .query_row(
            "SELECT type, \"notnull\", dflt_value, pk, hidden
             FROM pragma_table_xinfo('environments') WHERE name = ?1",
            [column],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?)
}

/// Each environment's labels from a schema 13 or 14 database; an older one has
/// none to read.
pub(super) fn load_labels(
    connection: &Connection,
    state: &mut SupervisorState,
) -> Result<(), SupervisorStoreError> {
    if readable_schema_version(connection)? < LABELS_SCHEMA_VERSION {
        return Ok(());
    }
    let mut statement = connection.prepare(
        "SELECT id, name, CASE WHEN typeof(labels_json) = 'blob' AND length(labels_json) <= ?1
                               THEN labels_json ELSE NULL END
         FROM environments ORDER BY name",
    )?;
    let limit = i64::try_from(MAXIMUM_LABELS_BYTES).unwrap_or(i64::MAX);
    let rows = statement.query_map([limit], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<Vec<u8>>>(2)?,
        ))
    })?;
    for row in rows {
        let (id, name, bytes) = row?;
        let bytes = bytes.ok_or(SupervisorStoreError::InvalidState)?;
        let labels: Labels =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorStoreError::InvalidState)?;
        // Written only by `write_labels`, so anything else is not this store's.
        if serde_json::to_vec(&labels).ok().as_deref() != Some(bytes.as_slice()) {
            return Err(SupervisorStoreError::InvalidState);
        }
        let environment = state
            .environments
            .get_mut(&name)
            .filter(|environment| environment.id.to_string() == id)
            .ok_or(SupervisorStoreError::InvalidState)?;
        environment.labels = labels;
    }
    Ok(())
}

pub(super) fn write_labels(
    transaction: &Transaction<'_>,
    environment: &EnvironmentRecord,
) -> Result<(), SupervisorStoreError> {
    validate_labels(&environment.labels).map_err(|_| SupervisorStoreError::InvalidState)?;
    let bytes =
        serde_json::to_vec(&environment.labels).map_err(|_| SupervisorStoreError::InvalidState)?;
    if bytes.len() > MAXIMUM_LABELS_BYTES
        || transaction.execute(
            "UPDATE environments SET labels_json = ?1 WHERE id = ?2",
            params![bytes, environment.id.to_string()],
        )? != 1
    {
        return Err(SupervisorStoreError::InvalidState);
    }
    Ok(())
}
