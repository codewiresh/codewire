//! Read-only index of local credential and profile names for shell completion.
//!
//! Reads only `provider`, `display_name` and `profiles.name` from the metadata
//! SQLite database (`credentials.db`), with `SQLITE_OPEN_READ_ONLY`,
//! `query_only = true`, `trusted_schema = false`, and zero busy wait. It never
//! opens or unlocks any protected store or keyring, never reads material, and
//! never starts the local credential authority.

use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use rusqlite::config::DbConfig;
#[cfg(unix)]
use rusqlite::{Connection, OpenFlags};

use crate::LocalCredentialError;
#[cfg(unix)]
use crate::{DATABASE_FILE, database_error, validate_openable_schema};

/// One ready local credential's provider and display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedCredential {
    pub provider: String,
    pub display_name: String,
}

/// Names stored in a local credential metadata database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalCredentialNameIndex {
    pub credentials: Vec<IndexedCredential>,
    pub profiles: Vec<String>,
}

/// Read-only index of ready credentials and profiles under `root`, or `None`
/// when the root has no database yet.
#[cfg(unix)]
pub fn read_name_index(
    root: &Path,
) -> Result<Option<LocalCredentialNameIndex>, LocalCredentialError> {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(LocalCredentialError::InvalidDatabasePath),
    };
    let current_uid = rustix::process::geteuid().as_raw();
    if !root_meta.file_type().is_dir()
        || root_meta.file_type().is_symlink()
        || root_meta.uid() != current_uid
        || root_meta.permissions().mode() & 0o7777 != 0o700
    {
        return Err(LocalCredentialError::InvalidDatabasePath);
    }

    let path = root.join(DATABASE_FILE);
    let file_meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(LocalCredentialError::InvalidDatabasePath),
    };
    crate::validate_private_file(&file_meta)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let connection = Connection::open_with_flags(&path, flags).map_err(database_error)?;
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(database_error)?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(database_error)?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(database_error)?;
    connection
        .pragma_update(None, "trusted_schema", false)
        .map_err(database_error)?;
    validate_openable_schema(&connection)?;

    let credentials = connection
        .prepare(
            "SELECT provider, display_name FROM credentials
             WHERE material_state = 'ready'
             ORDER BY display_name, provider",
        )
        .map_err(database_error)?
        .query_map([], |row| {
            Ok(IndexedCredential {
                provider: row.get(0)?,
                display_name: row.get(1)?,
            })
        })
        .map_err(database_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(database_error)?;

    let profiles = connection
        .prepare("SELECT name FROM profiles ORDER BY name")
        .map_err(database_error)?
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(database_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(database_error)?;

    Ok(Some(LocalCredentialNameIndex {
        credentials,
        profiles,
    }))
}

#[cfg(not(unix))]
pub fn read_name_index(
    _root: &Path,
) -> Result<Option<LocalCredentialNameIndex>, LocalCredentialError> {
    Ok(None)
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;

    use codewire_access::{AccessProfileName, CapabilitySlot, CredentialAuthKind, ProviderId};
    use codewire_protected_store::{EphemeralProtectedStore, ProtectedValue};

    use super::*;
    use crate::{LocalCredentialAuthority, NewCredential};

    #[test]
    fn reads_ready_credentials_and_profiles_without_touching_protected_store() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("credentials-v1");
        assert_eq!(read_name_index(&root).unwrap(), None);

        let store = EphemeralProtectedStore::default();
        let authority = LocalCredentialAuthority::open(
            &root,
            store,
            codewire_access::builtin_provider_catalog(),
        )
        .unwrap();
        let added = authority
            .add_credential(
                NewCredential {
                    provider: ProviderId::parse("anthropic").unwrap(),
                    authentication_kind: CredentialAuthKind::ApiKey,
                    display_name: "work".to_owned(),
                    account_hint: None,
                    expires_at_unix: None,
                },
                ProtectedValue::new(b"synthetic-secret".to_vec()).unwrap(),
            )
            .unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(CapabilitySlot::anthropic(), added.metadata.id);
        authority
            .create_profile(AccessProfileName::parse("dev").unwrap(), entries)
            .unwrap();
        drop(authority);

        let index = read_name_index(&root).unwrap().unwrap();
        assert_eq!(
            index.credentials,
            vec![IndexedCredential {
                provider: "anthropic".to_owned(),
                display_name: "work".to_owned(),
            }]
        );
        assert_eq!(index.profiles, vec!["dev".to_owned()]);
    }
}
