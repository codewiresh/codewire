//! Migrates a pre-#5830 local VM state root's `engine/` and `logs/`
//! directories to `engine.noindex/` and `logs.noindex/`, then rewrites
//! `owned_objects.relative_path` in the same SQLite transaction that advances
//! the store to schema 14.
//!
//! Order for crash safety:
//! 1. Verify no VMM or runner process for this root is alive.
//! 2. Atomically move `engine/` -> `engine.noindex/` (`RENAME_NOREPLACE`).
//! 3. Atomically move `logs/` -> `logs.noindex/` (`RENAME_NOREPLACE`).
//! 4. Rewrite `owned_objects.relative_path` prefixes and set `user_version = 14`
//!    in one SQLite transaction.
//!
//! If both the old and new directory names exist for either pair, migration is
//! refused and names both paths; it never deletes either directory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(test)]
use rusqlite::Connection;
use rusqlite::{Transaction, params};

use crate::diagnostic_log::{LEGACY_LOG_DIRECTORY, LOG_DIRECTORY};
use crate::engine_root::{ENGINE_DIRECTORY, LEGACY_ENGINE_DIRECTORY};
use crate::host::path::PrivateRoot;
use crate::host::process::{LiveProcess, ProcessIdentity, RecoveryError};
use crate::state::PersistedVmState;

use super::{SupervisorState, SupervisorStoreError};

const LEGACY_ENGINE_PREFIX: &[u8] = b"engine/";
const CURRENT_ENGINE_PREFIX: &[u8] = b"engine.noindex/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) enum NoindexMigrationCheckpoint {
    AfterEngineMove,
    AfterLogsMove,
    BeforeDbCommit,
}

/// Ensures no runner or VMM process for `root` is alive, then atomically
/// renames `engine/` -> `engine.noindex/` and `logs/` -> `logs.noindex/`.
pub(super) fn migrate_directories_with_checkpoint(
    root: &PrivateRoot,
    state: &SupervisorState,
    checkpoint: impl Fn(NoindexMigrationCheckpoint) -> Result<(), SupervisorStoreError>,
) -> Result<(), SupervisorStoreError> {
    ensure_no_live_processes(root, state)?;
    migrate_directory(root, LEGACY_ENGINE_DIRECTORY, ENGINE_DIRECTORY)?;
    checkpoint(NoindexMigrationCheckpoint::AfterEngineMove)?;
    migrate_directory(root, LEGACY_LOG_DIRECTORY, LOG_DIRECTORY)?;
    checkpoint(NoindexMigrationCheckpoint::AfterLogsMove)?;
    Ok(())
}

/// Rewrites `engine/...` prefixes in `owned_objects.relative_path` to
/// `engine.noindex/...` inside the schema-14 upgrade transaction.
pub(super) fn rewrite_owned_object_prefixes(
    transaction: &Transaction<'_>,
) -> Result<(), SupervisorStoreError> {
    let mut statement = transaction.prepare("SELECT rowid, relative_path FROM owned_objects")?;
    let rows: Vec<(i64, Vec<u8>)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    drop(statement);

    for (rowid, path) in rows {
        let Some(suffix) = path.strip_prefix(LEGACY_ENGINE_PREFIX) else {
            continue;
        };
        let mut updated = Vec::with_capacity(CURRENT_ENGINE_PREFIX.len() + suffix.len());
        updated.extend_from_slice(CURRENT_ENGINE_PREFIX);
        updated.extend_from_slice(suffix);
        transaction.execute(
            "UPDATE owned_objects SET relative_path = ?1 WHERE rowid = ?2",
            params![updated, rowid],
        )?;
    }
    Ok(())
}

/// Verifies that no recorded runner process and no VMM process in any VM's
/// `state.json` under `engine/vms` or `engine.noindex/vms` is alive.
fn ensure_no_live_processes(
    root: &PrivateRoot,
    state: &SupervisorState,
) -> Result<(), SupervisorStoreError> {
    for (name, environment) in &state.environments {
        if let Some(runner) = &environment.runner
            && process_is_alive(&runner.process)
        {
            return Err(SupervisorStoreError::LiveProcessBlocksMigration {
                reason: format!(
                    "runner for environment {name:?} (pid {}) is still alive",
                    runner.process.pid
                ),
            });
        }
    }

    for engine_name in [LEGACY_ENGINE_DIRECTORY, ENGINE_DIRECTORY] {
        let vms_dir = root.path().join(engine_name).join("vms");
        let entries = match fs::read_dir(&vms_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(SupervisorStoreError::Io {
                    path: vms_dir,
                    source,
                });
            }
        };
        for entry in entries {
            let entry = entry.map_err(|source| SupervisorStoreError::Io {
                path: vms_dir.clone(),
                source,
            })?;
            let state_file = entry.path().join("state.json");
            match fs::symlink_metadata(&state_file) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(SupervisorStoreError::Io {
                        path: state_file,
                        source,
                    });
                }
            }
            let persisted = PersistedVmState::read(&state_file).map_err(|_| {
                SupervisorStoreError::LiveProcessBlocksMigration {
                    reason: format!("could not inspect VM state at {}", state_file.display()),
                }
            })?;
            if process_is_alive(&persisted.process) {
                return Err(SupervisorStoreError::LiveProcessBlocksMigration {
                    reason: format!(
                        "VMM for {} (pid {}) is still alive",
                        persisted.vm_id, persisted.process.pid
                    ),
                });
            }
        }
    }
    Ok(())
}

fn process_is_alive(identity: &ProcessIdentity) -> bool {
    match LiveProcess::recover(identity) {
        Ok(live) => !live.is_exited().unwrap_or(false),
        Err(RecoveryError::ProcessExited | RecoveryError::IdentityMismatch) => false,
        // Fail closed on Unowned (macOS live birth), ExecutableReplaced, or I/O errors.
        Err(_) => true,
    }
}

/// Atomically renames `<root>/<legacy>` to `<root>/<current>` in place.
/// Refuses if both exist; succeeds as a no-op if only `<current>` or neither exists.
fn migrate_directory(
    root: &PrivateRoot,
    legacy_name: &str,
    current_name: &str,
) -> Result<(), SupervisorStoreError> {
    let legacy = root.path().join(legacy_name);
    let current = root.path().join(current_name);
    let legacy_meta = match fs::symlink_metadata(&legacy) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(SupervisorStoreError::Io {
                path: legacy,
                source,
            });
        }
    };
    let current_exists = match fs::symlink_metadata(&current) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(SupervisorStoreError::Io {
                path: current,
                source,
            });
        }
    };
    match (legacy_meta, current_exists) {
        (Some(_), true) => Err(SupervisorStoreError::ConflictingMigrationPath { legacy, current }),
        (None, _) => Ok(()),
        (Some(meta), false) => {
            if !meta.file_type().is_dir() {
                return Err(SupervisorStoreError::Io {
                    path: legacy,
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "expected a private directory before .noindex migration",
                    ),
                });
            }
            rename_no_replace(&legacy, &current)
        }
    }
}

fn rename_no_replace(legacy: &Path, current: &Path) -> Result<(), SupervisorStoreError> {
    match rustix::fs::renameat_with(
        rustix::fs::CWD,
        legacy,
        rustix::fs::CWD,
        current,
        rustix::fs::RenameFlags::NOREPLACE,
    ) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::EXIST) => Err(SupervisorStoreError::ConflictingMigrationPath {
            legacy: legacy.to_path_buf(),
            current: current.to_path_buf(),
        }),
        Err(error) => Err(SupervisorStoreError::Io {
            path: PathBuf::from(current),
            source: error.into(),
        }),
    }
}

/// Checks that no conflicting legacy directory exists alongside the current
/// `.noindex` directory on a fresh root initialization.
pub(super) fn check_no_legacy_conflicts(root: &PrivateRoot) -> Result<(), SupervisorStoreError> {
    for (legacy_name, current_name) in [
        (LEGACY_ENGINE_DIRECTORY, ENGINE_DIRECTORY),
        (LEGACY_LOG_DIRECTORY, LOG_DIRECTORY),
    ] {
        let legacy = root.path().join(legacy_name);
        let current = root.path().join(current_name);
        let legacy_exists = fs::symlink_metadata(&legacy).is_ok();
        let current_exists = fs::symlink_metadata(&current).is_ok();
        if legacy_exists && current_exists {
            return Err(SupervisorStoreError::ConflictingMigrationPath { legacy, current });
        }
    }
    Ok(())
}

/// Helper used by tests to run the full `.noindex` + schema-14 upgrade with
/// fault injection at any step.
#[cfg(test)]
pub(super) fn upgrade_root_with_checkpoint(
    root: &PrivateRoot,
    connection: &Connection,
    checkpoint: impl Fn(NoindexMigrationCheckpoint) -> Result<(), SupervisorStoreError>,
) -> Result<(), SupervisorStoreError> {
    let version = super::schema::readable_schema_version(connection)?;
    if version < super::DATABASE_SCHEMA_VERSION {
        let state = super::load_state(connection)?;
        migrate_directories_with_checkpoint(root, &state, &checkpoint)?;
    }
    super::schema::upgrade_schema_with_checkpoint(connection, |point, _| {
        if point == super::schema::MigrationCheckpoint::BeforeCommit {
            checkpoint(NoindexMigrationCheckpoint::BeforeDbCommit)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    use crate::host::path::FileIdentity;
    use crate::state::{
        MINIMUM_STATE_DISK_BYTES, PERSISTED_STATE_SCHEMA_VERSION, StateDiskIdentity, VmPhase,
    };
    use crate::supervisor_store::tests::{tests_support_environment, tests_support_state};
    use crate::supervisor_store::{
        DATABASE_SCHEMA_VERSION, LABELS_SCHEMA_VERSION, SupervisorStore,
    };

    fn private_root() -> (tempfile::TempDir, PrivateRoot) {
        let parent = tempfile::tempdir().unwrap();
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root_path = parent.path().join("native-v1");
        let root = PrivateRoot::create(&root_path).unwrap();
        (parent, root)
    }

    fn schema13_root_with_legacy_layout(
        root: &PrivateRoot,
        env_id: uuid::Uuid,
        runner_process: Option<ProcessIdentity>,
    ) -> Connection {
        // Initialize at current schema, write one environment, then downgrade
        // the DB metadata + owned_objects to exact schema 13 shape.
        let (store, _) = SupervisorStore::open_for_boot(root, "boot-a").unwrap();
        let mut env = tests_support_environment(env_id, runner_process);
        env.docker_disk_bytes = crate::state::MINIMUM_DOCKER_DISK_BYTES;
        let state = tests_support_state(env);
        store.replace_state(&state).unwrap();
        drop(store);

        let conn = Connection::open(root.path().join(super::super::DATABASE_FILE)).unwrap();
        conn.execute(
            "UPDATE owned_objects
             SET relative_path = CAST('engine/' || substr(CAST(relative_path AS TEXT), 16) AS BLOB)
             WHERE substr(relative_path, 1, 15) = X'656E67696E652E6E6F696E6465782F'",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", LABELS_SCHEMA_VERSION)
            .unwrap();

        let engine = root.path().join(LEGACY_ENGINE_DIRECTORY);
        let vms_dir = engine.join("vms");
        let vm_dir = vms_dir.join(env_id.to_string());
        let vm_disks = vm_dir.join("disks");
        fs::create_dir_all(&vm_disks).unwrap();
        for dir in [&engine, &vms_dir, &vm_dir, &vm_disks] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(vm_disks.join("state.raw"), b"state-bytes").unwrap();
        let logs = root.path().join(LEGACY_LOG_DIRECTORY);
        fs::create_dir_all(&logs).unwrap();
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(logs.join("supervisor.log"), b"prior-log\n").unwrap();
        conn
    }

    fn owned_paths(conn: &Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT relative_path FROM owned_objects ORDER BY relative_path")
            .unwrap();
        stmt.query_map([], |row| {
            let bytes: Vec<u8> = row.get(0)?;
            Ok(String::from_utf8(bytes).unwrap())
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    fn schema_version(conn: &Connection) -> i64 {
        conn.pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn interrupted_migration_resumes_cleanly_after_each_step() {
        for fault in [
            NoindexMigrationCheckpoint::AfterEngineMove,
            NoindexMigrationCheckpoint::AfterLogsMove,
            NoindexMigrationCheckpoint::BeforeDbCommit,
        ] {
            let (_parent, root) = private_root();
            let env_id = uuid::Uuid::new_v4();
            let conn = schema13_root_with_legacy_layout(&root, env_id, None);

            let err = upgrade_root_with_checkpoint(&root, &conn, |step| {
                if step == fault {
                    Err(SupervisorStoreError::Stopping)
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert!(matches!(err, SupervisorStoreError::Stopping));

            // Verify partial state matches the exact interruption point.
            assert!(!root.path().join(LEGACY_ENGINE_DIRECTORY).exists());
            assert!(root.path().join(ENGINE_DIRECTORY).is_dir());
            assert_eq!(schema_version(&conn), LABELS_SCHEMA_VERSION);
            match fault {
                NoindexMigrationCheckpoint::AfterEngineMove => {
                    assert!(root.path().join(LEGACY_LOG_DIRECTORY).is_dir());
                    assert!(!root.path().join(LOG_DIRECTORY).exists());
                }
                NoindexMigrationCheckpoint::AfterLogsMove
                | NoindexMigrationCheckpoint::BeforeDbCommit => {
                    assert!(!root.path().join(LEGACY_LOG_DIRECTORY).exists());
                    assert!(root.path().join(LOG_DIRECTORY).is_dir());
                }
            }
            assert!(
                owned_paths(&conn)
                    .iter()
                    .all(|path| path.starts_with("engine/")),
                "DB transaction must not have committed on {fault:?}"
            );

            // Restart without fault: migration finishes cleanly.
            drop(conn);
            let (store, _) = SupervisorStore::open_for_boot(&root, "boot-a").unwrap();
            assert_eq!(schema_version(&store.connection), DATABASE_SCHEMA_VERSION);
            assert!(!root.path().join(LEGACY_ENGINE_DIRECTORY).exists());
            assert!(!root.path().join(LEGACY_LOG_DIRECTORY).exists());
            assert_eq!(
                fs::read(
                    root.path()
                        .join(ENGINE_DIRECTORY)
                        .join("vms")
                        .join(env_id.to_string())
                        .join("disks/state.raw")
                )
                .unwrap(),
                b"state-bytes"
            );
            assert_eq!(
                fs::read(root.path().join(LOG_DIRECTORY).join("supervisor.log")).unwrap(),
                b"prior-log\n"
            );
            let paths = owned_paths(&store.connection);
            assert!(
                paths.iter().all(|path| path.starts_with("engine.noindex/")),
                "{paths:?}"
            );
        }
    }

    #[test]
    fn migration_refuses_when_both_old_and_new_names_exist_without_deleting_either() {
        for (legacy_name, current_name) in [
            (LEGACY_ENGINE_DIRECTORY, ENGINE_DIRECTORY),
            (LEGACY_LOG_DIRECTORY, LOG_DIRECTORY),
        ] {
            let (_parent, root) = private_root();
            let env_id = uuid::Uuid::new_v4();
            let conn = schema13_root_with_legacy_layout(&root, env_id, None);
            drop(conn);

            let conflict = root.path().join(current_name);
            fs::create_dir(&conflict).unwrap();
            fs::set_permissions(&conflict, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(conflict.join("marker"), b"keep").unwrap();

            let err = SupervisorStore::open_for_boot(&root, "boot-a").unwrap_err();
            let message = err.to_string();
            assert!(
                matches!(err, SupervisorStoreError::ConflictingMigrationPath { .. }),
                "{message}"
            );
            assert!(
                message.contains(&root.path().join(legacy_name).display().to_string()),
                "{message}"
            );
            assert!(
                message.contains(&conflict.display().to_string()),
                "{message}"
            );
            // Neither directory was deleted.
            assert!(root.path().join(legacy_name).is_dir());
            assert_eq!(fs::read(conflict.join("marker")).unwrap(), b"keep");
        }
    }

    #[test]
    fn migration_refuses_while_runner_or_vmm_is_alive_and_succeeds_once_stopped() {
        // Case 1: live runner recorded in supervisor.db.
        {
            let (_parent, root) = private_root();
            let env_id = uuid::Uuid::new_v4();
            let mut child = crate::test_child("/bin/sleep").arg("60").spawn().unwrap();
            let identity = ProcessIdentity::capture(child.id()).unwrap();
            let conn = schema13_root_with_legacy_layout(&root, env_id, Some(identity));
            drop(conn);

            let err = SupervisorStore::open_for_boot(&root, "boot-a").unwrap_err();
            assert!(
                matches!(err, SupervisorStoreError::LiveProcessBlocksMigration { .. }),
                "{err}"
            );
            assert!(root.path().join(LEGACY_ENGINE_DIRECTORY).is_dir());
            assert!(!root.path().join(ENGINE_DIRECTORY).exists());

            let _ = child.kill();
            let _ = child.wait();

            let (store, _) = SupervisorStore::open_for_boot(&root, "boot-a").unwrap();
            assert_eq!(schema_version(&store.connection), DATABASE_SCHEMA_VERSION);
            assert!(root.path().join(ENGINE_DIRECTORY).is_dir());
            assert!(root.path().join(LOG_DIRECTORY).is_dir());
        }

        // Case 2: live VMM recorded in engine/vms/<id>/state.json.
        {
            let (_parent, root) = private_root();
            let env_id = uuid::Uuid::new_v4();
            let conn = schema13_root_with_legacy_layout(&root, env_id, None);
            drop(conn);

            let mut child = crate::test_child("/bin/sleep").arg("60").spawn().unwrap();
            let identity = ProcessIdentity::capture(child.id()).unwrap();
            let vm_dir = root
                .path()
                .join(LEGACY_ENGINE_DIRECTORY)
                .join("vms")
                .join(env_id.to_string());
            let persisted = PersistedVmState {
                schema_version: PERSISTED_STATE_SCHEMA_VERSION,
                vm_id: env_id,
                generation: 1,
                intercept: false,
                vsock_cid: 3,
                daemon_vsock_port: 9000,
                phase: VmPhase::Starting,
                process: identity,
                state_disk: StateDiskIdentity {
                    file: FileIdentity {
                        device: 1,
                        inode: 1,
                        size: MINIMUM_STATE_DISK_BYTES,
                        mode: 0o100600,
                        uid: crate::host::path::current_uid(),
                        links: 1,
                        pin: Default::default(),
                    },
                    filesystem_uuid: uuid::Uuid::new_v4(),
                },
                docker_disk: None,
                root_generation: None,
                root_disk: None,
                unified_disk: false,
                cw_runtime_disk: None,
                cw_runtime_moved_from_generation: None,
                api_socket: None,
                vsock_socket: None,
            };
            persisted.write_atomic(&vm_dir.join("state.json")).unwrap();

            let err = SupervisorStore::open_for_boot(&root, "boot-a").unwrap_err();
            assert!(
                matches!(err, SupervisorStoreError::LiveProcessBlocksMigration { .. }),
                "{err}"
            );
            assert!(root.path().join(LEGACY_ENGINE_DIRECTORY).is_dir());
            assert!(!root.path().join(ENGINE_DIRECTORY).exists());

            let _ = child.kill();
            let _ = child.wait();

            let (store, _) = SupervisorStore::open_for_boot(&root, "boot-a").unwrap();
            assert_eq!(schema_version(&store.connection), DATABASE_SCHEMA_VERSION);
            assert!(root.path().join(ENGINE_DIRECTORY).is_dir());
        }
    }

    #[test]
    fn schema13_validator_refuses_migrated_schema14_database() {
        let (_parent, root) = private_root();
        let (store, _) = SupervisorStore::open_for_boot(&root, "boot-a").unwrap();
        assert_eq!(schema_version(&store.connection), DATABASE_SCHEMA_VERSION);
        assert!(matches!(
            super::super::schema::validate_schema_version_for_test(
                &store.connection,
                LABELS_SCHEMA_VERSION,
            ),
            Err(SupervisorStoreError::UnsupportedSchema {
                schema_version: DATABASE_SCHEMA_VERSION,
                ..
            })
        ));
    }
}
