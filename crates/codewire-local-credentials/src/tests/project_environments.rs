//! Schema 8 to 9 upgrade, project-environment CRUD, resolution precedence,
//! bound-secret projection/lease, and RPC round-trip (#6314).

use codewire_access::{
    EnvironmentId, SecretKind, SecretSlot, StoredBinding, StoredPresentation,
    local_project_environment_path,
};
use codewire_workload_secrets::{ProjectionContext, ProjectionRecipient};

use super::*;

/// Give a schema 9 store schema 8's `workload_secrets` (no project
/// environments), keeping every user and project secret row intact.
pub(super) fn downgrade_to_schema_eight(connection: &Connection) {
    super::bound_credentials::downgrade_to_schema_nine(connection);
    connection
        .pragma_update(None, "foreign_keys", false)
        .expect("disable foreign keys for fixture downgrade");
    connection
        .execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE workload_secrets_schema_8(
               id TEXT PRIMARY KEY NOT NULL,
               scope_kind TEXT NOT NULL CHECK(scope_kind IN ('user', 'project')),
               scope_id TEXT NOT NULL,
               project_id TEXT NULL,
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
               CHECK((scope_kind = 'user' AND project_id IS NULL) OR
                     (scope_kind = 'project' AND project_id = scope_id)),
               FOREIGN KEY(project_id) REFERENCES secret_projects(id) ON DELETE RESTRICT
             ) STRICT;
             INSERT INTO workload_secrets_schema_8(
               id, scope_kind, scope_id, project_id, key, material_generation,
               protected_entry_id, material_state, created_at_unix_ms, updated_at_unix_ms,
               binding_id, binding_generation, binding
             )
             SELECT id, scope_kind, scope_id, project_id, key, material_generation,
                    protected_entry_id, material_state, created_at_unix_ms, updated_at_unix_ms,
                    binding_id, binding_generation, binding
             FROM workload_secrets;
             DROP TABLE workload_secrets;
             ALTER TABLE workload_secrets_schema_8 RENAME TO workload_secrets;
             CREATE INDEX workload_secrets_scope
               ON workload_secrets(scope_kind, scope_id, key);
             DROP TABLE secret_project_environments;
             PRAGMA user_version = 8;
             COMMIT;",
        )
        .expect("construct exact schema-eight fixture");
    connection
        .pragma_update(None, "foreign_keys", true)
        .expect("restore foreign keys after fixture downgrade");
}

fn open_builtin(
    root: &std::path::Path,
    store: &TestProtectedStore,
) -> LocalCredentialAuthority<TestProtectedStore> {
    LocalCredentialAuthority::open(
        root,
        store.clone(),
        codewire_access::builtin_provider_catalog(),
    )
    .expect("open authority")
}

fn user_version(connection: &Connection) -> i64 {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version")
}

fn secret_rows(connection: &Connection) -> Vec<String> {
    let mut statement = connection
        .prepare(
            "SELECT id || scope_kind || scope_id || key || material_generation ||
                    protected_entry_id || material_state || updated_at_unix_ms ||
                    COALESCE(binding_id, '') || binding_generation || COALESCE(binding, '')
             FROM workload_secrets ORDER BY id",
        )
        .expect("prepare rows");
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .expect("rows")
        .map(|row| row.expect("row"))
        .collect()
}

fn value(value: &str) -> ProtectedValue {
    ProtectedValue::from_slice(value.as_bytes()).expect("synthetic value")
}

fn schema_eight_store(root: &std::path::Path, store: &TestProtectedStore) -> uuid::Uuid {
    let authority = open_builtin(root, store);
    authority
        .set_user_workload_secret("DATABASE_URL", value("synthetic-user"))
        .expect("user secret");
    let project = authority
        .create_secret_project("myapp")
        .expect("secret project");
    authority
        .write_project_workload_secret(
            project.id,
            "STRIPE_KEY",
            Some(value("synthetic-project")),
            BindingWrite::Bind(StoredBinding {
                hosts: vec!["api.stripe.com".into()],
                presentation: StoredPresentation::Header {
                    headers: vec!["Authorization".into()],
                    scheme: Some("Bearer".into()),
                },
                prefix: Some("sk_test_".into()),
                preset: None,
            }),
            true,
        )
        .expect("bound project secret");
    drop(authority);
    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open database");
    downgrade_to_schema_eight(&connection);
    assert!(!has_project_environments_schema(&connection).unwrap());
    project.id
}

#[test]
fn schema_eight_becomes_nine_preserving_secrets_and_bindings_with_zero_environments() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let project_id = schema_eight_store(&root, &store);
    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open database");
    let before = secret_rows(&connection);
    assert_eq!(before.len(), 2);
    drop(connection);

    for _ in 0..2 {
        let authority = open_builtin(&root, &store);
        let projects = authority.list_secret_projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].environment_count, 0);
        assert!(
            authority
                .list_secret_project_environments(project_id)
                .unwrap()
                .is_empty()
        );
        let listed = authority.list_project_workload_secrets(project_id).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "STRIPE_KEY");
        assert_eq!(listed[0].binding_generation, 1);
        drop(authority);
        let connection = Connection::open(root.join(DATABASE_FILE)).expect("open database");
        assert_eq!(user_version(&connection), DATABASE_SCHEMA_VERSION);
        assert!(has_project_environments_schema(&connection).unwrap());
        assert_eq!(secret_rows(&connection), before);
    }

    // An upgraded project creates environments and environment-scoped secrets.
    let authority = open_builtin(&root, &store);
    let prod = authority
        .create_secret_project_environment(project_id, "prod")
        .expect("create prod env");
    assert_eq!(prod.name, "prod");
    assert_eq!(prod.secret_count, 0);
    authority
        .set_project_environment_workload_secret(project_id, prod.id, "DB_URL", value("prod-db"))
        .expect("set env secret");
    let projects = authority.list_secret_projects().unwrap();
    assert_eq!(projects[0].environment_count, 1);
}

#[test]
fn a_schema_eight_upgrade_that_fails_leaves_schema_eight() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    schema_eight_store(&root, &store);
    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open database");
    connection
        .execute_batch("CREATE TABLE secret_project_environments(id TEXT PRIMARY KEY);")
        .expect("stray table blocks upgrade");
    let before = secret_rows(&connection);
    drop(connection);

    for _ in 0..2 {
        assert!(
            LocalCredentialAuthority::open(
                &root,
                store.clone(),
                codewire_access::builtin_provider_catalog(),
            )
            .is_err()
        );
        let connection = Connection::open(root.join(DATABASE_FILE)).expect("open database");
        assert_eq!(
            user_version(&connection),
            SECRET_BINDINGS_DATABASE_SCHEMA_VERSION
        );
        assert_eq!(secret_rows(&connection), before);
    }
}

#[test]
fn schema_nine_without_project_environments_schema_is_refused() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    schema_eight_store(&root, &store);
    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open database");
    connection
        .pragma_update(None, "user_version", DATABASE_SCHEMA_VERSION)
        .expect("claim schema 9");
    drop(connection);
    assert!(matches!(
        LocalCredentialAuthority::open(&root, store, codewire_access::builtin_provider_catalog()),
        Err(LocalCredentialError::InvalidDatabase)
    ));
}

#[test]
fn project_environment_crud_precedence_and_bound_projection_work_end_to_end() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let authority = open_builtin(&root, &store);

    let project = authority.create_secret_project("myapp").unwrap();
    let prod = authority
        .create_secret_project_environment(project.id, "prod")
        .unwrap();
    assert_eq!(
        authority.create_secret_project_environment(project.id, "-bad"),
        Err(LocalCredentialError::InvalidWorkloadSecret)
    );
    assert_eq!(
        authority.create_secret_project_environment(project.id, "bad/name"),
        Err(LocalCredentialError::InvalidWorkloadSecret)
    );
    assert_eq!(
        authority.create_secret_project_environment(project.id, "PROD"),
        Err(LocalCredentialError::AlreadyExists)
    );
    assert_eq!(
        authority.create_secret_project_environment(project.id, "prod"),
        Err(LocalCredentialError::AlreadyExists)
    );

    // Project defaults, prod overrides, user overrides, explicit overrides.
    authority
        .set_project_workload_secret(project.id, "PROJECT_ONLY", value("from-project"))
        .unwrap();
    authority
        .set_project_workload_secret(project.id, "DB_URL", value("project-db"))
        .unwrap();
    authority
        .set_project_environment_workload_secret(project.id, prod.id, "DB_URL", value("prod-db"))
        .unwrap();
    authority
        .set_project_environment_workload_secret(
            project.id,
            prod.id,
            "USER_WINS",
            value("prod-user-wins"),
        )
        .unwrap();
    authority
        .write_project_environment_workload_secret(
            project.id,
            prod.id,
            "STRIPE_KEY",
            Some(value("sk_live_synthetic_value")),
            BindingWrite::Bind(StoredBinding {
                hosts: vec!["api.stripe.com".into()],
                presentation: StoredPresentation::Header {
                    headers: vec!["Authorization".into()],
                    scheme: Some("Bearer".into()),
                },
                prefix: Some("sk_live_".into()),
                preset: None,
            }),
            true,
        )
        .unwrap();
    authority
        .set_user_workload_secret("USER_WINS", value("from-user"))
        .unwrap();

    // Resolution preview precedence: Project < ProjectEnvironment < User < ExplicitEnvironment.
    let resolved = authority
        .resolve_workload_secret_metadata(&WorkloadSecretSelection {
            organization: false,
            project: Some("myapp".into()),
            project_environment: Some("prod".into()),
            user: true,
            explicit_environment_keys: BTreeSet::from(["PROJECT_ONLY".into()]),
        })
        .unwrap();
    assert_eq!(
        resolved,
        vec![
            ResolvedWorkloadSecretMetadata {
                key: "DB_URL".into(),
                source: WorkloadSecretSource::ProjectEnvironment,
                overridden_sources: vec![WorkloadSecretSource::Project],
            },
            ResolvedWorkloadSecretMetadata {
                key: "PROJECT_ONLY".into(),
                source: WorkloadSecretSource::ExplicitEnvironment,
                overridden_sources: vec![WorkloadSecretSource::Project],
            },
            ResolvedWorkloadSecretMetadata {
                key: "STRIPE_KEY".into(),
                source: WorkloadSecretSource::ProjectEnvironment,
                overridden_sources: vec![],
            },
            ResolvedWorkloadSecretMetadata {
                key: "USER_WINS".into(),
                source: WorkloadSecretSource::User,
                overridden_sources: vec![WorkloadSecretSource::ProjectEnvironment],
            },
        ]
    );
    // Selection with project_environment without project is rejected.
    assert_eq!(
        authority.resolve_workload_secret_metadata(&WorkloadSecretSelection {
            project_environment: Some("prod".into()),
            ..WorkloadSecretSelection::default()
        }),
        Err(LocalCredentialError::InvalidWorkloadSecret)
    );

    // Boot bound-secret record, projection sealing, and lease reread.
    let selection = LocalLaunchSecretSelection {
        project_id: Some(project.id),
        project_environment_id: Some(prod.id),
        user: true,
        overridden_keys: BTreeSet::new(),
        reserved_keys: BTreeSet::new(),
    };
    let record = authority.record_boot_bound_secrets(&selection).unwrap();
    assert_eq!(record.len(), 1);
    assert_eq!(
        record[0].path,
        local_project_environment_path(&prod.id.to_string())
    );
    assert_eq!(record[0].key, "STRIPE_KEY");

    let env_id = Uuid::new_v4();
    let context = ProjectionContext {
        environment_id: *env_id.as_bytes(),
        operation_generation: 1,
        selection_sha256: [7; 32],
        deadline_unix_ms: crate::unix_millis().unwrap() + 30_000,
    };
    let recipient = ProjectionRecipient::new();
    let sealed = authority
        .seal_workload_projection(&selection, Some(&record), &context, recipient.public_key())
        .unwrap();
    let opened = recipient
        .open(&sealed, &context, crate::unix_millis().unwrap())
        .unwrap();
    let entries: BTreeMap<String, String> = opened
        .entries()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    assert_eq!(entries.get("DB_URL").unwrap(), "prod-db");
    assert_eq!(entries.get("PROJECT_ONLY").unwrap(), "from-project");
    assert_eq!(entries.get("USER_WINS").unwrap(), "from-user");
    let stripe_projected = entries.get("STRIPE_KEY").unwrap().as_str();
    assert!(stripe_projected.starts_with("sk_live_"));
    assert_ne!(stripe_projected, "sk_live_synthetic_value");

    // Placeholder matches the `project-environment` slot derivation and lease returns real value.
    let grants = authority
        .bound_secret_grants(
            &selection,
            &record,
            &EnvironmentId::parse(env_id.to_string()).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].placeholder.as_str(), stripe_projected);
    let slot = SecretSlot::new(
        SecretKind::ProjectEnvironment,
        &prod.id.to_string(),
        "STRIPE_KEY",
    )
    .unwrap();
    assert_eq!(
        SecretSlot::for_local_path(&record[0].path, &record[0].key).unwrap(),
        slot
    );
    let lease = authority
        .lease_bound_secret(&selection, &record[0], "api.stripe.com", true)
        .unwrap()
        .unwrap();
    assert_eq!(
        lease.value.as_ref().unwrap().as_slice(),
        b"sk_live_synthetic_value"
    );
    assert_eq!(
        authority
            .lease_bound_secret(&selection, &record[0], "evil.example.com", true)
            .unwrap()
            .unwrap_err(),
        BoundSecretLeaseRefusal::NotBoundToHost
    );

    // Rename environment keeps its id and secrets.
    let renamed = authority
        .rename_secret_project_environment(project.id, prod.id, "production")
        .unwrap();
    assert_eq!(renamed.id, prod.id);
    assert_eq!(renamed.name, "production");
    assert_eq!(renamed.secret_count, 3);

    // Deleting the environment removes its secrets and makes projection fail closed.
    authority
        .delete_secret_project_environment(project.id, prod.id)
        .unwrap();
    assert_eq!(
        authority.record_boot_bound_secrets(&selection),
        Err(LocalCredentialError::SecretProjectEnvironmentNotFound)
    );
    assert_eq!(
        authority
            .list_project_workload_secrets(project.id)
            .unwrap()
            .len(),
        2
    );

    // Deleting a project with an environment and secrets cleans everything cleanly.
    let stg = authority
        .create_secret_project_environment(project.id, "stg")
        .unwrap();
    authority
        .set_project_environment_workload_secret(project.id, stg.id, "STG_ONLY", value("stg"))
        .unwrap();
    authority.delete_secret_project(project.id).unwrap();
    assert!(authority.list_secret_projects().unwrap().is_empty());
}
