//! Schema 9 to 10 upgrade, local host-bound credential enrollment, rotation,
//! delete gate, and profile `bound_entries` conflict validation (#5043).

use codewire_access::{BoundCredentialSlot, StoredBoundCredentialBinding, StoredPresentation};

use super::*;

/// Give a schema 10 store schema 9's `credentials` table (no `bound_binding`
/// column), keeping every non-bound credential row intact.
pub(super) fn downgrade_to_schema_nine(connection: &Connection) {
    connection
        .pragma_update(None, "foreign_keys", false)
        .expect("disable foreign keys for fixture downgrade");
    connection
        .execute_batch(&format!(
            "BEGIN IMMEDIATE;
             CREATE TABLE credentials_schema_9(
               id TEXT PRIMARY KEY NOT NULL,
               provider TEXT NOT NULL,
               authentication_kind TEXT NOT NULL,
               display_name TEXT NOT NULL COLLATE NOCASE,
               account_hint TEXT NULL,
               ssh_public_key_openssh TEXT NULL,
               ssh_public_key_fingerprint TEXT NULL
                 CHECK((ssh_public_key_openssh IS NULL) = (ssh_public_key_fingerprint IS NULL)),
               status TEXT NOT NULL CHECK(status IN ('active', 'expired', 'refresh_failed', 'revoked')),
               expires_at_unix INTEGER NULL CHECK(expires_at_unix IS NULL OR expires_at_unix >= 0),
               revocation_generation INTEGER NOT NULL CHECK(revocation_generation > 0),
               material_generation INTEGER NOT NULL CHECK(material_generation > 0),
               protected_entry_id TEXT NOT NULL UNIQUE,
               store_persistence TEXT NOT NULL CHECK(store_persistence IN ('operating_system', 'process_lifetime')),
               material_state TEXT NOT NULL CHECK(material_state IN ('pending_write', 'ready', 'pending_delete')),
               created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms >= 0),
               updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms >= created_at_unix_ms),
               UNIQUE(provider, display_name COLLATE NOCASE)
             ) STRICT;
             INSERT INTO credentials_schema_9(
               id, provider, authentication_kind, display_name, account_hint,
               ssh_public_key_openssh, ssh_public_key_fingerprint, status, expires_at_unix,
               revocation_generation, material_generation, protected_entry_id,
               store_persistence, material_state, created_at_unix_ms, updated_at_unix_ms
             )
             SELECT id, provider, authentication_kind, display_name, account_hint,
                    ssh_public_key_openssh, ssh_public_key_fingerprint, status, expires_at_unix,
                    revocation_generation, material_generation, protected_entry_id,
                    store_persistence, material_state, created_at_unix_ms, updated_at_unix_ms
             FROM credentials;
             DROP TABLE credentials;
             ALTER TABLE credentials_schema_9 RENAME TO credentials;
             {GITHUB_SINGLETON_INDEX}
             PRAGMA user_version = 9;
             COMMIT;"
        ))
        .expect("construct exact schema-nine fixture");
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

fn header_binding(host: &str) -> StoredBoundCredentialBinding {
    StoredBoundCredentialBinding {
        hosts: vec![host.to_owned()],
        presentation: StoredPresentation::Header {
            headers: vec!["Authorization".to_owned()],
            scheme: Some("Bearer".to_owned()),
        },
        env_var: Some("VENDOR_TOKEN".to_owned()),
        prefix: Some("vt_".to_owned()),
    }
}

fn basic_binding(host: &str, username: &str) -> StoredBoundCredentialBinding {
    StoredBoundCredentialBinding {
        hosts: vec![host.to_owned()],
        presentation: StoredPresentation::Basic {
            username: username.to_owned(),
        },
        env_var: None,
        prefix: None,
    }
}

#[test]
fn schema_nine_upgrades_to_ten_preserving_rows_and_refuses_missing_column() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);

    let authority = open_builtin(&root, &store);
    let openai = authority
        .add_credential(
            NewCredential {
                provider: provider("openai"),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "shared-name".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            material(b"sk-synthetic-openai"),
        )
        .expect("openai key");
    drop(authority);

    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open db");
    downgrade_to_schema_nine(&connection);
    assert!(!has_bound_binding_column(&connection).unwrap());
    // Claiming schema 10 without the bound_binding column must fail closed.
    connection
        .pragma_update(None, "user_version", DATABASE_SCHEMA_VERSION)
        .expect("claim schema 10");
    drop(connection);
    assert!(matches!(
        LocalCredentialAuthority::open(
            &root,
            store.clone(),
            codewire_access::builtin_provider_catalog()
        ),
        Err(LocalCredentialError::InvalidDatabase)
    ));

    // Restore user_version = 9 and verify atomic upgrade to schema 10.
    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open db");
    connection
        .pragma_update(
            None,
            "user_version",
            PROJECT_ENVIRONMENTS_DATABASE_SCHEMA_VERSION,
        )
        .expect("restore schema 9");
    drop(connection);

    let authority = open_builtin(&root, &store);
    let preserved = authority
        .get_credential(&openai.metadata.id)
        .expect("existing credential kept");
    assert_eq!(preserved.metadata.bound_binding, None);
    let connection = Connection::open(root.join(DATABASE_FILE)).expect("open db");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, DATABASE_SCHEMA_VERSION);
    assert!(has_bound_binding_column(&connection).unwrap());
    drop(connection);

    // Enrolling a bound credential with the same display name as the OpenAI
    // key succeeds (names are unique per provider) and persists bound_binding.
    let bound = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "shared-name".into(),
                binding: header_binding("API.Vendor.Example.COM"),
                expires_at_unix: None,
            },
            material(b"synthetic-vendor-bearer-token"),
        )
        .expect("enroll bound credential");
    assert_eq!(bound.metadata.provider.as_str(), "bound");
    assert_eq!(
        bound.metadata.authentication_kind,
        CredentialAuthKind::AccessToken
    );
    let stored = bound
        .metadata
        .bound_binding
        .as_ref()
        .expect("bound_binding persisted");
    assert_eq!(stored.hosts, vec!["api.vendor.example.com"]);
    assert_eq!(stored.env_var.as_deref(), Some("VENDOR_TOKEN"));
    assert_eq!(stored.prefix.as_deref(), Some("vt_"));
}

#[test]
fn add_bound_enforces_validation_and_rejects_generic_add_path() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let authority = open_builtin(&root, &store);

    // Generic add_credential must reject provider "bound".
    let err = authority
        .add_credential(
            NewCredential {
                provider: provider("bound"),
                authentication_kind: CredentialAuthKind::AccessToken,
                display_name: "wrong-path".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            material(b"synthetic-token"),
        )
        .unwrap_err();
    assert_eq!(err, LocalCredentialError::BoundCredentialRequiresEnrollment);

    // Wildcard host refused.
    assert!(
        authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "wildcard".into(),
                    binding: header_binding("*.vendor.example.com"),
                    expires_at_unix: None,
                },
                material(b"synthetic-token"),
            )
            .is_err()
    );
    // Built-in provider host refused.
    assert!(
        authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "provider-host".into(),
                    binding: header_binding("api.anthropic.com"),
                    expires_at_unix: None,
                },
                material(b"synthetic-token"),
            )
            .is_err()
    );
    // Past expiry refused.
    assert!(
        authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "expired".into(),
                    binding: header_binding("api.vendor.example.com"),
                    expires_at_unix: Some(1),
                },
                material(b"synthetic-token"),
            )
            .is_err()
    );
    // Non-printable token value refused without leaving any row.
    assert!(
        authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "bad-value".into(),
                    binding: header_binding("api.vendor.example.com"),
                    expires_at_unix: None,
                },
                material(b"token\nwith-newline"),
            )
            .is_err()
    );
    assert!(authority.list_credentials().unwrap().is_empty());
}

#[test]
fn bound_profile_entries_support_forge_pair_reject_conflicts_and_gate_deletion() {
    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let authority = open_builtin(&root, &store);

    let forge_api = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "forge-api".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["forge.example.com".into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["Authorization".into()],
                        scheme: Some("token".into()),
                    },
                    env_var: Some("FORGE_API_TOKEN".into()),
                    prefix: None,
                },
                expires_at_unix: None,
            },
            material(b"synthetic-forge-api-token"),
        )
        .expect("forge api");
    let forge_git = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "forge-git".into(),
                binding: basic_binding("forge.example.com", "forge-bot"),
                expires_at_unix: None,
            },
            material(b"synthetic-forge-git-token"),
        )
        .expect("forge git");
    let conflicting_header = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "forge-api-dup".into(),
                binding: header_binding("forge.example.com"),
                expires_at_unix: None,
            },
            material(b"synthetic-dup-token"),
        )
        .expect("conflicting header");
    let openai = authority
        .add_credential(
            NewCredential {
                provider: provider("openai"),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "openai-key".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            material(b"sk-synthetic-openai"),
        )
        .expect("openai");

    // Forge pair (header + basic on same host) alongside a fixed provider slot.
    let fixed = BTreeMap::from([(CapabilitySlot::openai(), openai.metadata.id.clone())]);
    let pair = BTreeMap::from([
        (
            BoundCredentialSlot::new(forge_api.metadata.id.clone()),
            forge_api.metadata.id.clone(),
        ),
        (
            BoundCredentialSlot::new(forge_git.metadata.id.clone()),
            forge_git.metadata.id.clone(),
        ),
    ]);
    let profile = authority
        .create_profile_with_bound(
            AccessProfileName::parse("forge").unwrap(),
            fixed.clone(),
            pair.clone(),
        )
        .expect("create profile with forge pair");
    assert_eq!(profile.profile.entries, fixed);
    assert_eq!(profile.profile.bound_entries, pair);

    // Reloading profile and revision preserves both entries and bound_entries.
    let reloaded = authority.get_profile(&profile.profile.id).unwrap();
    assert_eq!(reloaded.profile.entries, fixed);
    assert_eq!(reloaded.profile.bound_entries, pair);
    let rev1 = authority
        .get_profile_revision(&profile.profile.id, 1)
        .unwrap();
    assert_eq!(rev1.profile.bound_entries, pair);

    // Selecting a second header credential on the same host is refused.
    let mut conflicting = pair.clone();
    conflicting.insert(
        BoundCredentialSlot::new(conflicting_header.metadata.id.clone()),
        conflicting_header.metadata.id.clone(),
    );
    assert!(
        authority
            .update_profile_with_bound(&profile.profile.id, 1, fixed.clone(), conflicting)
            .is_err()
    );

    // Rotation validates token bytes, keeps bound_binding unchanged, and bumps
    // revocation_generation.
    assert!(
        authority
            .rotate_credential_material(
                &forge_api.metadata.id,
                1,
                material(b"bad\r\ntoken"),
                None,
                None,
            )
            .is_err()
    );
    let rotated = authority
        .rotate_credential_material(
            &forge_api.metadata.id,
            1,
            material(b"synthetic-forge-api-token-v2"),
            None,
            None,
        )
        .expect("rotate bound credential");
    assert_eq!(rotated.metadata.revocation_generation, 2);
    assert_eq!(
        rotated.metadata.bound_binding,
        forge_api.metadata.bound_binding
    );
    assert_eq!(
        authority
            .credential_material_for_test(&forge_api.metadata.id)
            .unwrap()
            .expose_secret(),
        b"synthetic-forge-api-token-v2"
    );

    // Deleting a bound credential succeeds even while a local VM is bound to a
    // profile revision selecting it, detaching it from the profile's current
    // revision while keeping remaining credentials working on the bound VM (#7819).
    let vm_env = EnvironmentId::parse("local-bound-vm-env").expect("env id");
    let vm_binding = EnvironmentAccessBinding {
        environment_id: vm_env.clone(),
        profile_id: profile.profile.id.clone(),
        profile_revision: 1,
    };
    authority
        .create_environment_access_binding(vm_binding.clone())
        .expect("bind local vm");
    authority
        .delete_credential(&forge_api.metadata.id)
        .expect("delete bound credential while VM is bound");
    assert_eq!(
        authority.get_credential(&forge_api.metadata.id),
        Err(LocalCredentialError::CredentialNotFound)
    );
    let only_git = BTreeMap::from([(
        BoundCredentialSlot::new(forge_git.metadata.id.clone()),
        forge_git.metadata.id.clone(),
    )]);
    let after_first_delete = authority
        .get_profile(&profile.profile.id)
        .expect("profile survives");
    assert_eq!(after_first_delete.profile.revision, 2);
    assert_eq!(after_first_delete.profile.entries, fixed);
    assert_eq!(after_first_delete.profile.bound_entries, only_git);
    // Bound VM on revision 1 still evaluates cleanly: forge_git and openai stay
    // granted, while deleted forge_api is omitted and refused at lease time.
    let available = authority
        .evaluate_selected_bound_credential_grants(&vm_env, 1, Some(&vm_binding))
        .expect("evaluate bound grants after delete");
    assert_eq!(available.grants.len(), 1);
    assert_eq!(available.grants[0].credential_id, forge_git.metadata.id);
    assert_eq!(
        authority
            .admit_bound_credential_lease(
                &vm_env,
                Some(&vm_binding),
                &forge_api.metadata.id,
                "api.forge.example.com",
            )
            .expect("lease admission check"),
        Err(crate::BoundCredentialLeaseRefusal::Revoked)
    );

    // Deleting forge_git also succeeds while the VM is still bound, detaching
    // its bound entry into revision 3 while keeping fixed slots (#7263, #7819).
    authority
        .delete_credential(&forge_git.metadata.id)
        .expect("delete second bound credential while VM is bound");
    let detached = authority
        .get_profile(&profile.profile.id)
        .expect("profile survives");
    assert_eq!(detached.profile.revision, 3);
    assert_eq!(detached.profile.entries, fixed);
    assert!(detached.profile.bound_entries.is_empty());
}
