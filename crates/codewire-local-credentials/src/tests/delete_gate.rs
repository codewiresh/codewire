use super::*;

/// A delete's revoke (#6128, #7263, #7819) succeeds even while a local VM is
/// bound to a profile revision selecting the credential: current profiles are
/// detached atomically, the credential is revoked and moved out of `ready`,
/// the provider's read sees that generation, the bound VM immediately stops
/// receiving the deleted credential without crashing, and delete finishes it.
#[test]
fn a_revoke_for_delete_detaches_profiles_and_revokes_even_when_vm_is_bound() {
    let temp = TempDir::new().expect("temporary directory");
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let authority = LocalCredentialAuthority::open(&authority_root(&temp), store, catalog())
        .expect("open authority");
    let first = authority
        .add_credential(new_credential("first"), material(b"first-token"))
        .expect("add first credential");
    let second = authority
        .add_credential(new_credential("second"), material(b"second-token"))
        .expect("add second credential");
    let profile = authority
        .create_profile(
            AccessProfileName::parse("work").expect("profile name"),
            profile_entries(&first.metadata.id),
        )
        .expect("create profile");

    // Bind a VM to revision 1 selecting `first`.
    let environment_id = environment("env-one");
    authority
        .create_environment_access_binding(EnvironmentAccessBinding {
            environment_id: environment_id.clone(),
            profile_id: profile.profile.id.clone(),
            profile_revision: profile.profile.revision,
        })
        .expect("create binding");

    // Deleting `first` succeeds immediately while the VM is bound, detaching
    // `work`'s current revision and revoking `first`.
    let (record, generation, was_active) = authority
        .revoke_for_delete(&first.metadata.id)
        .expect("revoke for delete while bound");
    assert_eq!(record.metadata.status, CredentialStatus::Revoked);
    assert!(was_active);
    assert_eq!(generation, Some(1));
    let detached = authority
        .get_profile(&profile.profile.id)
        .expect("profile survives");
    assert_eq!(detached.profile.revision, 2);
    assert!(detached.profile.entries.is_empty());
    // The bound VM immediately receives no grant for the deleted credential
    // without failing runtime evaluation (#7819).
    let grants = authority
        .evaluate_environment_grants(&environment_id, 1)
        .expect("evaluate grants after bound credential delete");
    assert!(grants.is_empty());
    // No profile can take it up now.
    assert!(
        authority
            .update_profile(
                &profile.profile.id,
                detached.profile.revision,
                profile_entries(&first.metadata.id),
            )
            .is_err()
    );
    // Re-updating the profile with `second` still works.
    let updated = authority
        .update_profile(
            &profile.profile.id,
            detached.profile.revision,
            profile_entries(&second.metadata.id),
        )
        .expect("update profile with second");
    assert_eq!(updated.profile.revision, 3);
    // The provider's read sees the delete's generation, and only that.
    assert_eq!(
        authority
            .deleting_lease_material(&first.metadata.id, 1)
            .expect("deleting material")
            .expose_secret(),
        b"first-token"
    );
    assert_eq!(
        authority
            .executor_lease_material(&first.metadata.id, 1, CredentialStatus::Revoked)
            .map(|_| ()),
        Err(LocalCredentialError::CredentialUnavailable)
    );
    // A second revoke for delete finds it already marked, and changes nothing.
    assert!(authority.revoke_for_delete(&first.metadata.id).is_err());
    authority
        .delete_credential(&first.metadata.id)
        .expect("delete finishes it");
    assert!(authority.get_credential(&first.metadata.id).is_err());
    assert_eq!(
        authority
            .get_credential(&second.metadata.id)
            .expect("second stays")
            .metadata
            .status,
        CredentialStatus::Active
    );

    // Once no VM is bound to a revision selecting `second`, `revoke_for_delete`
    // detaches it from `work` (advancing `work` to revision 3 without it) (#7263).
    authority
        .delete_environment_access_binding(
            &environment_id,
            &profile.profile.id,
            updated.profile.revision,
        )
        .expect("delete binding");
    authority
        .revoke_for_delete(&second.metadata.id)
        .expect("revoke for delete detaches unbound profile");
    authority
        .delete_credential(&second.metadata.id)
        .expect("delete finishes second");
    let detached = authority
        .get_profile(&profile.profile.id)
        .expect("profile survives");
    assert_eq!(detached.profile.revision, updated.profile.revision + 1);
    assert!(detached.profile.entries.is_empty());
    assert_eq!(
        authority
            .get_profile_revision(&profile.profile.id, updated.profile.revision)
            .expect("previous revision kept")
            .profile
            .entries[&CapabilitySlot::codex()],
        second.metadata.id
    );
}

/// Concurrent `create_environment_access_binding` / `replace_environment_access_binding`
/// and `delete_credential` serialize through `BEGIN IMMEDIATE` so a binding can
/// never be committed referencing a credential that was deleted in between
/// `derive_local_environment_grants` and the SQLite write (#7263).
#[test]
fn concurrent_binding_and_delete_never_commit_dangling_credential_binding() {
    use std::sync::{Arc, Barrier};

    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let authority =
        Arc::new(LocalCredentialAuthority::open(&root, store, catalog()).expect("open authority"));

    for round in 0..8 {
        let cred = authority
            .add_credential(
                new_credential(&format!("race-{round}")),
                material(b"race-token"),
            )
            .expect("add credential");
        let profile = authority
            .create_profile(
                AccessProfileName::parse(format!("race-prof-{round}")).expect("profile name"),
                profile_entries(&cred.metadata.id),
            )
            .expect("create profile");
        let env_id = environment(&format!("race-env-{round}"));
        let barrier = Arc::new(Barrier::new(2));

        let bind_auth = Arc::clone(&authority);
        let bind_barrier = Arc::clone(&barrier);
        let bind_env = env_id.clone();
        let bind_profile_id = profile.profile.id.clone();
        let bind_rev = profile.profile.revision;
        let bind_thread = std::thread::spawn(move || {
            bind_barrier.wait();
            bind_auth.create_environment_access_binding(EnvironmentAccessBinding {
                environment_id: bind_env,
                profile_id: bind_profile_id,
                profile_revision: bind_rev,
            })
        });

        let del_auth = Arc::clone(&authority);
        let del_barrier = Arc::clone(&barrier);
        let del_cred_id = cred.metadata.id.clone();
        let del_thread = std::thread::spawn(move || {
            del_barrier.wait();
            let revoked = del_auth.revoke_for_delete(&del_cred_id);
            if revoked.is_ok() {
                del_auth.delete_credential(&del_cred_id)
            } else {
                revoked.map(|_| ())
            }
        });

        let bind_result = bind_thread.join().expect("bind thread");
        let del_result = del_thread.join().expect("delete thread");

        // Invariant (#7819): delete always succeeds regardless of concurrent
        // binding; if binding won first, the VM evaluates cleanly with no
        // grant for the deleted credential; if delete won first, binding fails
        // because the credential is no longer ready.
        del_result.expect("delete thread must succeed");
        assert!(authority.get_credential(&cred.metadata.id).is_err());
        if bind_result.is_ok() {
            let grants = authority
                .evaluate_environment_grants(&env_id, 1)
                .expect("bound VM evaluates cleanly after delete");
            assert!(grants.is_empty());
        } else {
            assert!(authority.get_environment_access_binding(&env_id).is_err());
        }
    }
}

/// Concurrent `create_profile` / `update_profile` and `revoke_for_delete` +
/// `delete_credential` serialize through `BEGIN IMMEDIATE` so a profile
/// revision never commits pointing at a deleted credential (#7263).
#[test]
fn concurrent_profile_writes_and_delete_never_commit_dangling_entries() {
    use std::sync::{Arc, Barrier};

    let temp = TempDir::new().expect("temporary directory");
    let root = authority_root(&temp);
    let store = TestProtectedStore::new(ProtectedStorePersistence::OperatingSystem);
    let authority =
        Arc::new(LocalCredentialAuthority::open(&root, store, catalog()).expect("open authority"));
    let existing = authority
        .create_profile(
            AccessProfileName::parse("existing").expect("profile name"),
            BTreeMap::new(),
        )
        .expect("seed existing profile");

    for round in 0..8 {
        let cred = authority
            .add_credential(
                new_credential(&format!("prof-race-{round}")),
                material(b"race-token"),
            )
            .expect("add credential");
        let current_rev = authority
            .get_profile(&existing.profile.id)
            .expect("existing profile")
            .profile
            .revision;
        let barrier = Arc::new(Barrier::new(3));

        let create_auth = Arc::clone(&authority);
        let create_barrier = Arc::clone(&barrier);
        let create_cred_id = cred.metadata.id.clone();
        let create_thread = std::thread::spawn(move || {
            create_barrier.wait();
            create_auth.create_profile(
                AccessProfileName::parse(format!("created-{round}")).expect("profile name"),
                profile_entries(&create_cred_id),
            )
        });

        let update_auth = Arc::clone(&authority);
        let update_barrier = Arc::clone(&barrier);
        let update_prof_id = existing.profile.id.clone();
        let update_cred_id = cred.metadata.id.clone();
        let update_thread = std::thread::spawn(move || {
            update_barrier.wait();
            update_auth.update_profile(
                &update_prof_id,
                current_rev,
                profile_entries(&update_cred_id),
            )
        });

        let del_auth = Arc::clone(&authority);
        let del_barrier = Arc::clone(&barrier);
        let del_cred_id = cred.metadata.id.clone();
        let del_thread = std::thread::spawn(move || {
            del_barrier.wait();
            del_auth.revoke_for_delete(&del_cred_id)?;
            del_auth.delete_credential(&del_cred_id)
        });

        let created = create_thread.join().expect("create thread");
        let _updated = update_thread.join().expect("update thread");
        del_thread
            .join()
            .expect("delete thread")
            .expect("unbound credential delete succeeds");

        // After delete committed, no current profile revision may select `cred`.
        let existing_now = authority
            .get_profile(&existing.profile.id)
            .expect("existing profile survives");
        assert!(
            !existing_now
                .profile
                .entries
                .values()
                .any(|id| *id == cred.metadata.id),
            "round {round}: existing profile still references deleted credential"
        );
        if let Ok(created_profile) = created {
            let created_now = authority
                .get_profile(&created_profile.profile.id)
                .expect("created profile survives");
            assert!(
                !created_now
                    .profile
                    .entries
                    .values()
                    .any(|id| *id == cred.metadata.id),
                "round {round}: created profile still references deleted credential"
            );
        }
    }
}
