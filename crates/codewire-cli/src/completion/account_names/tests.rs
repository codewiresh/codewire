use super::*;

#[test]
fn placement_narrows_local_and_cloud_independently() {
    let words = |raw: &[&str]| raw.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        placement_from(&words(&["credentials", "get"])),
        Placement::Both
    );
    assert_eq!(
        placement_from(&words(&["--local", "credentials", "get"])),
        Placement::LocalOnly
    );
    assert_eq!(
        placement_from(&words(&["credentials", "--cloud", "get"])),
        Placement::CloudOnly
    );
    // `cw policy` defaults to local unless `--cloud` is passed.
    assert_eq!(
        policy_command_placement(&words(&["policy", "allow"])),
        Placement::LocalOnly
    );
    assert_eq!(
        policy_command_placement(&words(&["--cloud", "policy", "allow"])),
        Placement::CloudOnly
    );
}

#[test]
fn push_unique_preserves_first_placement_and_filters_by_prefix() {
    let mut candidates = Vec::new();
    push_unique(
        &mut candidates,
        "w",
        ["work", "web", "app"].into_iter().map(str::to_owned),
        Some("local"),
    );
    push_unique(
        &mut candidates,
        "w",
        ["work", "west"].into_iter().map(str::to_owned),
        Some("cloud"),
    );
    let pairs: Vec<(String, Option<String>)> = candidates
        .into_iter()
        .map(|candidate| {
            (
                candidate.get_value().to_string_lossy().into_owned(),
                candidate.get_help().map(ToString::to_string),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("work".to_owned(), Some("local".to_owned())),
            ("web".to_owned(), Some("local".to_owned())),
            ("west".to_owned(), Some("cloud".to_owned())),
        ]
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn local_credential_and_profile_index_disambiguates_shared_names_read_only() {
    use std::collections::BTreeMap;

    use codewire_access::{AccessProfileName, CapabilitySlot, CredentialAuthKind, ProviderId};
    use codewire_local_credentials::{LocalCredentialAuthority, NewCredential, read_name_index};
    use codewire_protected_store::{EphemeralProtectedStore, ProtectedValue};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("credentials-v1");
    let authority = LocalCredentialAuthority::open(
        &root,
        EphemeralProtectedStore::default(),
        codewire_access::builtin_provider_catalog(),
    )
    .unwrap();
    let anthropic = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("anthropic").unwrap(),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "work".to_owned(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::new(b"sk-secret-never-shown".to_vec()).unwrap(),
        )
        .unwrap();
    authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("openai").unwrap(),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "work".to_owned(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::new(b"sk-secret-never-shown".to_vec()).unwrap(),
        )
        .unwrap();
    authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("google").unwrap(),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "personal".to_owned(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::new(b"sk-secret-never-shown".to_vec()).unwrap(),
        )
        .unwrap();
    let mut entries = BTreeMap::new();
    entries.insert(CapabilitySlot::anthropic(), anthropic.metadata.id);
    authority
        .create_profile(AccessProfileName::parse("local-dev").unwrap(), entries)
        .unwrap();
    drop(authority);

    let index = read_name_index(&root).unwrap().unwrap();
    let formatted = cache::format_credential_names(
        index
            .credentials
            .into_iter()
            .map(|c| (c.provider, c.display_name)),
    );
    assert_eq!(formatted, vec!["personal", "anthropic/work", "openai/work"]);
    assert_eq!(cache::offerable(index.profiles), vec!["local-dev"]);
}
