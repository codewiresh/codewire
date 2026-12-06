use codewire_access::{
    AccessProfileId, AccessProfileName, CapabilitySlot, CredentialStatus, Owner, OwnerId,
    Placement, ProviderId,
};

use super::*;

fn credential(
    id: &str,
    provider: &str,
    kind: CredentialAuthKind,
    display_name: &str,
) -> (CredentialId, CredentialMetadata) {
    let id = CredentialId::parse(id).unwrap();
    let metadata = CredentialMetadata {
        id: id.clone(),
        placement: Placement::Platform,
        owner: Owner::User(OwnerId::parse("synthetic-owner").unwrap()),
        provider: ProviderId::parse(provider).unwrap(),
        authentication_kind: kind,
        display_name: display_name.into(),
        account_hint: None,
        ssh_public_key: None,
        registry_binding: None,
        bound_binding: None,
        status: CredentialStatus::Active,
        expires_at_unix: None,
        revocation_generation: 1,
    };
    (id, metadata)
}

fn profile(revision: u64, entries: &[(&str, &CredentialId)]) -> AccessProfile {
    AccessProfile {
        id: AccessProfileId::parse("0b5e3c1a-4a52-4d3a-9d1e-6f1f8b7c2a10").unwrap(),
        placement: Placement::Platform,
        owner: Owner::User(OwnerId::parse("synthetic-owner").unwrap()),
        name: AccessProfileName::parse("work").unwrap(),
        revision,
        entries: entries
            .iter()
            .map(|(slot, id)| (CapabilitySlot::parse(*slot).unwrap(), (*id).clone()))
            .collect(),
        bound_entries: BTreeMap::new(),
    }
}

/// Moving a slot to a different sign-in needs confirmation; an API key, the
/// same sign-in, or a move away from a sign-in needs none.
#[test]
fn only_a_move_to_a_different_directly_delivered_credential_needs_confirmation() {
    let (key, key_metadata) = credential(
        "anthropic-key",
        "anthropic",
        CredentialAuthKind::ApiKey,
        "Work API",
    );
    let (claude, claude_metadata) = credential(
        "claude-sign-in",
        "anthropic",
        CredentialAuthKind::ClaudeSignIn,
        "Work Claude",
    );
    let (codex, codex_metadata) = credential(
        "codex-sign-in",
        "openai",
        CredentialAuthKind::OAuth,
        "Work Codex",
    );
    let all = BTreeMap::from([
        (key.clone(), key_metadata),
        (claude.clone(), claude_metadata),
        (codex.clone(), codex_metadata),
    ]);
    let edit = |before: &[(&str, &CredentialId)], after: &[(&str, &CredentialId)]| ProfileEdit {
        previous: profile(1, before),
        profile: profile(2, after),
        before: all.clone(),
        after: all.clone(),
        advanced_bindings: Vec::new(),
    };
    assert!(needs_confirmation(&edit(
        &[("anthropic", &key)],
        &[("anthropic", &claude)]
    )));
    assert!(needs_confirmation(&edit(&[], &[("codex", &codex)])));
    assert!(!needs_confirmation(&edit(
        &[("anthropic", &claude)],
        &[("anthropic", &claude)]
    )));
    assert!(!needs_confirmation(&edit(
        &[("anthropic", &claude)],
        &[("anthropic", &key)]
    )));
    assert!(!needs_confirmation(&edit(&[("anthropic", &claude)], &[])));
    assert!(!needs_confirmation(&edit(&[], &[("anthropic", &key)])));
}

fn environment(id: &str, reached: Reached) -> ReachedEnvironment {
    ReachedEnvironment {
        id: id.into(),
        org_id: "org-1".into(),
        name: id.into(),
        shared: false,
        reached,
    }
}

/// A confirmation counts only as exactly the environments reached: one more,
/// one fewer, a duplicate, or another refuses, in any order.
#[test]
fn a_confirmation_is_exactly_the_environments_reached() {
    let reached = [
        environment("env-a", Reached::Applied),
        environment("env-b", Reached::AtNextRestart),
        environment("env-c", Reached::Stopped),
    ];
    let ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
    assert!(confirms(&ids(&["env-c", "env-a", "env-b"]), &reached));
    assert!(!confirms(&ids(&["env-a", "env-b"]), &reached));
    assert!(!confirms(
        &ids(&["env-a", "env-b", "env-c", "env-a"]),
        &reached
    ));
    assert!(!confirms(
        &ids(&["env-a", "env-b", "env-c", "env-d"]),
        &reached
    ));
    assert!(!confirms(&ids(&["env-a", "env-b", "env-d"]), &reached));
    assert!(confirms(&[], &[]));
    assert_eq!(
        EditReach::of(&reached),
        EditReach {
            applied: 1,
            at_next_restart: 1,
            stopped: 1
        }
    );
}

#[test]
fn sandbox_credential_events_record_detached_and_attached_only_for_changed_slots() {
    let (key_a, meta_a) = credential("key-a", "anthropic", CredentialAuthKind::ApiKey, "Key A");
    let (key_b, meta_b) = credential("key-b", "anthropic", CredentialAuthKind::ApiKey, "Key B");
    let (codex, meta_c) = credential("codex-1", "openai", CredentialAuthKind::ApiKey, "Codex 1");
    let all = BTreeMap::from([
        (key_a.clone(), meta_a),
        (key_b.clone(), meta_b),
        (codex.clone(), meta_c),
    ]);
    // Swap anthropic from key_a -> key_b, keep codex unchanged.
    let swap = ProfileEdit {
        previous: profile(1, &[("anthropic", &key_a), ("codex", &codex)]),
        profile: profile(2, &[("anthropic", &key_b), ("codex", &codex)]),
        before: all.clone(),
        after: all.clone(),
        advanced_bindings: Vec::new(),
    };
    assert_eq!(
        sandbox_credential_events(&swap),
        vec![
            crate::audit::Credentials::Detached {
                provider: "anthropic".into(),
                name: "Key A".into(),
            },
            crate::audit::Credentials::Attached {
                provider: "anthropic".into(),
                name: "Key B".into(),
            },
        ]
    );
    // Unset anthropic.
    let unset = ProfileEdit {
        previous: profile(2, &[("anthropic", &key_b)]),
        profile: profile(3, &[]),
        before: all.clone(),
        after: all,
        advanced_bindings: Vec::new(),
    };
    assert_eq!(
        sandbox_credential_events(&unset),
        vec![crate::audit::Credentials::Detached {
            provider: "anthropic".into(),
            name: "Key B".into(),
        }]
    );
}
