//! End-to-end CLI tests for `cw credentials --local add bound`, local profile
//! `set bound` / `unset bound`, local listing uses, rotation validation, and
//! delete refusals against the real in-process local authority (#5043).

use codewire_access::{CapabilitySlot, StoredPresentation};
use codewire_local_credentials::AuthorityFeature;
use codewire_protected_store::ProtectedValue;

use super::{Store, serve};
use crate::commands::credential_input::types::RegistryAddArgs;
use crate::commands::credential_input::{
    CredentialExecution, CredentialOperation, resolve_credential_operation,
};
use crate::commands::credentials::{
    CredentialProfileCommand, CredentialProfileSetArgs, CredentialProfileSlotArgs,
    authority_feature_needed, bound, delete, local_profiles, output,
};
use crate::commands::storage_placement::StoragePlacement;
use crate::commands::{CredentialAddArgs, CredentialDeleteArgs, OutputFormat};

fn bound_add_args(name: &str, host: &str) -> CredentialAddArgs {
    CredentialAddArgs {
        provider: Some("bound".into()),
        name: Some(name.into()),
        account_hint: None,
        expires_at: None,
        key_file: None,
        registry: RegistryAddArgs {
            hosts: vec![host.into()],
            ..RegistryAddArgs::default()
        },
        yes: false,
        output: OutputFormat::Text,
        guided: false,
    }
}

#[test]
fn local_bound_commands_require_bound_credentials_authority_feature() {
    let add_op = resolve_credential_operation(
        None,
        crate::commands::CredentialsCommand::Add(bound_add_args(
            "vendor",
            "api.vendor.example.com",
        )),
        StoragePlacement::Local,
    )
    .unwrap();
    let (feature, _) = authority_feature_needed(&add_op).expect("add bound requires feature");
    assert_eq!(feature, AuthorityFeature::BoundCredentials);

    let set_op =
        CredentialOperation::Profile(CredentialProfileCommand::Set(CredentialProfileSetArgs {
            profile: "work".into(),
            slot: Some("bound".into()),
            credential: Some("vendor".into()),
            yes: false,
        }));
    let (feature, _) = authority_feature_needed(&set_op).expect("set bound requires feature");
    assert_eq!(feature, AuthorityFeature::BoundCredentials);

    let unset_op =
        CredentialOperation::Profile(CredentialProfileCommand::Unset(CredentialProfileSlotArgs {
            profile: "work".into(),
            slot: "bound".into(),
            credential: Some("vendor".into()),
        }));
    let (feature, _) = authority_feature_needed(&unset_op).expect("unset bound requires feature");
    assert_eq!(feature, AuthorityFeature::BoundCredentials);
}

#[tokio::test]
async fn local_add_bound_profile_set_unset_and_delete_gate_work_end_to_end() {
    let (_authority, mut client) = serve(Store::default()).await;

    // 1. Add a header bound credential and a paired basic bound credential on
    // the same forge host, plus a fixed OpenAI key.
    let mut header_args = bound_add_args("forge-api", "Forge.Example.COM");
    header_args.registry.headers = vec!["Authorization".into()];
    header_args.registry.scheme = Some("token".into());
    header_args.registry.env_var = Some("FORGE_API_TOKEN".into());
    header_args.registry.prefix = Some("fg_".into());
    let mut exec = CredentialExecution::Unchanged;
    let forge_api = bound::add_bound_with_material_for_test(
        &mut client,
        &header_args,
        ProtectedValue::from_slice(b"synthetic-forge-api-canary").unwrap(),
        &mut exec,
    )
    .await
    .expect("add local header bound credential");
    assert_eq!(forge_api.metadata.provider.as_str(), "bound");
    let binding = forge_api
        .metadata
        .bound_binding
        .as_ref()
        .expect("bound_binding returned");
    assert_eq!(binding.hosts, vec!["forge.example.com"]);
    assert_eq!(
        binding.presentation,
        StoredPresentation::Header {
            headers: vec!["Authorization".into()],
            scheme: Some("token".into()),
        }
    );
    assert_eq!(binding.env_var.as_deref(), Some("FORGE_API_TOKEN"));
    assert_eq!(binding.prefix.as_deref(), Some("fg_"));

    let mut basic_args = bound_add_args("forge-git", "forge.example.com");
    basic_args.registry.basic = true;
    basic_args.registry.username = Some("git-bot".into());
    let forge_git = bound::add_bound_with_material_for_test(
        &mut client,
        &basic_args,
        ProtectedValue::from_slice(b"synthetic-forge-git-canary").unwrap(),
        &mut exec,
    )
    .await
    .expect("add local basic bound credential");
    assert_eq!(
        forge_git
            .metadata
            .bound_binding
            .as_ref()
            .unwrap()
            .presentation,
        StoredPresentation::Basic {
            username: "git-bot".into()
        }
    );

    // Duplicate name within `bound` is refused before saving.
    assert!(
        bound::add_bound_with_material_for_test(
            &mut client,
            &header_args,
            ProtectedValue::from_slice(b"synthetic-dup").unwrap(),
            &mut exec,
        )
        .await
        .is_err()
    );

    // Conflicting second header credential on the same host.
    let conflict_args = bound_add_args("forge-api-two", "forge.example.com");
    let _conflict = bound::add_bound_with_material_for_test(
        &mut client,
        &conflict_args,
        ProtectedValue::from_slice(b"synthetic-conflict").unwrap(),
        &mut exec,
    )
    .await
    .expect("add second header bound credential");

    // Fixed provider key so we verify mixed fixed + bound profile preservation.
    let openai = client
        .add_credential(
            codewire_local_credentials::NewCredential {
                provider: codewire_access::ProviderId::parse("openai").unwrap(),
                authentication_kind: codewire_access::CredentialAuthKind::ApiKey,
                display_name: "openai-work".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"sk-synthetic-openai").unwrap(),
        )
        .await
        .unwrap();

    // 2. Attach header + basic forge pair and fixed OpenAI slot to profile "dev".
    local_profiles::set_profile_entry(
        &mut client,
        CredentialProfileSetArgs {
            profile: "dev".into(),
            slot: Some("bound".into()),
            credential: Some("forge-api".into()),
            yes: false,
        },
    )
    .await
    .expect("create profile with first bound entry");

    local_profiles::set_profile_entry(
        &mut client,
        CredentialProfileSetArgs {
            profile: "dev".into(),
            slot: Some("bound".into()),
            credential: Some("forge-git".into()),
            yes: false,
        },
    )
    .await
    .expect("attach paired basic bound entry on same host");

    local_profiles::set_profile_entry(
        &mut client,
        CredentialProfileSetArgs {
            profile: "dev".into(),
            slot: Some("openai".into()),
            credential: Some("openai-work".into()),
            yes: false,
        },
    )
    .await
    .expect("attach fixed slot while preserving bound entries");

    // Conflicting second header on forge.example.com is refused.
    assert!(
        local_profiles::set_profile_entry(
            &mut client,
            CredentialProfileSetArgs {
                profile: "dev".into(),
                slot: Some("bound".into()),
                credential: Some("forge-api-two".into()),
                yes: false,
            },
        )
        .await
        .is_err()
    );

    let profiles = client.list_profiles().await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(
        profiles[0].profile.entries.get(&CapabilitySlot::openai()),
        Some(&openai.metadata.id)
    );
    assert_eq!(profiles[0].profile.bound_entries.len(), 2);

    // 3. `local_uses` includes bound credentials selected by local profiles.
    let uses = output::local_uses(&profiles);
    assert_eq!(
        uses.get(forge_api.metadata.id.as_str()).map(Vec::as_slice),
        Some(&["dev".to_owned()][..])
    );
    assert_eq!(
        uses.get(forge_git.metadata.id.as_str()).map(Vec::as_slice),
        Some(&["dev".to_owned()][..])
    );

    // 4. `delete` refuses while a local VM is bound to the profile revision
    //    selecting `forge-api`, naming the VM without a dead-end update hint (#5043, #7263).
    let vm_env = codewire_access::EnvironmentId::parse("bound-test-vm").unwrap();
    client
        .create_environment_access_binding(&codewire_access::EnvironmentAccessBinding {
            environment_id: vm_env,
            profile_id: profiles[0].profile.id.clone(),
            profile_revision: profiles[0].profile.revision,
        })
        .await
        .expect("bind local vm");
    let delete_err = delete::delete_credential_naming_vms(
        &mut client,
        CredentialDeleteArgs {
            credential: Some("forge-api".into()),
            yes: true,
        },
        || async { std::collections::BTreeMap::from([("bound-test-vm".into(), "dev-vm".into())]) },
    )
    .await
    .unwrap_err();
    let msg = format!("{delete_err:#}");
    assert!(
        msg.contains("local VM dev-vm (profile \"dev\")")
            && !msg.contains("cw update dev-vm --profile local:dev"),
        "delete refusal should name bound VM without dead-end update hint, got: {msg}"
    );

    // 5. `unset bound` without a name refuses when multiple bound entries exist.
    let ambiguous_unset = local_profiles::unset_profile_entry(
        &mut client,
        CredentialProfileSlotArgs {
            profile: "dev".into(),
            slot: "bound".into(),
            credential: None,
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{ambiguous_unset:#}").contains("multiple bound credentials"));

    // 6. `unset bound forge-api` removes only forge-api, preserving forge-git and openai.
    local_profiles::unset_profile_entry(
        &mut client,
        CredentialProfileSlotArgs {
            profile: "dev".into(),
            slot: "bound".into(),
            credential: Some("forge-api".into()),
        },
    )
    .await
    .expect("unset named bound entry");
    let after_first_unset = client.get_profile(&profiles[0].profile.id).await.unwrap();
    assert_eq!(after_first_unset.profile.bound_entries.len(), 1);
    assert_eq!(
        after_first_unset
            .profile
            .entries
            .get(&CapabilitySlot::openai()),
        Some(&openai.metadata.id)
    );

    // 7. `unset openai` preserves the remaining bound entry.
    local_profiles::unset_profile_entry(
        &mut client,
        CredentialProfileSlotArgs {
            profile: "dev".into(),
            slot: "openai".into(),
            credential: None,
        },
    )
    .await
    .expect("unset fixed slot preserving bound entries");
    let after_fixed_unset = client.get_profile(&profiles[0].profile.id).await.unwrap();
    assert!(after_fixed_unset.profile.entries.is_empty());
    assert_eq!(after_fixed_unset.profile.bound_entries.len(), 1);

    // 8. `unset bound` with no name removes the sole remaining bound entry.
    local_profiles::unset_profile_entry(
        &mut client,
        CredentialProfileSlotArgs {
            profile: "dev".into(),
            slot: "bound".into(),
            credential: None,
        },
    )
    .await
    .expect("unset sole remaining bound entry");
    let after_all_unset = client.get_profile(&profiles[0].profile.id).await.unwrap();
    assert!(after_all_unset.profile.bound_entries.is_empty());

    // 9. Rotation validation rejects non-printable values and accepts printable ASCII.
    assert!(
        bound::validate_rotated_material(
            &forge_api,
            &ProtectedValue::from_slice(b"bad\ntoken").unwrap()
        )
        .is_err()
    );
    assert!(
        bound::validate_rotated_material(
            &forge_api,
            &ProtectedValue::from_slice(b"good-printable-token-v2").unwrap()
        )
        .is_ok()
    );

    // 10. Deleting the now-unset bound credential succeeds.
    delete::delete_credential_naming_vms(
        &mut client,
        CredentialDeleteArgs {
            credential: Some("forge-api".into()),
            yes: true,
        },
        || async { std::collections::BTreeMap::new() },
    )
    .await
    .expect("delete unset bound credential");
}
