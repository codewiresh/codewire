//! Local credential profile edits (`set` and `unset`), reporting how many
//! running and stopped local VMs each edit reached (#6339).

use std::collections::BTreeMap;

use anyhow::Context as _;
use codewire_access::{AccessProfileName, BoundCredentialSlot};
use codewire_local_credentials::{AccessProfileRecord, LocalCredentialClient};

use super::names::resolve_credential;
use super::{
    CredentialProfileSetArgs, CredentialProfileSlotArgs, CredentialProfileUseArgs, OutputFormat,
    ParsedProfileSelector, optional_profile_by_name, output, parse_profile_selector,
    print_profiles, profile_set_credential, profile_slot_for, profile_unset_slot, resolve_profile,
    slot_provider,
};
use crate::commands::credential_input::{
    UseSlotChoice, is_bound_slot, is_registry_slot, profile_bound_slot_for,
    resolve_openai_api_key_slot, use_slot_for,
};
use crate::commands::storage_placement::StoragePlacement;

pub(super) async fn set_profile_entry(
    client: &mut LocalCredentialClient,
    args: CredentialProfileSetArgs,
) -> anyhow::Result<()> {
    set_profile_entry_with_output(client, args, OutputFormat::Text).await
}

async fn set_profile_entry_with_output(
    client: &mut LocalCredentialClient,
    args: CredentialProfileSetArgs,
    output_format: OutputFormat,
) -> anyhow::Result<()> {
    let selector = profile_set_credential(&args)?;
    let slot_arg = args.slot.as_deref().context("a provider is required")?;
    anyhow::ensure!(
        !is_registry_slot(slot_arg),
        "container registry credentials attach to cloud profiles; run `cw credentials --cloud --profile {} set registry NAME`",
        args.profile
    );
    let credential = resolve_credential(client, selector, slot_provider(slot_arg)).await?;
    let bound_slot = if is_bound_slot(slot_arg) {
        let slot = profile_bound_slot_for(
            &credential.metadata.display_name,
            &credential.metadata.provider,
            credential.metadata.authentication_kind,
            credential.metadata.id.as_str(),
        )?;
        Some(BoundCredentialSlot::parse(&slot).context("invalid host-bound profile slot")?)
    } else {
        None
    };
    let fixed_slot = if bound_slot.is_none() {
        Some(profile_slot_for(
            &credential.metadata.display_name,
            slot_arg,
            &credential.metadata.provider,
            credential.metadata.authentication_kind,
        )?)
    } else {
        None
    };
    let (existing, name) = local_profile_for_set(client, &args.profile).await?;
    let mut entries = existing
        .as_ref()
        .map(|record| record.profile.entries.clone())
        .unwrap_or_default();
    let mut bound_entries = existing
        .as_ref()
        .map(|record| record.profile.bound_entries.clone())
        .unwrap_or_default();
    if let Some(slot) = bound_slot {
        bound_entries.insert(slot, credential.metadata.id);
    } else if let Some(slot) = fixed_slot {
        entries.insert(slot, credential.metadata.id);
    }
    // Creation publishes the first complete selection atomically. An existing
    // profile gets exactly one immutable CAS update, with no conflict retry.
    let created = existing.is_none();
    let (updated, reach) = match existing {
        Some(profile) => client
            .update_profile_with_bound_and_reach(
                &profile.profile.id,
                profile.profile.revision,
                &entries,
                &bound_entries,
            )
            .await
            .context("update the exact revision of the profile on this computer")?,
        None => (
            client
                .create_profile_with_bound(
                    &name.context("new profiles require a name")?,
                    &entries,
                    &bound_entries,
                )
                .await
                .context(
                    "create local profile with its first selection; inspect before retrying an uncertain result",
                )?,
            None,
        ),
    };
    if matches!(output_format, OutputFormat::Json) {
        return print_profiles(client, &[updated], output_format).await;
    }
    let profile = updated.profile.name.to_string();
    let held = &credential.metadata.display_name;
    output::print_done(&if created {
        output::profile_created(&profile, held)
    } else {
        output::profile_now_holds(&profile, held)
    });
    if let Some(line) = reach.and_then(|reach| output::edit_reach(reach.applied, 0, reach.stopped))
    {
        println!("{line}");
    }
    if created && updated.is_default {
        eprintln!(
            "{}",
            now_default_message_inner(&updated.profile.name.to_string())
        );
    }
    output::print_next(&output::next_step_after_profile_change(
        crate::commands::storage_placement::StoragePlacement::Local,
        Some(&profile),
    ));
    Ok(())
}

/// What a set says when the profile it created is the store's first, and so
/// its default (#4717).
#[cfg(test)]
pub(super) fn now_default_message(name: &str) -> String {
    now_default_message_inner(name)
}

fn now_default_message_inner(name: &str) -> String {
    format!(
        "{name:?} is now your default profile: a local `cw create` uses it when you name no profile."
    )
}

pub(super) async fn local_profile_for_set(
    client: &mut LocalCredentialClient,
    selector: &str,
) -> anyhow::Result<(Option<AccessProfileRecord>, Option<AccessProfileName>)> {
    let name = match parse_profile_selector(selector)? {
        ParsedProfileSelector::Id(_) => {
            return Ok((Some(resolve_profile(client, selector).await?), None));
        }
        ParsedProfileSelector::Name(name) => name,
        ParsedProfileSelector::Reference(reference) => {
            anyhow::ensure!(
                reference.scope() == codewire_access::AccessProfileScope::User,
                "local storage supports user profiles only"
            );
            reference.name().clone()
        }
    };
    // A successful complete metadata listing proves absence; a backend failure
    // is never converted into permission to create a new profile.
    let profiles = client
        .list_profiles()
        .await
        .context("list local profiles before setting an exact selection")?;
    let profile = optional_profile_by_name(&profiles, name.as_str())?.cloned();
    Ok((profile, Some(name)))
}

pub(super) async fn unset_profile_entry(
    client: &mut LocalCredentialClient,
    args: CredentialProfileSlotArgs,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !is_registry_slot(&args.slot),
        "container registry credentials attach to cloud profiles; run `cw credentials --cloud --profile {} unset registry`",
        args.profile
    );
    if is_bound_slot(&args.slot) {
        let profile = resolve_profile(client, &args.profile).await?;
        let entries = profile.profile.entries.clone();
        let mut bound_entries = profile.profile.bound_entries.clone();
        let target_slot = if let Some(selector) = args.credential.as_deref() {
            let credential = resolve_credential(client, selector, Some("bound")).await?;
            BoundCredentialSlot::new(credential.metadata.id)
        } else {
            let slots: Vec<BoundCredentialSlot> = bound_entries.keys().cloned().collect();
            match slots.as_slice() {
                [] => {
                    anyhow::bail!(output::refusal::slot_not_selected(
                        "local",
                        &profile.profile.name.to_string(),
                        "bound"
                    ))
                }
                [only] => only.clone(),
                _ => anyhow::bail!(
                    "profile {:?} holds multiple bound credentials; pass `unset bound NAME` to choose which one to remove",
                    profile.profile.name.to_string()
                ),
            }
        };
        if bound_entries.remove(&target_slot).is_none() {
            anyhow::bail!(output::refusal::slot_not_selected(
                "local",
                &profile.profile.name.to_string(),
                "bound"
            ));
        }
        let (updated, reach) = client
            .update_profile_with_bound_and_reach(
                &profile.profile.id,
                profile.profile.revision,
                &entries,
                &bound_entries,
            )
            .await
            .context("update the profile on this computer")?;
        output::print_done(&output::profile_removed(
            &updated.profile.name.to_string(),
            "bound",
        ));
        if let Some(line) =
            reach.and_then(|reach| output::edit_reach(reach.applied, 0, reach.stopped))
        {
            println!("{line}");
        }
        output::print_next(&output::next_step_after_profile_change(
            crate::commands::storage_placement::StoragePlacement::Local,
            Some(&updated.profile.name.to_string()),
        ));
        return Ok(());
    }
    anyhow::ensure!(
        args.credential.is_none(),
        "only `unset registry` and `unset bound` take a credential name"
    );
    let slot = profile_unset_slot(&args.slot)?;
    let profile = resolve_profile(client, &args.profile).await?;
    let mut entries = profile.profile.entries.clone();
    let bound_entries = profile.profile.bound_entries.clone();
    if entries.remove(&slot).is_none() {
        anyhow::bail!(output::refusal::slot_not_selected(
            "local",
            &profile.profile.name.to_string(),
            slot.as_str()
        ));
    }
    let (updated, reach) = client
        .update_profile_with_bound_and_reach(
            &profile.profile.id,
            profile.profile.revision,
            &entries,
            &bound_entries,
        )
        .await
        .context("update the profile on this computer")?;
    output::print_done(&output::profile_removed(
        &updated.profile.name.to_string(),
        slot.as_str(),
    ));
    if let Some(line) = reach.and_then(|reach| output::edit_reach(reach.applied, 0, reach.stopped))
    {
        println!("{line}");
    }
    output::print_next(&output::next_step_after_profile_change(
        crate::commands::storage_placement::StoragePlacement::Local,
        Some(&updated.profile.name.to_string()),
    ));
    Ok(())
}

/// Create a local profile with no entries (which still includes the user's
/// GitHub connection) (#5480).
pub(in crate::commands) async fn create_empty_local_profile(
    client: &mut LocalCredentialClient,
    name: &AccessProfileName,
) -> anyhow::Result<AccessProfileRecord> {
    client
        .create_profile_with_bound(name, &BTreeMap::new(), &BTreeMap::new())
        .await
        .context("create local profile; inspect before retrying an uncertain result")
}

/// Put a credential in a local profile by name (`--profile P use NAME`),
/// creating a GitHub-only profile when `NAME` is the GitHub connection (#5480).
pub(super) async fn use_profile_entry(
    client: &mut LocalCredentialClient,
    args: CredentialProfileUseArgs,
) -> anyhow::Result<()> {
    let selector = args
        .credential
        .as_deref()
        .context("select a credential to put in this profile")?;
    let credential = resolve_credential(client, selector, None).await?;
    let held = credential.metadata.display_name.clone();
    match use_slot_for(
        &credential.metadata.provider,
        credential.metadata.authentication_kind,
    )? {
        UseSlotChoice::GitHubOnly => {
            let (existing, name) = local_profile_for_set(client, &args.profile).await?;
            if let Some(profile) = existing {
                if matches!(args.output, OutputFormat::Json) {
                    return print_profiles(client, &[profile], args.output).await;
                }
                println!(
                    "{}",
                    output::github_profile_already_included(&profile.profile.name.to_string())
                );
                return Ok(());
            }
            let created =
                create_empty_local_profile(client, &name.context("new profiles require a name")?)
                    .await?;
            if matches!(args.output, OutputFormat::Json) {
                return print_profiles(client, &[created], args.output).await;
            }
            let profile_name = created.profile.name.to_string();
            output::print_done(&output::profile_created(&profile_name, &held));
            if created.is_default {
                eprintln!("{}", now_default_message_inner(&profile_name));
            }
            output::print_next(&output::next_step_after_default_profile(
                StoragePlacement::Local,
                &profile_name,
                created.is_default,
            ));
            Ok(())
        }
        choice => {
            let slot = match choice {
                UseSlotChoice::Slot(slot) => slot,
                UseSlotChoice::OpenAiApiKey => resolve_openai_api_key_slot(
                    &args.profile,
                    &held,
                    StoragePlacement::Local,
                    args.output,
                )?,
                UseSlotChoice::GitHubOnly => unreachable!(),
            };
            let (existing, _) = local_profile_for_set(client, &args.profile).await?;
            if let Some(profile) = existing {
                let already = if is_bound_slot(slot) {
                    let bound = BoundCredentialSlot::new(credential.metadata.id.clone());
                    profile.profile.bound_entries.get(&bound) == Some(&credential.metadata.id)
                } else {
                    codewire_access::CapabilitySlot::parse(slot)
                        .ok()
                        .and_then(|cap| profile.profile.entries.get(&cap))
                        == Some(&credential.metadata.id)
                };
                if already {
                    if matches!(args.output, OutputFormat::Json) {
                        return print_profiles(client, &[profile], args.output).await;
                    }
                    println!(
                        "{}",
                        output::profile_already_uses(&profile.profile.name.to_string(), &held)
                    );
                    return Ok(());
                }
            }
            set_profile_entry_with_output(
                client,
                CredentialProfileSetArgs {
                    profile: args.profile,
                    slot: Some(slot.to_owned()),
                    credential: Some(format!("id:{}", credential.metadata.id)),
                    yes: args.yes,
                },
                args.output,
            )
            .await
        }
    }
}
