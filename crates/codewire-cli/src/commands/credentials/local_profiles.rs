//! Local credential profile edits (`set` and `unset`), reporting how many
//! running and stopped local VMs each edit reached (#6339).

use anyhow::Context as _;
use codewire_access::{AccessProfileName, BoundCredentialSlot};
use codewire_local_credentials::{AccessProfileRecord, LocalCredentialClient};

use super::names::resolve_credential;
use super::{
    CredentialProfileSetArgs, CredentialProfileSlotArgs, ParsedProfileSelector,
    optional_profile_by_name, output, parse_profile_selector, profile_set_credential,
    profile_slot_for, profile_unset_slot, resolve_profile, slot_provider,
};
use crate::commands::credential_input::{is_bound_slot, is_registry_slot, profile_bound_slot_for};

pub(super) async fn set_profile_entry(
    client: &mut LocalCredentialClient,
    args: CredentialProfileSetArgs,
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
