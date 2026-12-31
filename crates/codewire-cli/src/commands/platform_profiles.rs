//! Platform profile metadata over the shared generated Rust client.
//! The current service is personal-only. Organization selectors fail explicitly
//! until the owner-aware public contract is composed; no fallback is permitted.

use codewire_access::{AccessProfileScope, CredentialAuthKind, ProviderId};
use codewire_client::{self as rpc, CodewireClient};

use super::credential_input::{
    CredentialOperation, ParsedProfileSelector, UseSlotChoice, is_bound_slot, is_registry_slot,
    parse_profile_selector, profile_bound_slot_for, profile_registry_slot_for,
    profile_set_credential, profile_slot_for, profile_unset_slot, resolve_openai_api_key_slot,
    slot_provider, use_slot_for,
};
use super::*;

pub(super) async fn handle_platform_credentials(
    globals: &Globals,
    operation: CredentialOperation,
) -> anyhow::Result<super::credential_input::CredentialExecution> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = match resolve_platform(globals, &paths, &env) {
        Ok(platform) => platform,
        Err(error) if super::credential_input::signed_out(&error) => {
            return super::credential_input::handle_signed_out_platform(&operation, error);
        }
        Err(error) => return Err(error),
    };
    let server_label =
        super::servers::multi_server_target_label(&platform, &paths.platform_config_dir);
    let client = CodewireClient::with_token_provider(
        platform
            .client_config()?
            .with_user_agent(format!("codewire-cli/{}", cli_version()))?,
        platform.token_provider()?,
    )?;
    match operation {
        CredentialOperation::Profile(command) => {
            handle_profile_on_server(&client, command, server_label.as_deref())
                .await
                .map(|_| super::credential_input::CredentialExecution::Unchanged)
        }
        CredentialOperation::Credential(command) => {
            super::platform_credentials::execute_on_server(
                &client,
                *command,
                server_label.as_deref(),
            )
            .await
        }
        CredentialOperation::GenerateIntoProfile(args, profile) => {
            let credential = super::platform_credentials::generate_ssh(&client, &args).await?;
            handle_profile_on_server(
                &client,
                CredentialProfileCommand::Set(CredentialProfileSetArgs {
                    profile,
                    slot: Some("ssh".to_owned()),
                    credential: Some(format!("id:{}", credential.id)),
                    yes: false,
                }),
                server_label.as_deref(),
            )
            .await
            .map(|_| super::credential_input::CredentialExecution::Unchanged)
        }
    }
}

#[cfg(test)]
async fn handle_profile(
    client: &CodewireClient,
    command: CredentialProfileCommand,
) -> anyhow::Result<()> {
    handle_profile_on_server(client, command, None).await
}

async fn handle_profile_on_server(
    client: &CodewireClient,
    command: CredentialProfileCommand,
    server: Option<&str>,
) -> anyhow::Result<()> {
    match command {
        CredentialProfileCommand::List(args) => {
            print_profiles(
                client,
                &default_first(list_profiles(client).await?),
                args.output,
            )
            .await
        }
        CredentialProfileCommand::Get(args) => {
            print_profiles(
                client,
                &[resolve_profile(client, &args.profile, args.revision).await?],
                args.output,
            )
            .await
        }
        CredentialProfileCommand::Set(args) => {
            let selector = profile_set_credential(&args)?;
            let slot_arg = args.slot.as_deref().context("a provider is required")?;
            let credential =
                super::platform_credentials::resolve_in(client, selector, slot_provider(slot_arg))
                    .await?;
            let kind = platform_authentication_kind(&credential)?;
            let provider = ProviderId::parse(&credential.provider)?;
            let slot = if is_registry_slot(slot_arg) {
                profile_registry_slot_for(&credential.name, &provider, kind, &credential.id)?
            } else if is_bound_slot(slot_arg) {
                profile_bound_slot_for(&credential.name, &provider, kind, &credential.id)?
            } else {
                profile_slot_for(&credential.name, slot_arg, &provider, kind)?.to_string()
            };
            let (profile, name) = profile_for_set(client, &args.profile).await?;
            let held = credential.name.clone();
            let entry = rpc::AccessProfileEntry {
                capability_slot: slot.clone(),
                credential_id: credential.id,
                ..Default::default()
            };
            if let Some(mut profile) = profile {
                profile
                    .entries
                    .retain(|entry| entry.capability_slot != slot);
                profile.entries.push(entry);
                let done = super::credentials::output::profile_now_holds(&profile.name, &held);
                update_profile(client, profile, &done, args.yes, OutputFormat::Text).await
            } else {
                // No empty revision is published first. A failed/uncertain
                // create is not retried as update or treated as success.
                let response = client.create_access_profile(rpc::CreateAccessProfileRequest {
                    name: name.context("new profiles require a name")?,
                    entries: vec![entry],
                    ..Default::default()
                }).await.context("create the cloud profile with its first credential; inspect before retrying an uncertain result")?;
                let created = response
                    .access_profile
                    .into_option()
                    .context("Codewire returned no profile")?;
                super::credentials::output::print_done(
                    &super::credentials::output::profile_created(&created.name, &held),
                );
                super::credentials::output::print_next(
                    &super::credentials::output::next_step_after_profile_change(
                        super::storage_placement::StoragePlacement::Platform,
                        Some(&created.name),
                    ),
                );
                Ok(())
            }
        }
        CredentialProfileCommand::Use(args) => use_profile(client, args).await,
        CredentialProfileCommand::Unset(args) => {
            if is_registry_slot(&args.slot) || is_bound_slot(&args.slot) {
                let provider_slot = if is_registry_slot(&args.slot) {
                    "registry"
                } else {
                    "bound"
                };
                let mut profile = resolve_profile(client, &args.profile, None).await?;
                let target_slot = if let Some(selector) = args.credential.as_deref() {
                    let credential = super::platform_credentials::resolve_in(
                        client,
                        selector,
                        Some(provider_slot),
                    )
                    .await?;
                    format!("bound/{}", credential.id)
                } else {
                    let credentials = super::platform_credentials::list_all(client).await?;
                    let matching_ids: std::collections::BTreeSet<&str> = credentials
                        .iter()
                        .filter(|c| c.provider == provider_slot)
                        .map(|c| c.id.as_str())
                        .collect();
                    let bound_slots: Vec<String> = profile
                        .entries
                        .iter()
                        .filter(|entry| {
                            codewire_access::BoundCredentialSlot::parse(&entry.capability_slot)
                                .is_ok()
                                && matching_ids.contains(entry.credential_id.as_str())
                        })
                        .map(|entry| entry.capability_slot.clone())
                        .collect();
                    match bound_slots.as_slice() {
                        [] => {
                            anyhow::bail!(super::credentials::output::refusal::slot_not_selected(
                                "cloud",
                                &profile.name,
                                provider_slot
                            ))
                        }
                        [only] => only.clone(),
                        _ => anyhow::bail!(
                            "profile {:?} holds multiple {provider_slot} credentials; pass `unset {provider_slot} NAME` to choose which one to remove",
                            profile.name
                        ),
                    }
                };
                let before = profile.entries.len();
                profile
                    .entries
                    .retain(|entry| entry.capability_slot != target_slot);
                anyhow::ensure!(
                    profile.entries.len() != before,
                    super::credentials::output::refusal::slot_not_selected(
                        "cloud",
                        &profile.name,
                        provider_slot
                    )
                );
                let done =
                    super::credentials::output::profile_removed(&profile.name, provider_slot);
                return update_profile(client, profile, &done, false, OutputFormat::Text).await;
            }
            anyhow::ensure!(
                args.credential.is_none(),
                "only `unset registry` and `unset bound` take a credential name"
            );
            let slot = profile_unset_slot(&args.slot)?;
            let slot = slot.as_str();
            let mut profile = resolve_profile(client, &args.profile, None).await?;
            let before = profile.entries.len();
            profile
                .entries
                .retain(|entry| entry.capability_slot != slot);
            anyhow::ensure!(
                profile.entries.len() != before,
                super::credentials::output::refusal::slot_not_selected(
                    "cloud",
                    &profile.name,
                    slot
                )
            );
            {
                let done = super::credentials::output::profile_removed(&profile.name, slot);
                // Removing a slot never delivers anything, so it asks nothing.
                update_profile(client, profile, &done, false, OutputFormat::Text).await
            }
        }
        CredentialProfileCommand::Delete(args) => {
            use super::credentials::{confirm, output};
            let profile = resolve_profile(client, &args.profile, None).await?;
            anyhow::ensure!(
                !profile.is_default,
                default_delete_refusal(&profile.name, "--cloud")
            );
            let on_server = server
                .map(|server| format!(" on {server}"))
                .unwrap_or_default();
            let question = format!(
                "Delete cloud profile {:?} ({}) at revision {}{on_server}?",
                profile.name, profile.id, profile.revision
            );
            let change = confirm::Change::DeleteProfile {
                question: &question,
            };
            if !confirm::confirm("cloud", &profile.name, change, args.yes, OutputFormat::Text)? {
                return Ok(());
            }
            client
                .delete_access_profile(rpc::DeleteAccessProfileRequest {
                    access_profile_id: profile.id,
                    expected_revision: profile.revision,
                    ..Default::default()
                })
                .await?;
            output::print_done(&output::profile_deleted("cloud", &profile.name));
            Ok(())
        }
        CredentialProfileCommand::Default(args) => {
            let profile = resolve_profile(client, &args.profile, None).await?;
            let selected = client
                .set_default_access_profile(rpc::SetDefaultAccessProfileRequest {
                    access_profile_id: profile.id.clone(),
                    ..Default::default()
                })
                .await?
                .access_profile
                .into_option()
                .context("Codewire returned no profile")?;
            anyhow::ensure!(
                selected.id == profile.id && selected.is_default,
                "Codewire returned a different default profile"
            );
            eprintln!(
                "Default profile: {:?}. A cloud `cw create` uses it when you name no profile.",
                selected.name
            );
            super::credentials::output::print_next(
                &super::credentials::output::next_step_after_profile_change(
                    super::storage_placement::StoragePlacement::Platform,
                    None,
                ),
            );
            Ok(())
        }
        CredentialProfileCommand::Revisions(args) => print_revisions(client, args).await,
    }
}

pub(super) fn platform_authentication_kind(
    credential: &rpc::Credential,
) -> anyhow::Result<CredentialAuthKind> {
    use rpc::CredentialAuthenticationKind as Kind;
    if credential.authentication_kind == Kind::Oauth {
        Ok(CredentialAuthKind::OAuth)
    } else if credential.authentication_kind == Kind::ApiKey {
        Ok(CredentialAuthKind::ApiKey)
    } else if credential.authentication_kind == Kind::AccessToken {
        Ok(CredentialAuthKind::AccessToken)
    } else if credential.authentication_kind == Kind::GithubApp {
        Ok(CredentialAuthKind::GitHubApp)
    } else if credential.authentication_kind == Kind::SshKey {
        Ok(CredentialAuthKind::SshKey)
    } else if credential.authentication_kind == Kind::ClaudeSignIn {
        Ok(CredentialAuthKind::ClaudeSignIn)
    } else if credential.authentication_kind == Kind::AwsAccessKey {
        Ok(CredentialAuthKind::AwsAccessKey)
    } else if credential.authentication_kind == Kind::AwsWebIdentity {
        Ok(CredentialAuthKind::AwsWebIdentity)
    } else {
        anyhow::bail!("Codewire returned a credential kind this cw doesn't know; upgrade cw")
    }
}

/// Every revision of one profile, following the service's pages, oldest first
/// as the local listing prints them. The service pages newest first.
/// `--profile P revisions`: every revision of the profile, oldest first (#4717 C7).
async fn print_revisions(
    client: &CodewireClient,
    args: super::credential_profile_args::CredentialProfileSelectorArgs,
) -> anyhow::Result<()> {
    if args.revision.is_some() {
        anyhow::bail!("use --profile=NAME get --revision REVISION to inspect one revision");
    }
    let profile = resolve_profile(client, &args.profile, None).await?;
    let revisions = list_revisions(client, &profile.id).await?;
    let credentials = super::platform_credentials::list_all(client).await?;
    super::credentials::output::print_profile_revisions(
        &revision_views(&revisions)?,
        &super::credentials::output::cloud_names(&credentials),
        args.output,
    )
}

pub(super) async fn list_revisions(
    client: &CodewireClient,
    id: &str,
) -> anyhow::Result<Vec<rpc::AccessProfileRevision>> {
    let mut revisions = Vec::new();
    let mut page_token = String::new();
    let mut cursors = BTreeSet::new();
    loop {
        let page = client
            .list_access_profile_revisions(rpc::ListAccessProfileRevisionsRequest {
                access_profile_id: id.to_owned(),
                page_size: 100,
                page_token,
                ..Default::default()
            })
            .await?;
        revisions.extend(page.revisions);
        if page.next_page_token.is_empty() {
            revisions.reverse();
            return Ok(revisions);
        }
        anyhow::ensure!(
            cursors.insert(page.next_page_token.clone()),
            "Codewire returned a repeated revision page"
        );
        page_token = page.next_page_token;
    }
}

/// Cloud revisions as the local `revisions` shows its own: the same columns
/// and JSON fields (#4717). The profile was created with its first revision.
fn revision_views(
    revisions: &[rpc::AccessProfileRevision],
) -> anyhow::Result<Vec<super::credentials::output::AccessProfileView>> {
    let created_at = |revision: &rpc::AccessProfileRevision| -> anyhow::Result<u64> {
        let at = revision
            .created_at
            .as_option()
            .context("Codewire returned a revision without its time")?;
        u64::try_from(at.seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1000))
            .and_then(|ms| ms.checked_add(u64::try_from(at.nanos / 1_000_000).ok()?))
            .context("Codewire returned a revision time before 1970")
    };
    let profile_created_at = match revisions.iter().find(|revision| {
        revision
            .access_profile
            .as_option()
            .is_some_and(|p| p.revision == 1)
    }) {
        Some(first) => created_at(first)?,
        None => 0,
    };
    revisions
        .iter()
        .map(|revision| {
            let profile = revision
                .access_profile
                .as_option()
                .context("Codewire returned a revision without its profile")?;
            Ok(
                super::credentials::output::AccessProfileView::cloud_revision(
                    profile,
                    profile_created_at,
                    created_at(revision)?,
                ),
            )
        })
        .collect()
}

pub(super) async fn list_profiles(
    client: &CodewireClient,
) -> anyhow::Result<Vec<rpc::AccessProfile>> {
    let mut profiles = Vec::new();
    let mut page_token = String::new();
    let mut cursors = BTreeSet::new();
    loop {
        let page = client
            .list_access_profiles(rpc::ListAccessProfilesRequest {
                page_size: 100,
                page_token,
                ..Default::default()
            })
            .await?;
        profiles.extend(page.access_profiles);
        if page.next_page_token.is_empty() {
            return Ok(profiles);
        }
        anyhow::ensure!(
            cursors.insert(page.next_page_token.clone()),
            "Codewire returned a repeated profile cursor"
        );
        page_token = page.next_page_token;
    }
}

fn profile_selector(selector: &str) -> anyhow::Result<rpc::get_access_profile_request::Selector> {
    use rpc::get_access_profile_request::Selector;
    Ok(match parse_profile_selector(selector)? {
        ParsedProfileSelector::Id(id) => Selector::AccessProfileId(id.to_string()),
        ParsedProfileSelector::Name(name) => Selector::Name(name.to_string()),
        ParsedProfileSelector::Reference(reference) => {
            anyhow::ensure!(
                reference.scope() == AccessProfileScope::User,
                "organization profiles in your Codewire account aren't supported yet"
            );
            Selector::Name(reference.name().to_string())
        }
    })
}

fn optional_profile_by_name<'a>(
    profiles: &'a [rpc::AccessProfile],
    name: &str,
) -> anyhow::Result<Option<&'a rpc::AccessProfile>> {
    let mut matches = profiles
        .iter()
        .filter(|profile| profile.name.eq_ignore_ascii_case(name));
    let found = matches.next();
    anyhow::ensure!(
        matches.next().is_none(),
        "more than one cloud profile has that name; select it by ID"
    );
    Ok(found)
}

async fn profile_for_set(
    client: &CodewireClient,
    selector: &str,
) -> anyhow::Result<(Option<rpc::AccessProfile>, Option<String>)> {
    match profile_selector(selector)? {
        rpc::get_access_profile_request::Selector::AccessProfileId(id) => {
            Ok((Some(get_exact_profile(client, &id, None).await?), None))
        }
        rpc::get_access_profile_request::Selector::Name(name) => {
            // Only a successful complete listing proves a name is absent.
            // Authentication, transport, and pagination failures never create.
            let profiles = list_profiles(client).await?;
            Ok((
                optional_profile_by_name(&profiles, &name)?.cloned(),
                Some(name),
            ))
        }
    }
}

async fn resolve_profile(
    client: &CodewireClient,
    selector: &str,
    revision: Option<u64>,
) -> anyhow::Result<rpc::AccessProfile> {
    let id = match profile_selector(selector)? {
        rpc::get_access_profile_request::Selector::AccessProfileId(id) => id,
        rpc::get_access_profile_request::Selector::Name(name) => {
            let profiles = list_profiles(client).await?;
            optional_profile_by_name(&profiles, &name)?
                .with_context(|| {
                    super::credentials::output::refusal::profile_not_found("cloud", &name)
                })?
                .id
                .clone()
        }
    };
    get_exact_profile(client, &id, revision).await
}

async fn get_exact_profile(
    client: &CodewireClient,
    id: &str,
    revision: Option<u64>,
) -> anyhow::Result<rpc::AccessProfile> {
    anyhow::ensure!(revision != Some(0), "profile revision must be positive");
    let profile = client
        .get_access_profile(rpc::GetAccessProfileRequest {
            selector: Some(rpc::get_access_profile_request::Selector::AccessProfileId(
                id.to_owned(),
            )),
            revision,
            ..Default::default()
        })
        .await?
        .access_profile
        .into_option()
        .context("Codewire returned no profile")?;
    anyhow::ensure!(
        profile.id == id
            && profile.revision > 0
            && revision.is_none_or(|revision| revision == profile.revision),
        "Codewire returned a different profile or revision"
    );
    Ok(profile)
}

async fn update_profile(
    client: &CodewireClient,
    profile: rpc::AccessProfile,
    done: &str,
    yes: bool,
    output: OutputFormat,
) -> anyhow::Result<()> {
    // Exactly one read/modify/CAS attempt; preserve every other selected slot.
    // A conflict is returned, never refetched and silently overwritten.
    let request = |confirmed: Option<Vec<String>>| rpc::UpdateAccessProfileRequest {
        access_profile_id: profile.id.clone(),
        expected_revision: profile.revision,
        entries: profile.entries.clone(),
        direct_delivery_confirmation: confirmed
            .map(
                |environment_ids| codewire_proto::codewire::v1::DirectDeliveryConfirmation {
                    environment_ids,
                    ..Default::default()
                },
            )
            .into(),
        ..Default::default()
    };
    let response = match client.update_access_profile(request(None)).await {
        // The edit needs explicit confirmation before committing: either a
        // personal profile sign-in delivery (#6339) or an organization profile
        // edit reaching organization environments (#6354).
        Err(error) => {
            let Some((kind, reached)) = edit_confirmation(&error) else {
                return Err(error.into());
            };
            let (details, question) = match kind {
                EditConfirmationKind::DirectDelivery => (
                    super::credentials::output::sign_in_reached_list(&reached),
                    super::credentials::output::sign_in_question(&profile.name, &reached),
                ),
                EditConfirmationKind::OrganizationEdit => (
                    super::credentials::output::org_edit_reached_list(&reached),
                    super::credentials::output::org_edit_question(&profile.name, &reached),
                ),
            };
            if !super::credentials::confirm::confirm(
                "cloud",
                &profile.name,
                super::credentials::confirm::Change::DeliverSignIn {
                    details: details.as_deref(),
                    question: &question,
                },
                yes,
                output,
            )? {
                return Ok(());
            }
            let confirmed = reached
                .into_iter()
                .map(|environment| environment.id)
                .collect();
            client
                .update_access_profile(request(Some(confirmed)))
                .await?
        }
        Ok(response) => response,
    };
    let updated = response
        .access_profile
        .into_option()
        .context("Codewire returned no profile")?;
    if matches!(output, OutputFormat::Json) {
        return print_profiles(client, &[updated], output).await;
    }
    super::credentials::output::print_done(done);
    if let Some(reach) = response.reach.into_option()
        && let Some(line) = super::credentials::output::edit_reach(
            reach.applied,
            reach.at_next_restart,
            reach.stopped,
        )
    {
        println!("{line}");
    }
    super::credentials::output::print_next(
        &super::credentials::output::next_step_after_profile_change(
            super::storage_placement::StoragePlacement::Platform,
            Some(&profile.name),
        ),
    );
    Ok(())
}

/// Create a cloud profile with no entries (which still includes the user's
/// GitHub connection) (#5480).
pub(super) async fn create_empty_platform_profile(
    client: &CodewireClient,
    name: String,
) -> anyhow::Result<rpc::AccessProfile> {
    let response = client
        .create_access_profile(rpc::CreateAccessProfileRequest {
            name,
            entries: vec![],
            ..Default::default()
        })
        .await
        .context("create the cloud profile; inspect before retrying an uncertain result")?;
    response
        .access_profile
        .into_option()
        .context("Codewire returned no profile")
}

/// Put a credential in a cloud profile by name (`--profile P use NAME`),
/// creating a GitHub-only profile when `NAME` is the GitHub connection (#5480).
async fn use_profile(
    client: &CodewireClient,
    args: CredentialProfileUseArgs,
) -> anyhow::Result<()> {
    let selector = args
        .credential
        .as_deref()
        .context("select a credential to put in this profile")?;
    let credential = super::platform_credentials::resolve_in(client, selector, None).await?;
    let kind = platform_authentication_kind(&credential)?;
    let provider = ProviderId::parse(&credential.provider)?;
    let held = credential.name.clone();
    match use_slot_for(&provider, kind)? {
        UseSlotChoice::GitHubOnly => {
            let (profile, name) = profile_for_set(client, &args.profile).await?;
            if let Some(profile) = profile {
                if matches!(args.output, OutputFormat::Json) {
                    return print_profiles(client, &[profile], args.output).await;
                }
                println!(
                    "{}",
                    super::credentials::output::github_profile_already_included(&profile.name)
                );
                return Ok(());
            }
            let created =
                create_empty_platform_profile(client, name.context("new profiles require a name")?)
                    .await?;
            if matches!(args.output, OutputFormat::Json) {
                return print_profiles(client, &[created], args.output).await;
            }
            super::credentials::output::print_done(&super::credentials::output::profile_created(
                &created.name,
                &held,
            ));
            super::credentials::output::print_next(
                &super::credentials::output::next_step_after_default_profile(
                    super::storage_placement::StoragePlacement::Platform,
                    &created.name,
                    created.is_default,
                ),
            );
            Ok(())
        }
        choice => {
            let slot_arg = match choice {
                UseSlotChoice::Slot(slot) => slot,
                UseSlotChoice::OpenAiApiKey => resolve_openai_api_key_slot(
                    &args.profile,
                    &held,
                    super::storage_placement::StoragePlacement::Platform,
                    args.output,
                )?,
                UseSlotChoice::GitHubOnly => unreachable!(),
            };
            let slot = if is_registry_slot(slot_arg) {
                profile_registry_slot_for(&credential.name, &provider, kind, &credential.id)?
            } else if is_bound_slot(slot_arg) {
                profile_bound_slot_for(&credential.name, &provider, kind, &credential.id)?
            } else {
                profile_slot_for(&credential.name, slot_arg, &provider, kind)?.to_string()
            };
            let (profile, name) = profile_for_set(client, &args.profile).await?;
            let entry = rpc::AccessProfileEntry {
                capability_slot: slot.clone(),
                credential_id: credential.id.clone(),
                ..Default::default()
            };
            if let Some(mut profile) = profile {
                if profile
                    .entries
                    .iter()
                    .any(|e| e.capability_slot == slot && e.credential_id == credential.id)
                {
                    if matches!(args.output, OutputFormat::Json) {
                        return print_profiles(client, &[profile], args.output).await;
                    }
                    println!(
                        "{}",
                        super::credentials::output::profile_already_uses(&profile.name, &held)
                    );
                    return Ok(());
                }
                profile
                    .entries
                    .retain(|entry| entry.capability_slot != slot);
                profile.entries.push(entry);
                let done = super::credentials::output::profile_now_holds(&profile.name, &held);
                update_profile(client, profile, &done, args.yes, args.output).await
            } else {
                let response = client
                    .create_access_profile(rpc::CreateAccessProfileRequest {
                        name: name.context("new profiles require a name")?,
                        entries: vec![entry],
                        ..Default::default()
                    })
                    .await
                    .context("create the cloud profile with its first credential; inspect before retrying an uncertain result")?;
                let created = response
                    .access_profile
                    .into_option()
                    .context("Codewire returned no profile")?;
                if matches!(args.output, OutputFormat::Json) {
                    return print_profiles(client, &[created], args.output).await;
                }
                super::credentials::output::print_done(
                    &super::credentials::output::profile_created(&created.name, &held),
                );
                super::credentials::output::print_next(
                    &super::credentials::output::next_step_after_default_profile(
                        super::storage_placement::StoragePlacement::Platform,
                        &created.name,
                        created.is_default,
                    ),
                );
                Ok(())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EditConfirmationKind {
    DirectDelivery,
    OrganizationEdit,
}

/// One environment a profile edit would reach, as the refusal names it.
#[derive(Clone, Debug, serde::Deserialize)]
pub(super) struct ReachedEnvironment {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) shared: bool,
    #[serde(default)]
    pub(super) owner_id: String,
    #[serde(default)]
    pub(super) owner_email: String,
    #[serde(default)]
    pub(super) running: bool,
}

/// The environments of the cloud's direct-delivery or organization-edit
/// refusal; none for any other error.
fn edit_confirmation(
    error: &rpc::ClientError,
) -> Option<(EditConfirmationKind, Vec<ReachedEnvironment>)> {
    if error.code() != rpc::ErrorCode::FailedPrecondition {
        return None;
    }
    let info = error.error_info()?;
    let kind = match info.reason() {
        "DIRECT_DELIVERY_CONFIRMATION_REQUIRED" => EditConfirmationKind::DirectDelivery,
        "ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED" => EditConfirmationKind::OrganizationEdit,
        _ => return None,
    };
    let reached = serde_json::from_str(info.metadata().get("environments")?).ok()?;
    Some((kind, reached))
}

/// The default profile first; the rest keep the platform's order.
pub(super) fn default_first(mut profiles: Vec<rpc::AccessProfile>) -> Vec<rpc::AccessProfile> {
    profiles.sort_by_key(|profile| !profile.is_default);
    profiles
}

/// One sentence for deleting the default in either placement (`--cloud` or
/// `--local`), so the two say the same (#4717).
pub(super) fn default_delete_refusal(name: &str, placement: &str) -> String {
    format!(
        "{name:?} is your default profile and can't be deleted; make another profile the default first: cw credentials {placement} profiles default NAME"
    )
}

async fn print_profiles(
    client: &CodewireClient,
    profiles: &[rpc::AccessProfile],
    output: OutputFormat,
) -> anyhow::Result<()> {
    let credentials = super::platform_credentials::list_all(client).await?;
    super::credentials::output::print_cloud_profiles(
        profiles,
        &super::credentials::output::cloud_names(&credentials),
        output,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The question before a sign-in edit names each environment and marks
    /// those others can open; the result says where the edit applied, and
    /// nothing when no environment uses the profile (#6339).
    #[test]
    fn a_sign_in_edit_asks_by_environment_and_says_where_it_applied() {
        let reached = [
            ReachedEnvironment {
                id: "env-a".into(),
                name: "work".into(),
                shared: true,
                owner_id: String::new(),
                owner_email: String::new(),
                running: true,
            },
            ReachedEnvironment {
                id: "env-b".into(),
                name: "notes".into(),
                shared: false,
                owner_id: String::new(),
                owner_email: String::new(),
                running: true,
            },
        ];
        assert_eq!(
            super::super::credentials::output::sign_in_reached_list(&reached).as_deref(),
            Some("Reaches 2 environments:\n  work (others can open)\n  notes")
        );
        assert_eq!(
            super::super::credentials::output::sign_in_question("dev", &reached),
            "Anyone who can open an environment using profile \"dev\" will be able to read this sign-in, including work, which others can open. Continue?"
        );
        let private = [ReachedEnvironment {
            shared: false,
            ..reached[0].clone()
        }];
        assert_eq!(
            super::super::credentials::output::sign_in_reached_list(&private).as_deref(),
            Some("Reaches 1 environment:\n  work")
        );
        assert_eq!(
            super::super::credentials::output::sign_in_question("dev", &private),
            "Anyone who can open an environment using profile \"dev\" will be able to read this sign-in. Continue?"
        );
        assert_eq!(
            super::super::credentials::output::sign_in_reached_list(&[]),
            None
        );
        let reach = super::super::credentials::output::edit_reach;
        assert_eq!(
            reach(3, 1, 2).as_deref(),
            Some(
                "Applied to 3 running environments. 2 stopped ones get it when they start, and 1 at its next restart."
            )
        );
        assert_eq!(
            reach(1, 0, 0).as_deref(),
            Some("Applied to 1 running environment.")
        );
        assert_eq!(
            reach(0, 2, 1).as_deref(),
            Some("1 stopped one gets it when it starts, and 2 at their next restart.")
        );
        assert_eq!(super::super::credentials::output::edit_reach(0, 0, 0), None);
    }
    use wiremock::matchers::{body_bytes, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PROFILE: &str = "d0f68b45-7c8b-43eb-9b8c-62a33b279c88";
    const CREDENTIAL: &str = "b419132c-641f-49b7-a7fc-0b7d4a135d63";
    const REVISION: u64 = 9_007_199_254_740_993;

    fn client(server: &MockServer) -> CodewireClient {
        CodewireClient::with_http(
            rpc::ClientConfig::new(server.uri()).unwrap(),
            rpc::StaticTokenProvider::new("synthetic-profile-cli-token").unwrap(),
            reqwest::Client::new(),
        )
        .unwrap()
    }

    async fn unary(
        server: &MockServer,
        service: &str,
        name: &str,
        request: impl buffa::Message,
        response: impl buffa::Message,
    ) {
        Mock::given(method("POST"))
            .and(path(format!("/codewire.v1.{service}/{name}")))
            .and(header(
                "authorization",
                "Bearer synthetic-profile-cli-token",
            ))
            .and(body_bytes(request.encode_to_vec()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(response.encode_to_vec()),
            )
            .expect(1)
            .mount(server)
            .await;
    }

    fn profile() -> rpc::AccessProfile {
        rpc::AccessProfile {
            id: PROFILE.into(),
            name: "work".into(),
            revision: REVISION,
            entries: vec![rpc::AccessProfileEntry {
                capability_slot: "ssh".into(),
                credential_id: "other-existing-credential".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn set_args() -> CredentialProfileCommand {
        CredentialProfileCommand::Set(CredentialProfileSetArgs {
            profile: "user/work".into(),
            slot: Some("codex".into()),
            credential: Some("name:codex-work".into()),
            yes: false,
        })
    }

    async fn expect_credential(server: &MockServer) {
        unary(
            server,
            "CredentialService",
            "GetCredential",
            rpc::GetCredentialRequest {
                selector: Some(rpc::get_credential_request::Selector::Name(
                    "codex-work".into(),
                )),
                // The codex slot's provider narrows the name (#4928).
                provider: Some("openai".into()),
                ..Default::default()
            },
            rpc::GetCredentialResponse {
                credential: Some(rpc::Credential {
                    id: CREDENTIAL.into(),
                    provider: "openai".into(),
                    authentication_kind: rpc::CredentialAuthenticationKind::Oauth.into(),
                    status: rpc::CredentialStatus::Active.into(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
    }

    async fn expect_list(server: &MockServer, profiles: Vec<rpc::AccessProfile>) {
        unary(
            server,
            "AccessProfileService",
            "ListAccessProfiles",
            rpc::ListAccessProfilesRequest {
                page_size: 100,
                ..Default::default()
            },
            rpc::ListAccessProfilesResponse {
                access_profiles: profiles,
                ..Default::default()
            },
        )
        .await;
    }

    async fn expect_exact(
        server: &MockServer,
        revision: Option<u64>,
        response: rpc::AccessProfile,
    ) {
        unary(
            server,
            "AccessProfileService",
            "GetAccessProfile",
            rpc::GetAccessProfileRequest {
                selector: Some(rpc::get_access_profile_request::Selector::AccessProfileId(
                    PROFILE.into(),
                )),
                revision,
                ..Default::default()
            },
            rpc::GetAccessProfileResponse {
                access_profile: Some(response).into(),
                ..Default::default()
            },
        )
        .await;
    }

    #[tokio::test]
    async fn first_set_creates_one_complete_revision_and_never_binds() {
        let server = MockServer::start().await;
        expect_credential(&server).await;
        expect_list(&server, vec![]).await;
        unary(
            &server,
            "AccessProfileService",
            "CreateAccessProfile",
            rpc::CreateAccessProfileRequest {
                name: "work".into(),
                entries: vec![rpc::AccessProfileEntry {
                    capability_slot: "codex".into(),
                    credential_id: CREDENTIAL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            rpc::CreateAccessProfileResponse {
                access_profile: Some(rpc::AccessProfile {
                    revision: 1,
                    ..profile()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(&client(&server), set_args()).await.unwrap();
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn later_set_preserves_other_slots_in_one_exact_revision_cas() {
        let server = MockServer::start().await;
        expect_credential(&server).await;
        expect_list(&server, vec![profile()]).await;
        let mut entries = profile().entries;
        entries.push(rpc::AccessProfileEntry {
            capability_slot: "codex".into(),
            credential_id: CREDENTIAL.into(),
            ..Default::default()
        });
        unary(
            &server,
            "AccessProfileService",
            "UpdateAccessProfile",
            rpc::UpdateAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                expected_revision: REVISION,
                entries,
                ..Default::default()
            },
            rpc::UpdateAccessProfileResponse {
                access_profile: Some(rpc::AccessProfile {
                    revision: REVISION + 1,
                    ..profile()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(&client(&server), set_args()).await.unwrap();
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn last_unset_sends_explicit_empty_complete_set() {
        let server = MockServer::start().await;
        expect_list(&server, vec![profile()]).await;
        expect_exact(&server, None, profile()).await;
        unary(
            &server,
            "AccessProfileService",
            "UpdateAccessProfile",
            rpc::UpdateAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                expected_revision: REVISION,
                entries: vec![],
                ..Default::default()
            },
            rpc::UpdateAccessProfileResponse {
                access_profile: Some(rpc::AccessProfile {
                    revision: REVISION + 1,
                    entries: vec![],
                    ..profile()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Unset(CredentialProfileSlotArgs {
                profile: "work".into(),
                slot: "ssh".into(),
                credential: None,
            }),
        )
        .await
        .unwrap();
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn github_is_always_included_and_never_set_or_unset() {
        let server = MockServer::start().await;
        for command in [
            CredentialProfileCommand::Set(CredentialProfileSetArgs {
                profile: "user/work".into(),
                slot: Some("github".into()),
                credential: None,
                yes: false,
            }),
            CredentialProfileCommand::Set(CredentialProfileSetArgs {
                profile: "user/work".into(),
                slot: Some("github".into()),
                credential: Some("name:github-work".into()),
                yes: false,
            }),
            CredentialProfileCommand::Unset(CredentialProfileSlotArgs {
                profile: "work".into(),
                slot: "github".into(),
                credential: None,
            }),
        ] {
            let error = handle_profile(&client(&server), command).await.unwrap_err();
            assert!(error.to_string().contains("credentials connect github"));
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_or_ambiguous_list_never_creates_a_profile() {
        for ambiguous in [false, true] {
            let server = MockServer::start().await;
            expect_credential(&server).await;
            if ambiguous {
                expect_list(
                    &server,
                    vec![
                        profile(),
                        rpc::AccessProfile {
                            id: "other-id".into(),
                            ..profile()
                        },
                    ],
                )
                .await;
            } else {
                Mock::given(method("POST"))
                    .and(path("/codewire.v1.AccessProfileService/ListAccessProfiles"))
                    .respond_with(ResponseTemplate::new(503))
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            assert!(handle_profile(&client(&server), set_args()).await.is_err());
            server.verify().await;
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        }
    }

    #[tokio::test]
    async fn conflict_does_not_refetch_retry_or_create() {
        let server = MockServer::start().await;
        expect_credential(&server).await;
        expect_list(&server, vec![profile()]).await;
        Mock::given(method("POST"))
            .and(path(
                "/codewire.v1.AccessProfileService/UpdateAccessProfile",
            ))
            .respond_with(ResponseTemplate::new(409))
            .expect(1)
            .mount(&server)
            .await;
        assert!(handle_profile(&client(&server), set_args()).await.is_err());
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn exact_revision_mismatch_fails_and_id_never_falls_back_to_name() {
        let server = MockServer::start().await;
        expect_exact(
            &server,
            Some(REVISION),
            rpc::AccessProfile {
                revision: REVISION - 1,
                ..profile()
            },
        )
        .await;
        assert!(
            resolve_profile(&client(&server), &format!("id:{PROFILE}"), Some(REVISION))
                .await
                .is_err()
        );
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn organization_scope_and_one_revision_of_the_history_fail_before_network() {
        let server = MockServer::start().await;
        assert!(
            resolve_profile(&client(&server), "organization/work", None)
                .await
                .is_err()
        );
        // The history lists every revision (#4717); one revision is `get`'s.
        assert!(
            handle_profile(
                &client(&server),
                CredentialProfileCommand::Revisions(CredentialProfileSelectorArgs {
                    profile: "work".into(),
                    revision: Some(2),
                    output: OutputFormat::Json,
                })
            )
            .await
            .is_err()
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn selectors_are_exact_and_scope_aware() {
        assert_eq!(
            profile_selector("user/work").unwrap(),
            rpc::get_access_profile_request::Selector::Name("work".into())
        );
        assert!(profile_selector("organization/work").is_err());
        assert!(profile_selector("id:not-a-uuid").is_err());
        assert!(profile_selector("name:work").is_err());
    }

    #[tokio::test]
    async fn default_command_sets_exactly_the_named_profile() {
        let server = MockServer::start().await;
        expect_list(&server, vec![profile()]).await;
        expect_exact(&server, None, profile()).await;
        unary(
            &server,
            "AccessProfileService",
            "SetDefaultAccessProfile",
            rpc::SetDefaultAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                ..Default::default()
            },
            rpc::SetDefaultAccessProfileResponse {
                access_profile: Some(rpc::AccessProfile {
                    is_default: true,
                    ..profile()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Default(CredentialProfileDefaultArgs {
                profile: "work".into(),
            }),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn the_default_is_refused_before_any_delete_request() {
        let server = MockServer::start().await;
        let default = rpc::AccessProfile {
            is_default: true,
            ..profile()
        };
        expect_list(&server, vec![default.clone()]).await;
        expect_exact(&server, None, default).await;
        let error = handle_profile(
            &client(&server),
            CredentialProfileCommand::Delete(CredentialProfileDeleteArgs {
                profile: "work".into(),
                yes: true,
            }),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("make another profile the default first"),
            "{error}"
        );
        assert!(
            !server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| request.url.path().ends_with("/DeleteAccessProfile"))
        );
    }

    #[test]
    fn json_output_names_the_default_as_scripts_read_it() {
        let value = serde_json::to_value(rpc::AccessProfile {
            is_default: true,
            ..profile()
        })
        .unwrap();
        assert_eq!(value["isDefault"], true, "{value}");
    }

    #[test]
    fn lists_put_the_default_first_and_keep_the_rest_in_order() {
        let named = |id: &str, is_default| rpc::AccessProfile {
            id: id.into(),
            is_default,
            ..profile()
        };
        let ordered = default_first(vec![
            named("a", false),
            named("b", false),
            named("c", true),
            named("d", false),
        ]);
        assert_eq!(
            ordered
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            ["c", "a", "b", "d"]
        );
    }

    fn revision(number: u64, seconds: i64, entries: &[(&str, &str)]) -> rpc::AccessProfileRevision {
        rpc::AccessProfileRevision {
            access_profile: Some(rpc::AccessProfile {
                id: PROFILE.into(),
                name: "work".into(),
                revision: number,
                entries: entries
                    .iter()
                    .map(|(slot, credential)| rpc::AccessProfileEntry {
                        capability_slot: (*slot).into(),
                        credential_id: (*credential).into(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            })
            .into(),
            created_at: Some(rpc::Timestamp::from_unix(seconds, 250_000_000)).into(),
            ..Default::default()
        }
    }

    /// Cloud revisions print as the local `revisions` does: the revision
    /// first, then what each held by name, and in JSON the profile with the
    /// profile's creation time taken from its first revision (#4717).
    #[test]
    fn cloud_revisions_render_as_the_local_revisions_do() {
        let views = revision_views(&[
            revision(2, 1_794_614_400, &[]),
            revision(1, 1_794_614_300, &[("codex", CREDENTIAL)]),
        ])
        .unwrap();
        let json = serde_json::to_value(&views).unwrap();
        assert_eq!(
            json[1],
            serde_json::json!({
                "id": PROFILE,
                "placement": "cloud",
                "name": "work",
                "revision": 1,
                "is_default": false,
                "entries": {"codex": CREDENTIAL},
                "github_connection": true,
                "profile_created_at_unix_ms": 1_794_614_300_250_u64,
                "revision_created_at_unix_ms": 1_794_614_300_250_u64,
            })
        );
        assert_eq!(json[0]["revision"], 2);
        assert_eq!(json[0]["entries"], serde_json::json!({}));
        assert_eq!(json[0]["profile_created_at_unix_ms"], 1_794_614_300_250_u64);
        assert_eq!(
            json[0]["revision_created_at_unix_ms"],
            1_794_614_400_250_u64
        );
        let names = [(CREDENTIAL.to_owned(), "Codex: work key".to_owned())].into();
        let text = super::super::credentials::output::format_revisions_text(&views, &names);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("REVISION"), "{text}");
        assert!(lines[1].starts_with('2'), "{text}");
        assert!(lines[1].contains("GitHub: account connection"), "{text}");
        assert!(lines[2].starts_with('1'), "{text}");
        assert!(
            lines[2].contains("Codex: work key, GitHub: account connection"),
            "{text}"
        );
        assert!(
            !text.contains(PROFILE) && !text.contains(CREDENTIAL),
            "{text}"
        );
    }

    /// The service pages newest first; the CLI follows every page and prints
    /// oldest first, as the local listing does (#4717).
    #[tokio::test]
    async fn cloud_revisions_follow_every_page_and_list_oldest_first() {
        let server = MockServer::start().await;
        let request = |page_token: &str| rpc::ListAccessProfileRevisionsRequest {
            access_profile_id: PROFILE.into(),
            page_size: 100,
            page_token: page_token.into(),
            ..Default::default()
        };
        let page = |revisions: Vec<rpc::AccessProfileRevision>, next: &str| {
            rpc::ListAccessProfileRevisionsResponse {
                revisions,
                next_page_token: next.into(),
                ..Default::default()
            }
        };
        let service = "AccessProfileService";
        let name = "ListAccessProfileRevisions";
        unary(
            &server,
            service,
            name,
            request(""),
            page(vec![revision(3, 30, &[]), revision(2, 20, &[])], "2"),
        )
        .await;
        unary(
            &server,
            service,
            name,
            request("2"),
            page(vec![revision(1, 10, &[])], ""),
        )
        .await;

        let revisions = list_revisions(&client(&server), PROFILE).await.unwrap();
        let numbers: Vec<u64> = revisions
            .iter()
            .map(|r| r.access_profile.as_option().unwrap().revision)
            .collect();
        assert_eq!(numbers, vec![1, 2, 3]);
    }

    /// #6820: `set claude` and `unset claude` resolve cleanly to the canonical
    /// `anthropic` slot on the wire for cloud profiles, preserving the single
    /// `anthropic` slot across Claude sign-in and Anthropic API key.
    #[tokio::test]
    async fn claude_slot_alias_sets_replaces_and_unsets_canonical_anthropic_slot_in_cloud() {
        const CLAUDE_CRED: &str = "33333333-3333-4333-8333-333333333333";
        const KEY_CRED: &str = "44444444-4444-4444-8444-444444444444";

        // 1. First `set claude` creates the profile with wire slot `anthropic`.
        let server = MockServer::start().await;
        unary(
            &server,
            "CredentialService",
            "GetCredential",
            rpc::GetCredentialRequest {
                selector: Some(rpc::get_credential_request::Selector::Name(
                    "claude-login".into(),
                )),
                provider: Some("anthropic".into()),
                ..Default::default()
            },
            rpc::GetCredentialResponse {
                credential: Some(rpc::Credential {
                    id: CLAUDE_CRED.into(),
                    name: "claude-login".into(),
                    provider: "anthropic".into(),
                    authentication_kind: rpc::CredentialAuthenticationKind::ClaudeSignIn.into(),
                    status: rpc::CredentialStatus::Active.into(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        expect_list(&server, vec![]).await;
        let created = rpc::AccessProfile {
            id: PROFILE.into(),
            name: "work".into(),
            revision: 1,
            entries: vec![rpc::AccessProfileEntry {
                capability_slot: "anthropic".into(),
                credential_id: CLAUDE_CRED.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        unary(
            &server,
            "AccessProfileService",
            "CreateAccessProfile",
            rpc::CreateAccessProfileRequest {
                name: "work".into(),
                entries: created.entries.clone(),
                ..Default::default()
            },
            rpc::CreateAccessProfileResponse {
                access_profile: Some(created.clone()).into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Set(CredentialProfileSetArgs {
                profile: "work".into(),
                slot: Some("claude".into()),
                credential: Some("claude-login".into()),
                yes: false,
            }),
        )
        .await
        .unwrap();
        server.verify().await;

        // 2. Replacing via `CLAUDE` overwrites the single canonical `anthropic` slot.
        let server = MockServer::start().await;
        unary(
            &server,
            "CredentialService",
            "GetCredential",
            rpc::GetCredentialRequest {
                selector: Some(rpc::get_credential_request::Selector::Name(
                    "anthropic-key".into(),
                )),
                provider: Some("anthropic".into()),
                ..Default::default()
            },
            rpc::GetCredentialResponse {
                credential: Some(rpc::Credential {
                    id: KEY_CRED.into(),
                    name: "anthropic-key".into(),
                    provider: "anthropic".into(),
                    authentication_kind: rpc::CredentialAuthenticationKind::ApiKey.into(),
                    status: rpc::CredentialStatus::Active.into(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        expect_list(&server, vec![created.clone()]).await;
        let replaced = rpc::AccessProfile {
            revision: 2,
            entries: vec![rpc::AccessProfileEntry {
                capability_slot: "anthropic".into(),
                credential_id: KEY_CRED.into(),
                ..Default::default()
            }],
            ..created.clone()
        };
        unary(
            &server,
            "AccessProfileService",
            "UpdateAccessProfile",
            rpc::UpdateAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                expected_revision: 1,
                entries: replaced.entries.clone(),
                ..Default::default()
            },
            rpc::UpdateAccessProfileResponse {
                access_profile: Some(replaced.clone()).into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Set(CredentialProfileSetArgs {
                profile: "work".into(),
                slot: Some("CLAUDE".into()),
                credential: Some("anthropic-key".into()),
                yes: false,
            }),
        )
        .await
        .unwrap();
        server.verify().await;

        // 3. `unset claude` removes the canonical `anthropic` slot.
        let server = MockServer::start().await;
        expect_list(&server, vec![replaced.clone()]).await;
        expect_exact(&server, None, replaced.clone()).await;
        unary(
            &server,
            "AccessProfileService",
            "UpdateAccessProfile",
            rpc::UpdateAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                expected_revision: 2,
                entries: vec![],
                ..Default::default()
            },
            rpc::UpdateAccessProfileResponse {
                access_profile: Some(rpc::AccessProfile {
                    revision: 3,
                    entries: vec![],
                    ..replaced
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Unset(CredentialProfileSlotArgs {
                profile: "work".into(),
                slot: "claude".into(),
                credential: None,
            }),
        )
        .await
        .unwrap();
        server.verify().await;
    }

    #[tokio::test]
    async fn registry_set_and_unset_bind_and_unbind_bound_slots() {
        let server = MockServer::start().await;
        let reg_id = "22222222-2222-4222-8222-222222222222";
        let bound_slot = format!("bound/{reg_id}");
        let reg_credential = rpc::Credential {
            id: reg_id.into(),
            name: "ghcr-work".into(),
            provider: "registry".into(),
            authentication_kind: rpc::CredentialAuthenticationKind::AccessToken.into(),
            status: rpc::CredentialStatus::Active.into(),
            revocation_generation: 1,
            registry_binding: Some(rpc::RegistryBinding {
                registry_hosts: vec!["ghcr.io".into()],
                username: "octocat".into(),
                token_endpoint: None,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        unary(
            &server,
            "CredentialService",
            "GetCredential",
            rpc::GetCredentialRequest {
                selector: Some(rpc::get_credential_request::Selector::Name(
                    "ghcr-work".into(),
                )),
                provider: Some("registry".into()),
                ..Default::default()
            },
            rpc::GetCredentialResponse {
                credential: Some(reg_credential.clone()).into(),
                ..Default::default()
            },
        )
        .await;
        let initial = profile();
        expect_list(&server, vec![initial.clone()]).await;
        let mut expected_entries = initial.entries.clone();
        expected_entries.push(rpc::AccessProfileEntry {
            capability_slot: bound_slot.clone(),
            credential_id: reg_id.into(),
            ..Default::default()
        });
        let with_registry = rpc::AccessProfile {
            revision: REVISION + 1,
            entries: expected_entries.clone(),
            ..initial.clone()
        };
        unary(
            &server,
            "AccessProfileService",
            "UpdateAccessProfile",
            rpc::UpdateAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                expected_revision: REVISION,
                entries: expected_entries,
                ..Default::default()
            },
            rpc::UpdateAccessProfileResponse {
                access_profile: Some(with_registry.clone()).into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Set(CredentialProfileSetArgs {
                profile: "work".into(),
                slot: Some("registry".into()),
                credential: Some("ghcr-work".into()),
                yes: false,
            }),
        )
        .await
        .unwrap();
        server.verify().await;
        server.reset().await;

        // Unset `registry` without naming it removes the sole attached registry.
        expect_list(&server, vec![with_registry.clone()]).await;
        expect_exact(&server, None, with_registry.clone()).await;
        unary(
            &server,
            "CredentialService",
            "ListCredentials",
            rpc::ListCredentialsRequest {
                page_size: 100,
                ..Default::default()
            },
            rpc::ListCredentialsResponse {
                credentials: vec![reg_credential],
                ..Default::default()
            },
        )
        .await;
        unary(
            &server,
            "AccessProfileService",
            "UpdateAccessProfile",
            rpc::UpdateAccessProfileRequest {
                access_profile_id: PROFILE.into(),
                expected_revision: REVISION + 1,
                entries: initial.entries.clone(),
                ..Default::default()
            },
            rpc::UpdateAccessProfileResponse {
                access_profile: Some(rpc::AccessProfile {
                    revision: REVISION + 2,
                    entries: initial.entries,
                    ..initial
                })
                .into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Unset(CredentialProfileSlotArgs {
                profile: "work".into(),
                slot: "registry".into(),
                credential: None,
            }),
        )
        .await
        .unwrap();
        server.verify().await;
    }

    #[tokio::test]
    async fn use_github_creates_empty_cloud_profile_and_leaves_existing_unchanged() {
        const GH_CRED: &str = "55555555-5555-4555-8555-555555555555";
        let gh_credential = rpc::Credential {
            id: GH_CRED.into(),
            name: "walk-gh".into(),
            provider: "github".into(),
            authentication_kind: rpc::CredentialAuthenticationKind::GithubApp.into(),
            status: rpc::CredentialStatus::Active.into(),
            ..Default::default()
        };

        // 1. Missing profile: CreateAccessProfile is called with empty entries.
        let server = MockServer::start().await;
        unary(
            &server,
            "CredentialService",
            "GetCredential",
            rpc::GetCredentialRequest {
                selector: Some(rpc::get_credential_request::Selector::Name(
                    "walk-gh".into(),
                )),
                ..Default::default()
            },
            rpc::GetCredentialResponse {
                credential: Some(gh_credential.clone()).into(),
                ..Default::default()
            },
        )
        .await;
        expect_list(&server, vec![]).await;
        let created = rpc::AccessProfile {
            id: PROFILE.into(),
            name: "walk-gh-only".into(),
            revision: 1,
            entries: vec![],
            is_default: true,
            ..Default::default()
        };
        unary(
            &server,
            "AccessProfileService",
            "CreateAccessProfile",
            rpc::CreateAccessProfileRequest {
                name: "walk-gh-only".into(),
                entries: vec![],
                ..Default::default()
            },
            rpc::CreateAccessProfileResponse {
                access_profile: Some(created.clone()).into(),
                ..Default::default()
            },
        )
        .await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Use(CredentialProfileUseArgs {
                profile: "walk-gh-only".into(),
                credential: Some("walk-gh".into()),
                yes: false,
                output: OutputFormat::Text,
            }),
        )
        .await
        .unwrap();
        server.verify().await;

        // 2. Existing profile: no CreateAccessProfile or UpdateAccessProfile RPC.
        let server = MockServer::start().await;
        unary(
            &server,
            "CredentialService",
            "GetCredential",
            rpc::GetCredentialRequest {
                selector: Some(rpc::get_credential_request::Selector::Name(
                    "walk-gh".into(),
                )),
                ..Default::default()
            },
            rpc::GetCredentialResponse {
                credential: Some(gh_credential).into(),
                ..Default::default()
            },
        )
        .await;
        expect_list(&server, vec![created]).await;
        handle_profile(
            &client(&server),
            CredentialProfileCommand::Use(CredentialProfileUseArgs {
                profile: "walk-gh-only".into(),
                credential: Some("walk-gh".into()),
                yes: false,
                output: OutputFormat::Text,
            }),
        )
        .await
        .unwrap();
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}
