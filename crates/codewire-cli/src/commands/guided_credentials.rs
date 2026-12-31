//! Resolve omitted credential metadata before protected input or enrollment.

use codewire_access::{AccessProfileName, CredentialStatus, ProviderId};
use codewire_client::{self as rpc, CodewireClient};

use super::credential_input::{
    PROFILE_SLOTS, UNSUPPORTED_PROFILE_SLOT, canonical_profile_slot, execute_credential_operation,
    github_set_refusal, resolve_credential_operation, supported_profile_slot, types,
};
use super::guided::{self, Choice};
use super::storage_placement::StoragePlacement;
use super::*;

pub(super) fn missing(profile: Option<&str>, command: &CredentialsCommand) -> bool {
    match command {
        CredentialsCommand::Add(a) => {
            if a.provider.as_deref() == Some("registry") {
                a.name.is_none()
                    || (a.registry.preset.is_none() && a.registry.hosts.is_empty())
                    || a.registry.username.is_none()
            } else if a.provider.as_deref() == Some("bound") {
                a.name.is_none() || a.registry.hosts.is_empty()
            } else {
                a.provider.is_none() || a.name.is_none()
            }
        }
        CredentialsCommand::Connect(a) => {
            (a.credential_type.is_none() && a.provider.is_none()) || a.name.is_none()
        }
        CredentialsCommand::Generate(a) => a.provider.is_none() || a.name.is_none(),
        CredentialsCommand::Set(a) => {
            profile.is_none() || a.slot.is_none() || a.credential.is_none()
        }
        CredentialsCommand::Use(a) => profile.is_none() || a.credential.is_none(),
        _ => false,
    }
}

pub(super) async fn complete(
    globals: &Globals,
    profile: &mut Option<String>,
    command: &mut CredentialsCommand,
    placement: StoragePlacement,
    storage_missing: bool,
) -> anyhow::Result<()> {
    let was_missing = missing(profile.as_deref(), command);
    if was_missing {
        guided::require_available(
            OutputFormat::Text,
            "supply the provider, --name NAME, and any required --profile/credential selector (see `cw credentials --help`)",
        )?;
    }
    // `add` and `connect` show one picker and take every type (#6286).
    types::choose_missing_type(command)?;
    types::route(command)?;
    types::ssh_source(command)?;
    let guided = was_missing || storage_missing;
    match command {
        CredentialsCommand::Add(a) => {
            a.guided |= guided;
            if a.provider.as_deref() == Some("registry") {
                if a.guided {
                    super::platform_credentials::complete_guided_registry(a)?;
                }
            } else if a.provider.as_deref() == Some("bound") {
                if a.guided {
                    super::platform_credentials::complete_guided_bound(a)?;
                }
            } else {
                fill_name(&mut a.name)?;
                if a.provider.as_deref() == Some("ssh") && a.key_file.is_none() {
                    a.key_file = Some(
                        guided::text("OpenSSH private-key file", None, |value| {
                            let path = std::path::Path::new(value);
                            if path
                                .symlink_metadata()
                                .is_ok_and(|metadata| metadata.is_file())
                            {
                                Ok(())
                            } else {
                                Err("Choose an existing private-key file".into())
                            }
                        })?
                        .into(),
                    );
                }
            }
        }
        CredentialsCommand::Connect(a) => {
            a.guided |= guided;
            fill_name(&mut a.name)?;
        }
        CredentialsCommand::Generate(a) => {
            a.guided |= guided;
            // SSH is the only identity Codewire generates.
            a.provider.get_or_insert_with(|| "ssh".into());
            fill_name(&mut a.name)?;
        }
        CredentialsCommand::Set(a) if a.slot.is_none() => {
            let slots = set_slots();
            let choices = slots
                .iter()
                .map(|slot| Choice::new(*slot, set_slot_detail(slot)))
                .collect::<Vec<_>>();
            a.slot = Some(
                slots[guided::choose("Which provider should this profile use?", &choices)?].into(),
            );
        }
        _ => {}
    }
    if matches!(command, CredentialsCommand::Set(_))
        && (profile.is_none()
            || matches!(command, CredentialsCommand::Set(a) if a.credential.is_none()))
    {
        complete_profile(globals, profile, command, placement).await?;
    }
    if let CredentialsCommand::Use(use_args) = command
        && (profile.is_none() || use_args.credential.is_none())
    {
        complete_use(globals, profile, use_args, placement).await?;
    }
    Ok(())
}

/// The `set` picker's rows: every slot `set` takes, in [`PROFILE_SLOTS`]'s
/// order. `set` takes each slot a profile has but GitHub's, which every
/// profile includes and both placements refuse to set
/// (`GITHUB_ALWAYS_INCLUDED`); a slot added to profiles is offered here
/// without a second list (#5446).
fn set_slots() -> Vec<&'static str> {
    PROFILE_SLOTS
        .into_iter()
        .filter(|slot| *slot != "github")
        .collect()
}

/// Secondary picker detail for a profile slot, derived from the registry's
/// offered picker types so typing `claude` matches `anthropic` while keeping
/// hidden forms out of the picker (#6286, #6929).
fn set_slot_detail(slot: &str) -> String {
    if slot == "anthropic" {
        enroll_options_for_slot(slot)
            .into_iter()
            .map(|row| row.label)
            .collect::<Vec<_>>()
            .join(" or ")
    } else {
        String::new()
    }
}

fn fill_name(name: &mut Option<String>) -> anyhow::Result<()> {
    if name.is_none() {
        *name = Some(guided::text(
            "Credential name (up to 256 bytes)",
            None,
            |value| {
                guided::required(value)?;
                if value.len() > 256 || value.chars().any(char::is_control) {
                    Err("A credential name is up to 256 bytes, with no control characters".into())
                } else {
                    Ok(())
                }
            },
        )?);
    }
    Ok(())
}

fn choose_profile_with_new_flag(profiles: &[(String, String)]) -> anyhow::Result<(String, bool)> {
    let mut choices = profiles
        .iter()
        .map(|(name, _)| Choice::new(name, "Existing profile"))
        .collect::<Vec<_>>();
    choices.push(Choice::new(
        "Create a new profile…",
        "Make a new profile in this store",
    ));
    let index = guided::choose("Which profile?", &choices)?;
    if let Some((_, selector)) = profiles.get(index) {
        return Ok((selector.clone(), false));
    }
    let name = guided::text(super::credential_input::PROFILE_NAME_HELP, None, |name| {
        AccessProfileName::parse(name)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })?;
    Ok((name, true))
}

async fn active_github_connection(
    globals: &Globals,
    placement: StoragePlacement,
) -> Option<(String, String)> {
    if placement == StoragePlacement::Local {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if super::credential_input::local_store_is_uninitialized()
                .await
                .ok()
                .flatten()
                .is_some()
            {
                return None;
            }
            let mut client = connect_local_credential_authority().await.ok()?;
            let records = client.list_credentials().await.ok()?;
            records
                .into_iter()
                .find(|record| {
                    record.metadata.status == CredentialStatus::Active
                        && record.metadata.provider.as_str() == "github"
                })
                .map(|record| (record.metadata.id.to_string(), record.metadata.display_name))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    } else {
        let client = platform_client(globals).ok()?;
        let records = platform_credentials(&client).await.ok()?;
        records
            .into_iter()
            .find(|record| {
                record.status == rpc::CredentialStatus::Active && record.provider == "github"
            })
            .map(|record| (record.id, record.name))
    }
}

/// Refuse `set github`, pointing to `--profile P use NAME` when a GitHub
/// connection exists in that store or `connect github` when none does (#5480).
pub(super) async fn refuse_github_set(
    globals: &Globals,
    profile: Option<&str>,
    credential: Option<&str>,
) -> anyhow::Error {
    let placement = match globals.placement {
        Some(super::EnvironmentPlacement::Local) => Some(StoragePlacement::Local),
        Some(super::EnvironmentPlacement::Platform) => Some(StoragePlacement::Platform),
        None => None,
    };
    let github = if let Some(placement) = placement {
        active_github_connection(globals, placement).await
    } else {
        None
    };
    let has_github = github.is_some();
    let suggested_name = credential.or_else(|| github.as_ref().map(|(_, name)| name.as_str()));
    github_set_refusal(placement, profile, suggested_name, has_github)
}

/// Post-save flow for `connect github` in both placements (#5480).
pub(super) async fn after_github_connect(
    globals: &Globals,
    placement: StoragePlacement,
    saved: &super::credential_input::SavedCredential,
    connect_yes: bool,
) -> anyhow::Result<()> {
    let profiles = profile_choices(globals, placement).await?;
    if !profiles.is_empty() {
        println!(
            "{}",
            super::credentials::output::GITHUB_EVERY_PROFILE_INCLUDES
        );
        return Ok(());
    }
    if connect_yes || !guided::available(OutputFormat::Text) {
        super::credentials::output::print_next(
            &super::credentials::output::next_step_after_github_without_profile(
                placement,
                &saved.name,
            ),
        );
        return Ok(());
    }
    eprintln!(
        "A profile is the set of credentials a sandbox or VM may use. Every profile includes your GitHub connection."
    );
    let choice = guided::choose(
        &format!("Which profiles may use {}?", saved.name),
        &[
            Choice::new(
                "Create a new profile…",
                "Make a profile with only your GitHub connection",
            ),
            Choice::new("Skip", "Keep the connection without creating a profile yet"),
        ],
    );
    match choice {
        Ok(0) => {
            let name_raw =
                guided::text(super::credential_input::PROFILE_NAME_HELP, None, |name| {
                    AccessProfileName::parse(name)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })?;
            let (created_name, is_default) =
                create_empty_profile_in_placement(globals, placement, &name_raw).await?;
            super::credentials::output::print_done(&format!(
                "{} is now in {}",
                saved.name, created_name
            ));
            super::credentials::output::print_next(
                &super::credentials::output::next_step_after_default_profile(
                    placement,
                    &created_name,
                    is_default,
                ),
            );
            Ok(())
        }
        Ok(_) => {
            println!("Not in a profile yet.");
            super::credentials::output::print_next(
                &super::credentials::output::next_step_after_github_without_profile(
                    placement,
                    &saved.name,
                ),
            );
            Ok(())
        }
        Err(error)
            if error
                .to_string()
                .contains(super::credentials::output::refusal::CANCELLED) =>
        {
            println!("Not in a profile yet.");
            super::credentials::output::print_next(
                &super::credentials::output::next_step_after_github_without_profile(
                    placement,
                    &saved.name,
                ),
            );
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn create_empty_profile_in_placement(
    globals: &Globals,
    placement: StoragePlacement,
    name: &str,
) -> anyhow::Result<(String, bool)> {
    let parsed = AccessProfileName::parse(name)?;
    if placement == StoragePlacement::Local {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut client = connect_local_credential_authority().await?;
            let created = super::credentials::local_profiles::create_empty_local_profile(
                &mut client,
                &parsed,
            )
            .await?;
            return Ok((created.profile.name.to_string(), created.is_default));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        anyhow::bail!("local credential storage is unavailable on this host");
    }
    let client = platform_client(globals)?;
    let created =
        super::platform_profiles::create_empty_platform_profile(&client, parsed.to_string())
            .await?;
    Ok((created.name, created.is_default))
}

async fn complete_use(
    globals: &Globals,
    profile: &mut Option<String>,
    use_args: &mut CredentialProfileUseArgs,
    placement: StoragePlacement,
) -> anyhow::Result<()> {
    let profiles = profile_choices(globals, placement).await?;
    let is_new_profile = if let Some(existing_selector) = profile.as_deref() {
        !profiles.iter().any(|(label, selector)| {
            selector == existing_selector
                || label == existing_selector
                || label.strip_suffix(" (default)") == Some(existing_selector)
        })
    } else {
        let (selected, is_new) = choose_profile_with_new_flag(&profiles)?;
        *profile = Some(selected);
        is_new
    };
    if use_args.credential.is_some() {
        return Ok(());
    }
    let profile_label = profile.as_deref().unwrap_or("this profile");
    let (non_github, github) = list_active_credentials_for_use(globals, placement).await?;
    let mut choices = non_github
        .iter()
        .map(|(_, name, kind)| Choice::new(name, kind))
        .collect::<Vec<_>>();
    let only_github_index = if is_new_profile && github.is_some() {
        let index = choices.len();
        choices.push(Choice::new(
            "Only GitHub for now",
            "Create a profile with no other credentials; every profile includes GitHub",
        ));
        Some(index)
    } else {
        None
    };
    if choices.is_empty() {
        return Err(crate::error_report::with_next_step(
            anyhow::anyhow!("no active credentials are available in this store"),
            "cw credentials connect",
        ));
    }
    let index = guided::choose(
        &format!("Which credential should {profile_label} use?"),
        &choices,
    )?;
    if Some(index) == only_github_index
        && let Some((github_id, _)) = github
    {
        use_args.credential = Some(format!("id:{github_id}"));
    } else {
        use_args.credential = Some(format!("id:{}", non_github[index].0));
    }
    Ok(())
}

async fn list_active_credentials_for_use(
    globals: &Globals,
    placement: StoragePlacement,
) -> anyhow::Result<(Vec<(String, String, String)>, Option<(String, String)>)> {
    let mut non_github = Vec::new();
    let mut github = None;
    if placement == StoragePlacement::Local {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut client = connect_local_credential_authority().await?;
            for record in client.list_credentials().await? {
                if record.metadata.status != CredentialStatus::Active {
                    continue;
                }
                if record.metadata.provider.as_str() == "github" {
                    github.get_or_insert_with(|| {
                        (
                            record.metadata.id.to_string(),
                            record.metadata.display_name.clone(),
                        )
                    });
                } else {
                    let kind = super::credentials::output::kind_label(
                        record.metadata.provider.as_str(),
                        super::credentials::output::authentication_kind_label(
                            record.metadata.authentication_kind,
                        ),
                    );
                    non_github.push((
                        record.metadata.id.to_string(),
                        record.metadata.display_name,
                        kind,
                    ));
                }
            }
        }
    } else {
        let client = platform_client(globals)?;
        for record in platform_credentials(&client).await? {
            if record.status != rpc::CredentialStatus::Active {
                continue;
            }
            if record.provider == "github" {
                github.get_or_insert_with(|| (record.id.clone(), record.name.clone()));
            } else {
                let kind = super::credentials::output::CredentialView::cloud(&record)
                    .map(|view| view.kind_label())
                    .unwrap_or_else(|_| record.provider.clone());
                non_github.push((record.id, record.name, kind));
            }
        }
    }
    Ok((non_github, github))
}

fn choose_profile(profiles: &[(String, String)]) -> anyhow::Result<String> {
    let mut choices = profiles
        .iter()
        .map(|(name, _)| Choice::new(name, "Existing profile"))
        .collect::<Vec<_>>();
    choices.push(Choice::new(
        "Create a profile",
        "Its first credential is saved with it",
    ));
    let index = guided::choose("Choose a profile", &choices)?;
    if let Some((_, selector)) = profiles.get(index) {
        return Ok(selector.clone());
    }
    guided::text(super::credential_input::PROFILE_NAME_HELP, None, |name| {
        AccessProfileName::parse(name)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

async fn complete_profile(
    globals: &Globals,
    profile: &mut Option<String>,
    command: &mut CredentialsCommand,
    placement: StoragePlacement,
) -> anyhow::Result<()> {
    let CredentialsCommand::Set(set) = command else {
        return Ok(());
    };
    let raw_slot = set.slot.as_deref().context("a provider is required")?;
    let slot = canonical_profile_slot(raw_slot).context(UNSUPPORTED_PROFILE_SLOT)?;
    set.slot = Some(slot.to_owned());
    if placement == StoragePlacement::Local {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut client = connect_local_credential_authority().await?;
            if profile.is_none() {
                let profiles = profile_choices(globals, placement).await?;
                *profile = Some(choose_profile(&profiles)?);
            }
            if set.credential.is_none() {
                let records = client
                    .list_credentials()
                    .await?
                    .into_iter()
                    .filter(|record| {
                        record.metadata.status == CredentialStatus::Active
                            && supported_profile_slot(
                                slot,
                                &record.metadata.provider,
                                record.metadata.authentication_kind,
                            )
                            .is_ok()
                    })
                    .collect::<Vec<_>>();
                if records.is_empty() {
                    set.credential = Some(enroll_for_profile(globals, placement, slot).await?);
                    return Ok(());
                }
                let choices = records
                    .iter()
                    .map(|record| {
                        Choice::new(
                            &record.metadata.display_name,
                            record.metadata.provider.to_string(),
                        )
                    })
                    .collect::<Vec<_>>();
                set.credential = Some(format!(
                    "id:{}",
                    records[guided::choose("Choose a compatible credential", &choices)?]
                        .metadata
                        .id
                ));
            }
        }
    } else {
        let client = platform_client(globals)?;
        if profile.is_none() {
            let profiles = profile_choices(globals, placement).await?;
            *profile = Some(choose_profile(&profiles)?);
        }
        if set.credential.is_none() {
            let records = platform_credentials(&client)
                .await?
                .into_iter()
                .filter(|record| {
                    record.status == rpc::CredentialStatus::Active
                        && ProviderId::parse(&record.provider)
                            .ok()
                            .zip(
                                super::platform_profiles::platform_authentication_kind(record).ok(),
                            )
                            .is_some_and(|(provider, kind)| {
                                supported_profile_slot(slot, &provider, kind).is_ok()
                            })
                })
                .collect::<Vec<_>>();
            if records.is_empty() {
                set.credential = Some(enroll_for_profile(globals, placement, slot).await?);
                return Ok(());
            }
            let choices = records
                .iter()
                .map(|record| Choice::new(&record.name, &record.provider))
                .collect::<Vec<_>>();
            set.credential = Some(format!(
                "id:{}",
                records[guided::choose("Choose a compatible credential", &choices)?].id
            ));
        }
    }
    Ok(())
}

pub(super) fn platform_client(globals: &Globals) -> anyhow::Result<CodewireClient> {
    let paths = ResolvePaths::from_env(&OsEnv)?;
    let platform = resolve_platform(globals, &paths, &OsEnv)
        .map_err(super::credential_input::signed_out_write_error)?;
    Ok(CodewireClient::with_token_provider(
        platform
            .client_config()?
            .with_user_agent(format!("codewire-cli/{}", cli_version()))?,
        platform.token_provider()?,
    )?)
}

async fn platform_credentials(client: &CodewireClient) -> anyhow::Result<Vec<rpc::Credential>> {
    let mut records = Vec::new();
    let mut page_token = String::new();
    let mut cursors = BTreeSet::new();
    loop {
        let page = client
            .list_credentials(rpc::ListCredentialsRequest {
                page_size: 100,
                page_token,
                ..Default::default()
            })
            .await?;
        records.extend(page.credentials);
        if page.next_page_token.is_empty() {
            return Ok(records);
        }
        anyhow::ensure!(
            cursors.insert(page.next_page_token.clone()),
            "Codewire returned a repeated credential cursor"
        );
        page_token = page.next_page_token;
    }
}

async fn enroll_for_profile(
    globals: &Globals,
    placement: StoragePlacement,
    slot: &str,
) -> anyhow::Result<String> {
    if !guided::confirm("No compatible credentials. Set one up now?")? {
        anyhow::bail!(super::credentials::output::refusal::CANCELLED);
    }
    let slot = canonical_profile_slot(slot).context(UNSUPPORTED_PROFILE_SLOT)?;
    let options = enroll_options_for_slot(slot);
    let chosen = match options.as_slice() {
        [] => anyhow::bail!(UNSUPPORTED_PROFILE_SLOT),
        [only] => *only,
        many => {
            let choices = many
                .iter()
                .map(|row| Choice::new(row.label, row.detail))
                .collect::<Vec<_>>();
            let prompt = enroll_prompt_for_slot(slot);
            many[guided::choose(&prompt, &choices)?]
        }
    };
    // `complete` routes every registry word to its own flow (`add`, `connect`,
    // or the SSH generate-or-import prompt).
    let mut profile = None;
    let mut command = CredentialsCommand::Add(CredentialAddArgs {
        provider: Some(chosen.word.into()),
        name: None,
        account_hint: None,
        expires_at: None,
        key_file: None,
        registry: types::RegistryAddArgs::default(),
        yes: false,
        output: crate::commands::OutputFormat::Text,
        guided: false,
    });
    Box::pin(complete(
        globals,
        &mut profile,
        &mut command,
        placement,
        false,
    ))
    .await?;
    let operation = resolve_credential_operation(None, command, placement)?;
    match execute_credential_operation(globals, operation, placement).await? {
        super::credential_input::CredentialExecution::Saved(saved) => {
            Ok(format!("id:{}", saved.id))
        }
        super::credential_input::CredentialExecution::Unchanged => {
            anyhow::bail!(super::credentials::output::refusal::CANCELLED)
        }
    }
}

/// The credential types offered when setting up a credential for `slot`
/// during guided `profile set`: the registry rows shown in pickers whose slots
/// include `slot`, in registry order (#6286, #6929).
fn enroll_options_for_slot(slot: &str) -> Vec<&'static codewire_access::CredentialType> {
    types::picker_credential_types()
        .into_iter()
        .filter(|row| {
            row.slots.contains(&slot)
                || (slot == "registry" && row.flow == codewire_access::CredentialFlow::Registry)
                || (slot == "bound" && row.flow == codewire_access::CredentialFlow::Bound)
        })
        .collect()
}

fn enroll_prompt_for_slot(slot: &str) -> String {
    match slot {
        "codex" => "How should this profile access Codex?".to_owned(),
        "anthropic" => "Connect Anthropic access".to_owned(),
        other => format!("How should this profile access {other}?"),
    }
}

/// The profile slot a saved credential fits (none for GitHub, which every
/// profile includes automatically).
pub(super) fn command_profile_slot(command: &CredentialsCommand) -> Option<String> {
    let word = match command {
        CredentialsCommand::Add(a) => match a.provider.as_deref()? {
            super::credential_input::connect::CLAUDE_SUBSCRIPTION_ALIAS => "claude-token",
            provider => provider,
        },
        CredentialsCommand::Connect(a) => {
            super::credential_input::connect::credential_type_of_arg(a.provider?).word
        }
        CredentialsCommand::Generate(_) => "ssh",
        _ => return None,
    };
    let row = codewire_access::credential_type(word)?;
    if row.flow == codewire_access::CredentialFlow::Registry {
        return Some("registry".to_owned());
    }
    if row.flow == codewire_access::CredentialFlow::Bound {
        return Some("bound".to_owned());
    }
    let slot = if row.slots.contains(&row.word) {
        row.word
    } else {
        *row.slots.first()?
    };
    (slot != "github").then(|| slot.to_owned())
}

pub(super) fn assignment_slot(command: &CredentialsCommand) -> Option<String> {
    let guided = match command {
        CredentialsCommand::Add(a) => a.guided,
        CredentialsCommand::Connect(a) => a.guided,
        CredentialsCommand::Generate(a) => a.guided,
        _ => false,
    };
    guided.then(|| command_profile_slot(command)).flatten()
}

pub(super) async fn offer_assignment(
    globals: &Globals,
    placement: StoragePlacement,
    slot: &str,
    saved: &super::credential_input::SavedCredential,
) -> anyhow::Result<()> {
    eprintln!(
        "Credential {:?} saved. Profile assignment is optional.",
        saved.name
    );
    let action = guided::choose(
        "Use this credential in a profile?",
        &[
            Choice::new(
                "Choose or create a profile",
                "Select where this credential may be used",
            ),
            Choice::new("Finish", "Keep the credential without changing any profile"),
        ],
    )?;
    if action == 1 {
        super::credentials::output::print_next(&super::credentials::output::next_step_after_save(
            placement,
            Some(slot),
            &saved.name,
        ));
        return Ok(());
    }
    let mut profile = None;
    let mut command = CredentialsCommand::Set(CredentialProfileSetArgs {
        profile: String::new(),
        slot: Some(slot.into()),
        credential: Some(format!("id:{}", saved.id)),
        yes: false,
    });
    complete_profile(globals, &mut profile, &mut command, placement)
        .await
        .context("credential saved; profile selection did not complete")?;
    let operation = resolve_credential_operation(profile, command, placement)?;
    execute_credential_operation(globals, operation, placement)
        .await
        .map(drop)
        .context("credential saved; profile assignment did not complete")
}

fn order_profile_choices(mut items: Vec<(String, String, bool)>) -> Vec<(String, String)> {
    items.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    items
        .into_iter()
        .map(|(name, selector, is_default)| {
            let label = if is_default {
                format!("{name} (default)")
            } else {
                name
            };
            (label, selector)
        })
        .collect()
}

pub(super) async fn profile_choices(
    globals: &Globals,
    placement: StoragePlacement,
) -> anyhow::Result<Vec<(String, String)>> {
    if placement == StoragePlacement::Local {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut client = connect_local_credential_authority().await?;
            return Ok(order_profile_choices(
                client
                    .list_profiles()
                    .await?
                    .into_iter()
                    .map(|record| {
                        (
                            record.profile.name.to_string(),
                            format!("id:{}", record.profile.id),
                            record.is_default,
                        )
                    })
                    .collect(),
            ));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        anyhow::bail!("local credential storage is unavailable on this host");
    }
    let client = platform_client(globals)?;
    Ok(order_profile_choices(
        super::platform_profiles::list_profiles(&client)
            .await?
            .into_iter()
            .map(|profile| {
                (
                    profile.name,
                    format!("id:{}", profile.id),
                    profile.is_default,
                )
            })
            .collect(),
    ))
}

/// The configuration editor selects the protected store separately from VM placement.
pub(super) async fn choose_profile_reference(
    globals: &Globals,
    placement: StoragePlacement,
) -> anyhow::Result<String> {
    let profiles = profile_choices(globals, placement).await?;
    let mut choices = profiles
        .iter()
        .map(|(name, _)| Choice::new(name, "Profile"))
        .collect::<Vec<_>>();
    choices.push(Choice::new(
        "Set up a profile",
        "Choose a credential, or create a profile with only GitHub",
    ));
    let index = guided::choose("Choose a profile", &choices)?;
    let selector = if let Some((_, selector)) = profiles.get(index) {
        selector.clone()
    } else {
        let mut profile = None;
        let mut command = CredentialsCommand::Use(CredentialProfileUseArgs {
            profile: String::new(),
            credential: None,
            yes: false,
            output: OutputFormat::Text,
        });
        complete(globals, &mut profile, &mut command, placement, false).await?;
        let selector = profile.clone().context("profile is required")?;
        let operation = resolve_credential_operation(profile, command, placement)?;
        execute_credential_operation(globals, operation, placement).await?;
        selector
    };
    Ok(format!(
        "{}:{selector}",
        if placement == StoragePlacement::Local {
            "local"
        } else {
            "platform"
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::super::credential_input::{
        PROVIDER_WORDS_FOR_TESTS, add_providers, profile_set_credential,
    };
    use super::*;

    #[test]
    fn omitted_credential_metadata_reaches_guided_resolution_but_flags_remain_direct() {
        for argv in [
            vec!["cw", "credentials", "add"],
            vec!["cw", "credentials", "connect"],
            vec!["cw", "credentials", "generate"],
            vec!["cw", "credentials", "set"],
            vec!["cw", "credentials", "use"],
            vec!["cw", "credentials", "--profile", "work", "use"],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            let Command::Credentials(args) = cli.command else {
                panic!("credentials");
            };
            assert!(missing(
                args.profile.as_deref(),
                args.command.as_ref().expect("subcommand")
            ));
        }
        let cli = Cli::try_parse_from([
            "cw",
            "--local",
            "credentials",
            "add",
            "openai",
            "--name",
            "work",
        ])
        .unwrap();
        let Command::Credentials(args) = cli.command else {
            panic!("credentials");
        };
        assert!(!missing(
            args.profile.as_deref(),
            args.command.as_ref().expect("subcommand")
        ));
    }

    /// `add`'s own flow runs the registry's key types, in picker order, and
    /// the `set` picker keeps the rows it showed before #5446.
    #[test]
    fn adds_flow_and_the_set_picker_keep_their_rows() {
        assert_eq!(
            add_providers()
                .into_iter()
                .map(|(provider, _, label)| (provider, label))
                .collect::<Vec<_>>(),
            [
                ("anthropic", "Anthropic API key"),
                ("bedrock", "AWS Bedrock"),
                ("bedrock-oidc", "AWS Bedrock (OIDC)"),
                ("openai", "OpenAI API key"),
                ("gemini", "Gemini API key"),
                ("amp", "Amp API key"),
                ("kimi", "Kimi API key"),
                ("zai", "Z.ai / GLM API key"),
                ("ssh", "SSH key"),
                ("registry", "Container registry"),
                ("bound", "Host-bound token"),
            ]
        );
        assert_eq!(
            set_slots(),
            [
                "codex",
                "openai",
                "anthropic",
                "gemini",
                "amp",
                "kimi",
                "zai",
                "antigravity",
                "ssh",
                "registry",
                "bound"
            ]
        );
    }

    /// `connect` takes the registry's `connect` types, in its order (#6286).
    #[test]
    fn connect_takes_the_registrys_connect_types() {
        let taken = CredentialConnectProviderArg::value_variants()
            .iter()
            .map(|provider| word(*provider))
            .collect::<Vec<_>>();
        let registry =
            codewire_access::credential_types_for(codewire_access::CredentialVerb::Connect)
                .filter(|row| types::is_cli_credential_type(row))
                .map(|row| row.word.to_owned())
                .collect::<Vec<_>>();
        assert_eq!(taken, registry);
    }

    /// `add` and `connect` take, in either placement, exactly the types the
    /// picker offers, and `add` the hidden alias too (#5446, #6286).
    #[test]
    fn both_verbs_take_exactly_the_types_the_picker_offers() {
        let offered = types::cli_credential_types()
            .map(|row| row.word)
            .collect::<Vec<_>>();
        for placement in ["--local", "--cloud"] {
            for verb in ["add", "connect"] {
                for provider in PROVIDER_WORDS_FOR_TESTS {
                    let taken =
                        Cli::try_parse_from(["cw", "credentials", placement, verb, provider])
                            .is_ok();
                    let alias = verb == "add"
                        && provider
                            == super::super::credential_input::connect::CLAUDE_SUBSCRIPTION_ALIAS;
                    assert_eq!(
                        taken,
                        offered.contains(&provider) || alias,
                        "{placement} {verb} {provider}"
                    );
                }
            }
        }
    }

    /// `set` takes, in either placement, the slots its picker offers plus the
    /// `claude` alias for `anthropic`: clap takes a profile's slots, and the
    /// shared check both placements run refuses GitHub's (#5446, #6820).
    #[test]
    fn the_set_picker_offers_every_slot_set_takes() {
        let offered = set_slots();
        for placement in ["--local", "--cloud"] {
            for slot in PROVIDER_WORDS_FOR_TESTS {
                let parsed_slot = match Cli::try_parse_from([
                    "cw",
                    "credentials",
                    placement,
                    "--profile=work",
                    "set",
                    slot,
                    "selected-credential",
                ]) {
                    Ok(Cli {
                        command:
                            Command::Credentials(CredentialsArgs {
                                command: Some(CredentialsCommand::Set(args)),
                                ..
                            }),
                        ..
                    }) if profile_set_credential(&args).is_ok() => args.slot,
                    _ => None,
                };
                let alias = slot == super::super::credential_input::CLAUDE_SLOT_ALIAS;
                assert_eq!(
                    parsed_slot.is_some(),
                    offered.contains(&slot) || alias,
                    "{placement} set {slot}"
                );
                if alias {
                    assert_eq!(
                        parsed_slot.as_deref(),
                        Some("anthropic"),
                        "{placement} set {slot} should normalize to anthropic"
                    );
                }
            }
        }
    }

    fn word(provider: CredentialConnectProviderArg) -> String {
        provider
            .to_possible_value()
            .expect("every connect provider has a word")
            .get_name()
            .to_owned()
    }

    #[test]
    fn json_mode_never_offers_metadata_input() {
        assert!(!guided::available(OutputFormat::Json));
        assert!(
            guided::require_available(OutputFormat::Json, "supply a name")
                .unwrap_err()
                .to_string()
                .contains("JSON commands never prompt")
        );
    }

    #[test]
    fn anthropic_enroll_picker_offers_only_token_and_api_key() {
        let labels = enroll_options_for_slot("anthropic")
            .into_iter()
            .map(|row| (row.label, row.detail))
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            [
                (
                    "Claude (token)",
                    "your subscription; uses claude setup-token",
                ),
                (
                    "Anthropic API key",
                    "paste a key from console.anthropic.com"
                ),
                (
                    "AWS Bedrock",
                    "AWS IAM access keys + region for Claude on Amazon Bedrock"
                ),
                (
                    "AWS Bedrock (OIDC)",
                    "keyless SPIFFE/OIDC IAM role + region for Claude on Amazon Bedrock"
                ),
            ]
        );
        assert_eq!(
            set_slot_detail("anthropic"),
            "Claude (token) or Anthropic API key or AWS Bedrock or AWS Bedrock (OIDC)"
        );
    }

    #[test]
    fn profile_enroll_options_and_assignment_slots_read_the_registry() {
        assert_eq!(
            enroll_options_for_slot("codex")
                .into_iter()
                .map(|row| (row.word, row.label, row.detail))
                .collect::<Vec<_>>(),
            [
                ("codex", "Codex", "sign in with your ChatGPT account"),
                (
                    "openai",
                    "OpenAI API key",
                    "paste a key from platform.openai.com"
                ),
            ]
        );
        for slot in set_slots() {
            let options = enroll_options_for_slot(slot);
            assert!(!options.is_empty(), "slot {slot} has no enroll option");
            for row in options {
                assert!(
                    row.slots.contains(&slot)
                        || (slot == "registry"
                            && row.flow == codewire_access::CredentialFlow::Registry)
                        || (slot == "bound" && row.flow == codewire_access::CredentialFlow::Bound),
                    "{} not in {slot}",
                    row.word
                );
                assert_ne!(
                    row.form,
                    codewire_access::CredentialAuthKind::ClaudeSignIn,
                    "native Claude sign-in stays hidden from pickers"
                );
            }
        }
        for row in types::cli_credential_types() {
            let mut command = CredentialsCommand::Add(CredentialAddArgs {
                provider: Some(row.word.into()),
                name: Some("w".into()),
                account_hint: None,
                expires_at: None,
                key_file: None,
                registry: types::RegistryAddArgs::default(),
                yes: false,
                output: OutputFormat::Text,
                guided: true,
            });
            types::route(&mut command).unwrap();
            let slot = assignment_slot(&command);
            if row.slots == ["github"] {
                assert_eq!(slot, None, "github has no profile slot");
            } else if row.flow == codewire_access::CredentialFlow::Registry {
                assert_eq!(slot.as_deref(), Some("registry"));
            } else if row.flow == codewire_access::CredentialFlow::Bound {
                assert_eq!(slot.as_deref(), Some("bound"));
            } else {
                let assigned = slot.expect("every non-github type has an assignment slot");
                assert!(
                    row.slots.contains(&assigned.as_str()),
                    "{} assigned {assigned}, expected one of {:?}",
                    row.word,
                    row.slots
                );
            }
        }
        let alias = CredentialsCommand::Add(CredentialAddArgs {
            provider: Some(super::credential_input::connect::CLAUDE_SUBSCRIPTION_ALIAS.into()),
            name: Some("w".into()),
            account_hint: None,
            expires_at: None,
            key_file: None,
            registry: types::RegistryAddArgs::default(),
            yes: false,
            output: OutputFormat::Text,
            guided: true,
        });
        assert_eq!(assignment_slot(&alias).as_deref(), Some("anthropic"));
        let generated = CredentialsCommand::Generate(CredentialGenerateArgs {
            provider: Some("ssh".into()),
            name: Some("w".into()),
            expires_at: None,
            guided: true,
        });
        assert_eq!(assignment_slot(&generated).as_deref(), Some("ssh"));
    }

    #[test]
    fn guided_profile_choices_pin_default_first_and_mark_it() {
        let ordered = order_profile_choices(vec![
            ("alpha".into(), "id:1".into(), false),
            ("zeta".into(), "id:2".into(), true),
            ("beta".into(), "id:3".into(), false),
        ]);
        assert_eq!(
            ordered,
            vec![
                ("zeta (default)".into(), "id:2".into()),
                ("alpha".into(), "id:1".into()),
                ("beta".into(), "id:3".into()),
            ]
        );
    }

    #[tokio::test]
    async fn basic_only_custom_registry_completes_without_prompting() {
        let globals = Globals {
            server: None,
            placement: None,
            org: None,
        };
        let mut profile = None;
        let mut command = CredentialsCommand::Add(CredentialAddArgs {
            provider: Some("registry".into()),
            name: Some("custom-basic".into()),
            account_hint: None,
            expires_at: None,
            key_file: None,
            registry: types::RegistryAddArgs {
                preset: None,
                hosts: vec!["registry.example.com".into()],
                username: Some("ci-bot".into()),
                token_endpoint: None,
                ..Default::default()
            },
            yes: false,
            output: OutputFormat::Text,
            guided: false,
        });
        complete(
            &globals,
            &mut profile,
            &mut command,
            StoragePlacement::Platform,
            false,
        )
        .await
        .expect("Basic-only custom registry with all required flags must not prompt");
    }

    #[tokio::test]
    async fn non_interactive_bound_credential_completes_without_prompting() {
        let globals = Globals {
            server: None,
            placement: None,
            org: None,
        };
        let mut profile = None;
        let mut command = CredentialsCommand::Add(CredentialAddArgs {
            provider: Some("bound".into()),
            name: Some("vendor-api".into()),
            account_hint: None,
            expires_at: None,
            key_file: None,
            registry: types::RegistryAddArgs {
                hosts: vec!["api.vendor.example.com".into()],
                ..Default::default()
            },
            yes: false,
            output: OutputFormat::Text,
            guided: false,
        });
        complete(
            &globals,
            &mut profile,
            &mut command,
            StoragePlacement::Platform,
            false,
        )
        .await
        .expect("Host-bound credential with all required flags must not prompt");
    }
}
