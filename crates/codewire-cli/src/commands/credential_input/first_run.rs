//! First-run screen, signed-out handling and multi-store listings for
//! `cw credentials` (journey `cred-first-run`, #4937).

use crate::commands::credentials::output::{
    self, format_credentials_first_run, format_signed_out_credentials, heading,
};
use crate::commands::storage_placement::{StoragePlacement, list_placements};
use crate::commands::{
    CredentialProfileCommand, CredentialsCommand, EnvironmentPlacement, Globals, NOT_SIGNED_IN,
    NOT_SIGNED_IN_NEXT, OsEnv, OutputFormat, ResolvePaths, cli_version, inventory,
    platform_credentials, platform_profiles, resolve_platform, sentence,
};
use crate::output::{Capabilities, OutputMode, Role};
use codewire_client::CodewireClient;

use super::{
    CredentialExecution, CredentialOperation, execute_credential_operation,
    resolve_credential_operation,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_local_credentials::{AccessProfileRecord, CredentialRecord};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_protected_store::ProtectedStoreBackend;

/// Whether `error` is, at any depth, having no server or no sign-in.
pub(in crate::commands) fn signed_out(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<crate::config::ConfigError>(),
            Some(
                crate::config::ConfigError::NoPlatformServer { .. }
                    | crate::config::ConfigError::NoPlatformToken { .. }
            )
        )
    })
}

/// Converts a signed-out configuration error into the uniform `Not signed in`
/// and `→ cw login` failure for write commands, while preserving
/// sandbox-specific guidance when running inside a sandbox.
pub(in crate::commands) fn signed_out_write_error(error: anyhow::Error) -> anyhow::Error {
    if inventory::cloud_not_configured(&error) == NOT_SIGNED_IN {
        crate::error_report::with_next_step(anyhow::anyhow!("{NOT_SIGNED_IN}"), NOT_SIGNED_IN_NEXT)
    } else {
        error
    }
}

/// Prints the signed-out state for a read command (exit 0).
pub(in crate::commands) fn print_signed_out_read(error: &anyhow::Error, output: OutputFormat) {
    match output {
        OutputFormat::Json => println!("[]"),
        OutputFormat::Text => {
            let reason = inventory::cloud_not_configured(error);
            if reason == NOT_SIGNED_IN {
                let style = Capabilities::from_process(OutputMode::Text).stdout_style();
                print!("{}", format_signed_out_credentials(style));
            } else {
                println!("{}.", sentence(&reason));
            }
        }
    }
}

/// Returns the output format if `operation` is a read-only query.
fn read_output(operation: &CredentialOperation) -> Option<OutputFormat> {
    match operation {
        CredentialOperation::Credential(command) => match command.as_ref() {
            CredentialsCommand::List(args) => Some(args.output),
            CredentialsCommand::Get(args) => Some(args.output),
            _ => None,
        },
        CredentialOperation::Profile(CredentialProfileCommand::List(args)) => Some(args.output),
        CredentialOperation::Profile(
            CredentialProfileCommand::Get(args) | CredentialProfileCommand::Revisions(args),
        ) => Some(args.output),
        _ => None,
    }
}

/// Handles a signed-out error from `resolve_platform` in any cloud credentials
/// command: reads print `Not signed in` / `→ cw login` (or `[]` for JSON) and
/// exit 0; writes fail with `Not signed in` and `→ cw login`.
pub(in crate::commands) fn handle_signed_out_platform(
    operation: &CredentialOperation,
    error: anyhow::Error,
) -> anyhow::Result<CredentialExecution> {
    if let Some(output) = read_output(operation) {
        print_signed_out_read(&error, output);
        Ok(CredentialExecution::Unchanged)
    } else {
        Err(signed_out_write_error(error))
    }
}

/// Command-specific repair guidance when interactive prompts are unavailable
/// (piped input or `TERM=dumb`).
pub(super) fn missing_input_repair(command: &CredentialsCommand) -> &'static str {
    match command {
        CredentialsCommand::Add(args) if args.provider.as_deref() == Some("registry") => {
            "pass --name NAME, --username USERNAME, and --preset PRESET or --host HOST (for example `cw credentials --cloud add registry --preset ghcr --username USER --name NAME`)"
        }
        CredentialsCommand::Add(_) => {
            "pass the provider and --name NAME (for example `cw credentials --local add openai --name work`)"
        }
        CredentialsCommand::Connect(_) => {
            "pass the provider and --name NAME (for example `cw credentials --local connect codex --name work`)"
        }
        CredentialsCommand::Generate(_) => {
            "pass `ssh` and --name NAME (for example `cw credentials --local generate ssh --name work`)"
        }
        CredentialsCommand::Set(_) => {
            "pass --profile PROFILE, the provider, and the credential name (for example `cw credentials --local --profile work set openai work`)"
        }
        CredentialsCommand::Use(_) => {
            "pass --profile PROFILE and the credential name (for example `cw credentials --local --profile work use work`)"
        }
        _ => "supply the required arguments (see `cw credentials --help`)",
    }
}

/// Returns `Ok(Some(backend))` when the local credential store has never been
/// created yet (no database file and no running authority), so read-only
/// commands in a fresh `HOME` do not spawn a background authority or open the
/// system keyring. Invalid configuration still returns `Err`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) async fn local_store_is_uninitialized()
-> anyhow::Result<Option<ProtectedStoreBackend>> {
    let env = OsEnv;
    let store = crate::commands::credential_authority::configured_authority_store(&env)?;
    let root = crate::commands::local_credential_root(&env)?;
    let root_meta = match std::fs::symlink_metadata(&root) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some(store.backend));
        }
        Err(_) => return Ok(None),
    };
    if !root_meta.file_type().is_dir() || root_meta.file_type().is_symlink() {
        return Ok(None);
    }
    let db_path = root.join(codewire_local_credentials::DATABASE_FILE);
    match std::fs::symlink_metadata(&db_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if crate::commands::credential_authority::running_local_credential_authority()
                .await
                .is_none()
            {
                Ok(Some(store.backend))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Snapshot of one store's credentials when running bare `cw credentials`.
enum StoreSnapshot {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Local {
        records: Vec<CredentialRecord>,
        profiles: Vec<AccessProfileRecord>,
        store: Option<ProtectedStoreBackend>,
    },
    Cloud {
        client: Box<CodewireClient>,
        credentials: Vec<codewire_client::Credential>,
        profiles: Vec<codewire_client::AccessProfile>,
    },
    SignedOut(anyhow::Error),
    Error(anyhow::Error),
}

impl StoreSnapshot {
    fn has_credentials(&self) -> bool {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Local { records, .. } => !records.is_empty(),
            Self::Cloud { credentials, .. } => !credentials.is_empty(),
            Self::SignedOut(_) | Self::Error(_) => false,
        }
    }

    fn was_read(&self) -> bool {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Local { .. } => true,
            Self::Cloud { .. } => true,
            Self::SignedOut(_) | Self::Error(_) => false,
        }
    }

    fn is_error(&self) -> bool {
        matches!(self, Self::Error(_))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn read_local_snapshot() -> StoreSnapshot {
    match local_store_is_uninitialized().await {
        Ok(Some(backend)) => {
            return StoreSnapshot::Local {
                records: Vec::new(),
                profiles: Vec::new(),
                store: Some(backend),
            };
        }
        Ok(None) => {}
        Err(error) => return StoreSnapshot::Error(error),
    }
    let mut client = match crate::commands::connect_local_credential_authority().await {
        Ok(client) => client,
        Err(error) => return StoreSnapshot::Error(error),
    };
    let records = match client.list_credentials().await {
        Ok(records) => records,
        Err(error) => return StoreSnapshot::Error(anyhow::Error::new(error)),
    };
    let profiles = match client.list_profiles().await {
        Ok(profiles) => profiles,
        Err(error) => return StoreSnapshot::Error(anyhow::Error::new(error)),
    };
    let store = client.info().protected_store.map(|store| store.backend);
    StoreSnapshot::Local {
        records,
        profiles,
        store,
    }
}

async fn read_cloud_snapshot(globals: &Globals) -> StoreSnapshot {
    let env = OsEnv;
    let paths = match ResolvePaths::from_env(&env) {
        Ok(paths) => paths,
        Err(error) => return StoreSnapshot::Error(error.into()),
    };
    let platform = match resolve_platform(globals, &paths, &env) {
        Ok(platform) => platform,
        Err(error) if signed_out(&error) => return StoreSnapshot::SignedOut(error),
        Err(error) => return StoreSnapshot::Error(error),
    };
    let client_config = match platform.client_config() {
        Ok(config) => match config.with_user_agent(format!("codewire-cli/{}", cli_version())) {
            Ok(config) => config,
            Err(error) => return StoreSnapshot::Error(error.into()),
        },
        Err(error) => return StoreSnapshot::Error(error.into()),
    };
    let token_provider = match platform.token_provider() {
        Ok(provider) => provider,
        Err(error) => return StoreSnapshot::Error(error),
    };
    let client = match CodewireClient::with_token_provider(client_config, token_provider) {
        Ok(client) => client,
        Err(error) => return StoreSnapshot::Error(error.into()),
    };
    let credentials = match platform_credentials::list_all(&client).await {
        Ok(credentials) => credentials,
        Err(error) => return StoreSnapshot::Error(error),
    };
    let profiles = match platform_profiles::list_profiles(&client).await {
        Ok(profiles) => profiles,
        Err(error) => return StoreSnapshot::Error(error),
    };
    StoreSnapshot::Cloud {
        client: Box::new(client),
        credentials,
        profiles,
    }
}

/// Bare `cw credentials`: shows the two-line first-run explanation and
/// `→ cw credentials connect` when nothing is stored; otherwise lists.
pub(super) async fn handle_bare_credentials(globals: &Globals) -> anyhow::Result<()> {
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    match globals.placement {
        Some(EnvironmentPlacement::Local) => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                match read_local_snapshot().await {
                    StoreSnapshot::Local { records, .. } if records.is_empty() => {
                        print!("{}", format_credentials_first_run(style));
                        Ok(())
                    }
                    StoreSnapshot::Local {
                        records,
                        profiles,
                        store,
                    } => {
                        output::print_local_credentials(
                            &records,
                            store,
                            Some(&output::local_uses(&profiles)),
                            OutputFormat::Text,
                        )?;
                        if store == Some(ProtectedStoreBackend::File)
                            && let Ok(root) = crate::commands::local_credential_root(&OsEnv)
                        {
                            eprintln!(
                                "{}",
                                crate::commands::credentials::store_notice_file_line(&root)
                            );
                        }
                        Ok(())
                    }
                    StoreSnapshot::Error(error) => Err(error),
                    StoreSnapshot::Cloud { .. } | StoreSnapshot::SignedOut(_) => {
                        unreachable!("local snapshot only produces Local or Error")
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                anyhow::bail!(
                    "credentials on this computer work only on Linux and macOS; use --cloud to keep them in your Codewire account"
                )
            }
        }
        Some(EnvironmentPlacement::Platform) => match read_cloud_snapshot(globals).await {
            StoreSnapshot::SignedOut(error) => {
                print_signed_out_read(&error, OutputFormat::Text);
                Ok(())
            }
            StoreSnapshot::Cloud { credentials, .. } if credentials.is_empty() => {
                print!("{}", format_credentials_first_run(style));
                Ok(())
            }
            StoreSnapshot::Cloud {
                client,
                credentials,
                profiles,
            } => {
                output::print_cloud_credentials(
                    &credentials,
                    Some(&output::cloud_uses(&profiles)),
                    OutputFormat::Text,
                )?;
                platform_credentials::report_live_github_status_text(&client, &credentials).await;
                Ok(())
            }
            StoreSnapshot::Error(error) => Err(error),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            StoreSnapshot::Local { .. } => {
                unreachable!("cloud snapshot only produces Cloud, SignedOut or Error")
            }
        },
        None => {
            let mut snapshots = Vec::new();
            for placement in list_placements() {
                let snapshot = match placement {
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    StoragePlacement::Local => read_local_snapshot().await,
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    StoragePlacement::Local => continue,
                    StoragePlacement::Platform => read_cloud_snapshot(globals).await,
                };
                snapshots.push((placement, snapshot));
            }
            let any_credentials = snapshots.iter().any(|(_, s)| s.has_credentials());
            let any_error = snapshots.iter().any(|(_, s)| s.is_error());
            let any_read = snapshots.iter().any(|(_, s)| s.was_read());
            if !any_credentials && !any_error {
                if any_read {
                    print!("{}", format_credentials_first_run(style));
                    return Ok(());
                }
                if let Some((_, StoreSnapshot::SignedOut(error))) = snapshots.first() {
                    print_signed_out_read(error, OutputFormat::Text);
                    return Ok(());
                }
            }
            let mut read = 0;
            let mut failed = false;
            for (index, (placement, snapshot)) in snapshots.into_iter().enumerate() {
                if index > 0 {
                    println!();
                }
                let word = if placement == StoragePlacement::Platform {
                    "cloud"
                } else {
                    "local"
                };
                println!("{}", style.paint(Role::Strong, heading(word)));
                match snapshot {
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    StoreSnapshot::Local {
                        records,
                        profiles,
                        store,
                    } => {
                        output::print_local_credentials(
                            &records,
                            store,
                            Some(&output::local_uses(&profiles)),
                            OutputFormat::Text,
                        )?;
                        if store == Some(ProtectedStoreBackend::File)
                            && let Ok(root) = crate::commands::local_credential_root(&OsEnv)
                        {
                            eprintln!(
                                "{}",
                                crate::commands::credentials::store_notice_file_line(&root)
                            );
                        }
                        read += 1;
                    }
                    StoreSnapshot::Cloud {
                        client,
                        credentials,
                        profiles,
                    } => {
                        output::print_cloud_credentials(
                            &credentials,
                            Some(&output::cloud_uses(&profiles)),
                            OutputFormat::Text,
                        )?;
                        platform_credentials::report_live_github_status_text(&client, &credentials)
                            .await;
                        read += 1;
                    }
                    StoreSnapshot::SignedOut(error) => {
                        print_signed_out_read(&error, OutputFormat::Text);
                    }
                    StoreSnapshot::Error(error) => {
                        println!("Could not be read: {error:#}");
                        failed = true;
                    }
                }
            }
            anyhow::ensure!(read > 0 || !failed, "no credential store could be read");
            Ok(())
        }
    }
}

/// Lists every store under its heading. A store that can't be read says why
/// under its heading, and the others are still listed. Signed out is an
/// expected state; it fails only when no store could be read and one of them
/// failed for another reason, which its heading already showed.
pub(super) async fn list_every_store(
    globals: &Globals,
    profile: Option<String>,
    list: fn() -> CredentialsCommand,
) -> anyhow::Result<()> {
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    let mut read = 0;
    let mut failed = false;
    for (index, placement) in list_placements().into_iter().enumerate() {
        if index > 0 {
            println!();
        }
        let word = if placement == StoragePlacement::Platform {
            "cloud"
        } else {
            "local"
        };
        println!("{}", style.paint(Role::Strong, heading(word)));
        if placement == StoragePlacement::Platform
            && let Err(error) = ResolvePaths::from_env(&OsEnv)
                .map_err(anyhow::Error::from)
                .and_then(|paths| resolve_platform(globals, &paths, &OsEnv))
            && signed_out(&error)
        {
            print_signed_out_read(&error, OutputFormat::Text);
            continue;
        }
        let operation = resolve_credential_operation(profile.clone(), list(), placement)?;
        match execute_credential_operation(globals, operation, placement).await {
            Ok(_) => read += 1,
            Err(error) => {
                if signed_out(&error) {
                    print_signed_out_read(&error, OutputFormat::Text);
                } else {
                    println!("Could not be read: {error:#}");
                    failed = true;
                }
            }
        }
    }
    anyhow::ensure!(read > 0 || !failed, "no credential store could be read");
    Ok(())
}

#[cfg(test)]
mod tests;
