//! Platform (cloud) secret project environment commands.

use anyhow::Context as _;

use super::format::{
    EnvListRow, confirm_env_delete, print_env_created, print_env_deleted, print_env_list,
    print_env_renamed, print_project_env_effective_list,
};
use super::{is_cloud_conflict, taken_environment_error, unknown_environment_error};
use crate::commands::secrets::missing::{SecretScope, cloud_deleted, cloud_renamed};
use crate::commands::secrets::platform::load_secret_project_by_name;
use crate::commands::secrets::set;
use crate::commands::secrets::storage_placement::StoragePlacement;
use crate::commands::secrets::{ScopedSecretCommand, SecretProjectEnvCommand, trimmed_required};
use crate::output::{Capabilities, OutputMode};
use crate::secret_client::{SecretClient, SecretProjectEnvironment};

pub(crate) async fn resolve_platform_project_environment(
    client: &SecretClient,
    org_id: &str,
    project_id: &str,
    project_name: &str,
    selector: &str,
) -> anyhow::Result<SecretProjectEnvironment> {
    let environments = client
        .list_secret_project_environments(org_id, project_id)
        .await
        .context("list secret project environments")?;
    let needle = selector.trim();
    let needle_id = needle
        .strip_prefix("platform:id:")
        .or_else(|| needle.strip_prefix("id:"));
    if let Some(found) = environments.iter().find(|env| match needle_id {
        Some(id) => env.id == id,
        None => env.name.eq_ignore_ascii_case(needle),
    }) {
        return Ok(found.clone());
    }
    let names: Vec<String> = environments.iter().map(|env| env.name.clone()).collect();
    Err(unknown_environment_error(
        StoragePlacement::Platform,
        project_name,
        needle,
        &names,
    ))
}

pub(crate) async fn handle_platform_project_env_command(
    client: &SecretClient,
    org_id: &str,
    command: SecretProjectEnvCommand,
) -> anyhow::Result<()> {
    let caps = Capabilities::from_process(OutputMode::Text);
    let stderr_style = caps.stderr_style();
    match command {
        SecretProjectEnvCommand::Create(args) => {
            let project = load_secret_project_by_name(client, org_id, &args.project).await?;
            let created = match client
                .create_secret_project_environment(org_id, &project.id, &args.env)
                .await
            {
                Ok(env) => env,
                Err(error) if is_cloud_conflict(&error) => {
                    return Err(taken_environment_error(&project.name, &args.env));
                }
                Err(error) => return Err(error.context("create secret project environment")),
            };
            print_env_created(
                StoragePlacement::Platform,
                &project.name,
                &created.name,
                stderr_style,
            );
            Ok(())
        }
        SecretProjectEnvCommand::List(args) => {
            let project = load_secret_project_by_name(client, org_id, &args.project).await?;
            let environments = client
                .list_secret_project_environments(org_id, &project.id)
                .await
                .context("list secret project environments")?;
            let rows: Vec<EnvListRow> = environments
                .into_iter()
                .map(|env| EnvListRow {
                    id: env.id,
                    name: env.name,
                    own_keys: env.secret_count,
                    selected_by: env.selected_by,
                })
                .collect();
            print_env_list(
                StoragePlacement::Platform,
                &project.name,
                &rows,
                args.output,
                caps.stdout_style(),
            )
        }
        SecretProjectEnvCommand::Rename(args) => {
            let project = load_secret_project_by_name(client, org_id, &args.project).await?;
            let existing = resolve_platform_project_environment(
                client,
                org_id,
                &project.id,
                &project.name,
                &args.env,
            )
            .await?;
            let renamed = match client
                .rename_secret_project_environment(
                    org_id,
                    &project.id,
                    &existing.id,
                    &args.new_name,
                )
                .await
            {
                Ok(env) => env,
                Err(error) if is_cloud_conflict(&error) => {
                    return Err(taken_environment_error(&project.name, &args.new_name));
                }
                Err(error) => return Err(error.context("rename secret project environment")),
            };
            print_env_renamed(&project.name, &existing.name, &renamed.name, stderr_style);
            Ok(())
        }
        SecretProjectEnvCommand::Delete(args) => {
            let project = load_secret_project_by_name(client, org_id, &args.project).await?;
            let existing = resolve_platform_project_environment(
                client,
                org_id,
                &project.id,
                &project.name,
                &args.env,
            )
            .await?;
            if !confirm_env_delete(
                StoragePlacement::Platform,
                &project.name,
                &existing.name,
                existing.secret_count,
                &existing.selected_by,
                &args,
                stderr_style,
            )? {
                eprintln!("Canceled.");
                return Ok(());
            }
            client
                .delete_secret_project_environment(org_id, &project.id, &existing.id, args.yes)
                .await
                .context("delete secret project environment")?;
            print_env_deleted(&project.name, &existing.name, stderr_style);
            Ok(())
        }
    }
}

pub(crate) async fn handle_platform_project_env_key_command(
    client: &SecretClient,
    org_id: &str,
    project_name: &str,
    env_name: &str,
    command: ScopedSecretCommand,
) -> anyhow::Result<()> {
    let project = load_secret_project_by_name(client, org_id, project_name).await?;
    let env =
        resolve_platform_project_environment(client, org_id, &project.id, &project.name, env_name)
            .await?;
    let sep = Capabilities::from_process(OutputMode::Text)
        .stderr_style()
        .separator();
    match command {
        ScopedSecretCommand::List(args) => {
            let project_secrets = client
                .list_project_secrets(org_id, &project.id)
                .await
                .context("list project secrets")?;
            let env_secrets = client
                .list_project_environment_secrets(org_id, &project.id, &env.id)
                .await
                .context("list project environment secrets")?;
            print_project_env_effective_list(
                &project.name,
                &env.name,
                &project_secrets,
                &env_secrets,
                &args,
            )
        }
        ScopedSecretCommand::Set(args) => {
            let key = args.key.as_deref().unwrap_or_default().trim();
            let overrides_project = if !key.is_empty() {
                client
                    .list_project_secrets(org_id, &project.id)
                    .await
                    .map(|keys| keys.iter().any(|item| item.key == key))
                    .unwrap_or(false)
            } else {
                false
            };
            let mut keys = set::CloudKeys::project_environment(
                client,
                org_id,
                &project.id,
                &project.name,
                &env.id,
                &env.name,
                overrides_project,
            );
            set::set_key(&mut keys, &args).await
        }
        ScopedSecretCommand::Delete(args) => {
            let key = trimmed_required(&args.key, "secret key")?;
            let deleted = client
                .delete_project_environment_secret(org_id, &project.id, &env.id, key)
                .await;
            cloud_deleted(
                deleted,
                SecretScope::ProjectEnvironment {
                    project: &project.name,
                    env: &env.name,
                },
                key,
            )?;
            eprintln!(
                "Secret {key} deleted from {}{sep}{}.",
                project.name, env.name
            );
            Ok(())
        }
        ScopedSecretCommand::Rename(args) => {
            let old_key = trimmed_required(&args.old_key, "old secret key")?;
            let new_key = trimmed_required(&args.new_key, "new secret key")?;
            let renamed = client
                .rename_project_environment_secret(org_id, &project.id, &env.id, old_key, new_key)
                .await;
            cloud_renamed(
                renamed,
                SecretScope::ProjectEnvironment {
                    project: &project.name,
                    env: &env.name,
                },
                old_key,
                new_key,
            )?;
            eprintln!(
                "Secret {old_key} renamed to {new_key} in {}{sep}{}.",
                project.name, env.name
            );
            Ok(())
        }
    }
}
