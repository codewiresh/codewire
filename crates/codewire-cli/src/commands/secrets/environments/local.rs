//! Local secret project environment commands (Linux / macOS credential authority).

use std::collections::BTreeMap;

use anyhow::Context as _;
use codewire_local_credentials::{
    AuthorityFeature, LocalCredentialClient, LocalSecretProjectEnvironment,
};

use super::format::{
    EnvListRow, confirm_env_delete, print_env_created, print_env_deleted, print_env_list,
    print_env_renamed, print_project_env_effective_list,
};
use super::{taken_environment_error, unknown_environment_error};
use crate::commands::secrets::missing::{KeyChange, SecretScope, local_changed};
use crate::commands::secrets::set;
use crate::commands::secrets::storage_placement::StoragePlacement;
use crate::commands::secrets::{
    ScopedSecretCommand, SecretProjectEnvCommand, local_metadata, resolve_local_project_by_name,
    trimmed_required,
};
use crate::output::{Capabilities, OutputMode};
use crate::secret_client::{SecretMetadata, SelectedByEnvironment};

pub(crate) async fn ensure_local_env_feature(
    client: &mut LocalCredentialClient,
) -> anyhow::Result<()> {
    let feature = AuthorityFeature::SecretProjectEnvironments;
    if !feature.served_by(client.info().protocol_version) {
        *client = crate::commands::connect_local_credential_authority_serving(
            feature,
            "manage secret project environments",
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn resolve_local_project_environment(
    client: &mut LocalCredentialClient,
    project_id: uuid::Uuid,
    project_name: &str,
    selector: &str,
) -> anyhow::Result<LocalSecretProjectEnvironment> {
    ensure_local_env_feature(client).await?;
    let environments = client
        .list_secret_project_environments(project_id)
        .await
        .context("list local secret project environments")?;
    let needle = selector.trim();
    let needle_id = needle
        .strip_prefix("local:id:")
        .or_else(|| needle.strip_prefix("id:"));
    if let Some(found) = environments.iter().find(|env| match needle_id {
        Some(id) => env.id.to_string() == id,
        None => env.name.eq_ignore_ascii_case(needle),
    }) {
        return Ok(found.clone());
    }
    let names: Vec<String> = environments.iter().map(|env| env.name.clone()).collect();
    Err(unknown_environment_error(
        StoragePlacement::Local,
        project_name,
        needle,
        &names,
    ))
}

pub(crate) async fn handle_local_project_env_command(
    client: &mut LocalCredentialClient,
    command: SecretProjectEnvCommand,
) -> anyhow::Result<()> {
    ensure_local_env_feature(client).await?;
    let caps = Capabilities::from_process(OutputMode::Text);
    let stderr_style = caps.stderr_style();
    match command {
        SecretProjectEnvCommand::Create(args) => {
            let project = resolve_local_project_by_name(client, &args.project).await?;
            let created = match client
                .create_secret_project_environment(project.id, args.env.clone())
                .await
            {
                Ok(env) => env,
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    return Err(taken_environment_error(&project.name, &args.env));
                }
                Err(status) => {
                    return Err(anyhow::Error::new(status)
                        .context("create local secret project environment"));
                }
            };
            print_env_created(
                StoragePlacement::Local,
                &project.name,
                &created.name,
                stderr_style,
            );
            Ok(())
        }
        SecretProjectEnvCommand::List(args) => {
            let project = resolve_local_project_by_name(client, &args.project).await?;
            let environments = client
                .list_secret_project_environments(project.id)
                .await
                .context("list local secret project environments")?;
            let mut selected_map = running_local_sandboxes_by_env(project.id).await;
            let rows: Vec<EnvListRow> = environments
                .into_iter()
                .map(|env| EnvListRow {
                    selected_by: selected_map.remove(&env.id.to_string()).unwrap_or_default(),
                    id: env.id.to_string(),
                    name: env.name,
                    own_keys: i64::try_from(env.secret_count).unwrap_or(i64::MAX),
                })
                .collect();
            print_env_list(
                StoragePlacement::Local,
                &project.name,
                &rows,
                args.output,
                caps.stdout_style(),
            )
        }
        SecretProjectEnvCommand::Rename(args) => {
            let project = resolve_local_project_by_name(client, &args.project).await?;
            let existing =
                resolve_local_project_environment(client, project.id, &project.name, &args.env)
                    .await?;
            let renamed = match client
                .rename_secret_project_environment(project.id, existing.id, args.new_name.clone())
                .await
            {
                Ok(env) => env,
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    return Err(taken_environment_error(&project.name, &args.new_name));
                }
                Err(status) => {
                    return Err(anyhow::Error::new(status)
                        .context("rename local secret project environment"));
                }
            };
            print_env_renamed(&project.name, &existing.name, &renamed.name, stderr_style);
            Ok(())
        }
        SecretProjectEnvCommand::Delete(args) => {
            let project = resolve_local_project_by_name(client, &args.project).await?;
            let existing =
                resolve_local_project_environment(client, project.id, &project.name, &args.env)
                    .await?;
            let selected = running_local_sandboxes_by_env(project.id)
                .await
                .remove(&existing.id.to_string())
                .unwrap_or_default();
            if !confirm_env_delete(
                StoragePlacement::Local,
                &project.name,
                &existing.name,
                i64::try_from(existing.secret_count).unwrap_or(i64::MAX),
                &selected,
                &args,
                stderr_style,
            )? {
                eprintln!("Canceled.");
                return Ok(());
            }
            client
                .delete_secret_project_environment(project.id, existing.id)
                .await
                .context("delete local secret project environment")?;
            print_env_deleted(&project.name, &existing.name, stderr_style);
            Ok(())
        }
    }
}

async fn running_local_sandboxes_by_env(
    project_id: uuid::Uuid,
) -> BTreeMap<String, Vec<SelectedByEnvironment>> {
    use codewire_local_vmm::control::v1::EnvironmentState;

    let mut out: BTreeMap<String, Vec<SelectedByEnvironment>> = BTreeMap::new();
    let Ok(environments) = crate::commands::native_environments().await else {
        return out;
    };
    let expected_project = format!("local:id:{project_id}");
    for env in environments {
        if env.state != EnvironmentState::Running as i32
            && env.state != EnvironmentState::Starting as i32
        {
            continue;
        }
        if env.project_spec_json.is_empty() {
            continue;
        }
        let Ok(spec) =
            serde_json::from_slice::<codewire_project::ProjectSpec>(&env.project_spec_json)
        else {
            continue;
        };
        if spec.secrets.project != expected_project {
            continue;
        }
        if let Some(env_id) = spec.secrets.environment.strip_prefix("local:id:") {
            out.entry(env_id.to_owned())
                .or_default()
                .push(SelectedByEnvironment {
                    id: env.id,
                    name: env.name,
                });
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.name.cmp(&b.name));
    }
    out
}

pub(crate) async fn handle_local_project_env_key_command(
    client: &mut LocalCredentialClient,
    project_name: &str,
    env_name: &str,
    command: ScopedSecretCommand,
) -> anyhow::Result<()> {
    ensure_local_env_feature(client).await?;
    let project = resolve_local_project_by_name(client, project_name).await?;
    let env =
        resolve_local_project_environment(client, project.id, &project.name, env_name).await?;
    let sep = Capabilities::from_process(OutputMode::Text)
        .stderr_style()
        .separator();
    match command {
        ScopedSecretCommand::List(args) => {
            let project_secrets: Vec<SecretMetadata> = client
                .list_project_workload_secrets(project.id)
                .await
                .context("list local project secrets")?
                .iter()
                .map(local_metadata)
                .collect();
            let env_secrets: Vec<SecretMetadata> = client
                .list_project_environment_workload_secrets(project.id, env.id)
                .await
                .context("list local project environment secrets")?
                .iter()
                .map(local_metadata)
                .collect();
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
                    .list_project_workload_secrets(project.id)
                    .await
                    .map(|keys| keys.iter().any(|item| item.key == key))
                    .unwrap_or(false)
            } else {
                false
            };
            let mut keys = set::LocalKeys::project_environment(
                client,
                project.id,
                &project.name,
                env.id,
                &env.name,
                overrides_project,
            );
            set::set_key(&mut keys, &args).await
        }
        ScopedSecretCommand::Delete(args) => {
            let key = trimmed_required(&args.key, "secret key")?.to_owned();
            local_changed(
                client
                    .delete_project_environment_workload_secret(project.id, env.id, key.clone())
                    .await,
                SecretScope::ProjectEnvironment {
                    project: &project.name,
                    env: &env.name,
                },
                KeyChange::Delete(&key),
            )?;
            eprintln!(
                "Local secret {key} deleted from {}{sep}{}.",
                project.name, env.name
            );
            Ok(())
        }
        ScopedSecretCommand::Rename(args) => {
            let key = trimmed_required(&args.old_key, "old secret key")?.to_owned();
            let new_key = trimmed_required(&args.new_key, "new secret key")?.to_owned();
            local_changed(
                client
                    .rename_project_environment_workload_secret(
                        project.id,
                        env.id,
                        key.clone(),
                        new_key.clone(),
                    )
                    .await,
                SecretScope::ProjectEnvironment {
                    project: &project.name,
                    env: &env.name,
                },
                KeyChange::Rename {
                    key: &key,
                    new_key: &new_key,
                },
            )?;
            eprintln!(
                "Local secret {key} renamed to {new_key} in {}{sep}{}.",
                project.name, env.name
            );
            Ok(())
        }
    }
}
