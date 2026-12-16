use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    CreateSecretProjectEnvironmentRequest, CreateSecretProjectRequest, DeletePresetRequest,
    DeleteProjectEnvironmentSecretRequest, DeleteProjectSecretRequest,
    DeleteSecretProjectEnvironmentRequest, DeleteSecretProjectRequest, DeleteSecretRequest,
    DeleteUserSecretRequest, GetPresetRequest, ListPresetsRequest,
    ListProjectEnvironmentSecretsRequest, ListProjectSecretsRequest,
    ListSecretProjectEnvironmentsRequest, ListSecretProjectsRequest, ListSecretsRequest,
    ListUserSecretsRequest, Preset, PresetServiceClient, RenameProjectEnvironmentSecretRequest,
    RenameProjectSecretRequest, RenameSecretProjectEnvironmentRequest, RenameSecretRequest,
    RenameUserSecretRequest, SecretMetadata, SecretServiceClient,
    SetProjectEnvironmentSecretRequest, SetProjectSecretRequest, SetSecretRequest,
    SetUserSecretRequest, UpdatePresetRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    state::AppState,
    transport::BrowserTransport,
    view::{PresetFormView, PresetRow, SecretProjectRow, SecretRow},
};

#[derive(Clone, Copy)]
pub(crate) enum SecretBucket<'a> {
    Organization,
    User,
    Project(&'a str),
    ProjectEnvironment(&'a str, &'a str),
}

#[derive(Debug, Clone)]
pub(crate) struct SecretProjectEnvironmentInfo {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) secret_count: i64,
    pub(crate) selected_by_names: Vec<String>,
}

fn transport(state: &AppState, cookie: HeaderValue) -> BrowserTransport {
    BrowserTransport {
        http: state.http.clone(),
        cookie: Some(cookie),
        origin: None,
    }
}

fn client_config(state: &AppState) -> ClientConfig {
    ClientConfig::new(state.api_origin.clone()).with_default_timeout(Duration::from_secs(10))
}

fn secret_client(state: &AppState, cookie: HeaderValue) -> SecretServiceClient<BrowserTransport> {
    SecretServiceClient::new(transport(state, cookie), client_config(state))
}

fn preset_client(state: &AppState, cookie: HeaderValue) -> PresetServiceClient<BrowserTransport> {
    PresetServiceClient::new(transport(state, cookie), client_config(state))
}

pub(crate) async fn secret_projects(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<SecretProjectRow>, ConnectError> {
    let response = secret_client(state, cookie)
        .list_secret_projects(ListSecretProjectsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .secret_projects
        .into_iter()
        .map(|project| SecretProjectRow {
            id: project.id,
            name: project.name,
            secret_count: project.secret_count,
            environment_count: project.environment_count,
            created: project
                .created_at
                .into_option()
                .map(|timestamp| past_time(timestamp.seconds))
                .unwrap_or_else(|| "—".to_owned()),
        })
        .collect())
}

pub(crate) async fn project_environments(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    project_id: &str,
) -> Result<Vec<SecretProjectEnvironmentInfo>, ConnectError> {
    let response = secret_client(state, cookie)
        .list_secret_project_environments(ListSecretProjectEnvironmentsRequest {
            org_id: org_id.to_owned(),
            secret_project_id: project_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .environments
        .into_iter()
        .map(|env| SecretProjectEnvironmentInfo {
            id: env.id,
            name: env.name,
            secret_count: env.secret_count,
            selected_by_names: env.selected_by.into_iter().map(|s| s.name).collect(),
        })
        .collect())
}

pub(crate) async fn create_project_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    project_id: String,
    name: String,
) -> Result<String, ConnectError> {
    let response = secret_client(state, cookie)
        .create_secret_project_environment(CreateSecretProjectEnvironmentRequest {
            org_id,
            secret_project_id: project_id,
            name,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .environment
        .into_option()
        .map(|e| e.id)
        .unwrap_or_default())
}

pub(crate) async fn rename_project_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    project_id: String,
    environment_id: String,
    new_name: String,
) -> Result<(), ConnectError> {
    secret_client(state, cookie)
        .rename_secret_project_environment(RenameSecretProjectEnvironmentRequest {
            org_id,
            secret_project_id: project_id,
            environment_id,
            new_name,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn delete_project_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    project_id: String,
    environment_id: String,
) -> Result<(), ConnectError> {
    secret_client(state, cookie)
        .delete_secret_project_environment(DeleteSecretProjectEnvironmentRequest {
            org_id,
            secret_project_id: project_id,
            environment_id,
            force: true,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn secrets(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    bucket: SecretBucket<'_>,
) -> Result<Vec<SecretRow>, ConnectError> {
    let client = secret_client(state, cookie);
    let secrets = match bucket {
        SecretBucket::Organization => {
            client
                .list_secrets(ListSecretsRequest {
                    org_id: org_id.to_owned(),
                    ..Default::default()
                })
                .await?
                .into_owned()
                .secrets
        }
        SecretBucket::User => {
            client
                .list_user_secrets(ListUserSecretsRequest::default())
                .await?
                .into_owned()
                .secrets
        }
        SecretBucket::Project(project_id) => {
            client
                .list_project_secrets(ListProjectSecretsRequest {
                    org_id: org_id.to_owned(),
                    secret_project_id: project_id.to_owned(),
                    ..Default::default()
                })
                .await?
                .into_owned()
                .secrets
        }
        SecretBucket::ProjectEnvironment(project_id, env_id) => {
            client
                .list_project_environment_secrets(ListProjectEnvironmentSecretsRequest {
                    org_id: org_id.to_owned(),
                    secret_project_id: project_id.to_owned(),
                    environment_id: env_id.to_owned(),
                    ..Default::default()
                })
                .await?
                .into_owned()
                .secrets
        }
    };
    Ok(secrets.into_iter().map(secret_row).collect())
}

pub(crate) const USER_SECRET_PAGE_SIZE: usize = 100;

pub(crate) struct UserSecretPage {
    pub(crate) secrets: Vec<SecretRow>,
    pub(crate) next_cursor: String,
}

pub(crate) fn valid_user_secret_cursor(cursor: &str) -> bool {
    cursor.is_empty() || codewire_workload_secrets::validate_workload_secret_key(cursor).is_ok()
}

/// The current owning RPC returns the complete inventory and ignores page_size.
/// Keep its empty server token, bounded Connect response read, and metadata-only
/// semantics. Page the sorted names in the BFF so 101 keys still remain usable
/// without pretending the backend implements pagination.
pub(crate) async fn user_secret_inventory(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<Vec<SecretRow>, ConnectError> {
    let response = secret_client(state, cookie)
        .list_user_secrets(ListUserSecretsRequest::default())
        .await?
        .into_owned();
    let mut keys = std::collections::HashSet::new();
    if !response.next_page_token.is_empty()
        || response.secrets.iter().any(|secret| {
            codewire_workload_secrets::validate_workload_secret_key(&secret.key).is_err()
                || !keys.insert(&secret.key)
        })
    {
        return Err(ConnectError::unavailable("Secret metadata is unavailable"));
    }
    Ok(response.secrets.into_iter().map(secret_row).collect())
}

pub(crate) async fn user_secret_page(
    state: &AppState,
    cookie: HeaderValue,
    cursor: &str,
) -> Result<UserSecretPage, ConnectError> {
    if !valid_user_secret_cursor(cursor) {
        return Err(ConnectError::invalid_argument("Invalid secret page"));
    }
    let response = secret_client(state, cookie)
        .list_user_secrets(ListUserSecretsRequest::default())
        .await?
        .into_owned();
    page_complete_user_secret_metadata(response.secrets, &response.next_page_token, cursor)
}

fn page_complete_user_secret_metadata(
    mut secrets: Vec<SecretMetadata>,
    server_next_cursor: &str,
    cursor: &str,
) -> Result<UserSecretPage, ConnectError> {
    let mut keys = std::collections::HashSet::new();
    if !server_next_cursor.is_empty()
        || !valid_user_secret_cursor(cursor)
        || secrets.iter().any(|secret| {
            codewire_workload_secrets::validate_workload_secret_key(&secret.key).is_err()
                || !keys.insert(&secret.key)
        })
    {
        return Err(ConnectError::unavailable("Secret metadata is unavailable"));
    }
    secrets.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    let first = secrets.partition_point(|secret| secret.key.as_str() <= cursor);
    let more = secrets.len().saturating_sub(first) > USER_SECRET_PAGE_SIZE;
    let page = secrets
        .into_iter()
        .skip(first)
        .take(USER_SECRET_PAGE_SIZE)
        .map(secret_row)
        .collect::<Vec<_>>();
    let next_cursor = if more {
        page.last()
            .expect("a following page requires a full current page")
            .key
            .clone()
    } else {
        String::new()
    };
    Ok(UserSecretPage {
        secrets: page,
        next_cursor,
    })
}

#[cfg(test)]
mod personal_metadata_tests {
    use super::*;

    #[test]
    fn complete_user_inventory_is_paged_by_key_without_dropping_the_101st_row() {
        let row = || SecretMetadata {
            key: "DATABASE_URL".into(),
            ..Default::default()
        };
        assert!(
            page_complete_user_secret_metadata(vec![row()], "unexpected-backend-pagination", "")
                .is_err()
        );
        assert!(page_complete_user_secret_metadata(vec![], "", "PREVIOUS").is_ok());
        assert!(page_complete_user_secret_metadata(vec![row(), row()], "", "").is_err());
        assert!(!valid_user_secret_cursor(&"x".repeat(256)));
        assert!(!valid_user_secret_cursor("line\nfeed"));
        let rows = || {
            (0..101)
                .rev()
                .map(|n| SecretMetadata {
                    key: format!("KEY_{n:03}"),
                    ..Default::default()
                })
                .collect::<Vec<_>>()
        };
        let first = page_complete_user_secret_metadata(rows(), "", "").unwrap();
        assert_eq!(first.secrets.len(), 100);
        assert_eq!(first.secrets[0].key, "KEY_000");
        assert!(
            first
                .secrets
                .windows(2)
                .all(|rows| rows[0].key < rows[1].key)
        );
        assert_eq!(first.next_cursor, "KEY_099");
        let second = page_complete_user_secret_metadata(rows(), "", &first.next_cursor).unwrap();
        assert_eq!(second.secrets.len(), 1);
        assert_eq!(second.secrets[0].key, "KEY_100");
        assert!(second.next_cursor.is_empty());
        let deleted_anchor = rows()
            .into_iter()
            .filter(|row| row.key != "KEY_099")
            .collect();
        assert_eq!(
            page_complete_user_secret_metadata(deleted_anchor, "", "KEY_099")
                .unwrap()
                .secrets[0]
                .key,
            "KEY_100"
        );
        assert!(
            page_complete_user_secret_metadata(
                vec![SecretMetadata {
                    key: "not/a/key".into(),
                    ..Default::default()
                }],
                "",
                ""
            )
            .is_err()
        );
    }
}

fn secret_row(secret: SecretMetadata) -> SecretRow {
    let updated = secret
        .updated_at
        .into_option()
        .or_else(|| secret.created_at.into_option())
        .map(|timestamp| past_time(timestamp.seconds))
        .unwrap_or_else(|| "—".to_owned());
    let binding = secret
        .binding
        .into_option()
        .and_then(crate::secret_binding::SecretBindingView::from_proto);
    SecretRow {
        key: secret.key,
        updated,
        binding,
        chips: Vec::new(),
    }
}

pub(crate) async fn create_secret_project(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    name: String,
) -> Result<(), ConnectError> {
    secret_client(state, cookie)
        .create_secret_project(CreateSecretProjectRequest {
            org_id,
            name,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn delete_secret_project(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    project_id: String,
) -> Result<(), ConnectError> {
    secret_client(state, cookie)
        .delete_secret_project(DeleteSecretProjectRequest {
            org_id,
            secret_project_id: project_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) struct SecretWrite {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) binding: Option<codewire_proto::codewire::v1::SecretBinding>,
    pub(crate) plain: bool,
}

pub(crate) async fn set_secret(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    bucket: SecretBucket<'_>,
    write: SecretWrite,
) -> Result<(), ConnectError> {
    let client = secret_client(state, cookie);
    let SecretWrite {
        key,
        value,
        binding,
        plain,
    } = write;
    match bucket {
        SecretBucket::Organization => {
            client
                .set_secret(SetSecretRequest {
                    org_id,
                    key,
                    value,
                    binding: binding.into(),
                    plain,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::User => {
            client
                .set_user_secret(SetUserSecretRequest {
                    key,
                    value,
                    binding: binding.into(),
                    plain,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::Project(project_id) => {
            client
                .set_project_secret(SetProjectSecretRequest {
                    org_id,
                    secret_project_id: project_id.to_owned(),
                    key,
                    value,
                    binding: binding.into(),
                    plain,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::ProjectEnvironment(project_id, env_id) => {
            client
                .set_project_environment_secret(SetProjectEnvironmentSecretRequest {
                    org_id,
                    secret_project_id: project_id.to_owned(),
                    environment_id: env_id.to_owned(),
                    key,
                    value,
                    binding: binding.into(),
                    plain,
                    ..Default::default()
                })
                .await?;
        }
    }
    Ok(())
}

pub(crate) async fn delete_secret(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    bucket: SecretBucket<'_>,
    key: String,
) -> Result<(), ConnectError> {
    let client = secret_client(state, cookie);
    match bucket {
        SecretBucket::Organization => {
            client
                .delete_secret(DeleteSecretRequest {
                    org_id,
                    key,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::User => {
            client
                .delete_user_secret(DeleteUserSecretRequest {
                    key,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::Project(project_id) => {
            client
                .delete_project_secret(DeleteProjectSecretRequest {
                    org_id,
                    secret_project_id: project_id.to_owned(),
                    key,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::ProjectEnvironment(project_id, env_id) => {
            client
                .delete_project_environment_secret(DeleteProjectEnvironmentSecretRequest {
                    org_id,
                    secret_project_id: project_id.to_owned(),
                    environment_id: env_id.to_owned(),
                    key,
                    ..Default::default()
                })
                .await?;
        }
    }
    Ok(())
}

pub(crate) async fn rename_secret(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    bucket: SecretBucket<'_>,
    key: String,
    new_key: String,
) -> Result<(), ConnectError> {
    let client = secret_client(state, cookie);
    match bucket {
        SecretBucket::Organization => {
            client
                .rename_secret(RenameSecretRequest {
                    org_id,
                    key,
                    new_key,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::User => {
            client
                .rename_user_secret(RenameUserSecretRequest {
                    key,
                    new_key,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::Project(project_id) => {
            client
                .rename_project_secret(RenameProjectSecretRequest {
                    org_id,
                    secret_project_id: project_id.to_owned(),
                    key,
                    new_key,
                    ..Default::default()
                })
                .await?;
        }
        SecretBucket::ProjectEnvironment(project_id, env_id) => {
            client
                .rename_project_environment_secret(RenameProjectEnvironmentSecretRequest {
                    org_id,
                    secret_project_id: project_id.to_owned(),
                    environment_id: env_id.to_owned(),
                    key,
                    new_key,
                    ..Default::default()
                })
                .await?;
        }
    }
    Ok(())
}

pub(crate) async fn presets(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<PresetRow>, ConnectError> {
    let response = preset_client(state, cookie)
        .list_presets(ListPresetsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    response.presets.into_iter().map(preset_row).collect()
}

fn preset_row(preset: Preset) -> Result<PresetRow, ConnectError> {
    let project_spec = preset
        .project_spec
        .into_option()
        .ok_or_else(|| ConnectError::internal("preset omitted its canonical project spec"))?;
    let project_spec = codewire_project_proto::from_proto(project_spec).map_err(|error| {
        ConnectError::internal(format!(
            "preset has an invalid canonical project spec: {error}"
        ))
    })?;
    let slug = preset.slug.unwrap_or_default();
    let description = preset.description.unwrap_or_default();
    let image = project_spec.image.clone();
    let ttl_value = preset
        .default_ttl_seconds
        .map(|seconds| seconds.to_string())
        .unwrap_or_default();
    let skills = crate::routes::project_yaml_import::format_skills_display(&project_spec.skills);
    let repository_skills =
        crate::routes::project_yaml_import::format_skills_input_text(&project_spec.skills);
    let form = PresetFormView {
        name: preset.name.clone(),
        slug: slug.clone(),
        description: description.clone(),
        image: image.clone(),
        cpu: project_spec
            .resources
            .cpu_millicores
            .map(|value| value.to_string())
            .unwrap_or_default(),
        memory: project_spec
            .resources
            .memory_mib
            .map(|value| value.to_string())
            .unwrap_or_default(),
        disk: project_spec
            .resources
            .disk_gib
            .map(|value| value.to_string())
            .unwrap_or_default(),
        ttl: ttl_value.clone(),
        install_command: project_spec.install_command,
        startup_script: project_spec.startup_script,
        repository_skills,
        ..Default::default()
    };
    Ok(PresetRow {
        id: preset.id,
        name: preset.name,
        slug,
        description,
        image,
        cpu: project_spec
            .resources
            .cpu_millicores
            .map(cpu_label)
            .unwrap_or_else(|| "Default".to_owned()),
        memory: project_spec
            .resources
            .memory_mib
            .map(memory_label)
            .unwrap_or_else(|| "Default".to_owned()),
        disk: project_spec
            .resources
            .disk_gib
            .map(|value| format!("{value} GiB"))
            .unwrap_or_else(|| "Default".to_owned()),
        ttl: preset
            .default_ttl_seconds
            .map(ttl_label)
            .unwrap_or_else(|| "No TTL".to_owned()),
        skills,
        official: preset.official,
        organization_owned: preset.org_id.is_some(),
        form,
    })
}

pub(crate) async fn preset_project_spec(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    preset_id: String,
) -> Result<codewire_project::ProjectSpec, ConnectError> {
    let preset = preset_client(state, cookie)
        .get_preset(GetPresetRequest {
            org_id,
            preset_id,
            ..Default::default()
        })
        .await?
        .into_owned()
        .preset
        .into_option()
        .ok_or_else(|| ConnectError::not_found("preset not found"))?;
    let project_spec = preset
        .project_spec
        .into_option()
        .ok_or_else(|| ConnectError::internal("preset omitted its canonical project spec"))?;
    codewire_project_proto::from_proto(project_spec).map_err(|error| {
        ConnectError::internal(format!(
            "preset has an invalid canonical project spec: {error}"
        ))
    })
}

pub(crate) async fn create_preset(
    state: &AppState,
    cookie: HeaderValue,
    request: codewire_proto::codewire::v1::CreatePresetRequest,
) -> Result<String, ConnectError> {
    preset_client(state, cookie)
        .create_preset(request)
        .await?
        .into_owned()
        .preset
        .into_option()
        .map(|preset| preset.id)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| ConnectError::internal("created preset omitted its ID"))
}

pub(crate) async fn update_preset(
    state: &AppState,
    cookie: HeaderValue,
    request: UpdatePresetRequest,
) -> Result<(), ConnectError> {
    preset_client(state, cookie).update_preset(request).await?;
    Ok(())
}

pub(crate) async fn delete_preset(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    preset_id: String,
) -> Result<(), ConnectError> {
    preset_client(state, cookie)
        .delete_preset(DeletePresetRequest {
            org_id,
            preset_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or_default()
}

fn past_time(seconds: i64) -> String {
    let elapsed = unix_now().saturating_sub(seconds);
    if elapsed < 60 {
        "just now".to_owned()
    } else if elapsed < 3_600 {
        format!("{}m ago", elapsed / 60)
    } else if elapsed < 86_400 {
        format!("{}h ago", elapsed / 3_600)
    } else {
        format!("{}d ago", elapsed / 86_400)
    }
}

fn cpu_label(millicores: u32) -> String {
    if millicores.is_multiple_of(1_000) {
        format!("{} vCPU", millicores / 1_000)
    } else {
        format!("{:.1} vCPU", f64::from(millicores) / 1_000.0)
    }
}

fn memory_label(megabytes: u64) -> String {
    if megabytes.is_multiple_of(1_024) {
        format!("{} GiB", megabytes / 1_024)
    } else {
        format!("{} MB", megabytes)
    }
}

fn ttl_label(seconds: i32) -> String {
    if seconds % 3_600 == 0 {
        format!("{}h TTL", seconds / 3_600)
    } else if seconds % 60 == 0 {
        format!("{}m TTL", seconds / 60)
    } else {
        format!("{seconds}s TTL")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_mapping_preserves_editable_fields_and_escapes_only_in_templates() {
        let project_spec = codewire_project::ProjectSpec {
            image: "example.test/workspace@sha256:abc".to_owned(),
            install_command: "cargo build".to_owned(),
            startup_script: "cargo run".to_owned(),
            resources: codewire_project::ResourceSpec {
                cpu_millicores: Some(1_500),
                memory_mib: Some(3_072),
                disk_gib: Some(20),
            },
            ..Default::default()
        };
        let row = preset_row(Preset {
            id: "preset-1".into(),
            org_id: Some("org-1".into()),
            name: "Rust <script>".into(),
            default_ttl_seconds: Some(3600),
            project_spec: Some(codewire_project_proto::to_proto(project_spec)).into(),
            ..Default::default()
        })
        .expect("canonical preset");
        assert_eq!(row.cpu, "1.5 vCPU");
        assert_eq!(row.memory, "3 GiB");
        assert_eq!(row.ttl, "1h TTL");
        assert_eq!(row.form.install_command, "cargo build");
        assert!(row.organization_owned);
    }

    #[test]
    fn secret_metadata_mapping_has_no_value_channel() {
        let row = secret_row(SecretMetadata {
            key: "DATABASE_URL".into(),
            ..Default::default()
        });
        let diagnostic = format!("{row:?}");
        assert!(diagnostic.contains("DATABASE_URL"));
        assert!(!diagnostic.contains("value"));
    }
}
