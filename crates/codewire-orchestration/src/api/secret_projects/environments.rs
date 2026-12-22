//! Secret project environments and their scoped secrets (#6314).

use std::collections::HashMap;

use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::{
    OrganizationTenantSecretMutationError, run_organization_database_mutation,
    run_organization_tenant_secret_mutation,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::FromRow;

use super::super::ApiState;
use super::super::environments::format_time;
use super::super::secrets::{
    ListSecretsResponse, ambiguous_secret_provider_error, deleted_or_not_found, log_audit,
    org_role, rename_provider_error, to_metadata, validate_secret_key, write_provider_error,
    write_value,
};
use super::{get_project, require_manage};
use crate::worker::secrets::BindingWrite;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedByEnvironment {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct SecretProjectEnvironment {
    pub id: String,
    pub secret_project_id: String,
    pub org_id: String,
    pub name: String,
    pub secret_count: i64,
    pub selected_by: Vec<SelectedByEnvironment>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(FromRow)]
struct ProjectEnvironmentRow {
    id: String,
    secret_project_id: String,
    org_id: String,
    name: String,
    created_at: time::PrimitiveDateTime,
    updated_at: time::PrimitiveDateTime,
}

#[derive(FromRow)]
struct RunningSelectorRow {
    id: String,
    name: String,
    environment_ref: String,
}

pub(crate) fn secret_project_environment_path(
    org_id: &str,
    project_id: &str,
    environment_id: &str,
) -> String {
    format!("/projects/{org_id}/{project_id}/environments/{environment_id}")
}

fn row_to_environment(row: ProjectEnvironmentRow) -> SecretProjectEnvironment {
    SecretProjectEnvironment {
        id: row.id,
        secret_project_id: row.secret_project_id,
        org_id: row.org_id,
        name: row.name,
        secret_count: 0,
        selected_by: Vec::new(),
        created_at: format_time(row.created_at),
        updated_at: format_time(row.updated_at),
    }
}

pub(crate) async fn get_project_environment(
    state: &ApiState,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
) -> AppResult<SecretProjectEnvironment> {
    let row: Option<ProjectEnvironmentRow> = sqlx::query_as(
        "SELECT id, secret_project_id, org_id, name, created_at, updated_at \
         FROM secret_project_environments \
         WHERE id = $1 AND secret_project_id = $2 AND org_id = $3",
    )
    .bind(environment_id)
    .bind(project_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "secret-project-environments: load failed");
        AppError::InternalMsg("failed to load secret project environment".into())
    })?;
    row.map(row_to_environment)
        .ok_or_else(|| AppError::NotFound("secret project environment not found".into()))
}

async fn running_sandboxes_for_project(
    state: &ApiState,
    org_id: &str,
    project_id: &str,
) -> AppResult<HashMap<String, Vec<SelectedByEnvironment>>> {
    let project_ref = format!("platform:id:{project_id}");
    let rows: Vec<RunningSelectorRow> = sqlx::query_as(
        "SELECT id, name, project_spec->'secrets'->>'environment' AS environment_ref \
         FROM environments \
         WHERE org_id = $1 AND type = 'sandbox' AND state = 'running' \
           AND deletion_requested_at IS NULL \
           AND project_spec->'secrets'->>'project' = $2 \
           AND project_spec->'secrets'->>'environment' IS NOT NULL \
         ORDER BY name, id",
    )
    .bind(org_id)
    .bind(&project_ref)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "secret-project-environments: running sandboxes query failed");
        AppError::InternalMsg("failed to inspect running sandboxes".into())
    })?;
    let mut by_env: HashMap<String, Vec<SelectedByEnvironment>> = HashMap::new();
    for row in rows {
        if let Some(env_id) = row.environment_ref.strip_prefix("platform:id:") {
            by_env
                .entry(env_id.to_owned())
                .or_default()
                .push(SelectedByEnvironment {
                    id: row.id,
                    name: row.name,
                });
        }
    }
    Ok(by_env)
}

pub(crate) async fn list_project_environments_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
) -> AppResult<Vec<SecretProjectEnvironment>> {
    org_role(state, user, org_id).await?;
    let project = get_project(state, project_id, org_id).await?;

    let rows: Vec<ProjectEnvironmentRow> = sqlx::query_as(
        "SELECT id, secret_project_id, org_id, name, created_at, updated_at \
         FROM secret_project_environments \
         WHERE org_id = $1 AND secret_project_id = $2 \
         ORDER BY lower(name), id",
    )
    .bind(org_id)
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "secret-project-environments: list failed");
        AppError::InternalMsg("failed to list secret project environments".into())
    })?;

    let mut running = running_sandboxes_for_project(state, org_id, &project.id).await?;
    let mut environments = Vec::with_capacity(rows.len());
    for row in rows {
        let mut env = row_to_environment(row);
        let secrets = state
            .secrets
            .get_secret_metadata_at_path(&secret_project_environment_path(
                org_id,
                &project.id,
                &env.id,
            ))
            .await
            .map_err(|error| {
                tracing::error!(
                    error = %error,
                    project_id = project.id,
                    environment_id = env.id,
                    "secret-project-environments: count failed"
                );
                AppError::InternalMsg("failed to list secret project environments".into())
            })?;
        env.secret_count = i64::try_from(secrets.len()).map_err(|error| {
            tracing::error!(error = %error, "secret-project-environments: count overflow");
            AppError::InternalMsg("failed to list secret project environments".into())
        })?;
        if let Some(selected) = running.remove(&env.id) {
            env.selected_by = selected;
        }
        environments.push(env);
    }
    Ok(environments)
}

pub(crate) async fn create_project_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    requested_name: &str,
) -> AppResult<SecretProjectEnvironment> {
    require_manage(
        state,
        user,
        org_id,
        "only owners and admins can manage secret projects",
    )
    .await?;
    let project = get_project(state, project_id, org_id).await?;

    let name = requested_name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("name is required".into()));
    }
    codewire_workload_secrets::validate_secret_project_environment_name(name)
        .map_err(|error| AppError::BadRequest(error.to_string().into()))?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let row: ProjectEnvironmentRow = sqlx::query_as(
            "INSERT INTO secret_project_environments (secret_project_id, org_id, name) \
             VALUES ($1, $2, $3) \
             RETURNING id, secret_project_id, org_id, name, created_at, updated_at",
        )
        .bind(&project.id)
        .bind(org_id)
        .bind(name)
        .fetch_one(&state.pool)
        .await
        .map_err(|error| {
            let msg = error.to_string();
            if msg.contains("unique constraint") || msg.contains("duplicate key") {
                return AppError::Conflict(
                    format!("{name} already exists in {}", project.name).into(),
                );
            }
            tracing::error!(error = %error, "secret-project-environments: create failed");
            AppError::InternalMsg("failed to create secret project environment".into())
        })?;
        let env = row_to_environment(row);
        log_audit(
            state,
            "org.secretproject.environment.created",
            &user.user_id,
            serde_json::json!({
                "org_id": org_id,
                "project_id": project.id,
                "environment_id": env.id,
                "name": env.name,
            }),
            "info",
        )
        .await;
        Ok(env)
    })
    .await
}

pub(crate) async fn rename_project_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
    requested_name: &str,
) -> AppResult<SecretProjectEnvironment> {
    require_manage(
        state,
        user,
        org_id,
        "only owners and admins can manage secret projects",
    )
    .await?;
    let project = get_project(state, project_id, org_id).await?;
    let existing = get_project_environment(state, org_id, &project.id, environment_id).await?;

    let new_name = requested_name.trim();
    if new_name.is_empty() {
        return Err(AppError::BadRequest("new_name is required".into()));
    }
    codewire_workload_secrets::validate_secret_project_environment_name(new_name)
        .map_err(|error| AppError::BadRequest(error.to_string().into()))?;

    let mut env = run_organization_database_mutation(&state.pool, org_id, async {
        let row: Option<ProjectEnvironmentRow> = sqlx::query_as(
            "UPDATE secret_project_environments \
             SET name = $4, updated_at = now() \
             WHERE id = $1 AND secret_project_id = $2 AND org_id = $3 \
             RETURNING id, secret_project_id, org_id, name, created_at, updated_at",
        )
        .bind(&existing.id)
        .bind(&project.id)
        .bind(org_id)
        .bind(new_name)
        .fetch_optional(&state.pool)
        .await
        .map_err(|error| {
            let msg = error.to_string();
            if msg.contains("unique constraint") || msg.contains("duplicate key") {
                return AppError::Conflict(
                    format!("{new_name} already exists in {}", project.name).into(),
                );
            }
            tracing::error!(error = %error, "secret-project-environments: rename failed");
            AppError::InternalMsg("failed to rename secret project environment".into())
        })?;
        let env = row
            .map(row_to_environment)
            .ok_or_else(|| AppError::NotFound("secret project environment not found".into()))?;
        log_audit(
            state,
            "org.secretproject.environment.renamed",
            &user.user_id,
            serde_json::json!({
                "org_id": org_id,
                "project_id": project.id,
                "environment_id": env.id,
                "old_name": existing.name,
                "new_name": env.name,
            }),
            "info",
        )
        .await;
        Ok(env)
    })
    .await?;

    if let Ok(secrets) = state
        .secrets
        .get_secret_metadata_at_path(&secret_project_environment_path(
            org_id,
            &project.id,
            &env.id,
        ))
        .await
    {
        env.secret_count = i64::try_from(secrets.len()).unwrap_or(0);
    }
    if let Ok(mut running) = running_sandboxes_for_project(state, org_id, &project.id).await
        && let Some(selected) = running.remove(&env.id)
    {
        env.selected_by = selected;
    }
    Ok(env)
}

pub(crate) async fn delete_project_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
    force: bool,
) -> AppResult<()> {
    require_manage(
        state,
        user,
        org_id,
        "only owners and admins can manage secret projects",
    )
    .await?;
    let project = get_project(state, project_id, org_id).await?;
    let env = get_project_environment(state, org_id, &project.id, environment_id).await?;

    if !force {
        let mut running = running_sandboxes_for_project(state, org_id, &project.id).await?;
        if let Some(selected) = running.remove(&env.id)
            && !selected.is_empty()
        {
            let names: Vec<&str> = selected.iter().map(|s| s.name.as_str()).collect();
            return Err(AppError::Precondition(
                format!(
                    "{} is selected by running Sandbox {}; pass --yes (force) to delete it",
                    env.name,
                    names.join(", ")
                )
                .into(),
            ));
        }
    }

    run_organization_tenant_secret_mutation(&state.pool, org_id, async {
        state
            .secrets
            .delete_path(&secret_project_environment_path(
                org_id,
                &project.id,
                &env.id,
            ))
            .await
            .map_err(|error| {
                ambiguous_secret_provider_error(
                    error,
                    "failed to delete secret project environment storage",
                )
            })?;
        sqlx::query(
            "DELETE FROM secret_project_environments \
             WHERE id = $1 AND secret_project_id = $2 AND org_id = $3",
        )
        .bind(&env.id)
        .bind(&project.id)
        .bind(org_id)
        .execute(&state.pool)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "secret-project-environments: delete row failed");
            OrganizationTenantSecretMutationError::known(AppError::InternalMsg(
                "failed to delete secret project environment".into(),
            ))
        })?;
        Ok(())
    })
    .await?;

    log_audit(
        state,
        "org.secretproject.environment.deleted",
        &user.user_id,
        serde_json::json!({
            "org_id": org_id,
            "project_id": project.id,
            "environment_id": env.id,
            "name": env.name,
            "force": force,
        }),
        "warn",
    )
    .await;
    Ok(())
}

pub(crate) async fn list_project_environment_secrets_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
) -> AppResult<ListSecretsResponse> {
    org_role(state, user, org_id).await?;
    let project = get_project(state, project_id, org_id).await?;
    let env = get_project_environment(state, org_id, &project.id, environment_id).await?;

    let secrets = state
        .secrets
        .get_secret_metadata_at_path(&secret_project_environment_path(
            org_id,
            &project.id,
            &env.id,
        ))
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "secret-project-environments: list secrets failed");
            AppError::InternalMsg("failed to list secrets".into())
        })?;
    Ok(ListSecretsResponse {
        secrets: to_metadata(secrets),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn set_project_environment_secret_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
    key: &str,
    value: &str,
    binding: BindingWrite,
) -> AppResult<()> {
    require_manage(
        state,
        user,
        org_id,
        "only owners and admins can manage secrets",
    )
    .await?;
    validate_secret_key(key)?;
    let value = write_value(value)?;
    let project = get_project(state, project_id, org_id).await?;
    let env = get_project_environment(state, org_id, &project.id, environment_id).await?;

    run_organization_tenant_secret_mutation(&state.pool, org_id, async {
        state
            .secrets
            .write_secret_at_path(
                &secret_project_environment_path(org_id, &project.id, &env.id),
                key,
                value,
                binding,
            )
            .await
            .map_err(write_provider_error)?;
        Ok(())
    })
    .await?;

    log_audit(
        state,
        "org.secretproject.environment.secret.set",
        &user.user_id,
        serde_json::json!({
            "org_id": org_id,
            "project_id": project.id,
            "environment_id": env.id,
            "key": key,
        }),
        "info",
    )
    .await;
    Ok(())
}

pub(crate) async fn delete_project_environment_secret_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
    key: &str,
) -> AppResult<()> {
    require_manage(
        state,
        user,
        org_id,
        "only owners and admins can manage secrets",
    )
    .await?;
    validate_secret_key(key)?;
    let project = get_project(state, project_id, org_id).await?;
    let env = get_project_environment(state, org_id, &project.id, environment_id).await?;

    run_organization_tenant_secret_mutation(&state.pool, org_id, async {
        let deleted = state
            .secrets
            .delete_secret_at_path(
                &secret_project_environment_path(org_id, &project.id, &env.id),
                key,
            )
            .await
            .map_err(|error| ambiguous_secret_provider_error(error, "failed to delete secret"))?;
        deleted_or_not_found(deleted)
    })
    .await?;

    log_audit(
        state,
        "org.secretproject.environment.secret.deleted",
        &user.user_id,
        serde_json::json!({
            "org_id": org_id,
            "project_id": project.id,
            "environment_id": env.id,
            "key": key,
        }),
        "warn",
    )
    .await;
    Ok(())
}

pub(crate) async fn rename_project_environment_secret_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    project_id: &str,
    environment_id: &str,
    key: &str,
    new_key: &str,
) -> AppResult<()> {
    if key == new_key {
        return Err(AppError::BadRequest(
            "new key must differ from current key".into(),
        ));
    }
    require_manage(
        state,
        user,
        org_id,
        "only owners and admins can manage secrets",
    )
    .await?;
    validate_secret_key(key)?;
    validate_secret_key(new_key)?;
    let project = get_project(state, project_id, org_id).await?;
    let env = get_project_environment(state, org_id, &project.id, environment_id).await?;

    run_organization_tenant_secret_mutation(&state.pool, org_id, async {
        state
            .secrets
            .rename_secret_at_path(
                &secret_project_environment_path(org_id, &project.id, &env.id),
                key,
                new_key,
            )
            .await
            .map_err(rename_provider_error)?;
        Ok(())
    })
    .await?;

    log_audit(
        state,
        "org.secretproject.environment.secret.renamed",
        &user.user_id,
        serde_json::json!({
            "org_id": org_id,
            "project_id": project.id,
            "environment_id": env.id,
            "old_key": key,
            "new_key": new_key,
        }),
        "info",
    )
    .await;
    Ok(())
}
