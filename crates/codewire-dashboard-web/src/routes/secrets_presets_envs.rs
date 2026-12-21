//! Project environment actions and bucket-view enrichment for the secrets
//! dashboard (#6314).

use std::collections::BTreeSet;

use axum::{
    Form,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, HeaderValue},
    response::Response,
};
use connectrpc::{ConnectError, ErrorCode};

use super::organization_governance::{action_context, mutation_redirect};
use super::secrets_presets::{
    mutation_error_code, secret_bucket_path, secret_draft, secret_mutation_redirect,
    secret_navigation_path, secrets_path, valid_secret_env_id,
};
use crate::{
    environment_drafts::DraftReturn,
    response::login_redirect,
    secrets_presets_connect::{self, SecretBucket},
    state::AppState,
    view::{
        SecretProjectEnvCreateSubmission, SecretProjectEnvDeleteSubmission,
        SecretProjectEnvRenameSubmission, SecretProjectEnvironmentTab, SecretRow,
    },
};

pub(super) struct ProjectBucketEnrichment {
    pub(super) title: String,
    pub(super) description: String,
    pub(super) environments: Vec<SecretProjectEnvironmentTab>,
    pub(super) active_env: Option<SecretProjectEnvironmentTab>,
    pub(super) active_env_id: String,
    pub(super) selected_by_summary: String,
    pub(super) selected_by_count: usize,
    pub(super) key_list_heading: String,
    pub(super) key_list_description: String,
    pub(super) secrets: Vec<SecretRow>,
    pub(super) inherited_secrets: Vec<SecretRow>,
}

pub(super) fn secret_bucket_env_url(
    slug: &str,
    bucket: &str,
    env_id: &str,
    draft: &DraftReturn,
) -> String {
    let base = secret_bucket_path(slug, bucket);
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let DraftReturn::Exact(id) = draft {
        query.append_pair("creation_draft", id);
    }
    if !env_id.is_empty() && valid_secret_env_id(env_id) {
        query.append_pair("env", env_id);
    }
    let q = query.finish();
    if q.is_empty() {
        base
    } else {
        format!("{base}?{q}")
    }
}

pub(super) fn secret_env_feedback_redirect(
    slug: &str,
    bucket: &str,
    env_id: &str,
    draft: &DraftReturn,
    message: &str,
    error: &str,
    headers: &HeaderMap,
) -> Response {
    let base = secret_bucket_path(slug, bucket);
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let DraftReturn::Exact(id) = draft {
        query.append_pair("creation_draft", id);
    }
    if !env_id.is_empty() && valid_secret_env_id(env_id) {
        query.append_pair("env", env_id);
    }
    if !message.is_empty() {
        query.append_pair("message", message);
    } else if !error.is_empty() {
        query.append_pair("error", error);
    }
    let q = query.finish();
    let target = if q.is_empty() {
        base
    } else {
        format!("{base}?{q}")
    };
    mutation_redirect(target, "", "", headers)
}

pub(super) async fn load_project_bucket(
    state: &AppState,
    cookie: HeaderValue,
    organization: &crate::view::OrganizationContext,
    project: (&str, &str, i64),
    selected_env_id: &str,
    draft: &DraftReturn,
) -> Result<ProjectBucketEnrichment, ConnectError> {
    let (project_id, project_name, environment_count) = project;
    let slug = &organization.slug;
    let org_id = &organization.id;
    let raw_envs = if environment_count > 0 || !selected_env_id.is_empty() {
        secrets_presets_connect::project_environments(state, cookie.clone(), org_id, project_id)
            .await?
    } else {
        Vec::new()
    };
    let mut project_secrets = secrets_presets_connect::secrets(
        state,
        cookie.clone(),
        org_id,
        SecretBucket::Project(project_id),
    )
    .await?;

    let active_env_match = if !selected_env_id.is_empty() {
        raw_envs.iter().find(|env| env.id == selected_env_id)
    } else {
        None
    };

    let environments: Vec<SecretProjectEnvironmentTab> = raw_envs
        .iter()
        .map(|env| SecretProjectEnvironmentTab {
            id: env.id.clone(),
            name: env.name.clone(),
            secret_count: env.secret_count,
            active: active_env_match.is_some_and(|active| active.id == env.id),
            url: secret_bucket_env_url(slug, project_id, &env.id, draft),
        })
        .collect();

    if let Some(active) = active_env_match {
        let mut own_secrets = secrets_presets_connect::secrets(
            state,
            cookie,
            org_id,
            SecretBucket::ProjectEnvironment(project_id, &active.id),
        )
        .await?;
        let project_key_set: BTreeSet<&str> =
            project_secrets.iter().map(|s| s.key.as_str()).collect();
        for secret in &mut own_secrets {
            if project_key_set.contains(secret.key.as_str()) {
                secret.chips.push("overrides project".to_owned());
            }
        }
        let own_key_set: BTreeSet<&str> = own_secrets.iter().map(|s| s.key.as_str()).collect();
        let inherited_secrets: Vec<SecretRow> = project_secrets
            .into_iter()
            .filter(|s| !own_key_set.contains(s.key.as_str()))
            .collect();
        let selected_by_count = active.selected_by_names.len();
        let selected_by_summary = format_selected_by(&active.selected_by_names);
        let description = if selected_by_summary.is_empty() {
            format!(
                "A Sandbox selecting {project_name}/{} gets these keys.",
                active.name
            )
        } else {
            format!(
                "Selected by {selected_by_summary}. A Sandbox selecting {project_name}/{} gets these keys.",
                active.name
            )
        };
        let active_tab = environments.iter().find(|e| e.id == active.id).cloned();
        return Ok(ProjectBucketEnrichment {
            title: format!("{project_name} · {}", active.name),
            description,
            environments,
            active_env: active_tab,
            active_env_id: active.id.clone(),
            selected_by_summary,
            selected_by_count,
            key_list_heading: format!("{}'s own keys ({})", active.name, own_secrets.len()),
            key_list_description: "These override the project's keys of the same name.".to_owned(),
            secrets: own_secrets,
            inherited_secrets,
        });
    }

    // Project keys tab (0 or >= 1 environments).
    if !raw_envs.is_empty() {
        let mut env_key_sets: Vec<(&str, BTreeSet<String>)> = Vec::with_capacity(raw_envs.len());
        for env in &raw_envs {
            let env_secrets = secrets_presets_connect::secrets(
                state,
                cookie.clone(),
                org_id,
                SecretBucket::ProjectEnvironment(project_id, &env.id),
            )
            .await?;
            let keys: BTreeSet<String> = env_secrets.into_iter().map(|s| s.key).collect();
            env_key_sets.push((env.name.as_str(), keys));
        }
        for secret in &mut project_secrets {
            for (env_name, keys) in &env_key_sets {
                let chip = if keys.contains(&secret.key) {
                    format!("{env_name}: own")
                } else {
                    format!("{env_name}: uses project")
                };
                secret.chips.push(chip);
            }
        }
    }

    let description = if raw_envs.is_empty() {
        "A project of application secrets. A protected secret is sent only to its hosts; the Sandbox holds a placeholder.".to_owned()
    } else {
        let n = raw_envs.len();
        let word = if n == 1 {
            "environment"
        } else {
            "environments"
        };
        format!("A project of application secrets, with {n} {word}.")
    };
    let key_list_description = if raw_envs.is_empty() {
        "Only key names, hosts and timestamps are readable.".to_owned()
    } else {
        format!(
            "Every Sandbox that selects {project_name} gets these, unless its environment sets its own."
        )
    };
    Ok(ProjectBucketEnrichment {
        title: project_name.to_owned(),
        description,
        environments,
        active_env: None,
        active_env_id: String::new(),
        selected_by_summary: String::new(),
        selected_by_count: 0,
        // Owner land-it (#6314): heading reads "Project keys", not "Configured Keys".
        key_list_heading: format!("Project keys ({})", project_secrets.len()),
        key_list_description,
        secrets: project_secrets,
        inherited_secrets: Vec::new(),
    })
}

fn format_selected_by(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    let shown: Vec<&str> = names.iter().take(3).map(String::as_str).collect();
    let rest = names.len().saturating_sub(3);
    if rest > 0 {
        format!("{} +{rest}", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

pub(in crate::routes) async fn create_project_environment(
    State(state): State<AppState>,
    Path((slug, bucket)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    Form(submission): Form<SecretProjectEnvCreateSubmission>,
) -> Response {
    let draft = secret_draft(raw.as_deref());
    let continuation = secret_navigation_path(secret_bucket_path(&slug, &bucket), &draft);
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_secret_env_id(&bucket) || matches!(bucket.as_str(), "organization" | "user") {
        return secret_mutation_redirect(
            secrets_path(&organization.slug),
            &draft,
            "",
            "not-authorized",
            &headers,
        );
    }
    if !organization.can_admin {
        return secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "",
            "not-authorized",
            &headers,
        );
    }
    let name = submission.name.trim();
    if codewire_workload_secrets::validate_secret_project_environment_name(name).is_err() {
        return secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "",
            "env-invalid",
            &headers,
        );
    }
    match secrets_presets_connect::create_project_environment(
        &state,
        cookie,
        organization.id,
        bucket.clone(),
        name.to_owned(),
    )
    .await
    {
        Ok(new_env_id) => secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            &new_env_id,
            &draft,
            "env-created",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "",
            if matches!(error.code, ErrorCode::AlreadyExists | ErrorCode::Aborted) {
                "env-conflict"
            } else {
                mutation_error_code(&error)
            },
            &headers,
        ),
    }
}

pub(in crate::routes) async fn rename_project_environment(
    State(state): State<AppState>,
    Path((slug, bucket)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    Form(submission): Form<SecretProjectEnvRenameSubmission>,
) -> Response {
    let draft = secret_draft(raw.as_deref());
    let continuation = secret_navigation_path(secret_bucket_path(&slug, &bucket), &draft);
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_secret_env_id(&bucket) || matches!(bucket.as_str(), "organization" | "user") {
        return secret_mutation_redirect(
            secrets_path(&organization.slug),
            &draft,
            "",
            "not-authorized",
            &headers,
        );
    }
    if !organization.can_admin || !valid_secret_env_id(&submission.env_id) {
        return secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "",
            "not-authorized",
            &headers,
        );
    }
    let new_name = submission.new_name.trim();
    if codewire_workload_secrets::validate_secret_project_environment_name(new_name).is_err() {
        return secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            &submission.env_id,
            &draft,
            "",
            "env-invalid",
            &headers,
        );
    }
    match secrets_presets_connect::rename_project_environment(
        &state,
        cookie,
        organization.id,
        bucket.clone(),
        submission.env_id.clone(),
        new_name.to_owned(),
    )
    .await
    {
        Ok(()) => secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            &submission.env_id,
            &draft,
            "env-renamed",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            &submission.env_id,
            &draft,
            "",
            if matches!(error.code, ErrorCode::AlreadyExists | ErrorCode::Aborted) {
                "env-conflict"
            } else {
                mutation_error_code(&error)
            },
            &headers,
        ),
    }
}

pub(in crate::routes) async fn delete_project_environment(
    State(state): State<AppState>,
    Path((slug, bucket)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    Form(submission): Form<SecretProjectEnvDeleteSubmission>,
) -> Response {
    let draft = secret_draft(raw.as_deref());
    let continuation = secret_navigation_path(secret_bucket_path(&slug, &bucket), &draft);
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_secret_env_id(&bucket) || matches!(bucket.as_str(), "organization" | "user") {
        return secret_mutation_redirect(
            secrets_path(&organization.slug),
            &draft,
            "",
            "not-authorized",
            &headers,
        );
    }
    if !organization.can_admin || !valid_secret_env_id(&submission.env_id) {
        return secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "",
            "not-authorized",
            &headers,
        );
    }
    match secrets_presets_connect::delete_project_environment(
        &state,
        cookie,
        organization.id,
        bucket.clone(),
        submission.env_id,
    )
    .await
    {
        Ok(()) => secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "env-deleted",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => secret_env_feedback_redirect(
            &organization.slug,
            &bucket,
            "",
            &draft,
            "",
            mutation_error_code(&error),
            &headers,
        ),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use crate::{
        templates::OrganizationSecretBucketContentTemplate,
        view::{
            OrganizationContext, SecretBucketPageView, SecretFormView, SecretProjectEnvironmentTab,
            SecretRow,
        },
    };

    fn test_org() -> OrganizationContext {
        OrganizationContext {
            id: "org-1".into(),
            slug: "example-org".into(),
            name: "Example".into(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/example-org/environments/".into(),
            presets_url: "/example-org/presets/".into(),
            secrets_url: "/example-org/secrets/".into(),
            api_keys_url: "/example-org/api-keys/".into(),
            members_url: "/example-org/members/".into(),
            billing_url: "/example-org/billing/".into(),
            i18n: Default::default(),
        }
    }

    #[test]
    fn project_bucket_renders_owner_project_keys_heading_tabs_chips_and_env_tab() {
        let org = test_org();

        // State 1: project with no environments -> "Project keys (1)" (not "Configured Keys") + "+ New environment"
        let no_envs = SecretBucketPageView {
            creation_draft_query: String::new(),
            title: "other".into(),
            description: "A project of application secrets.".into(),
            bucket: "proj-1".into(),
            is_project: true,
            project_name: "other".into(),
            project_url: "/example-org/secrets/proj-1/".into(),
            environments: Vec::new(),
            active_env: None,
            active_env_id: String::new(),
            selected_by_summary: String::new(),
            selected_by_count: 0,
            key_list_heading: "Project keys (1)".into(),
            key_list_description: "Only key names and timestamps are readable.".into(),
            secrets: vec![SecretRow {
                key: "SENTRY_DSN".into(),
                updated: "2 d ago".into(),
                binding: None,
                chips: Vec::new(),
            }],
            inherited_secrets: Vec::new(),
            can_manage: true,
            form: SecretFormView::default(),
            csrf_token: "csrf".into(),
            message: String::new(),
            error: String::new(),
        };
        let html_no_envs = OrganizationSecretBucketContentTemplate {
            organization: &org,
            page: &no_envs,
        }
        .render()
        .unwrap();
        assert!(html_no_envs.contains("Project keys (1)"));
        assert!(!html_no_envs.contains("Configured Keys"));
        assert!(html_no_envs.contains("<span>New environment</span>"));
        assert!(!html_no_envs.contains("cw-secret-env-tabs"));

        // State 2: project with environments (Project keys tab)
        let prod_tab = SecretProjectEnvironmentTab {
            id: "env-1".into(),
            name: "prod".into(),
            secret_count: 1,
            active: false,
            url: "/example-org/secrets/proj-1/?env=env-1".into(),
        };
        let with_envs = SecretBucketPageView {
            title: "myapp".into(),
            project_name: "myapp".into(),
            environments: vec![prod_tab.clone()],
            secrets: vec![SecretRow {
                key: "DATABASE_URL".into(),
                updated: "2 d ago".into(),
                binding: None,
                chips: vec!["prod: own".into()],
            }],
            ..no_envs
        };
        let html_with_envs = OrganizationSecretBucketContentTemplate {
            organization: &org,
            page: &with_envs,
        }
        .render()
        .unwrap();
        assert!(html_with_envs.contains("cw-secret-env-tabs"));
        assert!(html_with_envs.contains("cw-secret-env-select"));
        assert!(html_with_envs.contains("prod: own"));

        // State 3: active environment tab
        let mut active_prod = prod_tab;
        active_prod.active = true;
        let env_tab = SecretBucketPageView {
            title: "myapp · prod".into(),
            active_env: Some(active_prod.clone()),
            active_env_id: "env-1".into(),
            selected_by_summary: "web".into(),
            selected_by_count: 1,
            key_list_heading: "prod's own keys (1)".into(),
            environments: vec![active_prod],
            secrets: vec![SecretRow {
                key: "DATABASE_URL".into(),
                updated: "2 h ago".into(),
                binding: None,
                chips: vec!["overrides project".into()],
            }],
            inherited_secrets: vec![SecretRow {
                key: "SENTRY_DSN".into(),
                updated: "3 d ago".into(),
                binding: None,
                chips: Vec::new(),
            }],
            ..with_envs
        };
        let html_env_tab = OrganizationSecretBucketContentTemplate {
            organization: &org,
            page: &env_tab,
        }
        .render()
        .unwrap();
        assert!(
            html_env_tab.contains("prod&#39;s own keys (1)")
                || html_env_tab.contains("prod&#x27;s own keys (1)")
                || html_env_tab.contains("prod's own keys (1)")
        );
        assert!(html_env_tab.contains("overrides project"));
        assert!(html_env_tab.contains("From the project (1)"));
        assert!(html_env_tab.contains("Override in prod"));
        assert!(html_env_tab.contains("Delete environment"));
        assert!(html_env_tab.contains("web selects it; it keeps its keys until it restarts."));
        assert!(html_env_tab.contains("new-env-name-mobile"));

        let plural_draft_env = SecretBucketPageView {
            creation_draft_query: "?creation_draft=00000000-0000-4000-8000-000000000003".into(),
            selected_by_summary: "web, api".into(),
            selected_by_count: 2,
            ..env_tab
        };
        let html_plural = OrganizationSecretBucketContentTemplate {
            organization: &org,
            page: &plural_draft_env,
        }
        .render()
        .unwrap();
        assert!(
            html_plural
                .contains("name=\"creation_draft\" value=\"00000000-0000-4000-8000-000000000003\"")
        );
        assert!(
            html_plural.contains("web, api select it; they keep their keys until they restart.")
        );
    }
}
