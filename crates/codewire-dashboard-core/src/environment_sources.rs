//! Read-only platform source options. Hosted pages never probe local stores.

use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    AccessProfile, AccessProfileServiceClient, Credential, CredentialStatus,
    ListAccessProfilesRequest, ListSecretProjectEnvironmentsRequest, ListSecretProjectsRequest,
    SecretServiceClient,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    credentials_connect,
    state::AppState,
    transport::BrowserTransport,
    view::{
        EnvironmentCredentialProfileOption, EnvironmentGithubConnectionOption,
        EnvironmentSecretProjectEnvironmentOption, EnvironmentSecretProjectOption,
        EnvironmentSourceFieldsView, GithubConnectionState,
    },
};

const PAGE_SIZE: i32 = 100;
const MAX_PAGES: usize = 10;
pub const LOAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Sandbox detail metadata is advisory: a slow read never holds up the page.
const ADVISORY_TIMEOUT: Duration = Duration::from_secs(3);

fn transport(state: &AppState, cookie: HeaderValue) -> BrowserTransport {
    BrowserTransport {
        http: state.http.clone(),
        cookie: Some(cookie),
        origin: None,
    }
}

fn config(state: &AppState) -> ClientConfig {
    ClientConfig::new(state.api_origin.clone()).with_default_timeout(LOAD_TIMEOUT)
}

pub async fn options(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> EnvironmentSourceFieldsView {
    let (projects, profiles, credentials) = tokio::join!(
        tokio::time::timeout(LOAD_TIMEOUT, projects(state, cookie.clone(), org_id)),
        tokio::time::timeout(LOAD_TIMEOUT, profiles(state, cookie.clone())),
        tokio::time::timeout(
            LOAD_TIMEOUT,
            credentials_connect::list_credentials(state, cookie.clone())
        ),
    );
    let mut options = EnvironmentSourceFieldsView {
        application_selection_enabled: true,
        credential_selection_enabled: true,
        ..Default::default()
    };
    match projects {
        Ok(Ok(projects)) => options.projects = projects,
        _ => {
            options.project_error =
                "Project names could not be loaded. Reload before selecting a project.".to_owned()
        }
    }
    match profiles {
        Ok(Ok(profiles)) => options.profiles = profiles,
        _ => {
            options.profile_error =
                "Credential profiles could not be loaded. Reload before selecting a profile."
                    .to_owned()
        }
    }
    match credentials {
        Ok(Ok(credentials)) => {
            match github_connections(credentials, &mut options.github_connections) {
                Ok(()) => {}
                Err(_) => {
                    options.github_connections.clear();
                    options.github_connection_error =
                        "GitHub connections could not be loaded. Retry loading choices.".to_owned();
                }
            }
        }
        _ => {
            options.github_connection_error =
                "GitHub connections could not be loaded. Retry loading choices.".to_owned();
        }
    }
    options
}

pub fn github_connections(
    credentials: Vec<Credential>,
    output: &mut Vec<EnvironmentGithubConnectionOption>,
) -> Result<(), ConnectError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_options())?
        .as_secs();
    let mut seen = BTreeSet::new();
    for credential in credentials {
        credentials_connect::validate_credential_metadata(&credential)?;
        if !seen.insert(credential.id.clone()) {
            return Err(invalid_options());
        }
        if credentials_connect::credential_slot(&credential)? != "github" {
            continue;
        }
        let account = credential.account_hint.clone().unwrap_or_default();
        let connection = if credential.status == CredentialStatus::Active
            && credential.expires_at_unix.is_none_or(|expiry| expiry > now)
        {
            GithubConnectionState::Connected
        } else {
            GithubConnectionState::Inactive
        };
        output.push(EnvironmentGithubConnectionOption {
            credential_id: credential.id.clone(),
            account,
            connection,
        });
    }
    Ok(())
}

/// One bound secret project's name for the Sandbox details card. Advisory:
/// a slow or failed read returns `None` and never holds up the page.
pub async fn secret_project_name(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    project_id: &str,
) -> Option<String> {
    let list = tokio::time::timeout(ADVISORY_TIMEOUT, projects(state, cookie, org_id))
        .await
        .ok()?
        .ok()?;
    list.into_iter()
        .find(|project| project.id == project_id)
        .map(|project| project.name)
}

async fn projects(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<EnvironmentSecretProjectOption>, ConnectError> {
    let client = SecretServiceClient::new(transport(state, cookie), config(state));
    let mut options = Vec::new();
    let mut page_token = String::new();
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_PAGES {
        let response = client
            .list_secret_projects(ListSecretProjectsRequest {
                org_id: org_id.to_owned(),
                page_size: PAGE_SIZE,
                page_token: page_token.clone(),
                ..Default::default()
            })
            .await?
            .into_owned();
        if response.secret_projects.len() > PAGE_SIZE as usize {
            return Err(invalid_options());
        }
        for project in response.secret_projects {
            if crate::environment_source_forms::exact_id(&project.id).is_err()
                || project.name.is_empty()
                || project.environment_count < 0
                || !seen.insert(project.id.clone())
            {
                return Err(invalid_options());
            }
            options.push(EnvironmentSecretProjectOption {
                id: project.id,
                name: project.name,
                environment_count: project.environment_count,
                selected: false,
                synthetic: false,
            });
        }
        if response.next_page_token.is_empty() {
            options.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
            return Ok(options);
        }
        if response.next_page_token == page_token {
            return Err(invalid_options());
        }
        page_token = response.next_page_token;
    }
    // Never show a partial list as if an omitted selection did not exist.
    Err(invalid_options())
}

pub async fn project_environments(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    project_id: &str,
) -> Result<Vec<EnvironmentSecretProjectEnvironmentOption>, ConnectError> {
    if crate::environment_source_forms::exact_id(project_id).is_err() {
        return Err(invalid_options());
    }
    let page_limit = usize::try_from(PAGE_SIZE).expect("positive page size");
    let client = SecretServiceClient::new(transport(state, cookie), config(state));
    let mut options = Vec::new();
    let mut page_token = String::new();
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_PAGES {
        let response = client
            .list_secret_project_environments(ListSecretProjectEnvironmentsRequest {
                org_id: org_id.to_owned(),
                secret_project_id: project_id.to_owned(),
                page_size: PAGE_SIZE,
                page_token: page_token.clone(),
                ..Default::default()
            })
            .await?
            .into_owned();
        if response.environments.len() > page_limit {
            return Err(invalid_options());
        }
        for env in response.environments {
            if crate::environment_source_forms::exact_id(&env.id).is_err()
                || env.name.is_empty()
                || (!env.secret_project_id.is_empty() && env.secret_project_id != project_id)
                || (!env.org_id.is_empty() && env.org_id != org_id)
                || !seen.insert(env.id.clone())
            {
                return Err(invalid_options());
            }
            options.push(EnvironmentSecretProjectEnvironmentOption {
                id: env.id,
                name: env.name,
                selected: false,
                synthetic: false,
            });
        }
        if response.next_page_token.is_empty() {
            options.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
            return Ok(options);
        }
        if response.next_page_token == page_token {
            return Err(invalid_options());
        }
        page_token = response.next_page_token;
    }
    // Never show a partial list as if an omitted selection did not exist.
    Err(invalid_options())
}

/// Load environment metadata for the single currently selected secret project
/// when it has environments or an explicit project environment was selected.
/// Never fans out across unselected projects.
pub async fn hydrate_selected_project_environments(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    fields: &mut EnvironmentSourceFieldsView,
) {
    let Some(project_id) = fields
        .selected_project_for_environment_load()
        .map(str::to_owned)
    else {
        return;
    };
    match tokio::time::timeout(
        LOAD_TIMEOUT,
        project_environments(state, cookie, org_id, &project_id),
    )
    .await
    {
        Ok(Ok(environments)) => {
            fields.project_environments = environments;
            fields.project_environment_error.clear();
        }
        _ => {
            fields.project_environments.clear();
            fields.project_environment_error =
                "Project environments could not be loaded. Reload before selecting an environment."
                    .to_owned();
        }
    }
    if let Some(selection) = fields.selection.clone() {
        fields.select(&selection);
    }
}

async fn profiles(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<Vec<EnvironmentCredentialProfileOption>, ConnectError> {
    let client = AccessProfileServiceClient::new(transport(state, cookie), config(state));
    let mut options = Vec::new();
    let mut page_token = String::new();
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_PAGES {
        let response = client
            .list_access_profiles(ListAccessProfilesRequest {
                page_size: PAGE_SIZE,
                page_token: page_token.clone(),
                ..Default::default()
            })
            .await?
            .into_owned();
        if response.access_profiles.len() > PAGE_SIZE as usize {
            return Err(invalid_options());
        }
        for profile in response.access_profiles {
            if !seen.insert(profile.id.clone()) {
                return Err(invalid_options());
            }
            options.push(profile_option(profile)?);
        }
        if response.next_page_token.is_empty() {
            sort_profile_options(&mut options);
            return Ok(options);
        }
        if response.next_page_token == page_token {
            return Err(invalid_options());
        }
        page_token = response.next_page_token;
    }
    Err(invalid_options())
}

pub fn sort_profile_options(options: &mut [EnvironmentCredentialProfileOption]) {
    options.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
}

pub fn profile_option(
    profile: AccessProfile,
) -> Result<EnvironmentCredentialProfileOption, ConnectError> {
    if crate::environment_source_forms::exact_id(&profile.id).is_err()
        || profile.name.is_empty()
        || profile.revision == 0
        || profile.revision > i64::MAX as u64
    {
        return Err(invalid_options());
    }
    let mut slots = BTreeSet::new();
    let identity_count = profile
        .entries
        .iter()
        .map(|entry| &entry.credential_id)
        .collect::<BTreeSet<_>>()
        .len();
    if profile.entries.len() > 32 {
        return Err(invalid_options());
    }
    for entry in &profile.entries {
        let valid_slot = matches!(
            entry.capability_slot.as_str(),
            "codex"
                | "openai"
                | "anthropic"
                | "gemini"
                | "antigravity"
                | "gmail"
                | "slack"
                | "messaging"
                | "ssh"
        ) || entry
            .capability_slot
            .strip_prefix("bound/")
            .is_some_and(|bound_id| bound_id == entry.credential_id);
        if !valid_slot
            || !slots.insert(entry.capability_slot.as_str())
            || crate::environment_source_forms::exact_id(&entry.credential_id).is_err()
        {
            return Err(invalid_options());
        }
    }
    Ok(EnvironmentCredentialProfileOption {
        id: profile.id,
        name: profile.name,
        revision: profile.revision,
        identity_count,
        is_default: profile.is_default,
        bound_revision: false,
        synthetic: false,
        selected: false,
    })
}

fn invalid_options() -> ConnectError {
    ConnectError::unavailable("complete source selection metadata is unavailable")
}

impl EnvironmentSourceFieldsView {
    pub fn show_project_environment_field(&self) -> bool {
        self.projects.iter().any(|project| project.selected)
            && (!self.project_environments.is_empty()
                || !self.project_environment_error.is_empty()
                || !self.project_environment_selection_error.is_empty())
    }

    pub fn selected_project_for_environment_load(&self) -> Option<&str> {
        if !self.application_selection_enabled || !self.project_error.is_empty() {
            return None;
        }
        let project = self
            .projects
            .iter()
            .find(|project| project.selected && !project.synthetic)?;
        let selected_env = self
            .selection
            .as_ref()
            .and_then(|selection| selection.secrets.as_option())
            .map(|secrets| secrets.environment.as_str())
            .unwrap_or_default();
        (project.environment_count > 0 || !selected_env.is_empty()).then_some(project.id.as_str())
    }

    pub fn complete(&self) -> bool {
        self.application_selection_enabled
            && self.credential_selection_enabled
            && self.project_error.is_empty()
            && self.project_environment_error.is_empty()
            && self.profile_error.is_empty()
    }

    pub fn ready_for_edit(&self) -> bool {
        self.complete()
            && self.project_selection_error.is_empty()
            && self.project_environment_selection_error.is_empty()
            && self.profile_selection_error.is_empty()
    }

    /// Preserve an exact prior selection, including an already-bound profile
    /// revision. New catalog metadata must never silently select a newer revision.
    pub fn select(&mut self, selection: &codewire_proto::codewire::v1::EnvironmentSourceSelection) {
        self.select_inner(selection, false);
    }

    pub fn select_bound(
        &mut self,
        selection: &codewire_proto::codewire::v1::EnvironmentSourceSelection,
    ) {
        self.select_inner(selection, true);
    }

    fn select_inner(
        &mut self,
        selection: &codewire_proto::codewire::v1::EnvironmentSourceSelection,
        already_bound: bool,
    ) {
        use crate::environment_source_forms::{exact_reference, validate_selection};
        let previous_project_id = self
            .selection
            .as_ref()
            .and_then(|prior| prior.secrets.as_option())
            .and_then(|secrets| exact_reference(&secrets.project).ok())
            .unwrap_or_default()
            .to_owned();
        // Prior fallback rows are not authoritative catalog entries.
        self.projects.retain(|project| !project.synthetic);
        self.project_environments.retain(|env| !env.synthetic);
        self.profiles.retain(|profile| !profile.synthetic);
        self.project_selection_error.clear();
        self.project_environment_selection_error.clear();
        self.profile_selection_error.clear();
        if validate_selection(selection).is_err() {
            for project in &mut self.projects {
                project.selected = false;
            }
            for env in &mut self.project_environments {
                env.selected = false;
            }
            for profile in &mut self.profiles {
                profile.selected = false;
            }
            self.project_selection_error =
                "Current source selection is invalid. Reload before editing.".into();
            self.profile_selection_error = self.project_selection_error.clone();
            return;
        }
        self.selection = Some(selection.clone());
        let secrets = selection.secrets.as_option().cloned().unwrap_or_default();
        self.organization_selected = secrets.organization;
        self.personal_selected = secrets.user.is_some();
        let project_id = exact_reference(&secrets.project).unwrap_or_default();
        for project in &mut self.projects {
            project.selected = project.id == project_id;
        }
        if !project_id.is_empty() && !self.projects.iter().any(|project| project.selected) {
            self.projects.push(EnvironmentSecretProjectOption {
                id: project_id.into(),
                name: if self.application_selection_enabled && self.project_error.is_empty() {
                    "Current selected project (unavailable)"
                } else {
                    "Current selected project (metadata unavailable)"
                }
                .into(),
                environment_count: 0,
                selected: true,
                synthetic: true,
            });
            // A complete catalog may omit a deleted bound source. Keep its
            // expected ID so the owner can clear/replace it. A failed catalog
            // load still carries its error and disables the entire editor.
            if !already_bound && self.application_selection_enabled && self.project_error.is_empty()
            {
                self.project_selection_error =
                    "The selected project is unavailable. Choose no project secrets or an available project to continue.".into();
            }
        }
        let env_id = exact_reference(&secrets.environment).unwrap_or_default();
        if project_id.is_empty()
            || (!previous_project_id.is_empty() && previous_project_id != project_id)
        {
            self.project_environments.clear();
        }
        if !project_id.is_empty() {
            for env in &mut self.project_environments {
                env.selected = env.id == env_id;
            }
            if !env_id.is_empty() && !self.project_environments.iter().any(|env| env.selected) {
                let project_available = self
                    .projects
                    .iter()
                    .any(|project| project.selected && !project.synthetic);
                let env_catalog_available = self.application_selection_enabled
                    && self.project_error.is_empty()
                    && self.project_environment_error.is_empty()
                    && project_available;
                self.project_environments
                    .push(EnvironmentSecretProjectEnvironmentOption {
                        id: env_id.into(),
                        name: if env_catalog_available {
                            "Current selected environment (unavailable)"
                        } else {
                            "Current selected environment (metadata unavailable)"
                        }
                        .into(),
                        selected: true,
                        synthetic: true,
                    });
                if !already_bound && env_catalog_available {
                    self.project_environment_selection_error =
                        "The selected project environment is unavailable. Choose project defaults or an available environment to continue.".into();
                }
            }
        }
        let profile_id = selection
            .credentials
            .as_option()
            .and_then(|binding| exact_reference(&binding.profile).ok())
            .unwrap_or_default();
        for profile in &mut self.profiles {
            profile.selected =
                profile.id == profile_id && Some(profile.revision) == selection.profile_revision;
        }
        if !profile_id.is_empty() && !self.profiles.iter().any(|profile| profile.selected) {
            let current_name = self
                .profiles
                .iter()
                .find(|profile| profile.id == profile_id)
                .map(|profile| profile.name.clone());
            if !already_bound && self.credential_selection_enabled && self.profile_error.is_empty()
            {
                self.profile_selection_error =
                    "The selected profile revision is unavailable. Choose no provider credentials or an available revision to continue.".into();
            }
            self.profiles.push(EnvironmentCredentialProfileOption {
                id: profile_id.into(),
                name: current_name.unwrap_or_else(|| {
                    if self.credential_selection_enabled && self.profile_error.is_empty() {
                        "Current selected profile (unavailable)"
                    } else {
                        "Current selected profile (metadata unavailable)"
                    }
                    .into()
                }),
                revision: selection.profile_revision.unwrap_or_default(),
                identity_count: 0,
                is_default: false,
                bound_revision: already_bound,
                synthetic: true,
                selected: true,
            });
        }
        // Consent is not inferred from the stored selection.
    }

    /// Pre-select the user's unique default credential profile on a fresh
    /// create form when no explicit selection has been applied yet.
    pub fn select_default_profile(&mut self) {
        if self.selection.is_some()
            || !self.credential_selection_enabled
            || !self.profile_error.is_empty()
        {
            return;
        }
        let mut defaults = self
            .profiles
            .iter_mut()
            .filter(|profile| profile.is_default && !profile.synthetic);
        let Some(default) = defaults.next() else {
            return;
        };
        if defaults.next().is_some() {
            return;
        }
        default.selected = true;
    }

    pub fn retain_submission(&mut self, previous: &Self) {
        if let Some(selection) = &previous.selection {
            self.select(selection);
        }
        self.personal_secrets_confirmed = previous.personal_secrets_confirmed;
        self.personal_credentials_confirmed = previous.personal_credentials_confirmed;
    }
}
