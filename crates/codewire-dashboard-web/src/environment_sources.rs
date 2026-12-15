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
pub(crate) const LOAD_TIMEOUT: Duration = Duration::from_secs(10);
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

pub(crate) async fn options(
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

fn github_connections(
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
pub(crate) async fn secret_project_name(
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

pub(crate) async fn project_environments(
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
pub(crate) async fn hydrate_selected_project_environments(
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

fn sort_profile_options(options: &mut [EnvironmentCredentialProfileOption]) {
    options.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn profile_option(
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
    pub(crate) fn show_project_environment_field(&self) -> bool {
        self.projects.iter().any(|project| project.selected)
            && (!self.project_environments.is_empty()
                || !self.project_environment_error.is_empty()
                || !self.project_environment_selection_error.is_empty())
    }

    pub(crate) fn selected_project_for_environment_load(&self) -> Option<&str> {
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

    pub(crate) fn complete(&self) -> bool {
        self.application_selection_enabled
            && self.credential_selection_enabled
            && self.project_error.is_empty()
            && self.project_environment_error.is_empty()
            && self.profile_error.is_empty()
    }

    pub(crate) fn ready_for_edit(&self) -> bool {
        self.complete()
            && self.project_selection_error.is_empty()
            && self.project_environment_selection_error.is_empty()
            && self.profile_selection_error.is_empty()
    }

    /// Preserve an exact prior selection, including an already-bound profile
    /// revision. New catalog metadata must never silently select a newer revision.
    pub(crate) fn select(
        &mut self,
        selection: &codewire_proto::codewire::v1::EnvironmentSourceSelection,
    ) {
        self.select_inner(selection, false);
    }

    pub(crate) fn select_bound(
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
    pub(crate) fn select_default_profile(&mut self) {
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

    pub(crate) fn retain_submission(&mut self, previous: &Self) {
        if let Some(selection) = &previous.selection {
            self.select(selection);
        }
        self.personal_secrets_confirmed = previous.personal_secrets_confirmed;
        self.personal_credentials_confirmed = previous.personal_credentials_confirmed;
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;

    #[derive(Template)]
    #[template(path = "environment-source-fields.html")]
    struct SourceFieldsTemplate<'a> {
        source_fields_id: &'a str,
        source_creation_draft_parameter: &'a str,
        sources: &'a EnvironmentSourceFieldsView,
        organization: &'a SourceFieldsOrganization,
    }

    struct SourceFieldsOrganization {
        slug: &'static str,
        secrets_url: &'static str,
        i18n: crate::i18n::I18n,
    }

    const ORGANIZATION: SourceFieldsOrganization = SourceFieldsOrganization {
        slug: "test-org",
        secrets_url: "/test-org/secrets/",
        i18n: crate::i18n::I18n::new(crate::i18n::Locale::En),
    };

    #[test]
    fn profile_options_keep_exact_revision_without_selecting_it() {
        let option = profile_option(AccessProfile {
            id: "6bf8d155-e84c-4fc5-b479-b17022fe41dd".into(),
            name: "work".into(),
            revision: 7,
            ..Default::default()
        })
        .expect("valid profile metadata");
        assert_eq!(option.id, "6bf8d155-e84c-4fc5-b479-b17022fe41dd");
        assert_eq!(option.name, "work");
        assert_eq!(option.revision, 7);
        assert!(!option.selected);
        assert!(
            profile_option(AccessProfile {
                revision: 0,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn profile_options_reject_noncanonical_ids_and_out_of_range_revisions() {
        for (id, revision) in [
            ("profile-id", 7),
            ("00000000-0000-0000-0000-000000000000", 7),
            ("6bf8d155-e84c-4fc5-b479-b17022fe41dd", i64::MAX as u64 + 1),
        ] {
            assert!(
                profile_option(AccessProfile {
                    id: id.into(),
                    name: "work".into(),
                    revision,
                    ..Default::default()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn github_connection_options_use_exact_credential_metadata() {
        use codewire_proto::codewire::v1::{AccessProfileEntry, CredentialAuthenticationKind};

        let github_id = "315dd4c2-6bf2-4c3b-9d8f-68fc97654a76";
        let other_id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let profile = AccessProfile {
            id: "11111111-1111-4111-8111-111111111111".into(),
            name: "work".into(),
            revision: 7,
            entries: vec![AccessProfileEntry {
                capability_slot: "codex".into(),
                credential_id: other_id.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let option = profile_option(profile.clone()).expect("profile");
        assert_eq!(option.identity_count, 1);
        let github = Credential {
            id: github_id.into(),
            name: "verified-user".into(),
            provider: "github".into(),
            authentication_kind: CredentialAuthenticationKind::Oauth.into(),
            account_hint: Some("verified-user".into()),
            status: CredentialStatus::Active.into(),
            revocation_generation: 1,
            ..Default::default()
        };
        let codex = Credential {
            id: other_id.into(),
            name: "not-the-github-account".into(),
            provider: "openai".into(),
            authentication_kind: CredentialAuthenticationKind::Oauth.into(),
            status: CredentialStatus::Active.into(),
            revocation_generation: 1,
            ..Default::default()
        };
        let mut options = Vec::new();
        github_connections(vec![codex, github.clone()], &mut options).expect("metadata");
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].credential_id, github_id);
        assert_eq!(options[0].account, "verified-user");
        assert_eq!(options[0].connection, GithubConnectionState::Connected);

        let mut revoked = github.clone();
        revoked.status = CredentialStatus::Revoked.into();
        let mut inactive = Vec::new();
        github_connections(vec![revoked], &mut inactive).expect("revoked metadata");
        assert_eq!(inactive[0].connection, GithubConnectionState::Inactive);

        let mut wrong_provider = github;
        wrong_provider.provider = "openai".into();
        let mut mismatched = Vec::new();
        github_connections(vec![wrong_provider], &mut mismatched).expect("non-GitHub credential");
        assert!(mismatched.is_empty());

        let mut duplicated_slot = profile;
        duplicated_slot.entries.push(AccessProfileEntry {
            capability_slot: "github".into(),
            credential_id: other_id.into(),
            ..Default::default()
        });
        assert!(profile_option(duplicated_slot).is_err());

        let repeated = Credential {
            id: github_id.into(),
            ..Default::default()
        };
        let mut duplicate = Vec::new();
        assert!(github_connections(vec![repeated.clone(), repeated], &mut duplicate).is_err());
    }

    #[test]
    fn selection_refresh_preserves_the_bound_revision_without_implying_consent() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let selection = crate::environment_source_forms::SourceSubmission::parse(
            format!("credential_profile={id}%407&include_user_secrets=platform").as_bytes(),
        )
        .unwrap()
        .selection;
        let mut fields = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            profiles: vec![
                profile_option(AccessProfile {
                    id: id.into(),
                    name: "work".into(),
                    revision: 8,
                    ..Default::default()
                })
                .unwrap(),
            ],
            ..Default::default()
        };
        fields.select_bound(&selection);
        assert!(fields.complete());
        assert!(!fields.profiles[0].selected);
        assert!(fields.profiles[1].selected && fields.profiles[1].bound_revision);
        assert_eq!(fields.profiles[1].revision, 7);
        assert!(fields.personal_selected);
        assert!(!fields.personal_credentials_confirmed && !fields.personal_secrets_confirmed);
        let mut incomplete = EnvironmentSourceFieldsView::default();
        incomplete.retain_submission(&fields);
        assert!(!incomplete.complete());
        assert_eq!(incomplete.selection, fields.selection);
        assert!(incomplete.profile_selection_error.is_empty());
    }

    #[test]
    fn deleted_bound_source_can_be_cleared_but_incomplete_catalog_cannot_submit() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let selected = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={id}").as_bytes(),
        )
        .unwrap()
        .selection;
        let mut complete = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            ..Default::default()
        };
        let mut create = complete.clone();
        create.select(&selected);
        assert!(create.complete());
        assert!(!create.project_selection_error.is_empty());
        complete.select_bound(&selected);
        assert!(complete.complete());
        assert!(complete.projects[0].selected);
        assert_eq!(complete.selection.as_ref(), Some(&selected));
        let mut unavailable = EnvironmentSourceFieldsView {
            project_error: "Complete catalog unavailable".into(),
            ..complete.clone()
        };
        unavailable.select_bound(&selected);
        assert!(!unavailable.complete());
    }

    #[test]
    fn stale_unbound_revision_requires_an_explicit_choice_and_never_becomes_catalog_metadata() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let selection = |revision| {
            crate::environment_source_forms::SourceSubmission::parse(
                format!("credential_profile={id}%40{revision}").as_bytes(),
            )
            .unwrap()
            .selection
        };
        let mut fields = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            profiles: vec![
                profile_option(AccessProfile {
                    id: id.into(),
                    name: "work".into(),
                    revision: 8,
                    ..Default::default()
                })
                .unwrap(),
            ],
            ..Default::default()
        };
        for _ in 0..3 {
            fields.select(&selection(7));
            assert!(fields.complete());
            assert!(!fields.profile_selection_error.is_empty());
            assert!(fields.profile_error.is_empty());
            assert_eq!(fields.profiles.len(), 2);
            assert!(!fields.profiles[0].selected);
            assert!(fields.profiles[1].selected && fields.profiles[1].synthetic);
            assert!(!fields.profiles[1].bound_revision);
            let body = SourceFieldsTemplate {
                source_creation_draft_parameter: "",
                source_fields_id: "create",
                sources: &fields,
                organization: &ORGANIZATION,
            }
            .render()
            .unwrap();
            assert!(body.contains(&format!("value=\"{id}@7\" selected")));
            assert!(body.contains("revision 7 · unavailable selection"));
            assert!(body.contains("aria-invalid=\"true\""));
            assert!(!body.contains(" disabled"));
            assert!(!body.contains("current bound revision"));
        }
        fields.select(&selection(8));
        assert!(fields.profile_selection_error.is_empty());
        assert_eq!(fields.profiles.len(), 1);
        assert!(fields.profiles[0].selected);
        fields.select(&Default::default());
        assert!(fields.profile_selection_error.is_empty());
        assert!(!fields.profiles[0].selected);
    }

    #[test]
    fn deleted_sources_can_be_explicitly_cleared_without_clearing_catalog_failures() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let selected = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={id}&credential_profile={id}%407").as_bytes(),
        )
        .unwrap()
        .selection;
        let mut fields = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            ..Default::default()
        };
        for _ in 0..3 {
            fields.select(&selected);
            assert_eq!(fields.projects.len(), 1);
            assert_eq!(fields.profiles.len(), 1);
            assert!(!fields.project_selection_error.is_empty());
            assert!(!fields.profile_selection_error.is_empty());
        }
        fields.select(&Default::default());
        assert!(fields.projects.is_empty() && fields.profiles.is_empty());
        assert!(
            fields.project_selection_error.is_empty() && fields.profile_selection_error.is_empty()
        );
        fields.project_error = "Project names could not be loaded.".into();
        fields.profile_error = "Credential profiles could not be loaded.".into();
        fields.select(&selected);
        fields.select(&Default::default());
        assert!(!fields.complete());
        assert!(!fields.project_error.is_empty() && !fields.profile_error.is_empty());
    }

    #[test]
    fn failed_catalog_markup_preserves_exact_metadata_outside_disabled_fieldsets() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let selected = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={id}&credential_profile={id}%407&include_user_secrets=platform&include_org_secrets=platform").as_bytes(),
        ).unwrap().selection;
        let mut fields = EnvironmentSourceFieldsView {
            project_error: "Project names could not be loaded.".into(),
            profile_error: "Credential profiles could not be loaded.".into(),
            ..Default::default()
        };
        fields.select(&selected);
        let body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "create",
            sources: &fields,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        for (name, value, fieldset_help) in [
            ("secret_project", id.to_owned(), "secrets"),
            ("include_org_secrets", "platform".into(), "secrets"),
            ("include_user_secrets", "platform".into(), "secrets"),
            ("credential_profile", format!("{id}@7"), "credentials"),
        ] {
            let hidden = format!("<input type=\"hidden\" name=\"{name}\" value=\"{value}\">");
            assert_eq!(body.matches(&hidden).count(), 1);
            let fieldset = format!(
                "<fieldset class=\"cw-source-fields\" aria-describedby=\"create-{fieldset_help}-help\" disabled>"
            );
            assert!(body.find(&hidden).unwrap() < body.find(&fieldset).unwrap());
        }
        assert!(!fields.complete());
        assert!(
            fields.project_selection_error.is_empty() && fields.profile_selection_error.is_empty()
        );
    }

    #[test]
    fn malformed_bound_selection_cannot_enable_the_source_editor() {
        let mut fields = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            ..Default::default()
        };
        fields.select_bound(&codewire_proto::codewire::v1::EnvironmentSourceSelection {
            profile_revision: Some(7),
            ..Default::default()
        });
        assert!(fields.complete());
        assert!(!fields.ready_for_edit());
        fields.select_bound(&Default::default());
        assert!(fields.ready_for_edit());
    }

    #[test]
    fn metadata_does_not_enable_delivery_or_confirm_provider_access() {
        let options = EnvironmentSourceFieldsView::default();
        assert!(!options.application_selection_enabled);
        assert!(!options.credential_selection_enabled);
        assert!(!options.personal_credentials_confirmed);
    }

    #[test]
    fn create_and_edit_share_value_free_platform_selection_fields() {
        let sources = EnvironmentSourceFieldsView {
            personal_selected: true,
            projects: vec![EnvironmentSecretProjectOption {
                id: "project-id".into(),
                name: "<unsafe-project>".into(),
                environment_count: 0,
                selected: true,
                synthetic: false,
            }],
            profiles: vec![EnvironmentCredentialProfileOption {
                id: "profile-id".into(),
                name: "<unsafe-profile>".into(),
                revision: 7,
                identity_count: 2,
                is_default: false,
                bound_revision: false,
                synthetic: false,
                selected: true,
            }],
            application_selection_enabled: true,
            credential_selection_enabled: true,
            ..Default::default()
        };
        for source_fields_id in ["environment-create", "environment-edit"] {
            let body = SourceFieldsTemplate {
                source_creation_draft_parameter: "",
                source_fields_id,
                sources: &sources,
                organization: &ORGANIZATION,
            }
            .render()
            .expect("selection fields");
            assert!(body.contains(&format!("id=\"{source_fields_id}-secret-project\"")));
            assert!(body.contains("name=\"include_user_secrets\" value=\"platform\" checked"));
            assert!(body.contains("value=\"project-id\" selected"));
            assert!(body.contains("value=\"profile-id@7\" selected"));
            assert!(body.contains("revision 7"));
            assert!(!body.contains("<unsafe-"));
            assert!(!body.contains(" disabled"));
            assert!(!body.contains("name=\"confirm_personal_credentials\""));
            assert!(!body.contains("name=\"confirm_personal_secrets\""));
            assert!(body.contains("href=\"/settings/secrets/\""));
            assert!(body.contains("href=\"/test-org/secrets/organization/\""));
            assert!(body.contains("href=\"/test-org/secrets/\""));
            assert!(body.contains("href=\"/settings/credentials/\""));
            assert!(body.contains(
                "<details class=\"cw-menu cw-source-settings-link\"><summary class=\"cw-button cw-button--outline cw-button--pill cw-button--small\">Manage secrets</summary><nav class=\"cw-source-settings-menu\" aria-label=\"Manage application secrets\">"
            ));
            assert!(!body.contains("cw-disclosure cw-source-settings-link"));
            assert!(!body.contains("No secret projects are available"));
            assert!(!body.contains("You have no credential profiles yet"));
            for forbidden in [
                "secret_value",
                "private_key",
                "access_token",
                "exposed",
                "stored_exposures",
                "local:",
            ] {
                assert!(
                    !body.contains(forbidden),
                    "unexpected form surface {forbidden}"
                );
            }
        }
    }

    #[test]
    fn unavailable_metadata_disables_selection_without_echoing_upstream_detail() {
        let sources = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            project_error: "Project names could not be loaded.".into(),
            profile_error: "Credential profiles could not be loaded.".into(),
            ..Default::default()
        };
        let body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "edit",
            sources: &sources,
            organization: &ORGANIZATION,
        }
        .render()
        .expect("unavailable fields");
        assert!(body.contains("aria-describedby=\"edit-secrets-help\" disabled>"));
        assert!(body.contains("aria-describedby=\"edit-credentials-help\" disabled>"));
        assert!(body.contains("role=\"alert\">Project names could not be loaded."));
        assert!(!body.contains("No secret projects are available"));
        assert!(!body.contains("You have no credential profiles yet"));
        assert!(body.contains("href=\"/settings/secrets/\""));
        assert!(body.contains("Manage credentials</a>"));
    }

    #[test]
    fn empty_catalogs_offer_scoped_setup_without_claiming_all_secrets_are_empty() {
        let sources = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            ..Default::default()
        };
        let body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "create",
            sources: &sources,
            organization: &ORGANIZATION,
        }
        .render()
        .expect("empty source options");
        assert!(body.contains("No secret projects are available in this organization."));
        assert!(body.contains("You have no credential profiles yet."));
        assert!(body.contains(
            "<nav class=\"cw-source-settings-menu\" aria-label=\"Manage application secrets\">"
        ));
        assert!(body.contains("Create a profile in Settings, then select it here.</p>"));
        assert!(body.contains("href=\"/settings/secrets/\""));
        assert!(body.contains("href=\"/test-org/secrets/organization/\""));
        assert!(body.contains("href=\"/test-org/secrets/\""));
        assert!(body.contains("href=\"/settings/credentials/\">Manage credentials</a>"));
        assert!(!body.contains("No personal secrets"));
        assert!(!body.contains("No organization secrets"));
        assert!(!body.contains(" checked"));
        assert!(!body.contains(" selected"));

        let disabled = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "create",
            sources: &EnvironmentSourceFieldsView::default(),
            organization: &ORGANIZATION,
        }
        .render()
        .expect("disabled source options");
        assert!(!disabled.contains("No secret projects are available"));
        assert!(!disabled.contains("You have no credential profiles yet"));
    }

    #[test]
    fn default_profile_pins_to_top_preselects_and_honors_switching_to_none() {
        let alpha = "11111111-1111-4111-8111-111111111111";
        let zeta = "22222222-2222-4222-8222-222222222222";
        let mut profiles = vec![
            profile_option(AccessProfile {
                id: alpha.into(),
                name: "alpha".into(),
                revision: 1,
                is_default: false,
                ..Default::default()
            })
            .unwrap(),
            profile_option(AccessProfile {
                id: zeta.into(),
                name: "zeta".into(),
                revision: 3,
                is_default: true,
                ..Default::default()
            })
            .unwrap(),
        ];
        sort_profile_options(&mut profiles);
        assert_eq!(profiles[0].id, zeta);
        assert_eq!(profiles[1].id, alpha);

        let mut sources = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            profiles,
            ..Default::default()
        };
        sources.select_default_profile();
        assert!(sources.profiles[0].selected);
        assert!(!sources.profiles[1].selected);

        let body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "environment-create",
            sources: &sources,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        let default_pos = body
            .find(&format!("value=\"{zeta}@3\" selected>zeta (default)"))
            .expect("default profile selected first");
        let alpha_pos = body
            .find(&format!("value=\"{alpha}@1\">alpha"))
            .expect("non-default profile follows");
        let none_pos = body
            .find("<option value=\"\">No provider credentials</option>")
            .expect("explicit opt-out remains available");
        assert!(default_pos < alpha_pos && alpha_pos < none_pos);

        // Switching to "No provider credentials" clears the default and keeps it cleared.
        sources.select(&Default::default());
        sources.select_default_profile();
        assert!(!sources.has_selected_profile());
        let none_body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "environment-create",
            sources: &sources,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        assert!(none_body.contains("<option value=\"\" selected>No provider credentials</option>"));
        assert!(!none_body.contains(&format!("value=\"{zeta}@3\" selected")));
    }

    #[test]
    fn ambiguous_or_failed_catalog_never_preselects_a_default_profile() {
        let mut ambiguous = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            profiles: vec![
                profile_option(AccessProfile {
                    id: "11111111-1111-4111-8111-111111111111".into(),
                    name: "first".into(),
                    revision: 1,
                    is_default: true,
                    ..Default::default()
                })
                .unwrap(),
                profile_option(AccessProfile {
                    id: "22222222-2222-4222-8222-222222222222".into(),
                    name: "second".into(),
                    revision: 1,
                    is_default: true,
                    ..Default::default()
                })
                .unwrap(),
            ],
            ..Default::default()
        };
        ambiguous.select_default_profile();
        assert!(!ambiguous.has_selected_profile());

        let mut failed = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            profile_error: "Credential profiles could not be loaded.".into(),
            profiles: vec![ambiguous.profiles[0].clone()],
            ..Default::default()
        };
        failed.select_default_profile();
        assert!(!failed.has_selected_profile());
    }

    #[test]
    fn create_secret_project_environment_choice_renders_only_when_available_and_clears_stale() {
        let project_a = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let project_b = "315dd4c2-6bf2-4c3b-9d8f-68fc97654a76";
        let env_prod = "c2c4d70a-e0a4-4562-9756-7f24472c8353";
        let env_stale = "a45a80bb-5e4e-4d58-a5a5-7f01a8a3e109";

        let mut fields = EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            projects: vec![
                EnvironmentSecretProjectOption {
                    id: project_a.into(),
                    name: "backend".into(),
                    environment_count: 2,
                    selected: false,
                    synthetic: false,
                },
                EnvironmentSecretProjectOption {
                    id: project_b.into(),
                    name: "empty-project".into(),
                    environment_count: 0,
                    selected: false,
                    synthetic: false,
                },
            ],
            project_environments: vec![EnvironmentSecretProjectEnvironmentOption {
                id: env_prod.into(),
                name: "<prod>".into(),
                selected: false,
                synthetic: false,
            }],
            ..Default::default()
        };

        // Create shows "Select a secrets project:" without redundant title/panel,
        // and hides secret_project_environment when no project is selected.
        let unselected = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "environment-create",
            sources: &fields,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        assert!(
            unselected.contains("id=\"environment-create-secret-project\" name=\"secret_project\"")
        );
        assert!(unselected.contains("Select a secrets project:"));
        assert!(!unselected.contains(">Application secrets</h3>"));
        assert!(!unselected.contains("<section class=\"cw-create-panel\" aria-labelledby=\"environment-create-secrets-title\">"));
        assert!(unselected.contains("data-environment-count=\"2\""));
        assert!(unselected.contains("data-environment-count=\"0\""));
        assert!(!unselected.contains("name=\"secret_project_environment\""));

        // Edit keeps the existing Application secrets heading and panel.
        let edit_body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "environment-edit",
            sources: &fields,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        assert!(
            edit_body
                .contains("<h3 id=\"environment-edit-secrets-title\">Application secrets</h3>")
        );
        assert!(edit_body.contains(
            "<section class=\"cw-create-panel\" aria-labelledby=\"environment-edit-secrets-title\">"
        ));

        // Selecting a project with environments renders secret_project_environment with escaped name.
        let with_env = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={project_a}&secret_project_environment={env_prod}").as_bytes(),
        )
        .unwrap()
        .selection;
        fields.select(&with_env);
        assert!(fields.complete() && fields.ready_for_edit());
        assert!(fields.show_project_environment_field());
        assert_eq!(
            fields.selected_project_for_environment_load(),
            Some(project_a)
        );
        let selected_body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "environment-create",
            sources: &fields,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        assert!(selected_body.contains("id=\"environment-create-secret-project-environment\" name=\"secret_project_environment\""));
        assert!(selected_body.contains(&format!(
            "value=\"{env_prod}\" selected>&#60;prod&#62;</option>"
        )));
        assert!(!selected_body.contains("<prod>"));

        // Stale environment on the same project triggers selection error + aria-invalid.
        let stale = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={project_a}&secret_project_environment={env_stale}").as_bytes(),
        )
        .unwrap()
        .selection;
        fields.select(&stale);
        assert!(!fields.project_environment_selection_error.is_empty());
        assert!(!fields.ready_for_edit());
        let stale_body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "environment-create",
            sources: &fields,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        assert!(stale_body.contains("aria-invalid=\"true\""));

        // Switching to a project with 0 environments clears stale environments and needs no fetch.
        let switch_to_b = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={project_b}").as_bytes(),
        )
        .unwrap()
        .selection;
        fields.select(&switch_to_b);
        assert!(fields.project_environments.is_empty());
        assert!(fields.project_environment_selection_error.is_empty());
        assert!(!fields.show_project_environment_field());
        assert_eq!(fields.selected_project_for_environment_load(), None);

        // Failed environment catalog preserves the selected environment outside disabled fieldset.
        let mut failed_env = EnvironmentSourceFieldsView {
            project_environment_error: "Project environments could not be loaded.".into(),
            ..Default::default()
        };
        failed_env.select(&with_env);
        let failed_body = SourceFieldsTemplate {
            source_creation_draft_parameter: "",
            source_fields_id: "create",
            sources: &failed_env,
            organization: &ORGANIZATION,
        }
        .render()
        .unwrap();
        let hidden = format!(
            "<input type=\"hidden\" name=\"secret_project_environment\" value=\"{env_prod}\">"
        );
        let fieldset = "<fieldset class=\"cw-source-fields\" aria-describedby=\"create-secrets-help\" disabled>";
        let fieldset_start = failed_body.find(fieldset).unwrap();
        let fieldset_end =
            failed_body[fieldset_start..].find("</fieldset>").unwrap() + fieldset_start;
        assert_eq!(failed_body.matches(&hidden).count(), 1);
        assert!(failed_body.find(&hidden).unwrap() > fieldset_end);
    }
}
