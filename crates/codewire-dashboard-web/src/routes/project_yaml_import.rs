//! Owner-scoped repository `codewire.yaml` reader and hosted import preview.
//!
//! Reads the root `codewire.yaml` from a GitHub repository using the signed-in
//! user's existing GitHub connection via `GithubRepositoryService`, parses and
//! validates it with `codewire_project::parse_project_yaml`, and renders an
//! explicit preview of every imported setting plus any skipped local-only keys.

use std::collections::BTreeMap;
use std::time::Duration;

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use codewire_project::create_input::{valid_repository_url, workspace_mount_path};
use codewire_project::{
    CANONICAL_AGENT_IDS, MAX_ENVIRONMENT_VALUES, MAX_PROJECT_DOCUMENT_BYTES, MAX_REPOSITORIES,
    MAX_SKILLS, ProjectDocument, RESERVED_RUNTIME_ENVIRONMENT_KEYS, RepositorySpec, SkillSelection,
    SkillSource, StoragePlacement, canonical_agent_id, is_valid_environment_key,
    parse_project_yaml, validate_repository_destinations,
};
use codewire_proto::codewire::v1::{
    GithubRepositoryServiceClient, ProjectSkillSelection, ProjectSkillSource,
    ReadGithubRepositoryProjectYamlRequest,
};
use connectrpc::{ConnectError, ErrorCode, client::ClientConfig};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{response::render_template, state::AppState, transport::BrowserTransport};

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RPC_RESPONSE_BYTES: usize = MAX_PROJECT_DOCUMENT_BYTES + 64 * 1024;
const MAX_REF_LEN: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Submission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    repository_url: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    target: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImportTarget {
    Sandbox,
    Preset,
    Automation,
}

impl ImportTarget {
    fn parse(raw: &str) -> Self {
        match raw.trim() {
            "preset" => Self::Preset,
            "automation" => Self::Automation,
            _ => Self::Sandbox,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Preset => "preset",
            Self::Automation => "automation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ImportedRepository {
    pub(crate) url: String,
    pub(crate) branch: String,
    pub(crate) mount_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ImportedPort {
    pub(crate) port: u16,
    pub(crate) label: String,
    pub(crate) access: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ImportedSkill {
    pub(crate) path: String,
    pub(crate) agents: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SkippedKeyNotice {
    pub(crate) key: &'static str,
    pub(crate) reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ImportPayload {
    pub(crate) repository: String,
    pub(crate) branch: String,
    pub(crate) image: String,
    pub(crate) cpu_millicores: Option<u32>,
    pub(crate) memory_mib: Option<u64>,
    pub(crate) disk_gib: Option<u64>,
    pub(crate) install_command: String,
    pub(crate) startup_script: String,
    pub(crate) environment: BTreeMap<String, String>,
    pub(crate) repositories: Vec<ImportedRepository>,
    pub(crate) app_ports: Vec<ImportedPort>,
    pub(crate) skills: Vec<ImportedSkill>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostedImportPreview {
    pub(crate) repository: String,
    pub(crate) branch: String,
    pub(crate) payload: ImportPayload,
    pub(crate) skipped_keys: Vec<SkippedKeyNotice>,
}

impl HostedImportPreview {
    pub(crate) fn has_importable_fields(&self) -> bool {
        let p = &self.payload;
        !p.image.is_empty()
            || p.cpu_millicores.is_some()
            || p.memory_mib.is_some()
            || p.disk_gib.is_some()
            || !p.install_command.is_empty()
            || !p.startup_script.is_empty()
            || !p.environment.is_empty()
            || !p.repositories.is_empty()
            || !p.app_ports.is_empty()
            || !p.skills.is_empty()
    }

    pub(crate) fn compact_summary(&self) -> String {
        let p = &self.payload;
        let mut parts = Vec::new();
        if !p.image.is_empty() {
            parts.push("image".to_owned());
        }
        if let Some(cpu) = p.cpu_millicores {
            if cpu.is_multiple_of(1000) {
                parts.push(format!("{} vCPU", cpu / 1000));
            } else {
                parts.push(format!("{cpu}m CPU"));
            }
        }
        if let Some(mem) = p.memory_mib {
            if mem.is_multiple_of(1024) {
                parts.push(format!("{} GiB RAM", mem / 1024));
            } else {
                parts.push(format!("{mem} MiB RAM"));
            }
        }
        if let Some(disk) = p.disk_gib {
            parts.push(format!("{disk} GiB disk"));
        }
        if !p.install_command.is_empty() {
            parts.push("install command".to_owned());
        }
        if !p.startup_script.is_empty() {
            parts.push("startup script".to_owned());
        }
        if !p.environment.is_empty() {
            let n = p.environment.len();
            parts.push(if n == 1 {
                "1 env var".to_owned()
            } else {
                format!("{n} env vars")
            });
        }
        if !p.app_ports.is_empty() {
            let n = p.app_ports.len();
            parts.push(if n == 1 {
                "1 port".to_owned()
            } else {
                format!("{n} ports")
            });
        }
        if !p.skills.is_empty() {
            let n = p.skills.len();
            parts.push(if n == 1 {
                "1 skill".to_owned()
            } else {
                format!("{n} skills")
            });
        }
        parts.join(" · ")
    }

    pub(crate) fn skipped_summary(&self) -> String {
        self.skipped_keys
            .iter()
            .map(|item| item.key)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Template)]
#[template(path = "repository-project-yaml.html")]
struct ProjectYamlFragmentTemplate<'a> {
    target: &'a str,
    found: bool,
    preview: Option<&'a HostedImportPreview>,
    summary: &'a str,
    skipped_summary: &'a str,
    payload_json: &'a str,
    error: &'a str,
}

pub(super) async fn preview(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Submission>,
) -> Response {
    let target = ImportTarget::parse(&form.target);
    let continuation = match target {
        ImportTarget::Sandbox => format!("/{slug}/new/"),
        ImportTarget::Preset => format!("/{slug}/presets/"),
        ImportTarget::Automation => format!("/{slug}/automations/"),
    };
    let (_, _, cookie) = match super::organization_governance::action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        continuation,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };

    let Some(full_name) = extract_github_owner_repo(&form.repository_url) else {
        return render_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            target,
            "",
            "",
            "Enter a GitHub repository URL (https://github.com/owner/repo) or owner/repo to read codewire.yaml.",
        );
    };
    let branch = form.branch.trim();
    if branch.len() > MAX_REF_LEN || branch.chars().any(char::is_control) {
        return render_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            target,
            &full_name,
            "",
            "Enter a valid branch or ref name.",
        );
    }

    let client = GithubRepositoryServiceClient::new(
        BrowserTransport {
            http: state.credential_http.clone(),
            cookie: Some(cookie),
            origin: Some(
                HeaderValue::from_str(&state.public_origin)
                    .expect("validated dashboard public origin"),
            ),
        },
        ClientConfig::new(state.credential_origin.clone())
            .with_default_timeout(TIMEOUT)
            .with_default_max_message_size(MAX_RPC_RESPONSE_BYTES),
    );
    let request = ReadGithubRepositoryProjectYamlRequest {
        repository_full_name: full_name.clone(),
        git_ref: branch.to_owned(),
        ..Default::default()
    };
    match client.read_github_repository_project_yaml(request).await {
        Ok(response) => {
            let response = response.into_owned();
            if !response.found {
                return render_template(
                    StatusCode::OK,
                    ProjectYamlFragmentTemplate {
                        target: target.as_str(),
                        found: false,
                        preview: None,
                        summary: "",
                        skipped_summary: "",
                        payload_json: "",
                        error: "",
                    },
                );
            }
            if response.yaml_bytes.len() > MAX_PROJECT_DOCUMENT_BYTES {
                return render_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    target,
                    &full_name,
                    branch,
                    "Repository codewire.yaml exceeds the 256 KiB size limit.",
                );
            }
            let yaml_text = match std::str::from_utf8(&response.yaml_bytes) {
                Ok(text) => text,
                Err(_) => {
                    return render_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        target,
                        &full_name,
                        branch,
                        "Repository codewire.yaml is not valid UTF-8 text.",
                    );
                }
            };
            let document = match parse_project_yaml(yaml_text) {
                Ok(doc) => doc,
                Err(error) => {
                    let message = format!("Could not parse codewire.yaml: {error}");
                    return render_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        target,
                        &full_name,
                        branch,
                        &message,
                    );
                }
            };
            let preview = build_hosted_preview(&full_name, branch, &document);
            let summary = preview.compact_summary();
            let skipped_summary = preview.skipped_summary();
            let payload_json = serde_json::to_string(&preview.payload).unwrap_or_default();
            render_template(
                StatusCode::OK,
                ProjectYamlFragmentTemplate {
                    target: target.as_str(),
                    found: true,
                    preview: Some(&preview),
                    summary: &summary,
                    skipped_summary: &skipped_summary,
                    payload_json: &payload_json,
                    error: "",
                },
            )
        }
        Err(error) => {
            let (status, message) = map_connect_error(&error);
            render_error(status, target, &full_name, branch, message)
        }
    }
}

/// Extracts canonical `owner/repo` from a GitHub HTTPS URL or `owner/repo` string.
pub(crate) fn extract_github_owner_repo(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    let (owner, repo) = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let url = Url::parse(trimmed).ok()?;
        if url.scheme() != "https"
            || !url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case("github.com"))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        let segments: Vec<&str> = url.path_segments()?.filter(|s| !s.is_empty()).collect();
        if segments.len() != 2 {
            return None;
        }
        (
            segments[0].to_owned(),
            segments[1]
                .strip_suffix(".git")
                .unwrap_or(segments[1])
                .to_owned(),
        )
    } else {
        let mut parts = trimmed.split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        (
            owner.to_owned(),
            repo.strip_suffix(".git").unwrap_or(repo).to_owned(),
        )
    };
    if !valid_owner(&owner) || !valid_repo(&repo) {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && !owner.contains("--")
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_repo(repo: &str) -> bool {
    !repo.is_empty()
        && repo.len() <= 100
        && !matches!(repo, "." | "..")
        && repo
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Converts a parsed `ProjectDocument` into a hosted import preview, collecting
/// every hosted-applicable field and gracefully noting local-only / unsupported keys.
pub(crate) fn build_hosted_preview(
    repository_full_name: &str,
    branch: &str,
    document: &ProjectDocument,
) -> HostedImportPreview {
    let spec = &document.spec;
    let local = &document.local;
    let mut skipped_keys = Vec::new();

    if local.vm_only.is_some() {
        skipped_keys.push(SkippedKeyNotice {
            key: "workspace.vm_only",
            reason: "Local VM only — skipped for hosted Sandboxes.",
        });
    }
    if local.path_mode.is_some() {
        skipped_keys.push(SkippedKeyNotice {
            key: "workspace.path_mode",
            reason: "Local VM only — skipped for hosted Sandboxes.",
        });
    }
    if !local.mounts.is_empty() {
        skipped_keys.push(SkippedKeyNotice {
            key: "mounts",
            reason: "Local host mounts are not available in hosted Sandboxes.",
        });
    }
    if !local.host_ports.is_empty() {
        skipped_keys.push(SkippedKeyNotice {
            key: "ports.host_port",
            reason: "Local host port bindings are skipped; HTTPS preview ports are imported.",
        });
    }
    if spec.secrets.user == Some(StoragePlacement::Local)
        || (!spec.secrets.project.is_empty()
            && spec
                .secrets
                .project_reference()
                .is_ok_and(|r| r.placement == Some(StoragePlacement::Local)))
        || (!spec.secrets.environment.is_empty()
            && spec
                .secrets
                .environment_reference()
                .is_ok_and(|r| r.placement == Some(StoragePlacement::Local)))
    {
        skipped_keys.push(SkippedKeyNotice {
            key: "secrets",
            reason: "Local secret store bindings are skipped; select organization or personal secrets in the form.",
        });
    } else if !spec.secrets.is_empty() {
        skipped_keys.push(SkippedKeyNotice {
            key: "secrets",
            reason: "Secret bindings are not auto-attached from repository files; select them explicitly in the form.",
        });
    }
    if spec.credentials.is_some() {
        skipped_keys.push(SkippedKeyNotice {
            key: "credentials",
            reason: "Credential profiles are not auto-attached from repository files; select them explicitly in the form.",
        });
    }
    if spec.network.is_some() {
        skipped_keys.push(SkippedKeyNotice {
            key: "network.policy",
            reason: "Network policies are not auto-applied from repository files; choose one in the form.",
        });
    }
    if document.working_directory_is_explicit() {
        skipped_keys.push(SkippedKeyNotice {
            key: "working_directory",
            reason: "Custom working directory is skipped; hosted Sandboxes derive it from repositories.",
        });
    }
    if document.idle_stop_seconds.is_some()
        || document.idle_suspend_seconds.is_some()
        || document.idle_hibernate_seconds.is_some()
    {
        skipped_keys.push(SkippedKeyNotice {
            key: "idle_stop / idle_suspend / idle_hibernate",
            reason: "Idle lifecycle timers are not configured by this form.",
        });
    }

    let mut had_revision = false;
    let mut repositories = Vec::new();
    for repo in &spec.repositories {
        if !repo.revision.is_empty() {
            had_revision = true;
        }
        let mount_path = repo
            .destination
            .strip_prefix("/workspace/")
            .unwrap_or("")
            .to_owned();
        repositories.push(ImportedRepository {
            url: repo.source.clone(),
            branch: repo.branch.clone(),
            mount_path,
        });
    }
    if had_revision {
        skipped_keys.push(SkippedKeyNotice {
            key: "repositories.revision",
            reason: "Pinned commit revisions are skipped; repository URLs and branches are imported.",
        });
    }

    let mut skills = Vec::new();
    let mut had_user_skills = false;
    for skill in &spec.skills {
        match skill.source {
            SkillSource::Repository => skills.push(ImportedSkill {
                path: skill.reference.clone(),
                agents: skill.agents.clone(),
            }),
            SkillSource::User => had_user_skills = true,
        }
    }
    if had_user_skills {
        skipped_keys.push(SkippedKeyNotice {
            key: "skills (source: user)",
            reason: "Local user skills are not available in hosted Sandboxes; repository skills are kept.",
        });
    }

    let app_ports = spec
        .application_ports
        .iter()
        .map(|port| ImportedPort {
            port: port.port,
            label: port.label.clone(),
            access: if port.access.is_empty() {
                "creator".to_owned()
            } else {
                port.access.clone()
            },
        })
        .collect();

    let payload = ImportPayload {
        repository: repository_full_name.to_owned(),
        branch: branch.to_owned(),
        image: spec.image.clone(),
        cpu_millicores: spec.resources.cpu_millicores,
        memory_mib: spec.resources.memory_mib,
        disk_gib: spec.resources.disk_gib,
        install_command: spec.install_command.clone(),
        startup_script: spec.startup_script.clone(),
        environment: spec.environment.clone(),
        repositories,
        app_ports,
        skills,
    };

    HostedImportPreview {
        repository: repository_full_name.to_owned(),
        branch: branch.to_owned(),
        payload,
        skipped_keys,
    }
}

fn render_error(
    status: StatusCode,
    target: ImportTarget,
    _repository: &str,
    _branch: &str,
    error: &str,
) -> Response {
    render_template(
        status,
        ProjectYamlFragmentTemplate {
            target: target.as_str(),
            found: false,
            preview: None,
            summary: "",
            skipped_summary: "",
            payload_json: "",
            error,
        },
    )
}

fn map_connect_error(error: &ConnectError) -> (StatusCode, &'static str) {
    match error.code {
        ErrorCode::Unauthenticated => (
            StatusCode::FORBIDDEN,
            "Your session no longer permits this request. Sign in again.",
        ),
        ErrorCode::PermissionDenied | ErrorCode::FailedPrecondition => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Connect or reconnect GitHub in Settings to read codewire.yaml from this repository.",
        ),
        ErrorCode::NotFound => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Connect GitHub in Settings to read codewire.yaml from your repositories.",
        ),
        ErrorCode::ResourceExhausted => (
            StatusCode::TOO_MANY_REQUESTS,
            "GitHub requests are temporarily rate limited. Try again shortly.",
        ),
        ErrorCode::InvalidArgument => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid repository or branch reference.",
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not check codewire.yaml right now. You can still configure fields manually.",
        ),
    }
}

/// Parses `KEY=VALUE` lines (ignoring blank lines and `#` comments) into a
/// validated environment map, rejecting invalid or reserved runtime keys.
pub(crate) fn parse_environment_vars_text(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(format!(
                "Environment line {} must use KEY=VALUE format.",
                idx + 1
            ));
        };
        let key = key.trim();
        if !is_valid_environment_key(key) {
            return Err(format!(
                "Environment variable name '{key}' on line {} is invalid.",
                idx + 1
            ));
        }
        if RESERVED_RUNTIME_ENVIRONMENT_KEYS.contains(&key) {
            return Err(format!(
                "Environment variable '{key}' is reserved by the Codewire runtime."
            ));
        }
        if map.len() >= MAX_ENVIRONMENT_VALUES && !map.contains_key(key) {
            return Err(format!(
                "At most {MAX_ENVIRONMENT_VALUES} environment variables are allowed."
            ));
        }
        map.insert(key.to_owned(), value.to_owned());
    }
    Ok(map)
}

/// Parses repository lines (`https://github.com/owner/repo [branch] [mount]`)
/// into canonical `RepositorySpec` entries.
pub(crate) fn parse_repositories_text(raw: &str) -> Result<Vec<RepositorySpec>, String> {
    let mut repos = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if repos.len() >= MAX_REPOSITORIES {
            return Err(format!(
                "At most {MAX_REPOSITORIES} repositories are allowed."
            ));
        }
        let mut parts = trimmed.split_whitespace();
        let url = parts.next().unwrap_or("");
        let branch = parts.next().unwrap_or("");
        let mount = parts.next().unwrap_or("");
        if parts.next().is_some() {
            return Err(format!(
                "Repository line {} has too many fields (expected: URL [branch] [mount]).",
                idx + 1
            ));
        }
        if !valid_repository_url(url) {
            return Err(format!(
                "Repository URL on line {} must be a clean HTTP(S) URL without embedded credentials.",
                idx + 1
            ));
        }
        repos.push(RepositorySpec {
            source: url.to_owned(),
            revision: String::new(),
            branch: branch.to_owned(),
            destination: workspace_mount_path(mount),
            known_hosts: Vec::new(),
        });
    }
    if repos.is_empty() {
        return Ok(repos);
    }
    let destinations = validate_repository_destinations(
        repos
            .iter()
            .map(|r| (r.source.as_str(), r.destination.as_str())),
    )
    .map_err(|_| "Repository destinations must be distinct paths inside /workspace.".to_owned())?;
    for (repo, dest) in repos.iter_mut().zip(destinations) {
        repo.destination = dest;
    }
    Ok(repos)
}

/// Parses repository skill lines (`<relative/path> [agent1,agent2]`, ignoring
/// blank lines and `#` comments) into canonical `SkillSelection` entries.
pub(crate) fn parse_repository_skills_text(raw: &str) -> Result<Vec<SkillSelection>, String> {
    let mut skills = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if skills.len() >= MAX_SKILLS {
            return Err(format!("At most {MAX_SKILLS} skills are allowed."));
        }
        let mut parts = trimmed.split_whitespace();
        let path_raw = parts.next().unwrap_or("");
        let agents_raw = parts.next();
        if parts.next().is_some() {
            return Err(format!(
                "Skill line {} has too many fields (expected: path [agent1,agent2]).",
                idx + 1
            ));
        }
        let reference = validate_relative_skill_path(path_raw, idx + 1)?;
        let mut agents = Vec::new();
        if let Some(agent_list) = agents_raw {
            for token in agent_list.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                let Ok(Some(canonical)) = canonical_agent_id(token) else {
                    return Err(format!(
                        "Unknown agent '{token}' on skill line {} (supported: {}).",
                        idx + 1,
                        CANONICAL_AGENT_IDS.join(", ")
                    ));
                };
                agents.push(canonical.to_owned());
            }
            agents.sort();
            agents.dedup();
        }
        skills.push(SkillSelection {
            source: SkillSource::Repository,
            reference,
            agents,
        });
    }
    skills.sort();
    skills.dedup();
    Ok(skills)
}

fn validate_relative_skill_path(raw: &str, line_num: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(format!("Skill path on line {line_num} is invalid."));
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "Skill path '{trimmed}' on line {line_num} must be a relative path inside the repository."
        ));
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "Skill path '{trimmed}' on line {line_num} must not contain empty, '.' or '..' segments."
            ));
        }
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

/// Formats `SkillSelection` entries for compact read-only display.
pub(crate) fn format_skills_display(skills: &[SkillSelection]) -> Vec<String> {
    skills
        .iter()
        .filter(|skill| skill.source == SkillSource::Repository)
        .map(|skill| {
            if skill.agents.is_empty() {
                skill.reference.clone()
            } else {
                format!("{} ({})", skill.reference, skill.agents.join(", "))
            }
        })
        .collect()
}

/// Formats proto `ProjectSkillSelection` entries for compact read-only display.
pub(crate) fn format_proto_skills_display(skills: &[ProjectSkillSelection]) -> Vec<String> {
    skills
        .iter()
        .filter(|skill| {
            skill.source
                == buffa::EnumValue::Known(ProjectSkillSource::PROJECT_SKILL_SOURCE_REPOSITORY)
        })
        .map(|skill| {
            if skill.agents.is_empty() {
                skill.reference.clone()
            } else {
                format!("{} ({})", skill.reference, skill.agents.join(", "))
            }
        })
        .collect()
}

/// Formats repository `SkillSelection` entries back into textarea lines.
pub(crate) fn format_skills_input_text(skills: &[SkillSelection]) -> String {
    skills
        .iter()
        .filter(|skill| skill.source == SkillSource::Repository)
        .map(|skill| {
            if skill.agents.is_empty() {
                skill.reference.clone()
            } else {
                format!("{} {}", skill.reference, skill.agents.join(","))
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_canonical_github_owner_repo() {
        assert_eq!(
            extract_github_owner_repo("https://github.com/acme/demo.git").as_deref(),
            Some("acme/demo")
        );
        assert_eq!(
            extract_github_owner_repo("https://github.com/acme/demo").as_deref(),
            Some("acme/demo")
        );
        assert_eq!(
            extract_github_owner_repo("acme/demo").as_deref(),
            Some("acme/demo")
        );
        assert_eq!(
            extract_github_owner_repo("http://github.com/acme/demo"),
            None
        );
        assert_eq!(
            extract_github_owner_repo("https://token@github.com/acme/demo"),
            None
        );
        assert_eq!(
            extract_github_owner_repo("https://gitlab.com/acme/demo"),
            None
        );
        assert_eq!(extract_github_owner_repo("acme/../evil"), None);
    }

    #[test]
    fn builds_hosted_preview_and_skips_local_only_keys_gracefully() {
        let yaml = r#"
version: 1
image: ghcr.io/acme/dev:latest
cpu: "4"
memory: "8Gi"
disk: "100Gi"
install_command: bun install
startup_script: |
  bun run dev
environment:
  NODE_ENV: development
  PORT: "3000"
ports:
  - host_port: 8080
    guest_port: 3000
    label: web
    access: org_members
skills:
  - source: repository
    path: .agents/skills/rust
    agents: [codex]
  - source: user
    name: local-only-skill
workspace:
  vm_only: [target, node_modules]
  path_mode: mount
mounts:
  - source: ./data
    destination: /workspace/data
    mode: copy
idle_stop: 30m
"#;
        let doc = parse_project_yaml(yaml).unwrap();
        let preview = build_hosted_preview("acme/demo", "main", &doc);
        assert_eq!(preview.payload.cpu_millicores, Some(4000));
        assert_eq!(preview.payload.memory_mib, Some(8192));
        assert_eq!(preview.payload.disk_gib, Some(100));
        assert_eq!(preview.payload.install_command, "bun install");
        assert_eq!(preview.payload.startup_script.trim(), "bun run dev");
        assert_eq!(
            preview
                .payload
                .environment
                .get("NODE_ENV")
                .map(String::as_str),
            Some("development")
        );
        assert_eq!(preview.payload.app_ports.len(), 1);
        assert_eq!(preview.payload.app_ports[0].port, 3000);
        assert_eq!(preview.payload.skills.len(), 1);
        assert_eq!(preview.payload.skills[0].path, ".agents/skills/rust");

        let skipped: Vec<&str> = preview.skipped_keys.iter().map(|s| s.key).collect();
        assert!(skipped.contains(&"workspace.vm_only"));
        assert!(skipped.contains(&"workspace.path_mode"));
        assert!(skipped.contains(&"mounts"));
        assert!(skipped.contains(&"ports.host_port"));
        assert!(skipped.contains(&"skills (source: user)"));
        assert!(skipped.contains(&"idle_stop / idle_suspend / idle_hibernate"));
    }

    #[test]
    fn template_escapes_script_and_renders_review_fields() {
        let yaml = r#"
version: 1
install_command: "echo '<script>alert(1)</script>'"
startup_script: "npm start"
environment:
  APP_ENV: staging
workspace:
  vm_only: [target]
"#;
        let doc = parse_project_yaml(yaml).unwrap();
        let preview = build_hosted_preview("acme/demo", "main", &doc);
        let summary = preview.compact_summary();
        let skipped_summary = preview.skipped_summary();
        let payload_json = serde_json::to_string(&preview.payload).unwrap();
        let html = ProjectYamlFragmentTemplate {
            target: "sandbox",
            found: true,
            preview: Some(&preview),
            summary: &summary,
            skipped_summary: &skipped_summary,
            payload_json: &payload_json,
            error: "",
        }
        .render()
        .unwrap();
        assert!(!html.contains("<script>"));
        assert!(html.contains("Import"));
        assert!(html.contains("workspace.vm_only"));
        assert!(html.contains("1 env var"));
        assert!(html.contains("install command"));
    }

    #[test]
    fn parses_and_validates_environment_vars_and_repositories_text() {
        let env = parse_environment_vars_text(
            "# comment\nNODE_ENV=production\nAPI_URL=https://api.example.com?a=1\n",
        )
        .unwrap();
        assert_eq!(env.get("NODE_ENV").map(String::as_str), Some("production"));
        assert_eq!(
            env.get("API_URL").map(String::as_str),
            Some("https://api.example.com?a=1")
        );
        assert!(parse_environment_vars_text("NO_EQUALS").is_err());
        assert!(parse_environment_vars_text("CODEWIRE_MESH_URL=bad").is_err());

        let repos = parse_repositories_text(
            "https://github.com/acme/app.git main app\nhttps://github.com/acme/lib.git\n",
        )
        .unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0].branch, "main");
        assert_eq!(repos[0].destination, "/workspace/app");
        assert_eq!(repos[1].destination, "/workspace/lib");
        assert!(parse_repositories_text("https://user:pass@github.com/acme/app.git").is_err());
    }

    #[test]
    fn parses_and_formats_repository_skills_text() {
        let skills = parse_repository_skills_text(
            "# comment\n.agents/skills/rust codex,claude-code\n.agents/skills/docs\n",
        )
        .unwrap();
        assert_eq!(skills.len(), 2);
        assert_eq!(skills[0].reference, ".agents/skills/docs");
        assert!(skills[0].agents.is_empty());
        assert_eq!(skills[1].reference, ".agents/skills/rust");
        assert_eq!(skills[1].agents, vec!["claude-code", "codex"]);

        assert_eq!(
            format_skills_display(&skills),
            vec![
                ".agents/skills/docs".to_owned(),
                ".agents/skills/rust (claude-code, codex)".to_owned(),
            ]
        );
        assert_eq!(
            format_skills_input_text(&skills),
            ".agents/skills/docs\n.agents/skills/rust claude-code,codex"
        );

        assert!(parse_repository_skills_text("/etc/passwd").is_err());
        assert!(parse_repository_skills_text("../escape").is_err());
        assert!(parse_repository_skills_text(".agents/skills/rust unknown-agent").is_err());
        assert!(parse_repository_skills_text(".agents/skills/rust codex extra").is_err());
    }
}
