//! Organization-gated Automations dashboard routes (#6750).
//!
//! Every GET page and POST action derives the organization from `{slug}`
//! against the caller's authenticated memberships and enforces
//! `organization.automations == true` before touching `AutomationService`.
//! Direct routes for disabled organizations are refused with `403 Forbidden`.
//! Owner-only edit and manual `Run now` admission are enforced server-side by
//! `AutomationService` and reflected in the UI.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use codewire_proto::codewire::v1::{AutomationActionKind, AutomationCadence};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use crate::{
    automations_connect::{
        self, AutomationRow, AutomationRunRow, CreateAutomationInput, UpdateAutomationInput,
    },
    error::WebError,
    response::{error_page, redirect, render_page},
    routes::organization_governance::{
        action_context_without_rail, connect_page_error, get_context_without_rail,
        mutation_redirect,
    },
    secrets_presets_connect,
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::{
        OrganizationAutomationDetailTemplate, OrganizationAutomationRunTemplate,
        OrganizationAutomationsTemplate,
    },
    view::{DashboardView, OrganizationContext, PresetRow},
};

#[cfg(test)]
mod tests;

pub(crate) const COMMON_TIMEZONES: &[&str] = &[
    "UTC",
    "Europe/Amsterdam",
    "Europe/London",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Asia/Tokyo",
    "Asia/Singapore",
    "Australia/Sydney",
];

#[derive(Debug, Default, Deserialize)]
pub(super) struct AutomationsQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    #[serde(default = "default_action_kind")]
    action_kind: String,
    #[serde(default)]
    action_agent: String,
    action_input: String,
    #[serde(default)]
    preset_id: String,
    #[serde(default)]
    image: String,
    #[serde(default = "default_cadence")]
    cadence: String,
    #[serde(default)]
    weekday: String,
    #[serde(default = "default_local_time")]
    local_time: String,
    #[serde(default = "default_timezone")]
    timezone: String,
    #[serde(default)]
    repositories: String,
    #[serde(default)]
    cpu: String,
    #[serde(default)]
    memory: String,
    #[serde(default)]
    disk: String,
    #[serde(default)]
    install_command: String,
    #[serde(default)]
    startup_script: String,
    #[serde(default)]
    environment_vars: String,
    #[serde(default)]
    repository_skills: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    #[serde(default = "default_action_kind")]
    action_kind: String,
    #[serde(default)]
    action_agent: String,
    action_input: String,
    #[serde(default)]
    preset_id: String,
    #[serde(default)]
    apply_preset: Option<String>,
    #[serde(default)]
    image: String,
    #[serde(default = "default_cadence")]
    cadence: String,
    #[serde(default)]
    weekday: String,
    #[serde(default = "default_local_time")]
    local_time: String,
    #[serde(default = "default_timezone")]
    timezone: String,
    #[serde(default)]
    paused: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CsrfSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
}

fn default_action_kind() -> String {
    "command".to_owned()
}

fn default_cadence() -> String {
    "daily".to_owned()
}

fn default_local_time() -> String {
    "09:00".to_owned()
}

fn default_timezone() -> String {
    "UTC".to_owned()
}

#[derive(Clone, Debug)]
pub(crate) struct CreateAutomationForm {
    pub(crate) open: bool,
    pub(crate) name: String,
    pub(crate) action_kind: String,
    pub(crate) action_agent: String,
    pub(crate) action_input: String,
    pub(crate) preset_id: String,
    pub(crate) image: String,
    pub(crate) image_error: String,
    pub(crate) cadence: String,
    pub(crate) weekday: String,
    pub(crate) local_time: String,
    pub(crate) timezone: String,
    pub(crate) repositories: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    pub(crate) install_command: String,
    pub(crate) startup_script: String,
    pub(crate) environment_vars: String,
    pub(crate) repository_skills: String,
    pub(crate) error: String,
}

impl Default for CreateAutomationForm {
    fn default() -> Self {
        Self {
            open: false,
            name: String::new(),
            action_kind: default_action_kind(),
            action_agent: "Codex".to_owned(),
            action_input: String::new(),
            preset_id: String::new(),
            image: String::new(),
            image_error: String::new(),
            cadence: default_cadence(),
            weekday: "1".to_owned(),
            local_time: default_local_time(),
            timezone: default_timezone(),
            repositories: String::new(),
            cpu: String::new(),
            memory: String::new(),
            disk: String::new(),
            install_command: String::new(),
            startup_script: String::new(),
            environment_vars: String::new(),
            repository_skills: String::new(),
            error: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct EditAutomationForm {
    pub(crate) open: bool,
    pub(crate) image: String,
    pub(crate) image_error: String,
    pub(crate) error: String,
}

impl EditAutomationForm {
    fn from_automation(automation: &AutomationRow) -> Self {
        Self {
            open: false,
            image: automation.image.clone(),
            image_error: String::new(),
            error: String::new(),
        }
    }
}

impl CreateAutomationForm {
    pub(crate) fn has_custom_sandbox_config(&self) -> bool {
        !self.repositories.trim().is_empty()
            || !self.cpu.trim().is_empty()
            || !self.memory.trim().is_empty()
            || !self.disk.trim().is_empty()
            || !self.install_command.trim().is_empty()
            || !self.startup_script.trim().is_empty()
            || !self.environment_vars.trim().is_empty()
            || !self.repository_skills.trim().is_empty()
    }
}

pub(crate) struct AutomationsListPageView {
    pub(crate) automations: Vec<AutomationRow>,
    pub(crate) presets: Vec<PresetRow>,
    pub(crate) timezones: &'static [&'static str],
    pub(crate) csrf_token: String,
    pub(crate) message: &'static str,
    pub(crate) error: &'static str,
    pub(crate) create: CreateAutomationForm,
}

impl AutomationsListPageView {
    pub(crate) fn default_image(&self) -> &'static str {
        codewire_server_core::runtime_images::PUBLIC_WORKSPACE_IMAGE
    }
}

pub(crate) struct AutomationDetailPageView {
    pub(crate) automation: AutomationRow,
    pub(crate) runs: Vec<AutomationRunRow>,
    pub(crate) presets: Vec<PresetRow>,
    pub(crate) timezones: &'static [&'static str],
    pub(crate) is_owner: bool,
    pub(crate) can_delete: bool,
    pub(crate) csrf_token: String,
    pub(crate) message: &'static str,
    pub(crate) error: &'static str,
    pub(crate) edit: EditAutomationForm,
}

impl AutomationDetailPageView {
    pub(crate) fn default_image(&self) -> &'static str {
        codewire_server_core::runtime_images::PUBLIC_WORKSPACE_IMAGE
    }
}

pub(crate) struct AutomationRunPageView {
    pub(crate) automation: AutomationRow,
    pub(crate) run: AutomationRunRow,
}

fn list_path(slug: &str) -> String {
    format!("/{slug}/automations/")
}

fn detail_path(slug: &str, automation_id: &str) -> String {
    format!("/{slug}/automations/{automation_id}/")
}

fn run_path(slug: &str, automation_id: &str, run_id: &str) -> String {
    format!("/{slug}/automations/{automation_id}/runs/{run_id}/")
}

fn valid_resource_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn message_text(code: &str) -> &'static str {
    match code {
        "created" => "Automation created.",
        "updated" => "Automation saved.",
        "deleted" => "Automation deleted.",
        "run-started" => "Manual run started.",
        _ => "",
    }
}

fn error_text(code: &str) -> &'static str {
    match code {
        "not-owner" => "Only the automation owner can edit or run this automation.",
        "not-authorized" => "You do not have permission to perform this action.",
        "invalid" => "Check the automation fields and try again.",
        "preset-unavailable" => "The selected preset is not available in this organization.",
        "quota-exceeded" => "This organization cannot start another Sandbox right now.",
        "unavailable" => "Automations is temporarily unavailable. Try again.",
        _ => "",
    }
}

fn parse_action_kind(raw: &str) -> Result<AutomationActionKind, &'static str> {
    match raw.trim() {
        "command" => Ok(AutomationActionKind::AUTOMATION_ACTION_KIND_COMMAND),
        "agent_prompt" => Ok(AutomationActionKind::AUTOMATION_ACTION_KIND_AGENT_PROMPT),
        _ => Err("Choose Command or Agent prompt."),
    }
}

fn parse_cadence(raw: &str) -> Result<AutomationCadence, &'static str> {
    match raw.trim() {
        "daily" => Ok(AutomationCadence::AUTOMATION_CADENCE_DAILY),
        "weekly" => Ok(AutomationCadence::AUTOMATION_CADENCE_WEEKLY),
        _ => Err("Choose a daily or weekly schedule."),
    }
}

fn parse_weekday(cadence: AutomationCadence, raw: &str) -> Result<Option<i32>, &'static str> {
    if cadence == AutomationCadence::AUTOMATION_CADENCE_DAILY {
        return Ok(None);
    }
    let parsed = raw
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|day| (0..=6).contains(day))
        .ok_or("Choose a day of the week.")?;
    Ok(Some(parsed))
}

fn build_automation_project_spec(
    form: &CreateAutomationForm,
) -> Result<Option<codewire_project::ProjectSpec>, String> {
    if !form.has_custom_sandbox_config() {
        return Ok(None);
    }
    let repositories = super::project_yaml_import::parse_repositories_text(&form.repositories)?;
    let environment =
        super::project_yaml_import::parse_environment_vars_text(&form.environment_vars)?;
    let skills = super::project_yaml_import::parse_repository_skills_text(&form.repository_skills)?;
    let parse_opt_u32 = |raw: &str, label: &str| -> Result<Option<u32>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        trimmed
            .parse::<u32>()
            .ok()
            .filter(|v| *v > 0)
            .map(Some)
            .ok_or_else(|| format!("{label} must be a positive whole number."))
    };
    let parse_opt_u64 = |raw: &str, label: &str| -> Result<Option<u64>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        trimmed
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0)
            .map(Some)
            .ok_or_else(|| format!("{label} must be a positive whole number."))
    };
    let cpu_millicores = parse_opt_u32(&form.cpu, "CPU")?;
    let memory_mib = parse_opt_u64(&form.memory, "Memory")?;
    let disk_gib = parse_opt_u64(&form.disk, "Disk")?;
    let working_directory = match repositories.as_slice() {
        [repo] => repo.destination.clone(),
        _ => codewire_project::WORKSPACE_ROOT.to_owned(),
    };
    let spec = codewire_project::ProjectSpec {
        schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
        image: codewire_server_core::runtime_images::PUBLIC_WORKSPACE_IMAGE.to_owned(),
        repositories,
        working_directory,
        install_command: form.install_command.clone(),
        startup_script: form.startup_script.clone(),
        environment,
        skills,
        resources: codewire_project::ResourceSpec {
            cpu_millicores,
            memory_mib,
            disk_gib,
        },
        ..codewire_project::ProjectSpec::default()
    };
    spec.validate()
        .map_err(|err| format!("Sandbox configuration is invalid: {err}"))?;
    Ok(Some(spec))
}

fn refusal_message(error: &ConnectError) -> String {
    match error.code {
        ErrorCode::InvalidArgument | ErrorCode::FailedPrecondition | ErrorCode::AlreadyExists => {
            error
                .message
                .clone()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| error_text("invalid").to_owned())
        }
        ErrorCode::NotFound => error_text("preset-unavailable").to_owned(),
        ErrorCode::PermissionDenied => error_text("not-owner").to_owned(),
        ErrorCode::ResourceExhausted => error_text("quota-exceeded").to_owned(),
        _ => error_text("unavailable").to_owned(),
    }
}

async fn automations_get_context(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    continuation: &str,
) -> Result<(DashboardView, OrganizationContext, HeaderValue), Box<Response>> {
    let (mut dashboard, organization, cookie) =
        get_context_without_rail(state, headers, slug, continuation)
            .await
            .map_err(Box::new)?;
    if !organization.automations {
        return Err(Box::new(error_page(WebError::Forbidden)));
    }
    let rail =
        crate::environment_connect::environments(state, cookie.clone(), &organization.id, false)
            .await;
    match rail {
        Ok(sandboxes) => dashboard.select_organization(&organization, sandboxes, true),
        Err(_) => dashboard.select_organization(&organization, Vec::new(), false),
    }
    Ok((dashboard, organization, cookie))
}

async fn automations_action_context(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    csrf: &str,
    continuation: String,
) -> Result<(DashboardView, OrganizationContext, HeaderValue), Box<Response>> {
    let (dashboard, organization, cookie) =
        action_context_without_rail(state, headers, slug, csrf, continuation)
            .await
            .map_err(Box::new)?;
    if !organization.automations {
        return Err(Box::new(error_page(WebError::Forbidden)));
    }
    Ok((dashboard, organization, cookie))
}

async fn render_list(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: &DashboardView,
    organization: &OrganizationContext,
    cookie: HeaderValue,
    feedback: (&str, &str),
    create: CreateAutomationForm,
) -> Response {
    let continuation = list_path(&organization.slug);
    let automations = match automations_connect::list(state, cookie.clone(), &organization.id).await
    {
        Ok(list) => list,
        Err(error) => return connect_page_error(error, &continuation, headers),
    };
    let presets = secrets_presets_connect::presets(state, cookie, &organization.id)
        .await
        .unwrap_or_default();
    let token = page_csrf_token(headers);
    let status = if create.error.is_empty() && create.image_error.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    let page = AutomationsListPageView {
        automations,
        presets,
        timezones: COMMON_TIMEZONES,
        csrf_token: token.clone(),
        message: message_text(feedback.0),
        error: error_text(feedback.1),
        create,
    };
    let mut response = render_page(OrganizationAutomationsTemplate {
        view: dashboard,
        organization,
        page: &page,
    });
    *response.status_mut() = status;
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn list_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<AutomationsQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = list_path(&slug);
    let (dashboard, organization, cookie) =
        match automations_get_context(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return *response,
        };
    render_list(
        &state,
        &headers,
        &dashboard,
        &organization,
        cookie,
        (&query.message, &query.error),
        CreateAutomationForm::default(),
    )
    .await
}

pub(super) async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<CreateSubmission>,
) -> Response {
    let continuation = list_path(&slug);
    let (dashboard, organization, cookie) =
        match automations_action_context(&state, &headers, &slug, &submission.csrf, continuation)
            .await
        {
            Ok(context) => context,
            Err(response) => return *response,
        };

    let mut form = CreateAutomationForm {
        open: true,
        name: submission.name.trim().to_owned(),
        action_kind: submission.action_kind.trim().to_owned(),
        action_agent: submission.action_agent.trim().to_owned(),
        action_input: submission.action_input.clone(),
        preset_id: submission.preset_id.trim().to_owned(),
        image: submission.image.trim().to_owned(),
        image_error: String::new(),
        cadence: submission.cadence.trim().to_owned(),
        weekday: submission.weekday.trim().to_owned(),
        local_time: submission.local_time.trim().to_owned(),
        timezone: submission.timezone.trim().to_owned(),
        repositories: submission.repositories.clone(),
        cpu: submission.cpu.trim().to_owned(),
        memory: submission.memory.trim().to_owned(),
        disk: submission.disk.trim().to_owned(),
        install_command: submission.install_command.clone(),
        startup_script: submission.startup_script.clone(),
        environment_vars: submission.environment_vars.clone(),
        repository_skills: submission.repository_skills.clone(),
        error: String::new(),
    };

    let action_kind = match parse_action_kind(&form.action_kind) {
        Ok(kind) => kind,
        Err(message) => {
            form.error = message.to_owned();
            return render_list(
                &state,
                &headers,
                &dashboard,
                &organization,
                cookie,
                ("", ""),
                form,
            )
            .await;
        }
    };
    let cadence = match parse_cadence(&form.cadence) {
        Ok(cadence) => cadence,
        Err(message) => {
            form.error = message.to_owned();
            return render_list(
                &state,
                &headers,
                &dashboard,
                &organization,
                cookie,
                ("", ""),
                form,
            )
            .await;
        }
    };
    let weekday = match parse_weekday(cadence, &form.weekday) {
        Ok(day) => day,
        Err(message) => {
            form.error = message.to_owned();
            return render_list(
                &state,
                &headers,
                &dashboard,
                &organization,
                cookie,
                ("", ""),
                form,
            )
            .await;
        }
    };

    if !form.image.is_empty()
        && let Err(error) = codewire_project::validate_oci_image_ref(&form.image)
    {
        form.image_error = error.to_string();
        return render_list(
            &state,
            &headers,
            &dashboard,
            &organization,
            cookie,
            ("", ""),
            form,
        )
        .await;
    }

    let mut project_spec = match build_automation_project_spec(&form) {
        Ok(spec) => spec,
        Err(message) => {
            form.error = message;
            return render_list(
                &state,
                &headers,
                &dashboard,
                &organization,
                cookie,
                ("", ""),
                form,
            )
            .await;
        }
    };
    if !form.image.is_empty() {
        let spec = match project_spec.take() {
            Some(mut spec) => {
                spec.image = form.image.clone();
                spec
            }
            None => {
                let mut spec = if !form.preset_id.is_empty() {
                    match secrets_presets_connect::preset_project_spec(
                        &state,
                        cookie.clone(),
                        organization.id.clone(),
                        form.preset_id.clone(),
                    )
                    .await
                    {
                        Ok(spec) => spec,
                        Err(_) => codewire_project::ProjectSpec {
                            schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
                            ..Default::default()
                        },
                    }
                } else {
                    codewire_project::ProjectSpec {
                        schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
                        ..Default::default()
                    }
                };
                spec.image = form.image.clone();
                spec
            }
        };
        project_spec = Some(spec);
    }

    let input = CreateAutomationInput {
        name: form.name.clone(),
        action_kind,
        action_agent: if action_kind == AutomationActionKind::AUTOMATION_ACTION_KIND_AGENT_PROMPT {
            form.action_agent.clone()
        } else {
            String::new()
        },
        action_input: form.action_input.clone(),
        preset_id: (!form.preset_id.is_empty()).then(|| form.preset_id.clone()),
        project_spec,
        cadence,
        weekday,
        local_time: form.local_time.clone(),
        timezone: form.timezone.clone(),
    };

    match automations_connect::create(&state, cookie.clone(), &organization.id, input).await {
        Ok(created) => {
            let target = format!("{}?message=created", detail_path(&slug, &created.id));
            redirect(target, &headers)
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) => {
            form.error = refusal_message(&error);
            render_list(
                &state,
                &headers,
                &dashboard,
                &organization,
                cookie,
                ("", ""),
                form,
            )
            .await
        }
    }
}

pub(super) async fn detail_page(
    State(state): State<AppState>,
    Path((slug, automation_id)): Path<(String, String)>,
    Query(query): Query<AutomationsQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_resource_id(&automation_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = detail_path(&slug, &automation_id);
    let (dashboard, organization, cookie) =
        match automations_get_context(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let automation =
        match automations_connect::get(&state, cookie.clone(), &organization.id, &automation_id)
            .await
        {
            Ok(automation) => automation,
            Err(error) => return connect_page_error(error, &continuation, &headers),
        };
    let runs = match automations_connect::list_runs(
        &state,
        cookie.clone(),
        &organization.id,
        &automation_id,
    )
    .await
    {
        Ok(runs) => runs,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    let presets = secrets_presets_connect::presets(&state, cookie, &organization.id)
        .await
        .unwrap_or_default();
    let is_owner =
        !dashboard.account_id.is_empty() && automation.owner_user_id == dashboard.account_id;
    let can_delete = is_owner || organization.can_admin;
    let token = page_csrf_token(&headers);
    let edit = EditAutomationForm::from_automation(&automation);
    let page = AutomationDetailPageView {
        automation,
        runs,
        presets,
        timezones: COMMON_TIMEZONES,
        is_owner,
        can_delete,
        csrf_token: token.clone(),
        message: message_text(&query.message),
        error: error_text(&query.error),
        edit,
    };
    with_csrf_cookie(
        render_page(OrganizationAutomationDetailTemplate {
            view: &dashboard,
            organization: &organization,
            page: &page,
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(super) async fn update(
    State(state): State<AppState>,
    Path((slug, automation_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<UpdateSubmission>,
) -> Response {
    if !valid_resource_id(&automation_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = detail_path(&slug, &automation_id);
    let (dashboard, organization, cookie) = match automations_action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };

    let image_trimmed = submission.image.trim().to_owned();
    if !image_trimmed.is_empty()
        && let Err(error) = codewire_project::validate_oci_image_ref(&image_trimmed)
    {
        return render_detail_edit_error(
            &state,
            &headers,
            &dashboard,
            &organization,
            cookie,
            &automation_id,
            EditAutomationForm {
                open: true,
                image: image_trimmed,
                image_error: error.to_string(),
                error: String::new(),
            },
        )
        .await;
    }

    let Ok(action_kind) = parse_action_kind(&submission.action_kind) else {
        return mutation_redirect(continuation, "", "invalid", &headers);
    };
    let Ok(cadence) = parse_cadence(&submission.cadence) else {
        return mutation_redirect(continuation, "", "invalid", &headers);
    };
    let Ok(weekday) = parse_weekday(cadence, &submission.weekday) else {
        return mutation_redirect(continuation, "", "invalid", &headers);
    };

    let preset_trimmed = submission.preset_id.trim().to_owned();
    let apply_preset = submission.apply_preset.is_some();
    let project_spec = if apply_preset {
        None
    } else {
        let mut spec = match automations_connect::get(
            &state,
            cookie.clone(),
            &organization.id,
            &automation_id,
        )
        .await
        {
            Ok(current) => current
                .project_spec
                .unwrap_or_else(|| codewire_project::ProjectSpec {
                    schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
                    ..Default::default()
                }),
            Err(_) => codewire_project::ProjectSpec {
                schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
                ..Default::default()
            },
        };
        spec.image = image_trimmed.clone();
        Some(spec)
    };
    let input = UpdateAutomationInput {
        name: Some(submission.name.trim().to_owned()),
        action_kind: Some(action_kind),
        action_agent: Some(
            if action_kind == AutomationActionKind::AUTOMATION_ACTION_KIND_AGENT_PROMPT {
                submission.action_agent.trim().to_owned()
            } else {
                String::new()
            },
        ),
        action_input: Some(submission.action_input),
        preset_id: (!preset_trimmed.is_empty()).then_some(preset_trimmed.clone()),
        clear_preset: preset_trimmed.is_empty(),
        apply_preset,
        project_spec,
        cadence: Some(cadence),
        weekday,
        local_time: Some(submission.local_time.trim().to_owned()),
        timezone: Some(submission.timezone.trim().to_owned()),
        paused: Some(submission.paused.is_some()),
    };

    match automations_connect::update(
        &state,
        cookie.clone(),
        &organization.id,
        &automation_id,
        input,
    )
    .await
    {
        Ok(_) => mutation_redirect(continuation, "updated", "", &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) if error.code == ErrorCode::NotFound => error_page(WebError::NotFound),
        Err(error) => {
            render_detail_edit_error(
                &state,
                &headers,
                &dashboard,
                &organization,
                cookie,
                &automation_id,
                EditAutomationForm {
                    open: true,
                    image: image_trimmed,
                    image_error: String::new(),
                    error: refusal_message(&error),
                },
            )
            .await
        }
    }
}

async fn render_detail_edit_error(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: &DashboardView,
    organization: &OrganizationContext,
    cookie: HeaderValue,
    automation_id: &str,
    edit: EditAutomationForm,
) -> Response {
    let continuation = detail_path(&organization.slug, automation_id);
    let automation = match automations_connect::get(
        state,
        cookie.clone(),
        &organization.id,
        automation_id,
    )
    .await
    {
        Ok(automation) => automation,
        Err(error) => return connect_page_error(error, &continuation, headers),
    };
    let runs = match automations_connect::list_runs(
        state,
        cookie.clone(),
        &organization.id,
        automation_id,
    )
    .await
    {
        Ok(runs) => runs,
        Err(error) => return connect_page_error(error, &continuation, headers),
    };
    let presets = secrets_presets_connect::presets(state, cookie, &organization.id)
        .await
        .unwrap_or_default();
    let is_owner =
        !dashboard.account_id.is_empty() && automation.owner_user_id == dashboard.account_id;
    let can_delete = is_owner || organization.can_admin;
    let token = page_csrf_token(headers);
    let page = AutomationDetailPageView {
        automation,
        runs,
        presets,
        timezones: COMMON_TIMEZONES,
        is_owner,
        can_delete,
        csrf_token: token.clone(),
        message: "",
        error: "",
        edit,
    };
    let mut response = render_page(OrganizationAutomationDetailTemplate {
        view: dashboard,
        organization,
        page: &page,
    });
    *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn delete(
    State(state): State<AppState>,
    Path((slug, automation_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<CsrfSubmission>,
) -> Response {
    if !valid_resource_id(&automation_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = detail_path(&slug, &automation_id);
    let (_dashboard, organization, cookie) = match automations_action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };

    match automations_connect::delete(&state, cookie, &organization.id, &automation_id).await {
        Ok(()) => mutation_redirect(list_path(&slug), "deleted", "", &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) if error.code == ErrorCode::NotFound => error_page(WebError::NotFound),
        Err(_) => mutation_redirect(continuation, "", "unavailable", &headers),
    }
}

pub(super) async fn run_now(
    State(state): State<AppState>,
    Path((slug, automation_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<CsrfSubmission>,
) -> Response {
    if !valid_resource_id(&automation_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = detail_path(&slug, &automation_id);
    let (_dashboard, organization, cookie) = match automations_action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };

    match automations_connect::run_now(&state, cookie, &organization.id, &automation_id).await {
        Ok(run) => {
            let target = format!(
                "{}?message=run-started",
                run_path(&slug, &automation_id, &run.id)
            );
            redirect(target, &headers)
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) if error.code == ErrorCode::NotFound => error_page(WebError::NotFound),
        Err(error) if error.code == ErrorCode::ResourceExhausted => {
            mutation_redirect(continuation, "", "quota-exceeded", &headers)
        }
        Err(_) => mutation_redirect(continuation, "", "unavailable", &headers),
    }
}

pub(super) async fn run_detail_page(
    State(state): State<AppState>,
    Path((slug, automation_id, run_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if !valid_resource_id(&automation_id) || !valid_resource_id(&run_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = run_path(&slug, &automation_id, &run_id);
    let (dashboard, organization, cookie) =
        match automations_get_context(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let automation =
        match automations_connect::get(&state, cookie.clone(), &organization.id, &automation_id)
            .await
        {
            Ok(automation) => automation,
            Err(error) => return connect_page_error(error, &continuation, &headers),
        };
    let run = match automations_connect::get_run(
        &state,
        cookie,
        &organization.id,
        &automation_id,
        &run_id,
    )
    .await
    {
        Ok(run) => run,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    let page = AutomationRunPageView { automation, run };
    render_page(OrganizationAutomationRunTemplate {
        view: &dashboard,
        organization: &organization,
        page: &page,
    })
}
