use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use codewire_project::ResourceSpec;
use codewire_proto::codewire::v1::{CreatePresetRequest, UpdatePresetRequest};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use crate::{
    response::{HTMX_REQUEST, error_page, login_redirect, render_page, render_template},
    routes::{
        organization_governance::{
            action_context, connect_page_error, get_context_without_rail, mutation_redirect,
            valid_identifier,
        },
        secrets_presets::mutation_error_code,
    },
    secrets_presets_connect,
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::{OrganizationPresetsContentTemplate, OrganizationPresetsTemplate},
    view::{
        PresetCreateSubmission, PresetDeleteSubmission, PresetFormView, PresetUpdateSubmission,
        PresetsPageView, bad_request_fields,
    },
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct PresetFeedbackQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

pub(super) async fn presets_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<PresetFeedbackQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = presets_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let presets = match secrets_presets_connect::presets(&state, cookie, &organization.id).await {
        Ok(presets) => presets,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    let token = page_csrf_token(&headers);
    let page = PresetsPageView {
        presets,
        create_form: default_preset_create_form(),
        csrf_token: token.clone(),
        message: presets_message(&query.message).to_owned(),
        error: presets_error(&query.error).to_owned(),
    };
    with_csrf_cookie(
        render_page(OrganizationPresetsTemplate {
            view: &dashboard,
            organization: &organization,
            page: &page,
            active_tab: "presets",
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(super) async fn create_preset(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<PresetCreateSubmission>,
) -> Response {
    let continuation = presets_path(&slug);
    let (dashboard, organization, cookie) = match action_context(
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
    if !organization.can_admin {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    let mut form = preset_create_form(&submission);
    let (cpu, memory, disk, ttl) = validate_preset_form(&mut form);
    if preset_form_has_errors(&form) {
        return render_preset_create_form_error(
            &state,
            &headers,
            (dashboard, organization, cookie),
            form,
            &submission.csrf,
        )
        .await;
    }
    let mut project_spec = codewire_project::ProjectSpec::default();
    if apply_preset_project_updates(&mut project_spec, &form, cpu, memory, disk).is_err() {
        form.form_error = "The preset project configuration is invalid.".to_owned();
        return render_preset_create_form_error(
            &state,
            &headers,
            (dashboard, organization, cookie),
            form,
            &submission.csrf,
        )
        .await;
    }
    let description = form.description.trim();
    let request = CreatePresetRequest {
        org_id: organization.id.clone(),
        name: form.name.trim().to_owned(),
        slug: form.slug.trim().to_owned(),
        description: (!description.is_empty()).then(|| description.to_owned()),
        default_ttl_seconds: ttl,
        project_spec: Some(codewire_project_proto::to_proto(project_spec)).into(),
        ..Default::default()
    };
    match secrets_presets_connect::create_preset(&state, cookie.clone(), request).await {
        Ok(_) => mutation_redirect(continuation, "preset-created", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => {
            apply_preset_error(&mut form, &error, true);
            render_preset_create_form_error(
                &state,
                &headers,
                (dashboard, organization, cookie),
                form,
                &submission.csrf,
            )
            .await
        }
    }
}

pub(super) async fn update_preset(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<PresetUpdateSubmission>,
) -> Response {
    let continuation = presets_path(&slug);
    let (dashboard, organization, cookie) = match action_context(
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
    if !organization.can_admin || !valid_identifier(&submission.preset_id) {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    let mut form = preset_form(&submission);
    let (cpu, memory, disk, ttl) = validate_preset_form(&mut form);
    if preset_form_has_errors(&form) {
        return render_preset_form_error(
            &state,
            &headers,
            (dashboard, organization, cookie),
            &submission.preset_id,
            form,
            &submission.csrf,
        )
        .await;
    }
    let mut project_spec = match secrets_presets_connect::preset_project_spec(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.preset_id.clone(),
    )
    .await
    {
        Ok(project_spec) => project_spec,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&continuation, &headers);
        }
        Err(error) => {
            apply_preset_error(&mut form, &error, false);
            return render_preset_form_error(
                &state,
                &headers,
                (dashboard, organization, cookie),
                &submission.preset_id,
                form,
                &submission.csrf,
            )
            .await;
        }
    };
    if apply_preset_project_updates(&mut project_spec, &form, cpu, memory, disk).is_err() {
        form.form_error = "The preset project configuration is invalid.".to_owned();
        return render_preset_form_error(
            &state,
            &headers,
            (dashboard, organization, cookie),
            &submission.preset_id,
            form,
            &submission.csrf,
        )
        .await;
    }
    let request = UpdatePresetRequest {
        org_id: organization.id.clone(),
        preset_id: submission.preset_id.clone(),
        name: Some(form.name.trim().to_owned()),
        description: Some(form.description.clone()),
        slug: Some(form.slug.trim().to_owned()),
        default_ttl_seconds: ttl,
        project_spec: Some(codewire_project_proto::to_proto(project_spec)).into(),
        ..Default::default()
    };
    match secrets_presets_connect::update_preset(&state, cookie.clone(), request).await {
        Ok(()) => mutation_redirect(continuation, "preset-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => {
            apply_preset_error(&mut form, &error, false);
            render_preset_form_error(
                &state,
                &headers,
                (dashboard, organization, cookie),
                &submission.preset_id,
                form,
                &submission.csrf,
            )
            .await
        }
    }
}

pub(super) async fn delete_preset(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<PresetDeleteSubmission>,
) -> Response {
    let continuation = presets_path(&slug);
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
    if !organization.can_admin || !valid_identifier(&submission.preset_id) {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    let result = secrets_presets_connect::delete_preset(
        &state,
        cookie,
        organization.id,
        submission.preset_id,
    )
    .await;
    match result {
        Ok(()) => mutation_redirect(continuation, "preset-deleted", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            continuation,
            "",
            if error.code == ErrorCode::FailedPrecondition || error.code == ErrorCode::Aborted {
                "preset-in-use"
            } else {
                mutation_error_code(&error)
            },
            &headers,
        ),
    }
}

async fn render_preset_create_form_error(
    state: &AppState,
    headers: &HeaderMap,
    context: (
        crate::view::DashboardView,
        crate::view::OrganizationContext,
        HeaderValue,
    ),
    mut form: PresetFormView,
    csrf: &str,
) -> Response {
    let (dashboard, organization, cookie) = context;
    let presets = match secrets_presets_connect::presets(state, cookie, &organization.id).await {
        Ok(presets) => presets,
        Err(error) => return connect_page_error(error, &organization.presets_url, headers),
    };
    form.expanded = true;
    let page = PresetsPageView {
        presets,
        create_form: form,
        csrf_token: csrf.to_owned(),
        message: String::new(),
        error: String::new(),
    };
    render_presets_validation_response(headers, &dashboard, &organization, &page)
}

async fn render_preset_form_error(
    state: &AppState,
    headers: &HeaderMap,
    context: (
        crate::view::DashboardView,
        crate::view::OrganizationContext,
        HeaderValue,
    ),
    preset_id: &str,
    form: PresetFormView,
    csrf: &str,
) -> Response {
    let (dashboard, organization, cookie) = context;
    let mut presets = match secrets_presets_connect::presets(state, cookie, &organization.id).await
    {
        Ok(presets) => presets,
        Err(error) => return connect_page_error(error, &organization.presets_url, headers),
    };
    let Some(preset) = presets.iter_mut().find(|preset| preset.id == preset_id) else {
        return error_page(crate::error::WebError::NotFound);
    };
    preset.form = form;
    preset.form.expanded = true;
    let page = PresetsPageView {
        presets,
        create_form: default_preset_create_form(),
        csrf_token: csrf.to_owned(),
        message: String::new(),
        error: String::new(),
    };
    render_presets_validation_response(headers, &dashboard, &organization, &page)
}

fn render_presets_validation_response(
    headers: &HeaderMap,
    dashboard: &crate::view::DashboardView,
    organization: &crate::view::OrganizationContext,
    page: &PresetsPageView,
) -> Response {
    if headers.contains_key(HTMX_REQUEST) {
        render_template(
            StatusCode::UNPROCESSABLE_ENTITY,
            OrganizationPresetsContentTemplate { organization, page },
        )
    } else {
        render_template(
            StatusCode::UNPROCESSABLE_ENTITY,
            OrganizationPresetsTemplate {
                view: dashboard,
                organization,
                page,
                active_tab: "presets",
            },
        )
    }
}

fn default_preset_create_form() -> PresetFormView {
    PresetFormView {
        image: codewire_server_core::runtime_images::PUBLIC_WORKSPACE_IMAGE.to_owned(),
        cpu: "2000".to_owned(),
        memory: "8192".to_owned(),
        disk: "120".to_owned(),
        ..Default::default()
    }
}

fn preset_create_form(submission: &PresetCreateSubmission) -> PresetFormView {
    PresetFormView {
        name: submission.name.clone(),
        slug: submission.slug.clone(),
        description: submission.description.clone(),
        image: submission.image.clone(),
        cpu: submission.cpu.clone(),
        memory: submission.memory.clone(),
        disk: submission.disk.clone(),
        ttl: submission.ttl.clone(),
        install_command: submission.install_command.clone(),
        startup_script: submission.startup_script.clone(),
        repositories: submission.repositories.clone(),
        environment_vars: submission.environment_vars.clone(),
        repository_skills: submission.repository_skills.clone(),
        expanded: true,
        ..Default::default()
    }
}

fn preset_form(submission: &PresetUpdateSubmission) -> PresetFormView {
    PresetFormView {
        name: submission.name.clone(),
        slug: submission.slug.clone(),
        description: submission.description.clone(),
        image: submission.image.clone(),
        cpu: submission.cpu.clone(),
        memory: submission.memory.clone(),
        disk: submission.disk.clone(),
        ttl: submission.ttl.clone(),
        install_command: submission.install_command.clone(),
        startup_script: submission.startup_script.clone(),
        repositories: submission.repositories.clone(),
        environment_vars: submission.environment_vars.clone(),
        repository_skills: submission.repository_skills.clone(),
        expanded: true,
        ..Default::default()
    }
}

fn validate_preset_form(
    form: &mut PresetFormView,
) -> (Option<i32>, Option<i32>, Option<i32>, Option<i32>) {
    let cpu = parse_positive_i32(&form.cpu, "CPU", &mut form.cpu_error);
    let memory = parse_positive_i32(&form.memory, "Memory", &mut form.memory_error);
    let disk = parse_positive_i32(&form.disk, "Disk", &mut form.disk_error);
    let ttl = if form.ttl.trim().is_empty() {
        None
    } else {
        parse_positive_i32(&form.ttl, "TTL", &mut form.ttl_error)
    };
    if form.name.trim().is_empty() || form.name.len() > 128 {
        form.name_error = "Name is required and must be at most 128 characters".to_owned();
    }
    let image = form.image.trim();
    if !image.is_empty()
        && let Err(error) = codewire_project::validate_oci_image_ref(image)
    {
        form.image_error = error.to_string();
    }
    if let Err(err) = super::project_yaml_import::parse_repositories_text(&form.repositories) {
        form.repositories_error = err;
    }
    if let Err(err) =
        super::project_yaml_import::parse_environment_vars_text(&form.environment_vars)
    {
        form.environment_vars_error = err;
    }
    if let Err(err) =
        super::project_yaml_import::parse_repository_skills_text(&form.repository_skills)
    {
        form.repository_skills_error = err;
    }
    (cpu, memory, disk, ttl)
}

fn apply_preset_project_updates(
    project_spec: &mut codewire_project::ProjectSpec,
    form: &PresetFormView,
    cpu: Option<i32>,
    memory: Option<i32>,
    disk: Option<i32>,
) -> Result<(), codewire_project::ProjectError> {
    let image = form.image.trim();
    project_spec.image = if image.is_empty() {
        codewire_server_core::runtime_images::PUBLIC_WORKSPACE_IMAGE.to_owned()
    } else {
        image.to_owned()
    };
    project_spec.install_command = form.install_command.clone();
    project_spec.startup_script = form.startup_script.clone();
    if let Ok(repositories) =
        super::project_yaml_import::parse_repositories_text(&form.repositories)
        && (!repositories.is_empty() || !form.repositories.trim().is_empty())
    {
        project_spec.working_directory = match repositories.as_slice() {
            [repo] => repo.destination.clone(),
            _ => codewire_project::WORKSPACE_ROOT.to_owned(),
        };
        project_spec.repositories = repositories;
    }
    if let Ok(environment) =
        super::project_yaml_import::parse_environment_vars_text(&form.environment_vars)
        && (!environment.is_empty() || !form.environment_vars.trim().is_empty())
    {
        project_spec.environment = environment;
    }
    if let Ok(skills) =
        super::project_yaml_import::parse_repository_skills_text(&form.repository_skills)
        && (!skills.is_empty() || !form.repository_skills.trim().is_empty())
    {
        project_spec.skills = skills;
    }
    project_spec.resources = ResourceSpec {
        cpu_millicores: cpu.and_then(|value| u32::try_from(value).ok()),
        memory_mib: memory.and_then(|value| u64::try_from(value).ok()),
        disk_gib: disk.and_then(|value| u64::try_from(value).ok()),
    };
    project_spec.validate()
}

fn parse_positive_i32(value: &str, label: &str, error: &mut String) -> Option<i32> {
    match value.trim().parse::<i32>() {
        Ok(value) if value > 0 => Some(value),
        _ => {
            *error = format!("{label} must be a positive whole number");
            None
        }
    }
}

fn preset_form_has_errors(form: &PresetFormView) -> bool {
    !form.name_error.is_empty()
        || !form.slug_error.is_empty()
        || !form.image_error.is_empty()
        || !form.cpu_error.is_empty()
        || !form.memory_error.is_empty()
        || !form.disk_error.is_empty()
        || !form.ttl_error.is_empty()
        || !form.repositories_error.is_empty()
        || !form.environment_vars_error.is_empty()
        || !form.repository_skills_error.is_empty()
        || !form.form_error.is_empty()
}

fn apply_preset_error(form: &mut PresetFormView, error: &ConnectError, creating: bool) {
    for (field, description) in bad_request_fields(error) {
        match field.trim_start_matches('/') {
            "name" => form.name_error = description,
            "slug" => form.slug_error = description,
            "project_spec.image" => form.image_error = description,
            "project_spec.resources.cpu_millicores" => form.cpu_error = description,
            "project_spec.resources.memory_mib" => form.memory_error = description,
            "project_spec.resources.disk_gib" => form.disk_error = description,
            "default_ttl_seconds" => form.ttl_error = description,
            _ => {}
        }
    }
    if !preset_form_has_errors(form) {
        if matches!(error.code, ErrorCode::AlreadyExists | ErrorCode::Aborted) {
            if form.slug.trim().is_empty() {
                form.form_error = "A preset with this slug already exists.".to_owned();
            } else {
                form.slug_error = "A preset with this slug already exists.".to_owned();
            }
        } else if creating {
            form.form_error =
                "The preset could not be created. Please review the fields and try again."
                    .to_owned();
        } else {
            form.form_error =
                "The preset could not be updated. Please reload and try again.".to_owned();
        }
    }
}

fn presets_path(slug: &str) -> String {
    format!("/{slug}/presets/")
}

fn presets_message(value: &str) -> &'static str {
    match value {
        "preset-created" => "Preset created.",
        "preset-updated" => "Preset updated.",
        "preset-deleted" => "Preset deleted.",
        _ => "",
    }
}

fn presets_error(value: &str) -> &'static str {
    match value {
        "not-authorized" => "You do not have permission to change presets.",
        "invalid" => "The requested preset change was invalid.",
        "not-found" => "The preset no longer exists.",
        "preset-in-use" => "This preset is still used by an active Sandbox.",
        "conflict" => "A preset with that slug already exists.",
        "unavailable" => "The preset service is temporarily unavailable.",
        _ => "",
    }
}

#[cfg(test)]
mod tests;
