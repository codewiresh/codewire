//! Scoped, metadata-only secret project environment options for Create Sandbox.

use std::collections::BTreeMap;

use askama::Template as _;
use axum::{
    extract::{Path, RawForm, State, rejection::RawFormRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use codewire_project_proto::{SourceChoice, source_selection};
use connectrpc::ErrorCode;

use crate::{
    auth::enforce_two_factor,
    environment_source_forms::exact_id,
    environment_sources,
    error::WebError,
    i18n::{I18n, Locale},
    security::canonical_cookie,
    state::AppState,
    templates::EnvironmentSecretProjectEnvironmentFieldTemplate,
    view::{EnvironmentSecretProjectOption, EnvironmentSourceFieldsView, OrganizationContext},
};

// No Debug: form authority must not enter diagnostics.
struct Submission {
    csrf: String,
    secret_project: String,
    selected_environment: String,
    source_fields_id: &'static str,
}

impl Submission {
    fn parse(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() > 1024 {
            return Err(());
        }
        let mut fields = BTreeMap::new();
        for (key, value) in url::form_urlencoded::parse(bytes) {
            if !matches!(
                key.as_ref(),
                "_csrf" | "secret_project" | "selected_environment" | "source_fields_id"
            ) || value.len() > 128
                || fields
                    .insert(key.into_owned(), value.into_owned())
                    .is_some()
            {
                return Err(());
            }
        }
        let csrf = fields.remove("_csrf").ok_or(())?;
        let secret_project = fields.remove("secret_project").unwrap_or_default();
        let selected_environment = fields.remove("selected_environment").unwrap_or_default();
        let raw_fields_id = fields.remove("source_fields_id").unwrap_or_default();
        if csrf.is_empty() || csrf.len() > 64 {
            return Err(());
        }
        if !secret_project.is_empty() && exact_id(&secret_project).is_err() {
            return Err(());
        }
        if !selected_environment.is_empty()
            && (secret_project.is_empty() || exact_id(&selected_environment).is_err())
        {
            return Err(());
        }
        let source_fields_id = match raw_fields_id.as_str() {
            "" | "environment-create" => "environment-create",
            _ => return Err(()),
        };
        Ok(Self {
            csrf,
            secret_project,
            selected_environment,
            source_fields_id,
        })
    }
}

fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-store"),
            (header::VARY, "Cookie"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

fn error_response(status: StatusCode) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-store"),
            (header::VARY, "Cookie"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        "Project environments could not be loaded. Retry or continue with project defaults.",
    )
        .into_response()
}

pub(super) async fn fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Response {
    let submission = match body.ok().and_then(|body| Submission::parse(&body.0).ok()) {
        Some(submission) => submission,
        None => return error_response(StatusCode::BAD_REQUEST),
    };
    if !super::environment_drafts::valid_authority(&headers, &state.public_origin, &submission.csrf)
    {
        return error_response(StatusCode::FORBIDDEN);
    }
    let cookie = canonical_cookie(&headers).expect("authority validated canonical cookie");
    let (identity, organizations) =
        super::dashboard::identity_and_organizations(&state, &headers, cookie.clone()).await;
    let identity = match identity {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return error_response(StatusCode::UNAUTHORIZED),
        Err(_) => return error_response(StatusCode::SERVICE_UNAVAILABLE),
    };
    if enforce_two_factor(&identity).is_err() {
        return error_response(StatusCode::FORBIDDEN);
    }
    let organizations = match organizations {
        Ok(organizations) => organizations,
        Err(_) => return error_response(StatusCode::SERVICE_UNAVAILABLE),
    };
    let Some(row) = organizations.iter().find(|row| row.slug == slug) else {
        return error_response(StatusCode::NOT_FOUND);
    };
    let organization = OrganizationContext::from_row(row).with_i18n(I18n::new(
        identity
            .preferred_locale()
            .unwrap_or_else(|| Locale::from_headers(&headers)),
    ));
    if organization.cloud_activation_pending || !identity.cloud_activated() {
        return error_response(StatusCode::FORBIDDEN);
    }
    if submission.secret_project.is_empty() {
        return html_response(StatusCode::OK, String::new());
    }
    let environments = match tokio::time::timeout(
        environment_sources::LOAD_TIMEOUT,
        environment_sources::project_environments(
            &state,
            cookie,
            &organization.id,
            &submission.secret_project,
        ),
    )
    .await
    {
        Ok(Ok(environments)) => environments,
        Ok(Err(error)) => {
            let status = match error.code {
                ErrorCode::Unauthenticated => StatusCode::UNAUTHORIZED,
                ErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
                ErrorCode::NotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            return error_response(status);
        }
        Err(_) => return error_response(StatusCode::SERVICE_UNAVAILABLE),
    };
    let mut sources = EnvironmentSourceFieldsView {
        application_selection_enabled: true,
        projects: vec![EnvironmentSecretProjectOption {
            id: submission.secret_project.clone(),
            name: String::new(),
            environment_count: i64::try_from(environments.len()).unwrap_or(i64::MAX),
            selected: true,
            synthetic: false,
        }],
        project_environments: environments,
        ..Default::default()
    };
    if !submission.selected_environment.is_empty() {
        let selection = source_selection(SourceChoice {
            secret_project: Some(&submission.secret_project),
            secret_project_environment: Some(&submission.selected_environment),
            organization_secrets: false,
            personal_secrets: false,
            credential_profile: None,
        });
        sources.select(&selection);
    }
    match (EnvironmentSecretProjectEnvironmentFieldTemplate {
        organization: &organization,
        source_fields_id: submission.source_fields_id,
        sources: &sources,
    })
    .render()
    {
        Ok(body) if body.len() <= 256 * 1024 => html_response(StatusCode::OK, body),
        _ => error_response(StatusCode::BAD_GATEWAY),
    }
}

#[cfg(test)]
mod tests;
