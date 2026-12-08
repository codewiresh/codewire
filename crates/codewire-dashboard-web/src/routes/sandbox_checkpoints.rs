//! Hosted Sandbox VM checkpoint and direct live-fork routes (#6819).

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse as _, Response},
};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use super::{
    environments::{
        apply_confidential_visibility, environments_path, lifecycle_feedback_path,
        lifecycle_return_path, mutation_error, page_error,
    },
    organization_governance::{
        action_context, connect_page_error, get_context_without_rail, mutation_redirect,
        valid_identifier,
    },
};
use crate::{
    checkpoint_connect::{self, CheckpointRow, MAX_CHECKPOINTS_PER_SANDBOX},
    environment_connect,
    error::WebError,
    response::{HTMX_REQUEST, error_page, login_redirect, render_template},
    security::csrf_cookie_value,
    state::AppState,
    templates::SandboxCheckpointsTemplate,
    view::{OrganizationContext, SandboxListContext, connect_error_reason},
};

#[derive(Default, Deserialize)]
pub(super) struct CheckpointsFragmentQuery {
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct CheckpointCreateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    name: String,
    #[serde(default)]
    dialog: bool,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct CheckpointRestoreSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    checkpoint_id: String,
    #[serde(default)]
    confirm_discard_state: String,
    #[serde(default)]
    allow_cold_fallback: String,
    #[serde(default)]
    dialog: bool,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct CheckpointDeleteSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    checkpoint_id: String,
    #[serde(default)]
    dialog: bool,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct LiveForkSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

fn checkbox_checked(value: &str) -> bool {
    matches!(value, "on" | "true" | "1")
}

fn normalized_return_to(raw: &str) -> &'static str {
    if raw == "detail" { "detail" } else { "list" }
}

pub(super) async fn checkpoints_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    Query(query): Query<CheckpointsFragmentQuery>,
    headers: HeaderMap,
) -> Response {
    if !super::terminal::canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let continuation = environments_path(&slug);
    let (_, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let return_to = normalized_return_to(&query.return_to);
    let list_context = query.list_context.normalized();
    render_checkpoints_fragment(
        &state,
        &headers,
        &organization,
        cookie,
        &environment_id,
        return_to,
        &list_context,
        "",
        "",
    )
    .await
}

pub(super) async fn create_checkpoint(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<CheckpointCreateSubmission>,
) -> Response {
    let list_context = submission.list_context.normalized();
    let continuation = lifecycle_return_path(
        &slug,
        &submission.environment_id,
        &submission.return_to,
        &list_context,
    );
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
    if !valid_identifier(&submission.environment_id) {
        if submission.dialog && headers.contains_key(HTMX_REQUEST) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(&slug), "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    let name = submission.name.trim();
    let in_dialog = submission.dialog
        && headers.contains_key(HTMX_REQUEST)
        && super::terminal::canonical_environment_id(&submission.environment_id);
    if !checkpoint_connect::valid_checkpoint_name(name) {
        if in_dialog {
            return render_checkpoints_fragment(
                &state,
                &headers,
                &organization,
                cookie,
                &submission.environment_id,
                normalized_return_to(&submission.return_to),
                &list_context,
                "",
                page_error("checkpoint-name-invalid"),
            )
            .await;
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "checkpoint-name-invalid"),
            "",
            "",
            &headers,
        );
    }
    let outcome = checkpoint_connect::create_checkpoint(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.environment_id.clone(),
        name.to_owned(),
    )
    .await;
    if in_dialog {
        let (message, error) = match outcome {
            Ok(_) => ("Checkpoint capture started.", ""),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, &headers);
            }
            Err(error) => ("", page_error(checkpoint_error(&error))),
        };
        return render_checkpoints_fragment(
            &state,
            &headers,
            &organization,
            cookie,
            &submission.environment_id,
            normalized_return_to(&submission.return_to),
            &list_context,
            message,
            error,
        )
        .await;
    }
    match outcome {
        Ok(_) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "checkpoint-capturing", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", checkpoint_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn restore_checkpoint(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<CheckpointRestoreSubmission>,
) -> Response {
    let list_context = submission.list_context.normalized();
    let continuation = lifecycle_return_path(
        &slug,
        &submission.environment_id,
        &submission.return_to,
        &list_context,
    );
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
    let in_dialog = submission.dialog
        && headers.contains_key(HTMX_REQUEST)
        && super::terminal::canonical_environment_id(&submission.environment_id);
    if !valid_identifier(&submission.environment_id) || !valid_identifier(&submission.checkpoint_id)
    {
        if in_dialog {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "checkpoint-not-found"),
            "",
            "",
            &headers,
        );
    }
    if !checkbox_checked(&submission.confirm_discard_state) {
        if in_dialog {
            return render_checkpoints_fragment(
                &state,
                &headers,
                &organization,
                cookie,
                &submission.environment_id,
                normalized_return_to(&submission.return_to),
                &list_context,
                "",
                page_error("checkpoint-confirmation-required"),
            )
            .await;
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "checkpoint-confirmation-required"),
            "",
            "",
            &headers,
        );
    }
    let allow_cold_fallback = checkbox_checked(&submission.allow_cold_fallback);
    match checkpoint_connect::restore_checkpoint(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.environment_id.clone(),
        submission.checkpoint_id,
        true,
        allow_cold_fallback,
    )
    .await
    {
        Ok(_) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "checkpoint-restoring", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) if in_dialog => {
            render_checkpoints_fragment(
                &state,
                &headers,
                &organization,
                cookie,
                &submission.environment_id,
                normalized_return_to(&submission.return_to),
                &list_context,
                "",
                page_error(checkpoint_error(&error)),
            )
            .await
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", checkpoint_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn delete_checkpoint(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<CheckpointDeleteSubmission>,
) -> Response {
    let list_context = submission.list_context.normalized();
    let continuation = lifecycle_return_path(
        &slug,
        &submission.environment_id,
        &submission.return_to,
        &list_context,
    );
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
    let in_dialog = submission.dialog
        && headers.contains_key(HTMX_REQUEST)
        && super::terminal::canonical_environment_id(&submission.environment_id);
    if !valid_identifier(&submission.environment_id) || !valid_identifier(&submission.checkpoint_id)
    {
        if in_dialog {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "checkpoint-not-found"),
            "",
            "",
            &headers,
        );
    }
    let outcome = checkpoint_connect::delete_checkpoint(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.environment_id.clone(),
        submission.checkpoint_id,
    )
    .await;
    if in_dialog {
        let (message, error) = match outcome {
            Ok(()) => ("Checkpoint deletion requested.", ""),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, &headers);
            }
            Err(error) => ("", page_error(checkpoint_error(&error))),
        };
        return render_checkpoints_fragment(
            &state,
            &headers,
            &organization,
            cookie,
            &submission.environment_id,
            normalized_return_to(&submission.return_to),
            &list_context,
            message,
            error,
        )
        .await;
    }
    match outcome {
        Ok(()) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "checkpoint-deleting", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", checkpoint_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn live_fork(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<LiveForkSubmission>,
) -> Response {
    let list_context = submission.list_context.normalized();
    let continuation = lifecycle_return_path(
        &slug,
        &submission.environment_id,
        &submission.return_to,
        &list_context,
    );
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
    if !valid_identifier(&submission.environment_id) {
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(&slug), "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    let fork_name = submission.name.trim();
    if fork_name.chars().count() > 128 || fork_name.chars().any(char::is_control) {
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    match environment_connect::fork_environment(
        &state,
        cookie,
        organization.id,
        submission.environment_id,
        (!fork_name.is_empty()).then(|| fork_name.to_owned()),
    )
    .await
    {
        Ok(new_environment_id) => mutation_redirect(
            super::terminal::terminal_path(&slug, &new_environment_id),
            "environment-forked",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", live_fork_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn render_checkpoints_fragment(
    state: &AppState,
    headers: &HeaderMap,
    organization: &OrganizationContext,
    cookie: axum::http::HeaderValue,
    environment_id: &str,
    return_to: &str,
    list_context: &SandboxListContext,
    message: &str,
    error: &str,
) -> Response {
    let continuation = environments_path(&organization.slug);
    let (environment, checkpoints_result) = tokio::join!(
        environment_connect::environment(state, cookie.clone(), &organization.id, environment_id),
        checkpoint_connect::list_checkpoints(state, cookie, &organization.id, environment_id),
    );
    let mut environment = match environment {
        Ok(environment) => environment,
        Err(err) => return connect_page_error(err, &continuation, headers),
    };
    apply_confidential_visibility(state, &mut environment);

    let (checkpoints, list_error, actions_blocked): (Vec<CheckpointRow>, &str, bool) =
        match checkpoints_result {
            Ok(checkpoints) => (checkpoints, "", false),
            Err(err) if err.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, headers);
            }
            Err(err) if err.code == ErrorCode::PermissionDenied => {
                (Vec::new(), page_error("checkpoint-not-authorized"), true)
            }
            Err(err)
                if connect_error_reason(&err).as_deref() == Some("CHECKPOINTS_UNAVAILABLE") =>
            {
                (Vec::new(), page_error("checkpoint-unavailable"), true)
            }
            Err(err) => return connect_page_error(err, &continuation, headers),
        };
    let effective_error = if !error.is_empty() { error } else { list_error };
    let checkpoint_count = checkpoints.len();
    let at_checkpoint_limit = checkpoint_count >= MAX_CHECKPOINTS_PER_SANDBOX;
    let has_capturing_checkpoints = checkpoints.iter().any(|row| row.is_capturing);
    let csrf_token = csrf_cookie_value(headers).unwrap_or_default().to_owned();
    let target_id = if return_to == "detail" {
        "sandbox-checkpoints-content".to_owned()
    } else {
        format!("sandbox-{environment_id}-checkpoints-content")
    };
    let refresh_url =
        list_context.checkpoints_fragment_url(&organization.slug, environment_id, return_to);
    render_template(
        StatusCode::OK,
        SandboxCheckpointsTemplate {
            organization,
            environment_id,
            environment_name: &environment.name,
            can_save_checkpoint: !actions_blocked
                && environment.can_checkpoint()
                && environment.confidential_actions_allowed,
            can_restore_checkpoint: !actions_blocked
                && environment.can_restore_checkpoint()
                && environment.confidential_actions_allowed,
            suggested_checkpoint_name: &environment.suggested_checkpoint_name(),
            return_to,
            list_context,
            csrf_token: &csrf_token,
            target_id: &target_id,
            refresh_url: &refresh_url,
            checkpoints: &checkpoints,
            checkpoint_count,
            max_checkpoints: MAX_CHECKPOINTS_PER_SANDBOX,
            at_checkpoint_limit,
            has_capturing_checkpoints,
            message,
            error: effective_error,
        },
    )
}

pub(super) fn checkpoint_error(error: &ConnectError) -> &'static str {
    match connect_error_reason(error).as_deref() {
        Some("CHECKPOINT_NAME_TAKEN") => "checkpoint-name-taken",
        Some("CHECKPOINT_LIMIT_REACHED") => "checkpoint-limit",
        Some("TOO_MANY_CAPTURES") => "rate-limited",
        Some("CHECKPOINTS_UNAVAILABLE") => "checkpoint-unavailable",
        Some("INVALID_CHECKPOINT_NAME") => "checkpoint-name-invalid",
        Some("CHECKPOINT_NOT_FOUND") => "checkpoint-not-found",
        Some("CHECKPOINT_NOT_READY") => "checkpoint-not-ready",
        Some("CHECKPOINT_IN_USE") => "checkpoint-in-use",
        Some("RESTORE_IN_PROGRESS" | "CHECKPOINT_IN_PROGRESS") => "checkpoint-busy",
        Some("CONFIRMATION_REQUIRED") => "checkpoint-confirmation-required",
        Some("CHECKPOINT_NOT_LIVE_RESTORABLE") => "checkpoint-not-live-restorable",
        Some("CHECKPOINT_DISK_TOO_SMALL") => "checkpoint-disk-too-small",
        Some("CREDIT_EXHAUSTED") => "credit",
        Some("ORG_NOT_ACTIVATED") => "activation-pending",
        _ => match error.code {
            ErrorCode::PermissionDenied => "checkpoint-not-authorized",
            ErrorCode::NotFound => "checkpoint-not-found",
            ErrorCode::AlreadyExists => "checkpoint-name-taken",
            ErrorCode::Aborted => "checkpoint-busy",
            _ => mutation_error(error),
        },
    }
}

pub(super) fn live_fork_error(error: &ConnectError) -> &'static str {
    match connect_error_reason(error).as_deref() {
        Some("ENVIRONMENT_NAME_TAKEN") => "name-taken",
        Some("FORKS_UNAVAILABLE") => "fork-unavailable",
        Some("RESTORE_IN_PROGRESS") => "checkpoint-busy",
        Some("TOO_MANY_CAPTURES") => "rate-limited",
        Some("CREDIT_EXHAUSTED") => "credit",
        Some("ORG_NOT_ACTIVATED") => "activation-pending",
        _ => match error.code {
            ErrorCode::PermissionDenied => "fork-not-authorized",
            ErrorCode::AlreadyExists => "name-taken",
            ErrorCode::Aborted => "checkpoint-busy",
            _ => mutation_error(error),
        },
    }
}

#[cfg(test)]
mod tests;
