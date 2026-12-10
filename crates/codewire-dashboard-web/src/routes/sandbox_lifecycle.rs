//! Hosted Sandbox overflow-menu actions: Suspend, Resume, Hibernate, Disk
//! Snapshot, and Fork (#6818).

use axum::{
    Form, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use connectrpc::{ConnectError, ErrorCode};
use serde::{Deserialize, Serialize};

use super::{
    environments::{
        EnvironmentIdSubmission, apply_confidential_visibility, environments_path,
        lifecycle_feedback_path, lifecycle_return_path, mutation_error,
    },
    organization_governance::{
        action_context, connect_page_error, get_context_without_rail, mutation_redirect,
        valid_identifier,
    },
};
use crate::{
    environment_connect,
    error::WebError,
    response::{HTMX_REQUEST, error_page, login_redirect, render_template},
    security::csrf_cookie_value,
    snapshot_connect::{self, SnapshotRow},
    state::AppState,
    templates::SandboxSnapshotsTemplate,
    view::{OrganizationContext, SandboxListContext, connect_error_reason},
};

#[derive(Default, Deserialize)]
pub(super) struct SnapshotsFragmentQuery {
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct SnapshotCreateSubmission {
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
pub(super) struct SnapshotRenameSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    snapshot_id: String,
    name: String,
    #[serde(default)]
    dialog: bool,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct SnapshotDeleteSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    snapshot_id: String,
    #[serde(default)]
    dialog: bool,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

#[derive(Deserialize)]
pub(super) struct ForkSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    environment_id: String,
    snapshot_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    return_to: String,
    #[serde(flatten)]
    list_context: SandboxListContext,
}

pub(super) fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| {
            accept
                .split(',')
                .map(|part| part.split(';').next().unwrap_or("").trim())
                .any(|media| media.eq_ignore_ascii_case("application/json"))
        })
}

pub(super) fn json_response(status: StatusCode, body: impl Serialize) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Cookie"));
    response
}

pub(super) fn json_error(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
) -> Response {
    #[derive(Serialize)]
    struct ErrorBody {
        error: &'static str,
        message: &'static str,
    }
    json_response(
        status,
        ErrorBody {
            error: code,
            message,
        },
    )
}

pub(super) fn json_action_context_error(response: Response) -> Response {
    let status = response.status();
    if status.is_redirection() || status == StatusCode::UNAUTHORIZED {
        json_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Sign in again to manage this Sandbox.",
        )
    } else if status == StatusCode::FORBIDDEN {
        json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Reload this page and try again.",
        )
    } else {
        json_error(
            StatusCode::BAD_REQUEST,
            "request-refused",
            "This request could not be completed. Reload this page and try again.",
        )
    }
}

pub(super) fn connect_http_status(error: &ConnectError) -> StatusCode {
    match error.code {
        ErrorCode::Unauthenticated => StatusCode::UNAUTHORIZED,
        ErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::InvalidArgument => StatusCode::BAD_REQUEST,
        ErrorCode::FailedPrecondition | ErrorCode::Aborted | ErrorCode::AlreadyExists => {
            StatusCode::CONFLICT
        }
        ErrorCode::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::BAD_GATEWAY,
    }
}

pub(super) fn lifecycle_json_outcome(
    outcome: Result<(), ConnectError>,
    status_name: &'static str,
) -> Response {
    #[derive(Serialize)]
    struct StatusBody {
        status: &'static str,
    }
    match outcome {
        Ok(()) => json_response(
            StatusCode::OK,
            StatusBody {
                status: status_name,
            },
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => json_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Sign in again to manage this Sandbox.",
        ),
        Err(error) => {
            let code = mutation_error(&error);
            json_error(
                connect_http_status(&error),
                code,
                super::environments::page_error(code),
            )
        }
    }
}

pub(super) async fn lifecycle_action<F>(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    submission: EnvironmentIdSubmission,
    message: &'static str,
    operation: F,
) -> Response
where
    F: for<'a> FnOnce(
        &'a AppState,
        HeaderValue,
        String,
        String,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), ConnectError>> + Send + 'a>,
    >,
{
    let as_json = wants_json(headers);
    let list_context = submission.list_context.normalized();
    let continuation = lifecycle_return_path(
        slug,
        &submission.environment_id,
        &submission.return_to,
        &list_context,
    );
    let (_, organization, cookie) =
        match action_context(state, headers, slug, &submission.csrf, continuation.clone()).await {
            Ok(context) => context,
            Err(response) => {
                return if as_json {
                    json_action_context_error(response)
                } else {
                    response
                };
            }
        };
    if !valid_identifier(&submission.environment_id) {
        if as_json {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid",
                super::environments::page_error("invalid"),
            );
        }
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(slug), "", "invalid"),
            "",
            "",
            headers,
        );
    }
    let environment_id = submission.environment_id.clone();
    let outcome = operation(state, cookie, organization.id, submission.environment_id).await;
    if as_json {
        let status_name = match message {
            "environment-started" => "starting",
            "environment-stopping" => "stopping",
            "environment-destroying" => "destroying",
            _ => "ok",
        };
        return lifecycle_json_outcome(outcome, status_name);
    }
    match outcome {
        Ok(()) => {
            let destination = if message == "environment-destroying" {
                super::environments::deletion_feedback_path(
                    &list_context.list_url(slug),
                    &environment_id,
                )
            } else {
                lifecycle_feedback_path(&continuation, message, "")
            };
            mutation_redirect(destination, "", "", headers)
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", mutation_error(&error)),
            "",
            "",
            headers,
        ),
    }
}

/// Restarts a Sandbox to upgrade its runtime (Stop -> Start, preserving
/// `/workspace`, #7066). When the Sandbox is running (or hibernated), initiates
/// Stop and returns `status: "restarting"` so the live workspace controller
/// starts it once `stopped` is observed. When the Sandbox is already stopped,
/// initiates Start directly and returns `status: "starting"`.
pub(super) async fn restart(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    #[derive(Serialize)]
    struct RestartBody {
        status: &'static str,
        phase: &'static str,
    }
    let as_json = wants_json(&headers);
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
        Err(response) => {
            return if as_json {
                json_action_context_error(response)
            } else {
                response
            };
        }
    };
    if !valid_identifier(&submission.environment_id) {
        if as_json {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid",
                super::environments::page_error("invalid"),
            );
        }
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(&slug), "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    match environment_connect::stop_environment(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.environment_id.clone(),
    )
    .await
    {
        Ok(()) if as_json => json_response(
            StatusCode::OK,
            RestartBody {
                status: "restarting",
                phase: "stopping",
            },
        ),
        Ok(()) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "environment-restarting", ""),
            "",
            "",
            &headers,
        ),
        // Already stopped: start it directly onto the current runtime pin.
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            match environment_connect::start_environment(
                &state,
                cookie,
                organization.id,
                submission.environment_id,
            )
            .await
            {
                Ok(()) if as_json => json_response(
                    StatusCode::OK,
                    RestartBody {
                        status: "starting",
                        phase: "starting",
                    },
                ),
                Ok(()) => mutation_redirect(
                    lifecycle_feedback_path(&continuation, "environment-started", ""),
                    "",
                    "",
                    &headers,
                ),
                Err(start_err) if start_err.code == ErrorCode::Unauthenticated => {
                    if as_json {
                        json_error(
                            StatusCode::UNAUTHORIZED,
                            "unauthenticated",
                            "Sign in again to manage this Sandbox.",
                        )
                    } else {
                        login_redirect(&continuation, &headers)
                    }
                }
                Err(start_err) if as_json => {
                    let code = mutation_error(&start_err);
                    json_error(
                        connect_http_status(&start_err),
                        code,
                        super::environments::page_error(code),
                    )
                }
                Err(start_err) => mutation_redirect(
                    lifecycle_feedback_path(&continuation, "", mutation_error(&start_err)),
                    "",
                    "",
                    &headers,
                ),
            }
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            if as_json {
                json_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Sign in again to manage this Sandbox.",
                )
            } else {
                login_redirect(&continuation, &headers)
            }
        }
        Err(error) if as_json => {
            let code = mutation_error(&error);
            json_error(
                connect_http_status(&error),
                code,
                super::environments::page_error(code),
            )
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", mutation_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn suspend(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    let as_json = wants_json(&headers);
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
        Err(response) => {
            return if as_json {
                json_action_context_error(response)
            } else {
                response
            };
        }
    };
    if !valid_identifier(&submission.environment_id) {
        if as_json {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid",
                super::environments::page_error("invalid"),
            );
        }
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(&slug), "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    match environment_connect::suspend_environment(
        &state,
        cookie,
        organization.id,
        submission.environment_id,
    )
    .await
    {
        Ok(()) if as_json => {
            #[derive(Serialize)]
            struct SuspendedBody {
                status: &'static str,
            }
            json_response(
                StatusCode::OK,
                SuspendedBody {
                    status: "suspended",
                },
            )
        }
        Ok(()) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "environment-suspended", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            if as_json {
                json_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Sign in again to manage this Sandbox.",
                )
            } else {
                login_redirect(&continuation, &headers)
            }
        }
        Err(error) if as_json => {
            let code = suspend_error(&error);
            json_error(
                connect_http_status(&error),
                code,
                super::environments::page_error(code),
            )
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", suspend_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn resume(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    let as_json = wants_json(&headers);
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
        Err(response) => {
            return if as_json {
                json_action_context_error(response)
            } else {
                response
            };
        }
    };
    if !valid_identifier(&submission.environment_id) {
        if as_json {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid",
                super::environments::page_error("invalid"),
            );
        }
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(&slug), "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    match environment_connect::resume_environment(
        &state,
        cookie,
        organization.id,
        submission.environment_id,
    )
    .await
    {
        Ok(status) if as_json => {
            #[derive(Serialize)]
            struct ResumedBody {
                status: &'static str,
            }
            let body_status = if status == "resuming" {
                "resuming"
            } else {
                "resumed"
            };
            json_response(
                StatusCode::OK,
                ResumedBody {
                    status: body_status,
                },
            )
        }
        Ok(_) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "environment-resumed", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            if as_json {
                json_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Sign in again to manage this Sandbox.",
                )
            } else {
                login_redirect(&continuation, &headers)
            }
        }
        Err(error) if as_json => {
            let code = suspend_error(&error);
            json_error(
                connect_http_status(&error),
                code,
                super::environments::page_error(code),
            )
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", suspend_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn hibernate(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    let as_json = wants_json(&headers);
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
        Err(response) => {
            return if as_json {
                json_action_context_error(response)
            } else {
                response
            };
        }
    };
    if !valid_identifier(&submission.environment_id) {
        if as_json {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid",
                super::environments::page_error("invalid"),
            );
        }
        return mutation_redirect(
            lifecycle_feedback_path(&list_context.list_url(&slug), "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    match environment_connect::hibernate_environment(
        &state,
        cookie,
        organization.id,
        submission.environment_id,
    )
    .await
    {
        Ok(()) if as_json => {
            #[derive(Serialize)]
            struct HibernatingBody {
                status: &'static str,
            }
            json_response(
                StatusCode::OK,
                HibernatingBody {
                    status: "hibernating",
                },
            )
        }
        Ok(()) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "environment-hibernating", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            if as_json {
                json_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Sign in again to manage this Sandbox.",
                )
            } else {
                login_redirect(&continuation, &headers)
            }
        }
        Err(error) if as_json => {
            let code = hibernate_error(&error);
            json_error(
                connect_http_status(&error),
                code,
                super::environments::page_error(code),
            )
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", hibernate_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn create_snapshot(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SnapshotCreateSubmission>,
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
    let name = submission.name.trim();
    if !snapshot_connect::valid_snapshot_name(name) {
        if submission.dialog
            && headers.contains_key(HTMX_REQUEST)
            && super::terminal::canonical_environment_id(&submission.environment_id)
        {
            let return_to = if submission.return_to == "detail" {
                "detail"
            } else {
                "list"
            };
            return render_snapshots_fragment(
                &state,
                &headers,
                &organization,
                cookie,
                &submission.environment_id,
                return_to,
                &list_context,
                "",
                super::environments::page_error("snapshot-name-invalid"),
            )
            .await;
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "snapshot-name-invalid"),
            "",
            "",
            &headers,
        );
    }
    let outcome = snapshot_connect::create_snapshot(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.environment_id.clone(),
        name.to_owned(),
    )
    .await;
    if submission.dialog
        && headers.contains_key(HTMX_REQUEST)
        && super::terminal::canonical_environment_id(&submission.environment_id)
    {
        let (message, error) = match outcome {
            Ok(_) => ("Snapshot capture started.", ""),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, &headers);
            }
            Err(error) => ("", super::environments::page_error(snapshot_error(&error))),
        };
        let return_to = if submission.return_to == "detail" {
            "detail"
        } else {
            "list"
        };
        return render_snapshots_fragment(
            &state,
            &headers,
            &organization,
            cookie,
            &submission.environment_id,
            return_to,
            &list_context,
            message,
            error,
        )
        .await;
    }
    match outcome {
        Ok(_) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "snapshot-capturing", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", snapshot_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn fork(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<ForkSubmission>,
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
    if !valid_identifier(&submission.snapshot_id) {
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "snapshot-not-found"),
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
    match snapshot_connect::fork_from_snapshot(
        &state,
        cookie,
        organization.id,
        submission.snapshot_id,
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
            lifecycle_feedback_path(&continuation, "", fork_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn rename_snapshot(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SnapshotRenameSubmission>,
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
    if !valid_identifier(&submission.snapshot_id) {
        if submission.dialog && headers.contains_key(HTMX_REQUEST) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "snapshot-not-found"),
            "",
            "",
            &headers,
        );
    }
    let name = submission.name.trim();
    if !snapshot_connect::valid_snapshot_name(name) {
        if submission.dialog
            && headers.contains_key(HTMX_REQUEST)
            && super::terminal::canonical_environment_id(&submission.environment_id)
        {
            let return_to = if submission.return_to == "detail" {
                "detail"
            } else {
                "list"
            };
            return render_snapshots_fragment(
                &state,
                &headers,
                &organization,
                cookie,
                &submission.environment_id,
                return_to,
                &list_context,
                "",
                super::environments::page_error("snapshot-name-invalid"),
            )
            .await;
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "snapshot-name-invalid"),
            "",
            "",
            &headers,
        );
    }
    let outcome = snapshot_connect::rename_snapshot(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.snapshot_id,
        name.to_owned(),
    )
    .await;
    if submission.dialog
        && headers.contains_key(HTMX_REQUEST)
        && super::terminal::canonical_environment_id(&submission.environment_id)
    {
        let (message, error) = match outcome {
            Ok(_) => ("Snapshot renamed.", ""),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, &headers);
            }
            Err(error) => ("", super::environments::page_error(snapshot_error(&error))),
        };
        let return_to = if submission.return_to == "detail" {
            "detail"
        } else {
            "list"
        };
        return render_snapshots_fragment(
            &state,
            &headers,
            &organization,
            cookie,
            &submission.environment_id,
            return_to,
            &list_context,
            message,
            error,
        )
        .await;
    }
    match outcome {
        Ok(_) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "snapshot-renamed", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", snapshot_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn delete_snapshot(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SnapshotDeleteSubmission>,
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
    if !valid_identifier(&submission.snapshot_id) {
        if submission.dialog && headers.contains_key(HTMX_REQUEST) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(
            lifecycle_feedback_path(&continuation, "", "snapshot-not-found"),
            "",
            "",
            &headers,
        );
    }
    let outcome = snapshot_connect::delete_snapshot(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.snapshot_id,
    )
    .await;
    if submission.dialog
        && headers.contains_key(HTMX_REQUEST)
        && super::terminal::canonical_environment_id(&submission.environment_id)
    {
        let (message, error) = match outcome {
            Ok(()) => ("Snapshot deletion requested.", ""),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, &headers);
            }
            Err(error) => ("", super::environments::page_error(snapshot_error(&error))),
        };
        let return_to = if submission.return_to == "detail" {
            "detail"
        } else {
            "list"
        };
        return render_snapshots_fragment(
            &state,
            &headers,
            &organization,
            cookie,
            &submission.environment_id,
            return_to,
            &list_context,
            message,
            error,
        )
        .await;
    }
    match outcome {
        Ok(()) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "snapshot-deleting", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            lifecycle_feedback_path(&continuation, "", snapshot_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn snapshots_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    Query(query): Query<SnapshotsFragmentQuery>,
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
    let return_to = if query.return_to == "detail" {
        "detail"
    } else {
        "list"
    };
    let list_context = query.list_context.normalized();
    render_snapshots_fragment(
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

#[allow(clippy::too_many_arguments)]
async fn render_snapshots_fragment(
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
    let (environment, snapshots) = tokio::join!(
        environment_connect::environment(state, cookie.clone(), &organization.id, environment_id),
        snapshot_connect::list_snapshots(state, cookie, &organization.id),
    );
    let mut environment = match environment {
        Ok(environment) => environment,
        Err(err) => return connect_page_error(err, &continuation, headers),
    };
    apply_confidential_visibility(state, &mut environment);
    let snapshots = match snapshots {
        Ok(snapshots) => snapshots,
        Err(err) => return connect_page_error(err, &continuation, headers),
    };
    let (sandbox_snapshots, other_ready_snapshots) = partition_snapshots(snapshots, environment_id);
    let has_capturing_snapshots = sandbox_snapshots.iter().any(|row| row.is_capturing);
    let csrf_token = csrf_cookie_value(headers).unwrap_or_default().to_owned();
    let target_id = if return_to == "detail" {
        "sandbox-fork-content".to_owned()
    } else {
        format!("sandbox-{environment_id}-fork-content")
    };
    let refresh_url =
        list_context.snapshots_fragment_url(&organization.slug, environment_id, return_to);
    render_template(
        StatusCode::OK,
        SandboxSnapshotsTemplate {
            organization,
            environment_id,
            environment_name: &environment.name,
            can_snapshot: environment.can_snapshot() && environment.confidential_actions_allowed,
            is_live_snapshot: environment.is_live_snapshot_source(),
            suggested_snapshot_name: &environment.suggested_snapshot_name(),
            return_to,
            list_context,
            csrf_token: &csrf_token,
            target_id: &target_id,
            refresh_url: &refresh_url,
            sandbox_snapshots: &sandbox_snapshots,
            other_ready_snapshots: &other_ready_snapshots,
            has_capturing_snapshots,
            message,
            error,
        },
    )
}

fn partition_snapshots(
    snapshots: Vec<SnapshotRow>,
    environment_id: &str,
) -> (Vec<SnapshotRow>, Vec<SnapshotRow>) {
    let mut own = Vec::new();
    let mut others = Vec::new();
    for snapshot in snapshots {
        if snapshot.source_environment_id == environment_id {
            own.push(snapshot);
        } else if snapshot.is_ready {
            others.push(snapshot);
        }
    }
    (own, others)
}

pub(super) fn suspend_error(error: &ConnectError) -> &'static str {
    match connect_error_reason(error).as_deref() {
        Some("SUSPEND_UNSUPPORTED") => "suspend-unsupported",
        Some("SUSPEND_REFUSED") => "suspend-refused",
        _ => match error.code {
            ErrorCode::Aborted | ErrorCode::AlreadyExists => "suspend-refused",
            _ => mutation_error(error),
        },
    }
}

pub(super) fn hibernate_error(error: &ConnectError) -> &'static str {
    match connect_error_reason(error).as_deref() {
        Some("IDLE_HIBERNATE_UNSUPPORTED") => "hibernate-unsupported",
        Some("ENVIRONMENT_STOPPED") => "hibernate-stopped",
        _ => mutation_error(error),
    }
}

pub(super) fn snapshot_error(error: &ConnectError) -> &'static str {
    match connect_error_reason(error).as_deref() {
        Some("SNAPSHOT_NAME_TAKEN") => "snapshot-name-taken",
        Some("SNAPSHOT_LIMIT_REACHED") => "snapshot-limit",
        Some("TOO_MANY_CAPTURES") => "rate-limited",
        Some("SNAPSHOTS_UNAVAILABLE") => "snapshot-unavailable",
        Some("INVALID_SNAPSHOT_NAME") => "snapshot-name-invalid",
        Some("SNAPSHOT_NOT_FOUND") => "snapshot-not-found",
        Some("SNAPSHOT_IN_USE" | "SNAPSHOT_CAPTURING") => "snapshot-busy",
        Some("CREDIT_EXHAUSTED") => "credit",
        Some("ORG_NOT_ACTIVATED") => "activation-pending",
        _ => match error.code {
            ErrorCode::PermissionDenied => "snapshot-not-authorized",
            ErrorCode::NotFound => "snapshot-not-found",
            ErrorCode::AlreadyExists => "snapshot-name-taken",
            ErrorCode::Aborted => "snapshot-busy",
            _ => mutation_error(error),
        },
    }
}

pub(super) fn fork_error(error: &ConnectError) -> &'static str {
    match connect_error_reason(error).as_deref() {
        Some("ENVIRONMENT_NAME_TAKEN") => "name-taken",
        Some("SNAPSHOT_NOT_FOUND") => "snapshot-not-found",
        Some("SNAPSHOT_NOT_READY") => "snapshot-not-ready",
        Some("SNAPSHOTS_UNAVAILABLE") => "snapshot-unavailable",
        Some("CREDIT_EXHAUSTED") => "credit",
        Some("ORG_NOT_ACTIVATED") => "activation-pending",
        _ => match error.code {
            ErrorCode::NotFound => "snapshot-not-found",
            ErrorCode::AlreadyExists => "name-taken",
            ErrorCode::Aborted => "snapshot-not-ready",
            _ => mutation_error(error),
        },
    }
}

#[cfg(test)]
mod tests;
