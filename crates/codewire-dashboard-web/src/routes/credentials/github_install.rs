//! Session-bound GitHub App installation continuation for both Settings ->
//! Credentials and onboarding Step 4 (#6987).
//!
//! When a user authorizes GitHub OAuth before installing the Codewire GitHub
//! App (or clicks **Configure GitHub access** / **Install GitHub App** from an
//! unconnected dialog), we record their navigation target in a short-lived,
//! session-hash-bound `SameSite=Lax` cookie scoped to `/settings/credentials/`
//! and send them to `https://github.com/apps/<slug>/installations/new`. When
//! GitHub redirects back to the App's Setup URL (`/settings/credentials/?setup_action=install`),
//! we verify their session, consume that cookie once, and chain into a fresh
//! post-install OAuth redirect so they land directly on `/{slug}/onboarding/ai`
//! (onboarding) or `/settings/credentials/` (Settings) without manual retries.

use axum::{
    Form,
    extract::State,
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};

use super::{
    CredentialQuery, QueryParameters, github_app_authorization_url, github_app_installation_url,
    mutation_cookie, page_error_redirect, page_path, page_redirect, row_action_dialog,
};
use crate::{
    credentials_connect,
    environment_drafts::DraftReturn,
    error::WebError,
    response::{error_page, login_redirect, redirect, two_factor_redirect},
    security::{
        GitHubAppAuthorizationAttempt, GitHubAppAuthorizationContinuation, GitHubAppNavigation,
        canonical_cookie, clear_github_app_install_cookie, clear_onboarding_github_return_cookie,
        github_app_authorization_cookie, github_app_install_continuation,
        github_app_install_cookie, has_github_app_install_cookie, new_csrf_token,
        onboarding_github_return_cookie, onboarding_github_return_slug, with_response_cookie,
    },
    state::AppState,
    view::CsrfSubmission,
};

/// Resolves verified optional Settings navigation (organization + Create draft)
/// for a GitHub authorization or App installation redirect. A failed optional
/// lookup never blocks a valid connection.
pub(super) async fn resolve_settings_navigation(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
) -> Option<GitHubAppNavigation> {
    if query.org.is_empty() {
        return None;
    }
    crate::routes::dashboard::dashboard_shell_view(state, headers)
        .await
        .ok()
        .and_then(|view| {
            view.organizations
                .iter()
                .find(|org| org.slug == query.org)
                .map(|org| GitHubAppNavigation {
                    organization_id: org.id.clone(),
                    draft_id: match &query.draft {
                        DraftReturn::Exact(id) => Some(id.clone()),
                        _ => None,
                    },
                    return_to_onboarding: false,
                })
        })
}

/// Starts GitHub App installation directly from Settings -> Credentials
/// (`POST /settings/credentials/_actions/github/install`), setting the
/// session-bound continuation cookie so returning via Setup URL finishes OAuth
/// and returns to Settings automatically.
pub(in crate::routes) async fn install_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CsrfSubmission>,
) -> Response {
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if state.github_app_slug.is_empty() || state.github_app_client_id.is_empty() {
        return page_error_redirect("github-app-unavailable", "connect-github", &query, &headers);
    }
    let navigation = resolve_settings_navigation(&state, &headers, &query).await;
    let Some(install_cookie) = github_app_install_cookie(
        &state.public_origin,
        &cookie,
        None,
        None,
        navigation.as_ref(),
    ) else {
        return page_error_redirect("credential-invalid", "connect-github", &query, &headers);
    };
    with_response_cookie(
        redirect(
            github_app_installation_url(&state.github_app_slug),
            &headers,
        ),
        install_cookie,
    )
}

/// The connection is saved. Where GitHub has not yet granted what Codewire
/// needs (#2712), send the person straight to the first installation's
/// settings page to accept it; the URL is built only from the validated login
/// and numeric ID under the fixed github.com prefix. Otherwise advance
/// onboarding callers straight to Step 5 (`/{slug}/onboarding/ai`) and return
/// Settings callers to `/settings/credentials/` (#6987).
pub(super) fn github_connected_response(
    pending: &[credentials_connect::GithubPendingPermissions],
    context: &QueryParameters,
    onboarding_org: Option<&str>,
    public_origin: &str,
    headers: &HeaderMap,
) -> Response {
    match credentials_connect::GithubPendingPermissions::first_page(pending) {
        Some(url) => redirect(url, headers),
        None => match onboarding_org {
            Some(slug) => with_response_cookie(
                redirect(
                    format!("/{slug}/onboarding/ai?message=github-app-connected"),
                    headers,
                ),
                clear_onboarding_github_return_cookie(public_origin),
            ),
            None => page_redirect("github-app-connected", false, context, headers),
        },
    }
}

/// Redirects the first `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED` callback
/// straight to GitHub App installation, preserving the exact navigation and
/// reconnect context in a one-time session-bound cookie. Returns `None` on
/// post-install attempts so a missing installation can never loop.
pub(super) fn redirect_after_missing_installation(
    state: &AppState,
    headers: &HeaderMap,
    session: &HeaderValue,
    callback: &GitHubAppAuthorizationContinuation,
    onboarding_org: Option<&str>,
) -> Option<Response> {
    if callback.attempt != GitHubAppAuthorizationAttempt::Initial
        || state.github_app_slug.is_empty()
        || state.github_app_client_id.is_empty()
    {
        return None;
    }
    let install_cookie = github_app_install_cookie(
        &state.public_origin,
        session,
        callback.credential_id.as_deref(),
        callback.expected_generation,
        callback.navigation.as_ref(),
    )?;
    let mut response = with_response_cookie(
        redirect(github_app_installation_url(&state.github_app_slug), headers),
        install_cookie,
    );
    if let Some(slug) = onboarding_org
        && let Some(return_cookie) = onboarding_github_return_cookie(&state.public_origin, slug)
    {
        response = with_response_cookie(response, return_cookie);
    }
    Some(response)
}

/// Intercepts GitHub's Setup URL return on `GET /settings/credentials/` when
/// the browser carries a valid session-bound `codewire_github_app_install`
/// cookie (or an onboarding permissions-update return cookie). Uninitiated
/// visits without a matching session-bound cookie return `None` and stay
/// passive landing pages.
pub(super) async fn handle_setup_return(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
) -> Option<Response> {
    let setup_action = query.setup_action.as_str();
    if matches!(setup_action, "install" | "update" | "request")
        && has_github_app_install_cookie(headers)
    {
        return continue_from_install_cookie(state, headers, query, setup_action).await;
    }
    if let Some(slug) = onboarding_github_return_slug(headers)
        && matches!(setup_action, "install" | "update")
    {
        let target = if setup_action == "update" {
            format!("/{slug}/onboarding/ai?message=github-permissions-updated")
        } else {
            format!("/{slug}/onboarding/code?message=github-app-installed")
        };
        return Some(with_response_cookie(
            redirect(target, headers),
            clear_onboarding_github_return_cookie(&state.public_origin),
        ));
    }
    None
}

async fn continue_from_install_cookie(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    setup_action: &str,
) -> Option<Response> {
    let continuation = page_path(query);
    let cookie = match canonical_cookie(headers) {
        Ok(cookie) => cookie,
        Err(()) => return Some(login_redirect(&continuation, headers)),
    };
    let dashboard =
        match crate::routes::dashboard::personal_settings_shell_view(state, headers, &query.org)
            .await
        {
            Ok(view) => view,
            Err(WebError::Unauthorized) => return Some(login_redirect(&continuation, headers)),
            Err(WebError::TwoFactorRequired) => {
                return Some(two_factor_redirect(&continuation, headers));
            }
            Err(error) => return Some(error_page(error)),
        };
    let install = github_app_install_continuation(headers, &cookie)?;
    let clear_install = clear_github_app_install_cookie(&state.public_origin);
    let return_to_onboarding = install
        .navigation
        .as_ref()
        .is_some_and(|nav| nav.return_to_onboarding);
    let resolved_context = install
        .navigation
        .as_ref()
        .and_then(|nav| {
            dashboard
                .organizations
                .iter()
                .find(|org| org.id == nav.organization_id)
                .map(|org| QueryParameters {
                    org: org.slug.clone(),
                    draft: nav
                        .draft_id
                        .as_ref()
                        .map_or(DraftReturn::NoRequest, |id| DraftReturn::Exact(id.clone())),
                    ..Default::default()
                })
        })
        .unwrap_or_default();
    let onboarding_org = (return_to_onboarding && !resolved_context.org.is_empty())
        .then_some(resolved_context.org.as_str());
    let dialog = install
        .credential_id
        .as_deref()
        .map(|id| row_action_dialog("credential", id, "reconnect"))
        .filter(|dialog| !dialog.is_empty())
        .unwrap_or_else(|| "connect-github".to_owned());

    if setup_action == "request" {
        let mut response = if let Some(slug) = onboarding_org {
            with_response_cookie(
                redirect(
                    format!(
                        "/{slug}/onboarding/code?error=github-installation-required&dialog=connect-github"
                    ),
                    headers,
                ),
                clear_onboarding_github_return_cookie(&state.public_origin),
            )
        } else {
            page_error_redirect(
                "github-installation-required",
                &dialog,
                &resolved_context,
                headers,
            )
        };
        response = crate::routes::remember_organization_choice(
            response,
            &state.public_origin,
            &resolved_context.org,
        );
        return Some(with_response_cookie(response, clear_install));
    }

    if state.github_app_slug.is_empty() || state.github_app_client_id.is_empty() {
        let response = if let Some(slug) = onboarding_org {
            with_response_cookie(
                redirect(
                    format!(
                        "/{slug}/onboarding/code?error=github-app-unavailable&dialog=connect-github"
                    ),
                    headers,
                ),
                clear_onboarding_github_return_cookie(&state.public_origin),
            )
        } else {
            page_error_redirect(
                "github-app-unavailable",
                &dialog,
                &resolved_context,
                headers,
            )
        };
        return Some(with_response_cookie(response, clear_install));
    }

    let callback_state = new_csrf_token();
    let Some(callback_cookie) = github_app_authorization_cookie(
        &state.public_origin,
        &callback_state,
        &cookie,
        install.credential_id.as_deref(),
        install.expected_generation,
        install.navigation.as_ref(),
        GitHubAppAuthorizationAttempt::AfterInstall,
    ) else {
        let response = if let Some(slug) = onboarding_org {
            redirect(
                format!("/{slug}/onboarding/code?error=credential-invalid&dialog=connect-github"),
                headers,
            )
        } else {
            page_error_redirect("credential-invalid", &dialog, &resolved_context, headers)
        };
        return Some(with_response_cookie(response, clear_install));
    };

    let mut response = redirect(
        github_app_authorization_url(
            &state.github_app_client_id,
            &state.public_origin,
            &callback_state,
        ),
        headers,
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    response = with_response_cookie(response, callback_cookie);
    response = with_response_cookie(response, clear_install);
    if let Some(slug) = onboarding_org
        && let Some(return_cookie) = onboarding_github_return_cookie(&state.public_origin, slug)
    {
        response = with_response_cookie(response, return_cookie);
    }
    Some(response)
}
