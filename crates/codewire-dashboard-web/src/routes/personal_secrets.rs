use axum::{
    Form,
    extract::{
        FromRequestParts, Query, RawQuery, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::Response,
};
use codewire_workload_secrets::{
    MAX_WORKLOAD_SECRET_KEY_BYTES, MAX_WORKLOAD_SECRET_VALUE_BYTES, validate_workload_secret_key,
    validate_workload_secret_value,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    account_sessions,
    auth::{IdentityUser, authenticated_identity, enforce_two_factor},
    environment_drafts::DraftReturn,
    error::WebError,
    response::{error_page, login_redirect, redirect, render_template, two_factor_redirect},
    secrets_presets_connect::{self, SecretBucket},
    security::{
        canonical_cookie, csrf_cookie, page_csrf_token, valid_csrf_token, with_csrf_cookie,
    },
    state::AppState,
    templates::SettingsSecretsTemplate,
    view::{PersonalSecretsPageView, SecretFormView},
};

pub(super) const PATH: &str = "/settings/secrets/";

#[derive(Default, Deserialize)]
pub(super) struct PageQuery {
    #[serde(skip)]
    draft: DraftReturn,
    #[serde(default)]
    org: String,
    #[serde(default)]
    cursor: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

// Draft handles are optional navigation, not authority. Parse them separately
// so duplicate or invalid handles cannot reject a valid personal-secret write.
pub(super) struct PersonalSecretQuery(PageQuery);

impl<S: Send + Sync> FromRequestParts<S> for PersonalSecretQuery {
    type Rejection = QueryRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let RawQuery(raw) = RawQuery::from_request_parts(parts, state)
            .await
            .expect("RawQuery is infallible");
        let Query(mut query) = Query::<PageQuery>::from_request_parts(parts, state).await?;
        query.draft = match DraftReturn::parse(raw.as_deref()) {
            exact @ DraftReturn::Exact(_) => exact,
            _ => DraftReturn::NoRequest,
        };
        Ok(Self(query))
    }
}

// These forms hold request authority and, for SetForm, write-only material.
// They must not derive Debug or be placed into retained rendering state.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SetForm {
    #[serde(rename = "_csrf")]
    pub(super) csrf: String,
    #[serde(default)]
    pub(super) account_id: String,
    pub(super) key: String,
    #[serde(default)]
    pub(super) new_key: Option<String>,
    #[serde(default)]
    pub(super) value: String,
    #[serde(default)]
    pub(super) mode: String,
    #[serde(default)]
    pub(super) delivery: String,
    #[serde(default)]
    pub(super) presentation: String,
    #[serde(default)]
    pub(super) preset: String,
    #[serde(default)]
    pub(super) hosts: String,
    #[serde(default)]
    pub(super) header: String,
    #[serde(default)]
    pub(super) scheme: String,
    #[serde(default)]
    pub(super) username: String,
    #[serde(default)]
    pub(super) prefix: String,
    #[serde(default)]
    pub(super) remove_host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RenameForm {
    #[serde(rename = "_csrf")]
    pub(super) csrf: String,
    #[serde(default)]
    pub(super) account_id: String,
    pub(super) key: String,
    pub(super) new_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteForm {
    #[serde(rename = "_csrf")]
    pub(super) csrf: String,
    #[serde(default)]
    pub(super) account_id: String,
    pub(super) key: String,
}

pub(super) async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<PersonalSecretQuery, QueryRejection>,
) -> Response {
    let Ok(PersonalSecretQuery(query)) = query else {
        return feedback(&headers, &PageQuery::default(), "error", "invalid-page");
    };
    let shell = match super::dashboard::personal_settings_shell_ready(&state, &headers).await {
        Ok(shell) => shell,
        Err(error) => return identity_error(error, &headers),
    };
    render_with_shell(
        &state,
        &headers,
        shell,
        &query,
        PersonalSecretsPageView::default(),
        StatusCode::OK,
    )
    .await
}

pub(super) async fn legacy_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    // The obsolete organization prefix cannot gate or broaden personal access.
    if let Err(response) = identity_context(&state, &headers).await {
        return response;
    }
    private(redirect(PATH.to_owned(), &headers))
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn identity_context(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(IdentityUser, HeaderValue), Response> {
    if !account_sessions::cookie_authority_is_unique(headers) {
        return Err(private(login_redirect(PATH, headers)));
    }
    let cookie = canonical_cookie(headers).map_err(|()| private(login_redirect(PATH, headers)))?;
    let identity = authenticated_identity(state, headers)
        .await
        .map_err(|error| identity_error(error, headers))?;
    enforce_two_factor(&identity).map_err(|_| private(two_factor_redirect(PATH, headers)))?;
    Ok((identity, cookie))
}

fn identity_error(error: WebError, headers: &HeaderMap) -> Response {
    private(match error {
        WebError::Unauthorized => login_redirect(PATH, headers),
        WebError::TwoFactorRequired => two_factor_redirect(PATH, headers),
        error => error_page(error),
    })
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn mutation_context(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    account_id: &str,
) -> Result<(IdentityUser, HeaderValue), Response> {
    if !account_sessions::mutation_origin_is_exact(headers, &state.public_origin)
        || !valid_csrf_token(headers, csrf)
    {
        return Err(private(error_page(WebError::CsrfRejected)));
    }
    let (identity, cookie) = identity_context(state, headers).await?;
    if !account_sessions::valid_id(account_id) || identity.id != account_id {
        return Err(feedback(
            headers,
            &PageQuery::default(),
            "error",
            "account-changed",
        ));
    }
    // No organization lookup. The submitted ID detects a stale account, but
    // only this exact authenticated session authorizes the owning User RPC.
    Ok((identity, cookie))
}

pub(super) async fn set_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<PersonalSecretQuery, QueryRejection>,
    form: Result<Form<SetForm>, FormRejection>,
) -> Response {
    let Ok(PersonalSecretQuery(query)) = query else {
        return private(error_page(WebError::Forbidden));
    };
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (identity, cookie) =
        match mutation_context(&state, &headers, &form.csrf, &form.account_id).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let active_dialog = match form.mode.as_str() {
        "edit" | "protect" | "hosts" | "remove_host" | "plain" => "edit",
        _ => "add-secret",
    };
    let key = form.key.trim().to_owned();
    let target_key = if form.mode == "edit" {
        form.new_key
            .as_deref()
            .map(|raw| raw.trim().to_owned())
            .unwrap_or_else(|| key.clone())
    } else {
        key.clone()
    };
    let renaming = form.mode == "edit" && target_key != key;
    let delivery = form.delivery.trim().to_ascii_lowercase();
    let mut page = PersonalSecretsPageView {
        form: SecretFormView {
            key: key.clone(),
            delivery: delivery.clone(),
            presentation: form.presentation.trim().to_ascii_lowercase(),
            preset: form.preset.trim().to_owned(),
            hosts: form.hosts.clone(),
            header: form.header.trim().to_owned(),
            scheme: form.scheme.trim().to_owned(),
            username: form.username.trim().to_owned(),
            prefix: form.prefix.trim().to_owned(),
            action_key: key.clone(),
            action_mode: form.mode.trim().to_owned(),
            ..Default::default()
        },
        new_key: if form.mode == "edit" {
            target_key.clone()
        } else {
            String::new()
        },
        active_dialog: active_dialog.into(),
        ..Default::default()
    };
    validate_key(&mut page.form);
    if page.form.key_error.is_empty()
        && form.mode == "edit"
        && validate_workload_secret_key(&target_key).is_err()
    {
        page.form.key_error = format!(
            "Use 1–{MAX_WORKLOAD_SECRET_KEY_BYTES} ASCII letters, numbers or underscores; start with a letter or underscore."
        );
    }
    if !matches!(
        form.mode.as_str(),
        "add" | "edit" | "protect" | "hosts" | "remove_host" | "plain"
    ) {
        page.form.form_error = "Reload Secrets before trying again.".into();
    }
    let existing = if page.form.key_error.is_empty()
        && page.form.form_error.is_empty()
        && matches!(
            form.mode.as_str(),
            "add" | "edit" | "protect" | "hosts" | "remove_host" | "plain"
        ) {
        match secrets_presets_connect::user_secret_inventory(&state, cookie.clone()).await {
            Ok(inventory) => {
                if form.mode == "add" && inventory.iter().any(|row| row.key == page.form.key) {
                    page.form.key_error =
                        "A secret with this name already exists. Edit it instead or choose another name."
                            .into();
                    None
                } else if renaming && inventory.iter().any(|row| row.key == target_key) {
                    page.form.key_error = "That key already exists. Choose another name.".into();
                    None
                } else {
                    match inventory.into_iter().find(|row| row.key == page.form.key) {
                        Some(row) => row.binding,
                        None if form.mode == "edit" => {
                            page.form.form_error = approved_error("no-longer-available").into();
                            None
                        }
                        None => None,
                    }
                }
            }
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return private(login_redirect(PATH, &headers));
            }
            Err(error) => {
                page.form.form_error = mutation_error(error.code).into();
                None
            }
        }
    } else {
        None
    };

    // Plain rename-only via Edit: no new value required.
    if page.form.key_error.is_empty()
        && page.form.form_error.is_empty()
        && renaming
        && existing.is_none()
        && (delivery.is_empty() || delivery == "plain")
        && form.value.is_empty()
    {
        match secrets_presets_connect::rename_secret(
            &state,
            cookie.clone(),
            String::new(),
            SecretBucket::User,
            key.clone(),
            target_key.clone(),
        )
        .await
        {
            Ok(()) => return feedback(&headers, &query, "message", "secret-renamed"),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return private(login_redirect(PATH, &headers));
            }
            Err(error) if error.code == ErrorCode::AlreadyExists => {
                page.form.key_error = "That key already exists. Choose another name.".into();
            }
            Err(error) => page.form.form_error = mutation_error(error.code).into(),
        }
        return render(
            &state,
            &headers,
            &identity,
            cookie,
            &query,
            page,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    }

    // Renaming a proxy-injected secret changes its proxy slot and requires re-entering the value.
    if page.form.key_error.is_empty()
        && page.form.form_error.is_empty()
        && renaming
        && existing.is_some()
        && form.value.is_empty()
    {
        page.form.value_error =
            "Enter the secret value again to rename a proxy-injected secret.".into();
    }

    let resolved = if page.form.key_error.is_empty()
        && page.form.form_error.is_empty()
        && page.form.value_error.is_empty()
    {
        let resolved = crate::secret_binding::resolve_secret_write(
            &mut page.form,
            crate::secret_binding::BindingSubmission {
                mode: form.mode.as_str(),
                delivery: &form.delivery,
                presentation: &form.presentation,
                preset: &form.preset,
                hosts: &form.hosts,
                header: &form.header,
                scheme: &form.scheme,
                username: &form.username,
                prefix: &form.prefix,
                remove_host: &form.remove_host,
            },
            &form.value,
            existing.as_ref(),
        );
        if resolved.is_some()
            && !form.value.is_empty()
            && validate_workload_secret_value(form.value.as_bytes()).is_err()
        {
            page.form.form_error = format!(
                "Enter a nonempty UTF-8 value of at most {MAX_WORKLOAD_SECRET_VALUE_BYTES} bytes, without NUL characters. Values are never shown again."
            );
            None
        } else {
            resolved
        }
    } else {
        None
    };

    if let Some(resolved) = resolved {
        if renaming && existing.is_none() {
            // Plain secret rename + value/delivery update: rename atomically first so
            // collisions fail before writing, then set the updated value/binding.
            match secrets_presets_connect::rename_secret(
                &state,
                cookie.clone(),
                String::new(),
                SecretBucket::User,
                key.clone(),
                target_key.clone(),
            )
            .await
            {
                Ok(()) => {}
                Err(error) if error.code == ErrorCode::Unauthenticated => {
                    return private(login_redirect(PATH, &headers));
                }
                Err(error) if error.code == ErrorCode::AlreadyExists => {
                    page.form.key_error = "That key already exists. Choose another name.".into();
                    return render(
                        &state,
                        &headers,
                        &identity,
                        cookie,
                        &query,
                        page,
                        StatusCode::UNPROCESSABLE_ENTITY,
                    )
                    .await;
                }
                Err(error) => {
                    page.form.form_error = mutation_error(error.code).into();
                    return render(
                        &state,
                        &headers,
                        &identity,
                        cookie,
                        &query,
                        page,
                        StatusCode::UNPROCESSABLE_ENTITY,
                    )
                    .await;
                }
            }
            let result = secrets_presets_connect::set_secret(
                &state,
                cookie.clone(),
                String::new(),
                SecretBucket::User,
                secrets_presets_connect::SecretWrite {
                    key: target_key,
                    value: form.value,
                    binding: resolved.binding,
                    plain: resolved.plain,
                },
            )
            .await;
            return match result {
                Ok(()) => feedback(&headers, &query, "message", resolved.success_message),
                Err(error) if error.code == ErrorCode::Unauthenticated => {
                    private(login_redirect(PATH, &headers))
                }
                Err(_) => feedback(&headers, &query, "error", "rename-value-failed"),
            };
        }

        if renaming && existing.is_some() {
            // Proxy-injected secret rename: write the new key with the re-entered value
            // and binding (or plain), then delete the old key.
            let write_result = secrets_presets_connect::set_secret(
                &state,
                cookie.clone(),
                String::new(),
                SecretBucket::User,
                secrets_presets_connect::SecretWrite {
                    key: target_key,
                    value: form.value,
                    binding: resolved.binding,
                    plain: false,
                },
            )
            .await;
            match write_result {
                Ok(()) => {}
                Err(error) if error.code == ErrorCode::Unauthenticated => {
                    return private(login_redirect(PATH, &headers));
                }
                Err(error) => {
                    crate::secret_binding::apply_connect_secret_error(&mut page.form, &error);
                    if page.form.form_error
                        == "Codewire couldn't save the secret. Nothing changed; try again."
                    {
                        page.form.form_error = mutation_error(error.code).into();
                    }
                    return render(
                        &state,
                        &headers,
                        &identity,
                        cookie,
                        &query,
                        page,
                        StatusCode::UNPROCESSABLE_ENTITY,
                    )
                    .await;
                }
            }
            let delete_result = secrets_presets_connect::delete_secret(
                &state,
                cookie.clone(),
                String::new(),
                SecretBucket::User,
                key,
            )
            .await;
            return match delete_result {
                Ok(()) => feedback(
                    &headers,
                    &query,
                    "message",
                    if resolved.plain {
                        "secret-plain"
                    } else {
                        "secret-renamed"
                    },
                ),
                Err(error) if error.code == ErrorCode::Unauthenticated => {
                    private(login_redirect(PATH, &headers))
                }
                Err(_) => feedback(&headers, &query, "error", "rename-cleanup-failed"),
            };
        }

        let result = secrets_presets_connect::set_secret(
            &state,
            cookie.clone(),
            String::new(),
            SecretBucket::User,
            secrets_presets_connect::SecretWrite {
                key: page.form.key.clone(),
                value: form.value,
                binding: resolved.binding,
                plain: resolved.plain,
            },
        )
        .await;
        match result {
            Ok(()) => return feedback(&headers, &query, "message", resolved.success_message),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return private(login_redirect(PATH, &headers));
            }
            Err(error) => {
                crate::secret_binding::apply_connect_secret_error(&mut page.form, &error);
                if page.form.form_error
                    == "Codewire couldn't save the secret. Nothing changed; try again."
                {
                    page.form.form_error = mutation_error(error.code).into();
                }
            }
        }
    }
    render(
        &state,
        &headers,
        &identity,
        cookie,
        &query,
        page,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await
}

pub(super) async fn rename_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<PersonalSecretQuery, QueryRejection>,
    form: Result<Form<RenameForm>, FormRejection>,
) -> Response {
    let Ok(PersonalSecretQuery(query)) = query else {
        return private(error_page(WebError::Forbidden));
    };
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (identity, cookie) =
        match mutation_context(&state, &headers, &form.csrf, &form.account_id).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let mut page = PersonalSecretsPageView {
        form: SecretFormView {
            key: form.key,
            ..Default::default()
        },
        new_key: form.new_key.trim().to_owned(),
        active_dialog: "edit".into(),
        ..Default::default()
    };
    if validate_workload_secret_key(&page.form.key).is_err()
        || validate_workload_secret_key(&page.new_key).is_err()
        || page.form.key == page.new_key
    {
        page.form.form_error = format!(
            "Choose a different key using 1–{MAX_WORKLOAD_SECRET_KEY_BYTES} ASCII letters, numbers or underscores, starting with a letter or underscore."
        );
    } else {
        match secrets_presets_connect::rename_secret(
            &state,
            cookie.clone(),
            String::new(),
            SecretBucket::User,
            page.form.key.clone(),
            page.new_key.clone(),
        )
        .await
        {
            Ok(()) => return feedback(&headers, &query, "message", "secret-renamed"),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return private(login_redirect(PATH, &headers));
            }
            Err(error) => page.form.form_error = mutation_error(error.code).into(),
        }
    }
    render(
        &state,
        &headers,
        &identity,
        cookie,
        &query,
        page,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await
}

pub(super) async fn delete_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<PersonalSecretQuery, QueryRejection>,
    form: Result<Form<DeleteForm>, FormRejection>,
) -> Response {
    let Ok(PersonalSecretQuery(query)) = query else {
        return private(error_page(WebError::Forbidden));
    };
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (_, cookie) = match mutation_context(&state, &headers, &form.csrf, &form.account_id).await {
        Ok(context) => context,
        Err(response) => return response,
    };
    if validate_workload_secret_key(&form.key).is_err() {
        return feedback(&headers, &query, "error", "invalid-key");
    }
    match secrets_presets_connect::delete_secret(
        &state,
        cookie,
        String::new(),
        SecretBucket::User,
        form.key,
    )
    .await
    {
        Ok(()) => feedback(&headers, &query, "message", "secret-deleted"),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            private(login_redirect(PATH, &headers))
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            feedback(&headers, &query, "error", "not-authorized")
        }
        Err(error) if error.code == ErrorCode::NotFound => {
            feedback(&headers, &query, "error", "no-longer-available")
        }
        Err(_) => feedback(&headers, &query, "error", "outcome-unknown"),
    }
}

struct RenderContext<'a> {
    account_id: &'a str,
    cookie: HeaderValue,
    query: &'a PageQuery,
    page: PersonalSecretsPageView,
    status: StatusCode,
}

async fn render(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    cookie: HeaderValue,
    query: &PageQuery,
    page: PersonalSecretsPageView,
    status: StatusCode,
) -> Response {
    render_parts(
        state,
        headers,
        RenderContext {
            account_id: &identity.id,
            cookie: cookie.clone(),
            query,
            page,
            status,
        },
        super::dashboard::personal_settings_shell_view_from_identity(
            state, headers, identity, cookie, &query.org,
        ),
    )
    .await
}

async fn render_with_shell(
    state: &AppState,
    headers: &HeaderMap,
    shell: super::dashboard::PersonalSettingsShell,
    query: &PageQuery,
    page: PersonalSecretsPageView,
    status: StatusCode,
) -> Response {
    let account_id = shell.identity.id.clone();
    let cookie = shell.cookie.clone();
    render_parts(
        state,
        headers,
        RenderContext {
            account_id: &account_id,
            cookie,
            query,
            page,
            status,
        },
        shell.finish(state, headers, &query.org),
    )
    .await
}

async fn render_parts(
    state: &AppState,
    headers: &HeaderMap,
    context: RenderContext<'_>,
    shell_read: impl std::future::Future<Output = Result<crate::view::DashboardView, WebError>>,
) -> Response {
    let RenderContext {
        account_id,
        cookie,
        query,
        mut page,
        status,
    } = context;
    let cursor = if secrets_presets_connect::valid_user_secret_cursor(&query.cursor) {
        query.cursor.as_str()
    } else {
        page.error = approved_error("invalid-page").into();
        ""
    };
    let (dashboard, inventory) = tokio::join!(
        shell_read,
        secrets_presets_connect::user_secret_page(state, cookie, cursor),
    );
    let dashboard = match dashboard {
        Ok(view) => view,
        Err(error) => return identity_error(error, headers),
    };
    page.account_id = account_id.to_owned();
    page.action_query = context_query(cursor, &query.draft);
    page.reload_url = format!("{PATH}{}", page.action_query);
    page.credentials_url = format!("/settings/credentials/{}", query.draft.query());
    page.creation_return_url = if dashboard.has_selected_organization
        && dashboard.selected_organization_slug == query.org
        && matches!(query.draft, DraftReturn::Exact(_))
    {
        format!(
            "/{}/new/{}",
            dashboard.selected_organization_slug,
            query.draft.query()
        )
    } else {
        String::new()
    };
    page.first_page_url = if cursor.is_empty() {
        String::new()
    } else {
        format!("{PATH}{}", context_query("", &query.draft))
    };
    if page.message.is_empty() {
        page.message = approved_message(&query.message).into();
    }
    if page.error.is_empty() {
        page.error = approved_error(&query.error).into();
    }
    match inventory {
        Ok(inventory) => {
            page.available = true;
            page.secrets = inventory.secrets;
            if !inventory.next_cursor.is_empty() {
                page.next_page_url = format!(
                    "{PATH}{}",
                    context_query(&inventory.next_cursor, &query.draft)
                );
            }
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return private(login_redirect(PATH, headers));
        }
        Err(error) if operational(error.code) => {}
        Err(error) if error.code == ErrorCode::InvalidArgument && !cursor.is_empty() => {
            page.error = approved_error("invalid-page").into();
        }
        Err(error) => return private(error_page(WebError::Connect(error))),
    }
    resolve_editor(&mut page);
    page.csrf_token = page_csrf_token(headers);
    private(with_csrf_cookie(
        render_template(
            status,
            SettingsSecretsTemplate {
                view: &dashboard,
                page: &page,
            },
        ),
        csrf_cookie(&state.public_origin, &page.csrf_token),
    ))
}

fn resolve_editor(page: &mut PersonalSecretsPageView) {
    if !page.available {
        if !page.form.form_error.is_empty() {
            page.error = page.form.form_error.clone();
        }
        page.active_dialog.clear();
        return;
    }
    if page.active_dialog.is_empty() || page.active_dialog == "add-secret" {
        return;
    }
    if let Some(index) = page.secrets.iter().position(|row| row.key == page.form.key)
        && page.active_dialog == "edit"
    {
        page.active_dialog = format!("secret-{}-{}", index + 1, page.active_dialog);
        return;
    }
    // Metadata may have changed while a write completed or failed ambiguously.
    // Never reopen an unrelated row at the same former position.
    page.error = if page.form.form_error.is_empty() {
        approved_error("no-longer-available").into()
    } else {
        page.form.form_error.clone()
    };
    page.active_dialog.clear();
}

fn validate_key(form: &mut SecretFormView) {
    if validate_workload_secret_key(&form.key).is_err() {
        form.key_error = format!(
            "Use 1–{MAX_WORKLOAD_SECRET_KEY_BYTES} ASCII letters, numbers or underscores; start with a letter or underscore."
        );
    }
}

fn operational(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Unavailable
            | ErrorCode::DeadlineExceeded
            | ErrorCode::ResourceExhausted
            | ErrorCode::Internal
            | ErrorCode::Unknown
    )
}

fn mutation_error(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::PermissionDenied => "You do not have permission to change these secrets.",
        ErrorCode::AlreadyExists => {
            "That key already exists. Choose another name or edit it explicitly."
        }
        ErrorCode::NotFound => "That secret is no longer available. Review the refreshed list.",
        ErrorCode::InvalidArgument => {
            "The secret could not be accepted. Review its key and enter the value again."
        }
        _ => {
            "The change could not be confirmed. Review the refreshed list before trying again; values cannot be read back."
        }
    }
}

fn approved_message(code: &str) -> &'static str {
    match code {
        "secret-saved" => "Secret saved. Storing it does not attach it to a sandbox.",
        "secret-protected" => {
            "Secret protected. Running Sandboxes get new hosts when they start again."
        }
        "secret-hosts-saved" => {
            "Secret hosts updated. Running Sandboxes get new hosts when they start again."
        }
        "secret-host-removed" => {
            "Host removed. Running Sandboxes stopped sending the secret there."
        }
        "secret-plain" => {
            "Secret is now plain in the environment. Running Sandboxes keep the placeholder until they start again."
        }
        "secret-renamed" => "Secret renamed. Review workloads that use the old key.",
        "secret-deleted" => {
            "Secret deleted. Values already projected into a running workload are not removed."
        }
        _ => "",
    }
}

fn approved_error(code: &str) -> &'static str {
    match code {
        "account-changed" => {
            "Your account changed or this form expired. Review Secrets before trying again."
        }
        "invalid-key" => {
            "That secret key is invalid. Review the refreshed list before trying again."
        }
        "invalid-page" => "That secret page is no longer available. Return to the first page.",
        "not-authorized" => "You do not have permission to change these secrets.",
        "no-longer-available" => {
            "That secret is no longer available on this page. Review the refreshed list."
        }
        "rename-value-failed" => {
            "Secret renamed, but the new value could not be confirmed. Edit the renamed secret before relying on it."
        }
        "rename-cleanup-failed" => {
            "Saved under the new key, but the old key could not be deleted. Delete the old key from the refreshed list."
        }
        "outcome-unknown" => {
            "The change could not be confirmed. Review the refreshed list before trying again; values cannot be read back."
        }
        _ => "",
    }
}

fn context_query(cursor: &str, draft: &DraftReturn) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if !cursor.is_empty() && secrets_presets_connect::valid_user_secret_cursor(cursor) {
        query.append_pair("cursor", cursor);
    }
    if let DraftReturn::Exact(id) = draft {
        query.append_pair("creation_draft", id);
    }
    let query = query.finish();
    if query.is_empty() {
        query
    } else {
        format!("?{query}")
    }
}

fn feedback(headers: &HeaderMap, context: &PageQuery, key: &str, code: &str) -> Response {
    let mut query = context_query(&context.cursor, &context.draft);
    query.push(if query.is_empty() { '?' } else { '&' });
    // Both feedback fields are fixed call-site literals, never upstream text.
    query.push_str(key);
    query.push('=');
    query.push_str(code);
    private(redirect(format!("{PATH}{query}"), headers))
}

fn private(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Cookie"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        // Native same-origin POSTs must retain their Origin for the strict
        // CSRF gate. no-referrer makes non-CORS form navigation send null.
        // Do not disclose this metadata-only page's URL to external sites.
        HeaderValue::from_static("same-origin"),
    );
    response
}

#[cfg(test)]
mod tests;
