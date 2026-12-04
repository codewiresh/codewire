//! Creating and updating access profiles from Settings → Credentials.
//!
//! When an update form omits `gemini` or `antigravity` (`None`, before the Edit
//! Profile template renders selectors for them), the profile's existing binding
//! for each omitted slot at the observed revision is preserved rather than
//! silently dropped (#6555).

use std::collections::BTreeSet;

use axum::{Form, extract::State, http::HeaderMap, response::Response};
use codewire_proto::codewire::v1::{AccessProfile, AccessProfileEntry};

use super::{
    CredentialQuery, QueryParameters, RejectedAddition, approved_message, mutation_cookie,
    mutation_error, page_error_redirect, page_redirect, render_page, row_action_dialog, valid_name,
    valid_revision,
};
use crate::{
    credentials_connect::{self, EditReach, ProfileEditError},
    environment_source_forms::exact_id,
    state::AppState,
    view::{
        CredentialProfileCreateSubmission, CredentialProfileUpdateSubmission, ProfileDeliveryView,
        edit_reach,
    },
};

const UPDATED: &str = "profile-updated";

pub(in crate::routes) async fn create_profile_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialProfileCreateSubmission>,
) -> Response {
    let dialog = "create-profile";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    if !valid_name(name) {
        return page_error_redirect("profile-invalid", dialog, &query, &headers);
    }
    let entries = match entries(
        form.codex,
        form.openai,
        form.anthropic,
        form.gemini,
        form.antigravity,
        form.gmail,
        form.slack,
        form.messaging,
        form.notion,
        form.ssh,
    ) {
        Ok(entries) => entries,
        Err(()) => return page_error_redirect("profile-invalid", dialog, &query, &headers),
    };
    match credentials_connect::create_profile(&state, cookie, name.into(), entries).await {
        Ok(()) => page_redirect("profile-created", false, &query, &headers),
        Err(error) => mutation_error(error.code, false, dialog, &query, &headers),
    }
}

pub(in crate::routes) async fn update_profile_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialProfileUpdateSubmission>,
) -> Response {
    let dialog = row_action_dialog("profile", &form.profile_id, "edit");
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let confirmed = form.confirmed_environments.as_deref().map(confirmed_ids);
    if exact_id(&form.profile_id).is_err()
        || !valid_revision(form.expected_revision)
        || confirmed.as_ref().is_some_and(Result::is_err)
    {
        return page_error_redirect("profile-invalid", &dialog, &query, &headers);
    }
    let retained_codex = form.codex.clone();
    let retained_openai = form.openai.clone();
    let retained_anthropic = form.anthropic.clone();
    let retained_gemini = form.gemini.clone();
    let retained_antigravity = form.antigravity.clone();
    let retained_ssh = form.ssh.clone();
    let (explicit_gemini, preserve_gemini) = match form.gemini {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_antigravity, preserve_antigravity) = match form.antigravity {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_gmail, preserve_gmail) = match form.gmail {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_slack, preserve_slack) = match form.slack {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_messaging, preserve_messaging) = match form.messaging {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_notion, preserve_notion) = match form.notion {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let mut profile_entries = match entries(
        form.codex,
        form.openai,
        form.anthropic,
        explicit_gemini,
        explicit_antigravity,
        explicit_gmail,
        explicit_slack,
        explicit_messaging,
        explicit_notion,
        form.ssh,
    ) {
        Ok(entries) => entries,
        Err(()) => return page_error_redirect("profile-invalid", &dialog, &query, &headers),
    };
    if preserve_gemini
        || preserve_antigravity
        || preserve_gmail
        || preserve_slack
        || preserve_messaging
        || preserve_notion
    {
        let existing = match credentials_connect::get_profile_revision(
            &state,
            cookie.clone(),
            &form.profile_id,
            form.expected_revision,
        )
        .await
        {
            Ok(profile) => profile,
            Err(error) => return mutation_error(error.code, false, &dialog, &query, &headers),
        };
        if preserve_gemini
            && append_preserved_slot(&existing, "gemini", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_antigravity
            && append_preserved_slot(&existing, "antigravity", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_gmail
            && append_preserved_slot(&existing, "gmail", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_slack
            && append_preserved_slot(&existing, "slack", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_messaging
            && append_preserved_slot(&existing, "messaging", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_notion
            && append_preserved_slot(&existing, "notion", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
    }
    match credentials_connect::update_profile(
        &state,
        cookie,
        form.profile_id.clone(),
        form.expected_revision,
        profile_entries,
        confirmed.and_then(Result::ok),
    )
    .await
    {
        Ok(reach) => page_redirect(&updated(reach), false, &query, &headers),
        Err(ProfileEditError::ConfirmationRequired(environments)) => {
            let delivery = ProfileDeliveryView {
                profile_id: form.profile_id,
                expected_revision: form.expected_revision,
                codex: retained_codex,
                openai: retained_openai,
                anthropic: retained_anthropic,
                gemini: retained_gemini,
                antigravity: retained_antigravity,
                ssh: retained_ssh,
                environments,
            };
            ask(&state, &headers, &query, delivery).await
        }
        Err(ProfileEditError::Connect(error)) => {
            mutation_error(error.code, false, &dialog, &query, &headers)
        }
    }
}

/// The page with the edit's confirmation open. Nothing was saved, so a reload
/// that sends the edit again is answered the same way.
async fn ask(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    delivery: ProfileDeliveryView,
) -> Response {
    let asked = RejectedAddition {
        dialog: "",
        error: "",
        name: "",
        sign_in: None,
        antigravity_sign_in: None,
        delivery: Some(delivery),
    };
    render_page(state, headers, query, Some(asked)).await
}

/// The ids a confirmation dialog carried back, each exact and none twice.
/// They go to the service as given, which commits only when they are
/// exactly the environments the edit reaches.
pub(super) fn confirmed_ids(field: &str) -> Result<Vec<String>, ()> {
    let mut seen = BTreeSet::new();
    field
        .split(' ')
        .filter(|_| !field.is_empty())
        .map(|id| {
            exact_id(id)?;
            seen.insert(id).then(|| id.to_owned()).ok_or(())
        })
        .collect()
}

/// A saved edit's message code, carrying where it applied.
pub(super) fn updated(reach: EditReach) -> String {
    if edit_reach(reach).is_none() {
        return UPDATED.to_owned();
    }
    format!(
        "{UPDATED}-{}-{}-{}",
        reach.applied, reach.at_next_restart, reach.stopped
    )
}

/// The page's message for `code`: a saved edit and where it applied, or one
/// of the page's fixed messages.
pub(super) fn message(code: &str) -> String {
    let Some(line) = applied(code).and_then(edit_reach) else {
        return approved_message(code).into();
    };
    format!("{} {line}", approved_message(UPDATED))
}

fn applied(code: &str) -> Option<EditReach> {
    let counts = code.strip_prefix(UPDATED)?.strip_prefix('-')?;
    let mut counts = counts.split('-').map(|count| {
        count
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| count.parse().ok())
    });
    let mut next = || counts.next().flatten().flatten();
    let reach = EditReach {
        applied: next()?,
        at_next_restart: next()?,
        stopped: next()?,
    };
    counts.next().is_none().then_some(reach)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn entries(
    codex: String,
    openai: String,
    anthropic: String,
    gemini: String,
    antigravity: String,
    gmail: String,
    slack: String,
    messaging: String,
    notion: String,
    ssh: String,
) -> Result<Vec<AccessProfileEntry>, ()> {
    let mut entries = Vec::new();
    for (slot, credential_id) in [
        ("codex", codex),
        ("openai", openai),
        ("anthropic", anthropic),
        ("gemini", gemini),
        ("antigravity", antigravity),
        ("gmail", gmail),
        ("slack", slack),
        ("messaging", messaging),
        ("notion", notion),
        ("ssh", ssh),
    ] {
        if credential_id.is_empty() {
            continue;
        }
        exact_id(&credential_id)?;
        entries.push(AccessProfileEntry {
            capability_slot: slot.into(),
            credential_id,
            ..Default::default()
        });
    }
    Ok(entries)
}

fn append_preserved_slot(
    existing: &AccessProfile,
    slot: &'static str,
    target: &mut Vec<AccessProfileEntry>,
) -> Result<(), ()> {
    let Some(entry) = existing
        .entries
        .iter()
        .find(|entry| entry.capability_slot == slot)
    else {
        return Ok(());
    };
    exact_id(&entry.credential_id)?;
    target.push(AccessProfileEntry {
        capability_slot: slot.into(),
        credential_id: entry.credential_id.clone(),
        ..Default::default()
    });
    Ok(())
}

#[cfg(test)]
#[path = "profile_update_tests.rs"]
mod tests;
