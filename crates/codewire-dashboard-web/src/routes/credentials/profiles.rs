//! Creating and updating access profiles from Settings → Credentials.
//!
//! When an update form omits `gemini` or `antigravity` (`None`, before the Edit
//! Profile template renders selectors for them), the profile's existing binding
//! for each omitted slot at the observed revision is preserved rather than
//! silently dropped (#6555).

use std::collections::BTreeSet;

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse as _, Response},
};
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
    body: Bytes,
) -> Response {
    let Ok(form) = parse_profile_create_submission(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let dialog = "create-profile";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    if !valid_name(name) {
        return page_error_redirect("profile-invalid", dialog, &query, &headers);
    }
    let mut bound_ids = form.registries;
    bound_ids.extend(form.bound_tokens);
    let entries = match entries(
        form.codex,
        form.openai,
        form.anthropic,
        form.gemini,
        form.amp,
        form.kimi,
        form.zai,
        form.antigravity,
        form.gmail,
        form.slack,
        form.messaging,
        form.notion,
        form.ssh,
        bound_ids,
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
    body: Bytes,
) -> Response {
    let Ok(form) = parse_profile_update_submission(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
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
    let retained_amp = form.amp.clone();
    let retained_kimi = form.kimi.clone();
    let retained_zai = form.zai.clone();
    let retained_antigravity = form.antigravity.clone();
    let retained_ssh = form.ssh.clone();
    let retained_registries = form.registries.clone();
    let retained_bound_tokens = form.bound_tokens.clone();
    let (explicit_gemini, preserve_gemini) = match form.gemini {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_amp, preserve_amp) = match form.amp {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_kimi, preserve_kimi) = match form.kimi {
        Some(value) => (value, false),
        None => (String::new(), true),
    };
    let (explicit_zai, preserve_zai) = match form.zai {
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
    let preserve_bound = form.registries.is_none() && form.bound_tokens.is_none();
    let mut explicit_bound = form.registries.unwrap_or_default();
    explicit_bound.extend(form.bound_tokens.unwrap_or_default());
    let mut profile_entries = match entries(
        form.codex,
        form.openai,
        form.anthropic,
        explicit_gemini,
        explicit_amp,
        explicit_kimi,
        explicit_zai,
        explicit_antigravity,
        explicit_gmail,
        explicit_slack,
        explicit_messaging,
        explicit_notion,
        form.ssh,
        explicit_bound,
    ) {
        Ok(entries) => entries,
        Err(()) => return page_error_redirect("profile-invalid", &dialog, &query, &headers),
    };
    if preserve_gemini
        || preserve_amp
        || preserve_kimi
        || preserve_zai
        || preserve_antigravity
        || preserve_gmail
        || preserve_slack
        || preserve_messaging
        || preserve_notion
        || preserve_bound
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
        if preserve_amp && append_preserved_slot(&existing, "amp", &mut profile_entries).is_err() {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_kimi && append_preserved_slot(&existing, "kimi", &mut profile_entries).is_err()
        {
            return page_error_redirect("profile-invalid", &dialog, &query, &headers);
        }
        if preserve_zai && append_preserved_slot(&existing, "zai", &mut profile_entries).is_err() {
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
        if preserve_bound
            && append_preserved_bound_entries(&existing, &mut profile_entries).is_err()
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
        Err(ProfileEditError::ConfirmationRequired { kind, environments }) => {
            let delivery = ProfileDeliveryView {
                kind,
                profile_id: form.profile_id,
                expected_revision: form.expected_revision,
                codex: retained_codex,
                openai: retained_openai,
                anthropic: retained_anthropic,
                gemini: retained_gemini,
                amp: retained_amp,
                kimi: retained_kimi,
                zai: retained_zai,
                antigravity: retained_antigravity,
                ssh: retained_ssh,
                registries: retained_registries,
                bound_tokens: retained_bound_tokens,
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
        retained_registry: None,
        retained_bound: None,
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
    amp: String,
    kimi: String,
    zai: String,
    antigravity: String,
    gmail: String,
    slack: String,
    messaging: String,
    notion: String,
    ssh: String,
    registries: Vec<String>,
) -> Result<Vec<AccessProfileEntry>, ()> {
    let mut entries = Vec::new();
    for (slot, credential_id) in [
        ("codex", codex),
        ("openai", openai),
        ("anthropic", anthropic),
        ("gemini", gemini),
        ("amp", amp),
        ("kimi", kimi),
        ("zai", zai),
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
    let mut seen_registries = BTreeSet::new();
    for credential_id in registries {
        if credential_id.is_empty() {
            continue;
        }
        exact_id(&credential_id)?;
        if !seen_registries.insert(credential_id.clone()) {
            return Err(());
        }
        entries.push(AccessProfileEntry {
            capability_slot: format!("bound/{credential_id}"),
            credential_id,
            ..Default::default()
        });
    }
    Ok(entries)
}

fn append_preserved_bound_entries(
    existing: &AccessProfile,
    target: &mut Vec<AccessProfileEntry>,
) -> Result<(), ()> {
    for entry in &existing.entries {
        if entry
            .capability_slot
            .strip_prefix("bound/")
            .is_some_and(|bound_id| bound_id == entry.credential_id)
        {
            exact_id(&entry.credential_id)?;
            target.push(AccessProfileEntry {
                capability_slot: entry.capability_slot.clone(),
                credential_id: entry.credential_id.clone(),
                ..Default::default()
            });
        }
    }
    Ok(())
}

fn parse_profile_create_submission(body: &[u8]) -> Result<CredentialProfileCreateSubmission, ()> {
    let mut csrf = None;
    let mut name = None;
    let mut codex = String::new();
    let mut openai = String::new();
    let mut anthropic = String::new();
    let mut gemini = String::new();
    let mut amp = String::new();
    let mut kimi = String::new();
    let mut zai = String::new();
    let mut antigravity = String::new();
    let mut gmail = String::new();
    let mut slack = String::new();
    let mut messaging = String::new();
    let mut notion = String::new();
    let mut ssh = String::new();
    let mut registries = Vec::new();
    let mut bound_tokens = Vec::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        let value = value.into_owned();
        match key.as_ref() {
            "_csrf" => csrf = Some(value),
            "name" => name = Some(value),
            "codex" => codex = value,
            "openai" => openai = value,
            "anthropic" => anthropic = value,
            "gemini" => gemini = value,
            "amp" => amp = value,
            "kimi" => kimi = value,
            "zai" => zai = value,
            "antigravity" => antigravity = value,
            "gmail" => gmail = value,
            "slack" => slack = value,
            "messaging" => messaging = value,
            "notion" => notion = value,
            "ssh" => ssh = value,
            "registry" if !value.is_empty() => registries.push(value),
            "bound_token" if !value.is_empty() => bound_tokens.push(value),
            _ => {}
        }
    }
    Ok(CredentialProfileCreateSubmission {
        csrf: csrf.ok_or(())?,
        name: name.ok_or(())?,
        codex,
        openai,
        anthropic,
        gemini,
        amp,
        kimi,
        zai,
        antigravity,
        gmail,
        slack,
        messaging,
        notion,
        ssh,
        registries,
        bound_tokens,
    })
}

fn parse_profile_update_submission(body: &[u8]) -> Result<CredentialProfileUpdateSubmission, ()> {
    let mut csrf = None;
    let mut profile_id = None;
    let mut expected_revision = None;
    let mut codex = String::new();
    let mut openai = String::new();
    let mut anthropic = String::new();
    let mut gemini = None;
    let mut amp = None;
    let mut kimi = None;
    let mut zai = None;
    let mut antigravity = None;
    let mut gmail = None;
    let mut slack = None;
    let mut messaging = None;
    let mut notion = None;
    let mut ssh = String::new();
    let mut registries_present = false;
    let mut registries = Vec::new();
    let mut bound_tokens_present = false;
    let mut bound_tokens = Vec::new();
    let mut confirmed_environments = None;
    for (key, value) in url::form_urlencoded::parse(body) {
        let value = value.into_owned();
        match key.as_ref() {
            "_csrf" => csrf = Some(value),
            "profile_id" => profile_id = Some(value),
            "expected_revision" => {
                expected_revision = Some(value.parse::<u64>().map_err(|_| ())?);
            }
            "codex" => codex = value,
            "openai" => openai = value,
            "anthropic" => anthropic = value,
            "gemini" => gemini = Some(value),
            "amp" => amp = Some(value),
            "kimi" => kimi = Some(value),
            "zai" => zai = Some(value),
            "antigravity" => antigravity = Some(value),
            "gmail" => gmail = Some(value),
            "slack" => slack = Some(value),
            "messaging" => messaging = Some(value),
            "notion" => notion = Some(value),
            "ssh" => ssh = value,
            "registries_present" => registries_present = true,
            "registry" => {
                registries_present = true;
                if !value.is_empty() {
                    registries.push(value);
                }
            }
            "bound_tokens_present" => bound_tokens_present = true,
            "bound_token" => {
                bound_tokens_present = true;
                if !value.is_empty() {
                    bound_tokens.push(value);
                }
            }
            "confirmed_environments" => confirmed_environments = Some(value),
            _ => {}
        }
    }
    Ok(CredentialProfileUpdateSubmission {
        csrf: csrf.ok_or(())?,
        profile_id: profile_id.ok_or(())?,
        expected_revision: expected_revision.ok_or(())?,
        codex,
        openai,
        anthropic,
        gemini,
        amp,
        kimi,
        zai,
        antigravity,
        gmail,
        slack,
        messaging,
        notion,
        ssh,
        registries: registries_present.then_some(registries),
        bound_tokens: bound_tokens_present.then_some(bound_tokens),
        confirmed_environments,
    })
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
