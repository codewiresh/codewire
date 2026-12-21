//! Organization Snapshots page, list fragment, and create/rename/delete actions.

use std::collections::{BTreeMap, HashMap};

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use connectrpc::ErrorCode;
use serde::Deserialize;
use url::Url;

use super::{
    environments::{
        apply_confidential_visibility, apply_sandbox_visibility_presentation, page_error,
        page_message,
    },
    organization_governance::{
        action_context, connect_page_error, get_context_without_rail, mutation_redirect,
        valid_identifier,
    },
    sandbox_lifecycle::snapshot_error,
};
use crate::{
    environment_connect,
    response::{login_redirect, render_page, render_template},
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    snapshot_connect::{self, SnapshotRow},
    state::AppState,
    templates::{SnapshotsListTemplate, SnapshotsTemplate},
    view::{DashboardView, EnvironmentRow, OrganizationContext},
};

const MAX_SEARCH_CHARS: usize = 128;

#[derive(Debug, Default, Deserialize)]
pub(super) struct SnapshotsQuery {
    #[serde(default)]
    search: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Default, Deserialize)]
struct SnapshotFilterContext {
    #[serde(default)]
    search: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    source: String,
}

#[derive(Deserialize)]
pub(super) struct SnapshotPageCreateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    name: String,
    #[serde(flatten)]
    filter: SnapshotFilterContext,
}

#[derive(Deserialize)]
pub(super) struct SnapshotPageRenameSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    snapshot_id: String,
    name: String,
    #[serde(flatten)]
    filter: SnapshotFilterContext,
}

#[derive(Deserialize)]
pub(super) struct SnapshotPageDeleteSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    snapshot_id: String,
    #[serde(flatten)]
    filter: SnapshotFilterContext,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotPageRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) region: String,
    pub(crate) source_environment_id: String,
    pub(crate) source_name: String,
    pub(crate) source_url: String,
    pub(crate) source_short_id: String,
    pub(crate) source_exists: bool,
    pub(crate) state: &'static str,
    pub(crate) state_tone: &'static str,
    pub(crate) size_gib: u64,
    pub(crate) size_label: String,
    pub(crate) created: String,
    pub(crate) created_iso: String,
    pub(crate) last_used: String,
    pub(crate) has_been_used: bool,
    pub(crate) failure_reason: &'static str,
    pub(crate) is_ready: bool,
    pub(crate) is_capturing: bool,
    pub(crate) is_deleting: bool,
    pub(crate) can_rename: bool,
    pub(crate) can_delete: bool,
    pub(crate) create_sandbox_url: String,
}

impl SnapshotPageRow {
    pub(crate) fn region_badge(&self) -> String {
        self.region.to_ascii_uppercase()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotSourceFilter {
    pub(crate) value: String,
    pub(crate) label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CapturableSandboxOption {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) state_label: String,
    pub(crate) is_live: bool,
    pub(crate) suggested_snapshot_name: String,
}

#[derive(Clone, Debug)]
pub(crate) struct SnapshotsPageView {
    pub(crate) rows: Vec<SnapshotPageRow>,
    pub(crate) total_count: usize,
    pub(crate) source_filters: Vec<SnapshotSourceFilter>,
    pub(crate) capturable_sandboxes: Vec<CapturableSandboxOption>,
    pub(crate) search: String,
    pub(crate) state: String,
    pub(crate) source: String,
    pub(crate) message: String,
    pub(crate) error: String,
    pub(crate) csrf_token: String,
    pub(crate) list_fragment_url: String,
}

impl SnapshotsPageView {
    pub(crate) fn has_active_filters(&self) -> bool {
        !self.search.is_empty() || !self.state.is_empty() || !self.source.is_empty()
    }

    pub(crate) fn state_selected(&self, value: &str) -> bool {
        self.state == value
    }

    pub(crate) fn source_selected(&self, value: &str) -> bool {
        self.source == value
    }
}

pub(super) fn snapshots_path(slug: &str) -> String {
    format!("/{slug}/snapshots/")
}

fn normalized_search(value: &str) -> String {
    value.trim().chars().take(MAX_SEARCH_CHARS).collect()
}

fn normalized_state(value: &str) -> &'static str {
    match value.trim() {
        "ready" => "ready",
        "capturing" => "capturing",
        "failed" => "failed",
        "deleting" => "deleting",
        _ => "",
    }
}

fn normalized_source(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed == "deleted" || valid_identifier(trimmed) {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

fn snapshots_feedback_url(
    slug: &str,
    filter: &SnapshotFilterContext,
    message: &str,
    error: &str,
) -> String {
    let mut target = Url::parse(&format!("http://codewire.invalid{}", snapshots_path(slug)))
        .expect("fixed dashboard URL is valid");
    {
        let mut pairs = target.query_pairs_mut();
        let search = normalized_search(&filter.search);
        let state = normalized_state(&filter.state);
        let source = normalized_source(&filter.source);
        if !search.is_empty() {
            pairs.append_pair("search", &search);
        }
        if !state.is_empty() {
            pairs.append_pair("state", state);
        }
        if !source.is_empty() {
            pairs.append_pair("source", &source);
        }
        if !message.is_empty() {
            pairs.append_pair("message", message);
        }
        if !error.is_empty() {
            pairs.append_pair("error", error);
        }
    }
    match target.query() {
        Some(query) if !query.is_empty() => format!("{}?{query}", target.path()),
        _ => target.path().to_owned(),
    }
}

fn list_fragment_url(slug: &str, search: &str, state: &str, source: &str) -> String {
    let mut target = Url::parse(&format!(
        "http://codewire.invalid/{slug}/snapshots/_fragments/list"
    ))
    .expect("fixed dashboard URL is valid");
    {
        let mut pairs = target.query_pairs_mut();
        if !search.is_empty() {
            pairs.append_pair("search", search);
        }
        if !state.is_empty() {
            pairs.append_pair("state", state);
        }
        if !source.is_empty() {
            pairs.append_pair("source", source);
        }
    }
    match target.query() {
        Some(query) if !query.is_empty() => format!("{}?{query}", target.path()),
        _ => target.path().to_owned(),
    }
}

fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

fn build_page_view(
    state: &AppState,
    dashboard: &DashboardView,
    organization: &OrganizationContext,
    snapshots: Vec<SnapshotRow>,
    mut environments: Vec<EnvironmentRow>,
    query: &SnapshotsQuery,
    csrf_token: String,
) -> SnapshotsPageView {
    for env in &mut environments {
        apply_confidential_visibility(state, env);
        apply_sandbox_visibility_presentation(&dashboard.account_id, organization.can_admin, env);
    }

    let env_by_id: HashMap<&str, &EnvironmentRow> = environments
        .iter()
        .map(|env| (env.id.as_str(), env))
        .collect();

    let capturable_sandboxes = environments
        .iter()
        .filter(|env| {
            env.can_snapshot()
                && env.confidential_actions_allowed
                && !env.deletion_started()
                && env.interactive_actions_allowed()
                && (env.created_by.is_empty() || env.created_by == dashboard.account_id)
        })
        .map(|env| CapturableSandboxOption {
            id: env.id.clone(),
            name: env.name.clone(),
            state_label: env.state_label().to_owned(),
            is_live: env.is_live_snapshot_source(),
            suggested_snapshot_name: env.suggested_snapshot_name(),
        })
        .collect();

    let total_count = snapshots.len();

    let mut named_sources: BTreeMap<String, String> = BTreeMap::new();
    let mut has_deleted_source = false;

    let all_rows: Vec<SnapshotPageRow> = snapshots
        .into_iter()
        .map(|snapshot| {
            let (source_name, source_url, source_exists) =
                match env_by_id.get(snapshot.source_environment_id.as_str()) {
                    Some(env) => {
                        named_sources
                            .entry(env.id.clone())
                            .or_insert_with(|| env.name.clone());
                        (
                            env.name.clone(),
                            format!("/{}/{}/", organization.slug, env.id),
                            true,
                        )
                    }
                    None => {
                        has_deleted_source = true;
                        ("Deleted Sandbox".to_owned(), String::new(), false)
                    }
                };
            let source_short_id = short_id(&snapshot.source_environment_id);
            let create_sandbox_url =
                format!("/{}/new/?snapshot={}", organization.slug, snapshot.id);
            SnapshotPageRow {
                id: snapshot.id,
                name: snapshot.name,
                region: snapshot.region,
                source_environment_id: snapshot.source_environment_id,
                source_name,
                source_url,
                source_short_id,
                source_exists,
                state: snapshot.state,
                state_tone: snapshot.state_tone,
                size_gib: snapshot.size_gib,
                size_label: snapshot.size_label,
                created: snapshot.created,
                created_iso: snapshot.created_iso,
                last_used: snapshot.last_used,
                has_been_used: snapshot.has_been_used,
                failure_reason: snapshot.failure_reason,
                is_ready: snapshot.is_ready,
                is_capturing: snapshot.is_capturing,
                is_deleting: snapshot.is_deleting,
                can_rename: snapshot.can_rename,
                can_delete: snapshot.can_delete,
                create_sandbox_url,
            }
        })
        .collect();

    let mut source_filters: Vec<SnapshotSourceFilter> = named_sources
        .into_iter()
        .map(|(value, label)| SnapshotSourceFilter { value, label })
        .collect();
    source_filters.sort_by_key(|a| a.label.to_lowercase());
    if has_deleted_source {
        source_filters.push(SnapshotSourceFilter {
            value: "deleted".to_owned(),
            label: "Deleted Sandboxes".to_owned(),
        });
    }

    let search = normalized_search(&query.search);
    let search_lower = search.to_lowercase();
    let state_filter = normalized_state(&query.state).to_owned();
    let source_filter = normalized_source(&query.source);

    let rows = all_rows
        .into_iter()
        .filter(|row| {
            let state_ok = state_filter.is_empty() || row.state == state_filter;
            let source_ok = if source_filter.is_empty() {
                true
            } else if source_filter == "deleted" {
                !row.source_exists
            } else {
                row.source_environment_id == source_filter
            };
            let search_ok = search_lower.is_empty()
                || row.name.to_lowercase().contains(&search_lower)
                || row.source_name.to_lowercase().contains(&search_lower)
                || row.id.to_lowercase().contains(&search_lower);
            state_ok && source_ok && search_ok
        })
        .collect();

    let fragment_url =
        list_fragment_url(&organization.slug, &search, &state_filter, &source_filter);

    SnapshotsPageView {
        rows,
        total_count,
        source_filters,
        capturable_sandboxes,
        search,
        state: state_filter,
        source: source_filter,
        message: page_message(&query.message).to_owned(),
        error: page_error(&query.error).to_owned(),
        csrf_token,
        list_fragment_url: fragment_url,
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<SnapshotsQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = snapshots_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let (snapshots, environments) = tokio::join!(
        snapshot_connect::list_snapshots(&state, cookie.clone(), &organization.id),
        environment_connect::environments(&state, cookie, &organization.id, false),
    );
    let snapshots = match snapshots {
        Ok(snapshots) => snapshots,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    let environments = environments.unwrap_or_default();
    let token = page_csrf_token(&headers);
    let page = build_page_view(
        &state,
        &dashboard,
        &organization,
        snapshots,
        environments,
        &query,
        token.clone(),
    );
    let response = render_page(SnapshotsTemplate {
        view: &dashboard,
        organization: &organization,
        page: &page,
    });
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn list_fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<SnapshotsQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = snapshots_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let (snapshots, environments) = tokio::join!(
        snapshot_connect::list_snapshots(&state, cookie.clone(), &organization.id),
        environment_connect::environments(&state, cookie, &organization.id, false),
    );
    let snapshots = match snapshots {
        Ok(snapshots) => snapshots,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    let environments = environments.unwrap_or_default();
    let token = page_csrf_token(&headers);
    let page = build_page_view(
        &state,
        &dashboard,
        &organization,
        snapshots,
        environments,
        &query,
        token,
    );
    render_template(
        StatusCode::OK,
        SnapshotsListTemplate {
            organization: &organization,
            page: &page,
        },
    )
}

pub(super) async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SnapshotPageCreateSubmission>,
) -> Response {
    let continuation = snapshots_feedback_url(&slug, &submission.filter, "", "");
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
            snapshots_feedback_url(&slug, &submission.filter, "", "invalid"),
            "",
            "",
            &headers,
        );
    }
    let name = submission.name.trim();
    if !snapshot_connect::valid_snapshot_name(name) {
        return mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "", "snapshot-name-invalid"),
            "",
            "",
            &headers,
        );
    }
    match snapshot_connect::create_snapshot(
        &state,
        cookie,
        organization.id,
        submission.environment_id,
        name.to_owned(),
    )
    .await
    {
        Ok(_) => mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "snapshot-capturing", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "", snapshot_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn rename(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SnapshotPageRenameSubmission>,
) -> Response {
    let continuation = snapshots_feedback_url(&slug, &submission.filter, "", "");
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
            snapshots_feedback_url(&slug, &submission.filter, "", "snapshot-not-found"),
            "",
            "",
            &headers,
        );
    }
    let name = submission.name.trim();
    if !snapshot_connect::valid_snapshot_name(name) {
        return mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "", "snapshot-name-invalid"),
            "",
            "",
            &headers,
        );
    }
    match snapshot_connect::rename_snapshot(
        &state,
        cookie,
        organization.id,
        submission.snapshot_id,
        name.to_owned(),
    )
    .await
    {
        Ok(_) => mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "snapshot-renamed", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "", snapshot_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

pub(super) async fn delete(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SnapshotPageDeleteSubmission>,
) -> Response {
    let continuation = snapshots_feedback_url(&slug, &submission.filter, "", "");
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
            snapshots_feedback_url(&slug, &submission.filter, "", "snapshot-not-found"),
            "",
            "",
            &headers,
        );
    }
    match snapshot_connect::delete_snapshot(&state, cookie, organization.id, submission.snapshot_id)
        .await
    {
        Ok(()) => mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "snapshot-deleting", ""),
            "",
            "",
            &headers,
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, &headers)
        }
        Err(error) => mutation_redirect(
            snapshots_feedback_url(&slug, &submission.filter, "", snapshot_error(&error)),
            "",
            "",
            &headers,
        ),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;

    fn test_organization() -> OrganizationContext {
        OrganizationContext {
            id: "org-1".to_owned(),
            name: "Example".to_owned(),
            slug: "example".to_owned(),
            can_admin: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/example/".to_owned(),
            presets_url: "/example/presets/".to_owned(),
            secrets_url: "/example/secrets/".to_owned(),
            api_keys_url: "/example/api-keys/".to_owned(),
            members_url: "/example/members/".to_owned(),
            billing_url: "/example/billing/".to_owned(),
            i18n: Default::default(),
        }
    }

    #[test]
    fn empty_snapshots_page_omits_missing_filters_hx_include() {
        let view = DashboardView::default();
        let organization = test_organization();
        let page = SnapshotsPageView {
            csrf_token: "csrf".to_owned(),
            rows: Vec::new(),
            total_count: 0,
            capturable_sandboxes: Vec::new(),
            source_filters: Vec::new(),
            search: String::new(),
            state: String::new(),
            source: String::new(),
            message: String::new(),
            error: String::new(),
            list_fragment_url: "/example/snapshots/_fragments/list".to_owned(),
        };
        let html = SnapshotsTemplate {
            view: &view,
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        assert!(!html.contains(r#"id="snapshots-filters""#));
        assert!(
            !html.contains(r##"hx-include="#snapshots-filters""##),
            "empty Snapshots page must not reference absent #snapshots-filters in hx-include"
        );
    }

    #[test]
    fn populated_snapshots_page_includes_filters_and_v_mode_valid_patterns() {
        let view = DashboardView::default();
        let organization = test_organization();
        let page = SnapshotsPageView {
            csrf_token: "csrf".to_owned(),
            rows: vec![SnapshotPageRow {
                id: "snap-1".to_owned(),
                name: "before-refactor".to_owned(),
                region: "eu".to_owned(),
                source_environment_id: "env-1".to_owned(),
                source_name: "sandbox-1".to_owned(),
                source_url: "/example/env-1/".to_owned(),
                source_short_id: "env-1".to_owned(),
                source_exists: true,
                state: "ready",
                state_tone: "success",
                size_gib: 120,
                size_label: "120 GiB".to_owned(),
                created: "just now".to_owned(),
                created_iso: "2026-12-08T00:00:00Z".to_owned(),
                last_used: String::new(),
                has_been_used: false,
                failure_reason: "",
                is_ready: true,
                is_capturing: false,
                is_deleting: false,
                can_rename: true,
                can_delete: true,
                create_sandbox_url: "/example/new/?snapshot=snap-1".to_owned(),
            }],
            total_count: 1,
            capturable_sandboxes: vec![CapturableSandboxOption {
                id: "env-1".to_owned(),
                name: "sandbox-1".to_owned(),
                state_label: "running".to_owned(),
                suggested_snapshot_name: "sandbox-1-snapshot".to_owned(),
                is_live: true,
            }],
            source_filters: vec![SnapshotSourceFilter {
                value: "env-1".to_owned(),
                label: "sandbox-1".to_owned(),
            }],
            search: String::new(),
            state: String::new(),
            source: String::new(),
            message: String::new(),
            error: String::new(),
            list_fragment_url: "/example/snapshots/_fragments/list".to_owned(),
        };
        let html = SnapshotsTemplate {
            view: &view,
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        assert!(html.contains(r#"id="snapshots-filters""#));
        assert!(html.contains(r##"hx-include="#snapshots-filters""##));
        assert!(
            html.contains(r#"pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,127}""#),
            "snapshot name pattern must escape hyphen for HTML5 /v regex mode"
        );
        assert!(
            !html.contains(r#"pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,127}""#),
            "unescaped hyphen in [A-Za-z0-9._-] fails Chromium /v regex compilation"
        );
    }
}
