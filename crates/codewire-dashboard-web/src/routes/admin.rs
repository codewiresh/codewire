use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::{
    admin_connect::{self, CatalogPlanView, PlanMutation, PriceMutation, QuotaMutation},
    auth::{authenticated_identity, enforce_two_factor},
    error::WebError,
    raw_auth::post_json,
    response::{error_page, login_redirect, redirect, render_page, two_factor_redirect},
    routes::{
        dashboard::{dashboard_shell_view_from_identity, select_shell_organization},
        organization_governance::valid_identifier,
    },
    security::{
        canonical_cookie, csrf_cookie, page_csrf_token, request_has_same_origin, valid_csrf_token,
        with_csrf_cookie,
    },
    state::AppState,
    templates::{
        AdminAuditTemplate, AdminBillingTemplate, AdminOrganizationTemplate,
        AdminOrganizationsTemplate, AdminOverviewTemplate,
    },
    view::DashboardView,
};

mod account_activation;
pub(super) use account_activation::activate_account;
#[cfg(test)]
mod account_actions_tests;
pub(super) mod account_delete;
pub(super) mod account_sign_ins;
mod account_suspension;
pub(super) use account_suspension::{suspend_account, unsuspend_account};
pub(super) mod account_list;
#[cfg(test)]
mod billing_tests;
pub(super) mod feedback;
pub(super) mod fleet;
pub(super) mod nested_kvm;
pub(crate) mod notices;
pub(super) mod organization_delete;
pub(super) mod organization_features;
pub(super) mod organization_suspension;
pub(super) mod pricing;
pub(super) mod rate_limits;
pub(crate) mod table_query;

const ADMIN_PATH: &str = "/admin/";
const ACCOUNTS_PATH: &str = "/admin/accounts/";
const AUDIT_PATH: &str = "/admin/audit/";
const BILLING_PATH: &str = "/admin/billing/";
const ORGANIZATIONS_PATH: &str = "/admin/organizations/";

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdminQuery {
    #[serde(default)]
    pub(super) org: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
    /// On Accounts, show only this account, as a feedback row links to it.
    #[serde(default)]
    account: String,
    /// On Accounts after "Delete account", the account whose deletion
    /// started. Its id, never its address, is in the URL.
    #[serde(default)]
    deleted: String,
    /// On Accounts, optional activation queue filter (`all`, `waiting`, `ready`).
    /// On Organizations, optional filter (`all`, `active`, `running`, `confidential`).
    #[serde(default)]
    pub(super) filter: String,
    /// Search query on Admin list pages (Organizations, Accounts).
    #[serde(default)]
    pub(super) q: String,
    /// Sort column on Admin list pages.
    #[serde(default)]
    pub(super) sort: String,
    /// Sort direction (`asc` or `desc`) on Admin list pages.
    #[serde(default)]
    pub(super) dir: String,
    /// 1-indexed page number on Admin list pages.
    #[serde(default)]
    pub(super) page: usize,
    /// Page size (`10`, `25`, `50`, `100`) on Admin list pages.
    #[serde(default)]
    pub(super) per_page: usize,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AuditQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    offset: i32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountAccessResponse {
    id: String,
    email: String,
    name: Option<String>,
    email_verified: bool,
    enabled: bool,
    /// Whether cloud sandboxes are activated (`users.cloud_activated_at IS NOT NULL`).
    #[serde(default = "default_cloud_activated")]
    cloud_activated: bool,
    /// Whether this account has signed in from `cw login` at least once.
    #[serde(default)]
    cli_signed_in: bool,
    /// An IdP that does not say yet is read as not an admin; its delete
    /// route still refuses an admin.
    #[serde(default)]
    is_admin: bool,
    /// An IdP that does not say is read as not suspended.
    #[serde(default)]
    suspended: bool,
    /// Its deletion is running (#5769); an IdP that does not say, not.
    #[serde(default)]
    deleting: bool,
    /// `bounce` or `complaint` when SES suppressed the address (#4548);
    /// absent when it didn't, or the IdP didn't reach it.
    #[serde(default)]
    mail_suppressed: Option<String>,
    access_reason: Option<String>,
    created_at: String,
    /// An IdP that does not list identities yet is read as none.
    #[serde(default)]
    linked_identities: Vec<LinkedIdentityResponse>,
    #[serde(default)]
    organizations: Vec<AccountOrganizationResponse>,
}

fn default_cloud_activated() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountOrganizationResponse {
    #[serde(default)]
    id: String,
    name: String,
    slug: String,
    #[serde(default)]
    pending_plan: Option<String>,
    #[serde(default)]
    billing_plan: String,
    #[serde(default)]
    billing_status: String,
    #[serde(default)]
    #[allow(dead_code)]
    has_stripe_customer: bool,
    #[serde(default)]
    has_payment_method: bool,
    #[serde(default)]
    credit_balance_nano_eur: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkedIdentityResponse {
    provider: String,
    subject: String,
    account: Option<String>,
    linked_at: String,
}

#[derive(Debug, Deserialize)]
struct AccountAccessListResponse {
    accounts: Vec<AccountAccessResponse>,
}

#[derive(Debug, Serialize)]
struct SetAccountEnabledRequest {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct SetAccountEnabledResponse {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct AccountAccessSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    user_id: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct AccountVerificationSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    user_id: String,
}

#[derive(Debug, Serialize)]
struct EmptyRequest {}

#[derive(Debug, Deserialize)]
struct ResendVerificationResponse {
    #[serde(default)]
    sent: bool,
    /// A refusal's code: `email_bounced` or `email_marked_as_spam` when SES
    /// suppressed the address (#4548).
    #[serde(default)]
    code: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct QuotaSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    sandboxes: i32,
    cpu_millicores: i32,
    memory_mb: i32,
}

#[derive(Debug, Deserialize)]
pub(super) struct DefaultQuotaSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    sandboxes: i32,
    cpu_millicores: i32,
    memory_mb: i32,
}

#[derive(Debug, Deserialize)]
pub(super) struct RateCardSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    rate_card: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct UsageDiscountSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    discount_percent: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct BillingPlanSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    plan: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct QuotaClearSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct PlanSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    resource_type: String,
    plan_key: String,
    display_name: String,
    price_cents: i32,
    included_devs: i32,
    max_concurrent_ws: i32,
    max_team_members: i32,
    storage_gb: i32,
    #[serde(default)]
    is_contact_us: bool,
    #[serde(default)]
    is_admin_only: bool,
    included_cpu_hours: i32,
    included_mem_gb_hours: i32,
    included_disk_gb_hours: i32,
    cpu_overage_cents: f64,
    mem_overage_cents: f64,
    disk_overage_cents: f64,
}

#[derive(Debug, Deserialize)]
pub(super) struct ArchivePlanSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    resource_type: String,
    plan_key: String,
    archived: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct PriceSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    resource_type: String,
    plan_key: String,
    stripe_mode: String,
    price_kind: String,
    stripe_price_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ArchivePriceSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    resource_type: String,
    plan_key: String,
    stripe_mode: String,
    price_kind: String,
    archived: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct SettingSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    setting_key: String,
    int_value: i32,
}

#[derive(Debug, Deserialize)]
pub(super) struct MigrationSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    resource_type: String,
    source_plan_key: String,
    target_plan_key: String,
    #[serde(default = "default_proration")]
    proration_behavior: String,
}

pub(super) async fn overview(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = ADMIN_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    match admin_connect::stats(&state, cookie).await {
        Ok(stats) => render_page(AdminOverviewTemplate {
            view: &dashboard,
            stats: &stats,
        }),
        Err(error) => admin_connect_error(error, &continuation, &headers),
    }
}

pub(super) async fn set_account_enabled(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<AccountAccessSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        ACCOUNTS_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.user_id) {
        return account_redirect("", "invalid", &headers);
    }
    let path = format!("/api/admin/accounts/{}/enabled", submission.user_id);
    let identity = match post_json::<_, SetAccountEnabledResponse>(
        &state,
        &path,
        Some(cookie),
        &SetAccountEnabledRequest {
            enabled: submission.enabled,
        },
    )
    .await
    {
        Ok(identity) => identity,
        Err(()) => {
            return account_redirect("", "unavailable", &headers);
        }
    };
    match identity.status {
        status
            if status.is_success()
                && identity
                    .body
                    .as_ref()
                    .is_some_and(|body| body.enabled == submission.enabled) =>
        {
            account_redirect(
                if submission.enabled {
                    "account-enabled"
                } else {
                    "account-disabled"
                },
                "",
                &headers,
            )
        }
        StatusCode::UNAUTHORIZED => login_redirect(ACCOUNTS_PATH, &headers),
        StatusCode::FORBIDDEN => error_page(WebError::Forbidden),
        StatusCode::NOT_FOUND => account_redirect("", "not-found", &headers),
        StatusCode::BAD_REQUEST => account_redirect("", "invalid", &headers),
        StatusCode::CONFLICT => account_redirect("", "suspended", &headers),
        StatusCode::SERVICE_UNAVAILABLE => account_redirect("", "email-unavailable", &headers),
        _ => account_redirect("", "unavailable", &headers),
    }
}

/// The "Resend verification email" button on an unverified account.
pub(super) async fn resend_account_verification(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<AccountVerificationSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        ACCOUNTS_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.user_id) {
        return account_redirect("", "not-found", &headers);
    }
    let path = format!(
        "/api/admin/accounts/{}/resend-verification",
        submission.user_id
    );
    let identity = match post_json::<_, ResendVerificationResponse>(
        &state,
        &path,
        Some(cookie),
        &EmptyRequest {},
    )
    .await
    {
        Ok(identity) => identity,
        Err(()) => return account_redirect("", "unavailable", &headers),
    };
    match identity.status {
        status if status.is_success() && identity.body.as_ref().is_some_and(|body| body.sent) => {
            account_redirect("verification-sent", "", &headers)
        }
        StatusCode::UNAUTHORIZED => login_redirect(ACCOUNTS_PATH, &headers),
        StatusCode::FORBIDDEN => error_page(WebError::Forbidden),
        StatusCode::NOT_FOUND => account_redirect("", "not-found", &headers),
        StatusCode::CONFLICT => account_redirect("", "already-verified", &headers),
        StatusCode::SERVICE_UNAVAILABLE => {
            account_redirect("", "verification-unavailable", &headers)
        }
        StatusCode::UNPROCESSABLE_ENTITY => {
            match identity.body.as_ref().map(|body| body.code.as_str()) {
                Some("email_bounced") => account_redirect("", "email-bounced", &headers),
                Some("email_marked_as_spam") => {
                    account_redirect("", "email-marked-as-spam", &headers)
                }
                _ => account_redirect("", "unavailable", &headers),
            }
        }
        _ => account_redirect("", "unavailable", &headers),
    }
}

pub(super) async fn organizations(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = ORGANIZATIONS_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let mut organizations = match admin_connect::organizations(&state, cookie.clone()).await {
        Ok(organizations) => organizations,
        Err(error) => return admin_connect_error(error, &continuation, &headers),
    };
    let defaults = match admin_connect::default_quota(&state, cookie).await {
        Ok(defaults) => defaults,
        Err(error) => return admin_connect_error(error, &continuation, &headers),
    };
    let token = page_csrf_token(&headers);
    let message = organization_delete::deletion_started_message(&query, &organizations)
        .unwrap_or_else(|| defaults_message(&query.message).to_owned());
    let table = build_organizations_table(&mut organizations.rows, &query);
    with_csrf_cookie(
        render_page(AdminOrganizationsTemplate {
            view: &dashboard,
            organizations: &organizations,
            table: &table,
            defaults: &defaults,
            csrf_token: &token,
            message: &message,
            error: quota_error(&query.error),
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(crate) fn build_organizations_table(
    rows: &mut Vec<admin_connect::AdminOrganizationRow>,
    query: &AdminQuery,
) -> crate::templates::AdminOrganizationsTableView {
    use table_query::{
        ListUrlBuilder, SortDir, contains_icase, normalize_per_page, normalize_search,
    };

    let q = normalize_search(&query.q);
    let q_lower = q.to_ascii_lowercase();
    let filter = match query.filter.trim().to_ascii_lowercase().as_str() {
        "active" => "active",
        "running" => "running",
        "confidential" => "confidential",
        "suspended" => "suspended",
        _ => "all",
    };
    let sort = match query.sort.trim().to_ascii_lowercase().as_str() {
        "name" => "name",
        "plan" => "plan",
        "card" => "card",
        "credit" => "credit",
        "abuse" => "abuse",
        "running" => "running",
        "sandboxes" => "sandboxes",
        "last_sandbox" => "last_sandbox",
        "created" => "created",
        _ => "created",
    };
    let default_dir = match sort {
        "name" | "plan" => SortDir::Asc,
        _ => SortDir::Desc,
    };
    let dir = SortDir::parse(&query.dir, default_dir);
    let per_page = normalize_per_page(query.per_page);

    let total_all = rows.len();
    // Search first so filter pill counts reflect the current search, or compute
    // global counts before filtering by tab. Using global counts on the filter
    // pills matches Accounts and makes switching tabs predictable.
    let active_count = rows.iter().filter(|row| row.is_active_billing()).count();
    let running_count = rows
        .iter()
        .filter(|row| row.running_sandboxes() > 0)
        .count();
    let confidential_count = rows
        .iter()
        .filter(|row| row.confidential_environments == Some(true))
        .count();
    let suspended_count = rows.iter().filter(|row| row.suspended).count();

    rows.retain(|row| {
        let matches_filter = match filter {
            "active" => row.is_active_billing(),
            "running" => row.running_sandboxes() > 0,
            "confidential" => row.confidential_environments == Some(true),
            "suspended" => row.suspended,
            _ => true,
        };
        if !matches_filter {
            return false;
        }
        contains_icase(&row.name, &q_lower)
            || contains_icase(&row.slug, &q_lower)
            || contains_icase(&row.billing_plan_label(), &q_lower)
            || contains_icase(row.billing_status_label(), &q_lower)
    });

    rows.sort_by(|a, b| {
        let ord = match sort {
            "name" => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.slug.cmp(&b.slug)),
            "plan" => a
                .billing_plan_label()
                .to_ascii_lowercase()
                .cmp(&b.billing_plan_label().to_ascii_lowercase())
                .then_with(|| a.billing_status_label().cmp(b.billing_status_label()))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "card" => a
                .has_payment_method
                .cmp(&b.has_payment_method)
                .then_with(|| a.credit_balance_nano_eur.cmp(&b.credit_balance_nano_eur))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "credit" => a
                .credit_balance_nano_eur
                .cmp(&b.credit_balance_nano_eur)
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "abuse" => a
                .abuse_score
                .cmp(&b.abuse_score)
                .then_with(|| a.suspended.cmp(&b.suspended))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "running" => a
                .running_sandboxes()
                .cmp(&b.running_sandboxes())
                .then_with(|| a.total_sandboxes().cmp(&b.total_sandboxes()))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "sandboxes" => a
                .total_sandboxes()
                .cmp(&b.total_sandboxes())
                .then_with(|| a.running_sandboxes().cmp(&b.running_sandboxes()))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "last_sandbox" => a
                .last_sandbox_timestamp()
                .cmp(&b.last_sandbox_timestamp())
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            _ => a.created_timestamp.cmp(&b.created_timestamp).then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            }),
        };
        match dir {
            SortDir::Asc => ord,
            SortDir::Desc => ord.reverse(),
        }
    });

    let builder = ListUrlBuilder {
        base_path: ORGANIZATIONS_PATH,
        q: &q,
        filter,
        sort,
        dir,
        per_page,
        default_sort: "created",
        default_dir: SortDir::Desc,
    };
    let pagination = builder.paginate(rows, query.page, total_all);
    let has_active_filters = !q.is_empty() || filter != "all";

    crate::templates::AdminOrganizationsTableView {
        q: q.clone(),
        filter,
        sort,
        dir: dir.as_str(),
        has_active_filters,
        clear_search_url: builder.clear_search_url(),
        clear_all_url: builder.clear_all_url(),
        filters: vec![
            builder.filter_tab("all", "All", total_all),
            builder.filter_tab("active", "Active", active_count),
            builder.filter_tab("running", "Running", running_count),
            builder.filter_tab("confidential", "Confidential", confidential_count),
            builder.filter_tab("suspended", "Suspended", suspended_count),
        ],
        sort_name: builder.sort_header("name", SortDir::Asc),
        sort_plan: builder.sort_header("plan", SortDir::Asc),
        sort_card: builder.sort_header("card", SortDir::Desc),
        sort_credit: builder.sort_header("credit", SortDir::Desc),
        sort_abuse: builder.sort_header("abuse", SortDir::Desc),
        sort_running: builder.sort_header("running", SortDir::Desc),
        sort_sandboxes: builder.sort_header("sandboxes", SortDir::Desc),
        sort_last_sandbox: builder.sort_header("last_sandbox", SortDir::Desc),
        sort_created: builder.sort_header("created", SortDir::Desc),
        pagination,
    }
}

pub(super) async fn set_default_quota(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<DefaultQuotaSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        ORGANIZATIONS_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    let quota = QuotaMutation {
        sandboxes: submission.sandboxes,
        cpu_millicores: submission.cpu_millicores,
        memory_mb: submission.memory_mb,
    };
    if !valid_quota(quota) {
        return admin_redirect_to(ORGANIZATIONS_PATH, "", "invalid", &headers);
    }
    let result = admin_connect::set_default_quota(&state, cookie, quota).await;
    quota_response(result, ORGANIZATIONS_PATH, "defaults-saved", &headers)
}

pub(super) async fn organization(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_id(&organization_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = organization_path(&organization_id);
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let mut organization =
        match admin_connect::organization(&state, cookie.clone(), &organization_id).await {
            Ok(organization) => organization,
            Err(error) => return admin_connect_error(error, &continuation, &headers),
        };
    match admin_connect::rate_limits::get_rate_limits_with_org_query(
        &state,
        cookie,
        String::new(),
        organization.id.clone(),
        1,
    )
    .await
    {
        Ok(overview) => {
            organization.rate_limit_overrides = overview
                .org_overrides
                .into_iter()
                .filter(|item| item.org_id == organization.id)
                .collect();
            organization.per_org_rate_limit_names = overview.per_org_limit_names;
        }
        Err(_) => {
            organization.rate_limits_unavailable = true;
        }
    }
    let token = page_csrf_token(&headers);
    let credit_key = uuid::Uuid::new_v4().simple().to_string();
    with_csrf_cookie(
        render_page(AdminOrganizationTemplate {
            view: &dashboard,
            organization: &organization,
            csrf_token: &token,
            credit_key: &credit_key,
            credit_confirmation: None,
            message: quota_message(&query.message),
            error: quota_error(&query.error),
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(super) async fn set_organization_quota(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<QuotaSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    let quota = QuotaMutation {
        sandboxes: submission.sandboxes,
        cpu_millicores: submission.cpu_millicores,
        memory_mb: submission.memory_mb,
    };
    if !valid_quota(quota) {
        return admin_redirect_to(&path, "", "invalid", &headers);
    }
    let result =
        admin_connect::set_organization_quota(&state, cookie, &submission.organization_id, quota)
            .await;
    quota_response(result, &path, "quota-saved", &headers)
}

pub(super) async fn set_organization_rate_card(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<RateCardSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    if !admin_connect::RATE_CARDS
        .iter()
        .any(|(value, _)| *value == submission.rate_card)
    {
        return admin_redirect_to(&path, "", "invalid-rate-card", &headers);
    }
    let result = admin_connect::set_organization_rate_card(
        &state,
        cookie,
        &submission.organization_id,
        &submission.rate_card,
    )
    .await;
    quota_response(result, &path, "rate-card-saved", &headers)
}

pub(super) async fn set_organization_usage_discount(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<UsageDiscountSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    let Some(discount_bps) =
        admin_connect::parse_discount_percent_bps(&submission.discount_percent)
    else {
        return admin_redirect_to(&path, "", "invalid-usage-discount", &headers);
    };
    let result = admin_connect::set_organization_usage_discount(
        &state,
        cookie,
        &submission.organization_id,
        discount_bps,
    )
    .await;
    quota_response(result, &path, "usage-discount-saved", &headers)
}

pub(super) async fn set_organization_billing_plan(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<BillingPlanSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    if !admin_connect::BILLING_PLANS
        .iter()
        .any(|(value, _)| *value == submission.plan)
    {
        return admin_redirect_to(&path, "", "invalid-billing-plan", &headers);
    }
    let result = admin_connect::set_organization_billing_plan(
        &state,
        cookie,
        &submission.organization_id,
        &submission.plan,
    )
    .await;
    match result {
        Ok(()) => admin_redirect_to(&path, "billing-plan-saved", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::FailedPrecondition => {
            admin_redirect_to(&path, "", "active-stripe-subscription", &headers)
        }
        Err(error) => admin_redirect_to(&path, "", mutation_error(&error), &headers),
    }
}

pub(super) async fn clear_organization_quota(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<QuotaClearSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    let result =
        admin_connect::clear_organization_quota(&state, cookie, &submission.organization_id).await;
    quota_response(result, &path, "quota-cleared", &headers)
}

pub(super) async fn audit(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = AUDIT_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let query = normalize_audit_query(query);
    let logs = match admin_connect::audit_logs(
        &state,
        cookie,
        query.offset,
        query.action.clone(),
        query.severity.clone(),
    )
    .await
    {
        Ok(logs) => logs,
        Err(error) => return admin_connect_error(error, &continuation, &headers),
    };
    let has_previous = query.offset > 0;
    let has_next = logs.len() == 50;
    let previous_url = audit_url(
        query.offset.saturating_sub(50),
        &query.action,
        &query.severity,
    );
    let next_url = audit_url(
        query.offset.saturating_add(50),
        &query.action,
        &query.severity,
    );
    render_page(AdminAuditTemplate {
        view: &dashboard,
        logs: &logs,
        action: &query.action,
        info_selected: query.severity == "info",
        warn_selected: query.severity == "warn",
        error_selected: query.severity == "error",
        has_previous,
        has_next,
        previous_url: &previous_url,
        next_url: &next_url,
    })
}

pub(super) async fn billing(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = BILLING_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let token = page_csrf_token(&headers);
    let catalog = match admin_connect::catalog(
        &state,
        cookie,
        token.clone(),
        admin_message(&query.message).to_owned(),
        admin_error(&query.error).to_owned(),
    )
    .await
    {
        Ok(catalog) => catalog,
        Err(error) => return admin_connect_error(error, &continuation, &headers),
    };
    with_csrf_cookie(
        render_page(AdminBillingTemplate {
            view: &dashboard,
            catalog: &catalog,
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(super) async fn create_plan(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<PlanSubmission>,
) -> Response {
    let cookie = match admin_action_context(&state, &headers, &submission.csrf, &query.org).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let Some(mutation) = plan_mutation(submission) else {
        return admin_redirect("", "invalid", &headers);
    };
    mutation_response(
        admin_connect::create_plan(&state, cookie, mutation).await,
        "plan-created",
        &headers,
    )
}

pub(super) async fn update_plan(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<PlanSubmission>,
) -> Response {
    let cookie = match admin_action_context(&state, &headers, &submission.csrf, &query.org).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let Some(mutation) = plan_mutation(submission) else {
        return admin_redirect("", "invalid", &headers);
    };
    mutation_response(
        admin_connect::update_plan(&state, cookie, mutation).await,
        "plan-saved",
        &headers,
    )
}

pub(super) async fn archive_plan(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<ArchivePlanSubmission>,
) -> Response {
    let cookie = match admin_action_context(&state, &headers, &submission.csrf, &query.org).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.resource_type) || !valid_identifier(&submission.plan_key) {
        return admin_redirect("", "invalid", &headers);
    }
    mutation_response(
        admin_connect::set_plan_archived(
            &state,
            cookie,
            submission.resource_type,
            submission.plan_key,
            submission.archived,
        )
        .await,
        "plan-archived",
        &headers,
    )
}

pub(super) async fn create_price(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<PriceSubmission>,
) -> Response {
    price_action(&state, &headers, submission, true, &query.org).await
}

pub(super) async fn update_price(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<PriceSubmission>,
) -> Response {
    price_action(&state, &headers, submission, false, &query.org).await
}

pub(super) async fn archive_price(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<ArchivePriceSubmission>,
) -> Response {
    let cookie = match admin_action_context(&state, &headers, &submission.csrf, &query.org).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let price = PriceMutation {
        resource_type: submission.resource_type,
        plan_key: submission.plan_key,
        stripe_mode: submission.stripe_mode,
        price_kind: submission.price_kind,
        stripe_price_id: String::new(),
    };
    if !valid_price(&price, false) {
        return admin_redirect("", "invalid", &headers);
    }
    mutation_response(
        admin_connect::set_price_archived(&state, cookie, price, submission.archived).await,
        "price-archived",
        &headers,
    )
}

pub(super) async fn update_setting(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<SettingSubmission>,
) -> Response {
    let cookie = match admin_action_context(&state, &headers, &submission.csrf, &query.org).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.setting_key) {
        return admin_redirect("", "invalid", &headers);
    }
    mutation_response(
        admin_connect::update_setting(&state, cookie, submission.setting_key, submission.int_value)
            .await,
        "setting-saved",
        &headers,
    )
}

pub(super) async fn preview_migration(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<MigrationSubmission>,
) -> Response {
    let (dashboard, cookie) =
        match admin_action_page_context(&state, &headers, &submission.csrf, &query.org).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !valid_migration(&submission) {
        return admin_redirect("", "invalid", &headers);
    }
    let mut catalog = match admin_connect::catalog(
        &state,
        cookie.clone(),
        submission.csrf.clone(),
        String::new(),
        String::new(),
    )
    .await
    {
        Ok(catalog) => catalog,
        Err(error) => {
            return admin_connect_error(error, BILLING_PATH, &headers);
        }
    };
    catalog.preview = match admin_connect::preview_migration(
        &state,
        cookie,
        submission.resource_type,
        submission.source_plan_key,
        submission.target_plan_key,
    )
    .await
    {
        Ok(preview) => preview,
        Err(error) => {
            return admin_connect_error(error, BILLING_PATH, &headers);
        }
    };
    catalog.message = "Migration preview updated.".to_owned();
    render_page(AdminBillingTemplate {
        view: &dashboard,
        catalog: &catalog,
    })
}

pub(super) async fn run_migration(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<MigrationSubmission>,
) -> Response {
    let cookie = match admin_action_context(&state, &headers, &submission.csrf, &query.org).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if !valid_migration(&submission) {
        return admin_redirect("", "invalid", &headers);
    }
    mutation_response(
        admin_connect::run_migration(
            &state,
            cookie,
            submission.resource_type,
            submission.source_plan_key,
            submission.target_plan_key,
            submission.proration_behavior,
        )
        .await
        .map(|_| ()),
        "migration-ran",
        &headers,
    )
}

async fn price_action(
    state: &AppState,
    headers: &HeaderMap,
    submission: PriceSubmission,
    create: bool,
    selected_slug: &str,
) -> Response {
    let cookie = match admin_action_context(state, headers, &submission.csrf, selected_slug).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let price = PriceMutation {
        resource_type: submission.resource_type,
        plan_key: submission.plan_key,
        stripe_mode: submission.stripe_mode,
        price_kind: submission.price_kind,
        stripe_price_id: submission.stripe_price_id,
    };
    if !valid_price(&price, true) {
        return admin_redirect("", "invalid", headers);
    }
    let result = if create {
        admin_connect::create_price(state, cookie, price).await
    } else {
        admin_connect::update_price(state, cookie, price).await
    };
    mutation_response(
        result,
        if create {
            "price-created"
        } else {
            "price-saved"
        },
        headers,
    )
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn admin_context(
    state: &AppState,
    headers: &HeaderMap,
    continuation: &str,
    selected_slug: &str,
) -> Result<(DashboardView, HeaderValue), Response> {
    let identity = authenticated_identity(state, headers)
        .await
        .map_err(|error| admin_route_error(error, continuation, headers))?;
    enforce_two_factor(&identity)
        .map_err(|error| admin_route_error(error, continuation, headers))?;
    let cookie = canonical_cookie(headers).map_err(|()| login_redirect(continuation, headers))?;
    let mut dashboard =
        dashboard_shell_view_from_identity(state, headers, &identity, cookie.clone())
            .await
            .map_err(|error| admin_route_error(error, continuation, headers))?;
    select_shell_organization(state, cookie.clone(), &mut dashboard, selected_slug)
        .await
        .map_err(|error| admin_route_error(error, continuation, headers))?;
    if !identity.is_admin {
        return Err(redirect("/dashboard/".to_owned(), headers));
    }
    Ok((dashboard, cookie))
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn admin_action_context(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    selected_slug: &str,
) -> Result<HeaderValue, Response> {
    admin_action_page_context(state, headers, csrf, selected_slug)
        .await
        .map(|(_, cookie)| cookie)
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn admin_action_page_context(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    selected_slug: &str,
) -> Result<(DashboardView, HeaderValue), Response> {
    admin_action_page_context_for(state, headers, csrf, selected_slug, BILLING_PATH).await
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn admin_action_page_context_for(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    selected_slug: &str,
    path: &str,
) -> Result<(DashboardView, HeaderValue), Response> {
    if !request_has_same_origin(headers, &state.public_origin) || !valid_csrf_token(headers, csrf) {
        return Err(error_page(WebError::CsrfRejected));
    }
    let continuation = path.to_owned();
    admin_context(state, headers, &continuation, selected_slug).await
}

fn plan_mutation(submission: PlanSubmission) -> Option<PlanMutation> {
    let plan = CatalogPlanView {
        resource_type: submission.resource_type.clone(),
        plan_key: submission.plan_key.clone(),
        display_name: submission.display_name.trim().to_owned(),
        price_cents: submission.price_cents,
        included_devs: submission.included_devs,
        max_concurrent_ws: submission.max_concurrent_ws,
        max_team_members: submission.max_team_members,
        storage_gb: submission.storage_gb,
        is_contact_us: submission.is_contact_us,
        is_admin_only: submission.is_admin_only,
        included_cpu_hours: submission.included_cpu_hours,
        included_mem_gb_hours: submission.included_mem_gb_hours,
        included_disk_gb_hours: submission.included_disk_gb_hours,
        cpu_overage_cents: submission.cpu_overage_cents,
        mem_overage_cents: submission.mem_overage_cents,
        disk_overage_cents: submission.disk_overage_cents,
        archived: false,
    };
    let numbers_are_valid = [
        plan.price_cents,
        plan.included_devs,
        plan.max_concurrent_ws,
        plan.max_team_members,
        plan.storage_gb,
        plan.included_cpu_hours,
        plan.included_mem_gb_hours,
        plan.included_disk_gb_hours,
    ]
    .into_iter()
    .all(|value| value >= 0)
        && [
            plan.cpu_overage_cents,
            plan.mem_overage_cents,
            plan.disk_overage_cents,
        ]
        .into_iter()
        .all(|value| value.is_finite() && value >= 0.0);
    (valid_identifier(&plan.resource_type)
        && valid_identifier(&plan.plan_key)
        && valid_identifier(&plan.display_name)
        && numbers_are_valid)
        .then_some(PlanMutation {
            resource_type: submission.resource_type,
            plan_key: submission.plan_key,
            plan,
        })
}

fn valid_price(price: &PriceMutation, require_id: bool) -> bool {
    valid_identifier(&price.resource_type)
        && valid_identifier(&price.plan_key)
        && matches!(price.stripe_mode.as_str(), "test" | "live")
        && valid_identifier(&price.price_kind)
        && (!require_id || valid_identifier(&price.stripe_price_id))
}

fn valid_migration(submission: &MigrationSubmission) -> bool {
    valid_identifier(&submission.resource_type)
        && valid_identifier(&submission.source_plan_key)
        && valid_identifier(&submission.target_plan_key)
        && matches!(
            submission.proration_behavior.as_str(),
            "none" | "create_prorations" | "always_invoice"
        )
}

fn normalize_audit_query(mut query: AuditQuery) -> AuditQuery {
    query.offset = query.offset.clamp(0, 100_000);
    query.action = query.action.trim().to_owned();
    if !query.action.is_empty() && !valid_identifier(&query.action) {
        query.action.clear();
    }
    if !matches!(query.severity.as_str(), "info" | "warn" | "error") {
        query.severity.clear();
    }
    query
}

fn audit_url(offset: i32, action: &str, severity: &str) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if !action.is_empty() {
        query.append_pair("action", action);
    }
    if !severity.is_empty() {
        query.append_pair("severity", severity);
    }
    if offset > 0 {
        query.append_pair("offset", &offset.to_string());
    }
    let query = query.finish();
    if query.is_empty() {
        AUDIT_PATH.to_owned()
    } else {
        format!("{AUDIT_PATH}?{query}")
    }
}

fn mutation_response(
    result: Result<(), ConnectError>,
    message: &str,
    headers: &HeaderMap,
) -> Response {
    match result {
        Ok(()) => admin_redirect(message, "", headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(BILLING_PATH, headers)
        }
        Err(error) => admin_redirect("", mutation_error(&error), headers),
    }
}

fn admin_redirect(message: &str, error: &str, headers: &HeaderMap) -> Response {
    admin_redirect_to(BILLING_PATH, message, error, headers)
}

fn account_redirect(message: &str, error: &str, headers: &HeaderMap) -> Response {
    admin_redirect_to(ACCOUNTS_PATH, message, error, headers)
}

pub(super) fn admin_redirect_to(
    path: &str,
    message: &str,
    error: &str,
    headers: &HeaderMap,
) -> Response {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if !message.is_empty() {
        query.append_pair("message", message);
    } else if !error.is_empty() {
        query.append_pair("error", error);
    }
    let query = query.finish();
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    // The browser keeps its CSRF token across actions, so a form open in
    // another tab stays valid (#4555).
    redirect(target, headers)
}

/// Organization ids reach a URL path, so only the characters ids are made of
/// are accepted.
pub(super) fn valid_organization_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub(super) fn organization_path(organization_id: &str) -> String {
    format!("{ORGANIZATIONS_PATH}{organization_id}/")
}

/// Each limit is -1 (unlimited) or positive, as the server requires.
fn valid_quota(quota: QuotaMutation) -> bool {
    [quota.sandboxes, quota.cpu_millicores, quota.memory_mb]
        .into_iter()
        .all(|value| value == -1 || value > 0)
}

pub(super) fn quota_response(
    result: Result<(), ConnectError>,
    path: &str,
    message: &str,
    headers: &HeaderMap,
) -> Response {
    match result {
        Ok(()) => admin_redirect_to(path, message, "", headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(path, headers),
        Err(error) => admin_redirect_to(path, "", mutation_error(&error), headers),
    }
}

fn quota_message(value: &str) -> &'static str {
    match value {
        "quota-saved" => "Environment quota saved.",
        "quota-cleared" => "Custom organization quota cleared; plan-derived defaults apply.",
        "features-saved" => "Organization settings saved.",
        "features-unchanged" => "No setting changed.",
        "rate-card-saved" => "Rate card saved.",
        "usage-discount-saved" => "Usage discount saved.",
        "billing-plan-saved" => "Billing plan saved.",
        "credit-adjusted" => "Credit adjusted.",
        "rate-limit-saved" => "Organization rate-limit override saved.",
        "rate-limit-cleared" => "Organization rate-limit override removed.",
        other => organization_suspension::message(other),
    }
}

fn defaults_message(value: &str) -> &'static str {
    match value {
        "defaults-saved" => "Default environment limits saved.",
        _ => "",
    }
}

fn quota_error(value: &str) -> &'static str {
    match value {
        "not-authorized" => "You do not have permission to change organizations.",
        "invalid" => "Each limit must be a positive number, or -1 for unlimited.",
        "invalid-rate-card" => "Choose Regular or Unlimited.",
        "invalid-usage-discount" => {
            "Enter a discount percentage from 0 to 100, with at most two decimal places."
        }
        "invalid-billing-plan" => "Choose Pay as you go, Pro, Max, or Ultra.",
        "active-stripe-subscription" => {
            "This organization has an active Stripe subscription. Manage or cancel it in Stripe before overriding the plan manually."
        }
        "invalid-credit" => {
            "Enter a non-zero amount in euros, with at most two decimals and at most 100,000 either way, and a reason."
        }
        "not-found" => "The organization no longer exists.",
        "conflict" | "unavailable" => {
            "Organization changes are temporarily unavailable; try again."
        }
        "confidential-unavailable" => "Confidential environments are temporarily unavailable.",
        "rate-limit-invalid" => {
            "That rate-limit change is not allowed. Only org-scoped limits can be overridden."
        }
        "rate-limit-invalid-count" => "Enter a whole number 0 or greater for the rate limit.",
        other => organization_suspension::error(other),
    }
}

fn account_message(value: &str) -> &'static str {
    match value {
        "account-enabled" => "Account enabled and access email sent.",
        "account-activated" => "Account activated and activation email sent.",
        "account-activated-payment-action" => {
            "Account activated and email sent; reserved card needs confirmation on Billing."
        }
        "account-disabled" => "Account disabled.",
        "verification-sent" => "Verification email sent. The link works for 24 hours.",
        "rate-limit-override-cleared" => "Per-user rate-limit override removed.",
        _ => account_suspension::message(value),
    }
}

fn account_error(value: &str) -> &'static str {
    match value {
        "invalid" => "Verify the account email before enabling access.",
        "not-found" => "The account no longer exists.",
        "email-unavailable" => {
            "Access was updated, but the ready email was not sent. Select Enable again to retry."
        }
        "already-verified" => "That account's email is already verified.",
        "verification-unavailable" => {
            "The verification email could not be sent. Try again shortly."
        }
        "email-bounced" => "Email to that address bounced.",
        "email-marked-as-spam" => "Email to that address was marked as spam.",
        "unavailable" => "Account access is temporarily unavailable.",
        "rate-limit-invalid" => "That rate-limit override could not be changed.",
        _ => account_suspension::error(value),
    }
}

fn mutation_error(error: &ConnectError) -> &'static str {
    match error.code {
        ErrorCode::PermissionDenied => "not-authorized",
        ErrorCode::InvalidArgument => "invalid",
        ErrorCode::NotFound => "not-found",
        ErrorCode::AlreadyExists | ErrorCode::Aborted => "conflict",
        _ => "unavailable",
    }
}

fn admin_message(value: &str) -> &'static str {
    match value {
        "plan-created" => "Billing plan created.",
        "plan-saved" => "Billing plan saved.",
        "plan-archived" => "Billing plan archive state updated.",
        "price-created" => "Stripe price created.",
        "price-saved" => "Stripe price saved.",
        "price-archived" => "Stripe price archive state updated.",
        "setting-saved" => "Billing setting saved.",
        "migration-ran" => "Subscription migration completed.",
        _ => "",
    }
}

fn admin_error(value: &str) -> &'static str {
    match value {
        "not-authorized" => "You do not have permission to change the billing catalog.",
        "invalid" => "Review the catalog values and try again.",
        "not-found" => "The catalog record no longer exists.",
        "conflict" => "A conflicting catalog record already exists.",
        "unavailable" => "The billing catalog is temporarily unavailable.",
        _ => "",
    }
}

fn admin_connect_error(error: ConnectError, continuation: &str, headers: &HeaderMap) -> Response {
    match error.code {
        ErrorCode::Unauthenticated => login_redirect(continuation, headers),
        ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        ErrorCode::NotFound => error_page(WebError::NotFound),
        _ => error_page(WebError::Connect(error)),
    }
}

fn admin_route_error(error: WebError, continuation: &str, headers: &HeaderMap) -> Response {
    match error {
        WebError::Unauthorized => login_redirect(continuation, headers),
        WebError::TwoFactorRequired => two_factor_redirect(continuation, headers),
        error => error_page(error),
    }
}

fn default_proration() -> String {
    "none".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_ids_and_quota_limits_are_an_exact_allowlist() {
        assert!(valid_organization_id("org_1-A"));
        for refused in [
            "",
            "../admin",
            "org/1",
            "org 1",
            "org?x=1",
            &"a".repeat(129),
        ] {
            assert!(!valid_organization_id(refused), "{refused:?}");
        }
        assert_eq!(organization_path("org_1"), "/admin/organizations/org_1/");
        let quota = QuotaMutation {
            sandboxes: 200,
            cpu_millicores: 400_000,
            memory_mb: 1_600_000,
        };
        assert!(valid_quota(quota));
        assert!(valid_quota(QuotaMutation {
            sandboxes: -1,
            ..quota
        }));
        assert!(!valid_quota(QuotaMutation {
            sandboxes: 0,
            ..quota
        }));
        assert!(!valid_quota(QuotaMutation {
            memory_mb: -2,
            ..quota
        }));
        assert_eq!(quota_message("quota-saved"), "Environment quota saved.");
        assert_eq!(quota_message("<script>"), "");
        assert_eq!(
            defaults_message("defaults-saved"),
            "Default environment limits saved."
        );
        assert_eq!(defaults_message("quota-saved"), "");
        assert_eq!(quota_error("<script>"), "");
    }

    #[test]
    fn audit_filters_and_pagination_are_bounded_and_encoded() {
        let query = normalize_audit_query(AuditQuery {
            org: "selected-org".into(),
            action: " user.signin ".into(),
            severity: "warn".into(),
            offset: -1,
        });
        assert_eq!(query.action, "user.signin");
        assert_eq!(query.offset, 0);
        assert_eq!(
            audit_url(50, "user sign-in", "warn"),
            "/admin/audit/?action=user+sign-in&severity=warn&offset=50"
        );
        assert!(
            normalize_audit_query(AuditQuery {
                org: String::new(),
                action: "x\ny".into(),
                severity: "fatal".into(),
                offset: i32::MAX
            })
            .action
            .is_empty()
        );
    }

    #[test]
    fn migration_proration_is_an_exact_allowlist() {
        let mut submission = MigrationSubmission {
            csrf: "token".into(),
            resource_type: "org".into(),
            source_plan_key: "old".into(),
            target_plan_key: "new".into(),
            proration_behavior: "none".into(),
        };
        assert!(valid_migration(&submission));
        submission.proration_behavior = "charge_everything".into();
        assert!(!valid_migration(&submission));
    }

    #[test]
    fn admin_feedback_does_not_reflect_query_content() {
        assert_eq!(admin_message("plan-created"), "Billing plan created.");
        assert_eq!(admin_message("<script>"), "");
        assert_eq!(admin_error("raw-upstream-detail"), "");
    }

    #[test]
    fn organizations_table_filters_sorts_and_paginates() {
        use crate::admin_connect::AdminOrganizationRow;
        use crate::admin_sandbox_counts::{OrganizationSandboxes, SandboxCountsView};

        let mk = |name: &str,
                  slug: &str,
                  plan: &str,
                  status: &str,
                  running: i64,
                  created_ts: i64,
                  confidential: bool| AdminOrganizationRow {
            name: name.into(),
            slug: slug.into(),
            billing_plan: plan.into(),
            billing_status: status.into(),
            has_payment_method: status == "active",
            credit_balance_nano_eur: running * 3_000_000_000,
            usage_discount_bps: 0,
            created: "Nov 1, 2026".into(),
            created_timestamp: created_ts,
            url: format!("/admin/organizations/{slug}/"),
            confidential_environments: Some(confidential),
            sandboxes: Some(OrganizationSandboxes {
                counts: SandboxCountsView {
                    created: running + 2,
                    running,
                    stopped: 2,
                    failed: 0,
                    deleted: 0,
                },
                last_created: "Nov 2, 2026".into(),
                last_created_timestamp: created_ts + 100,
            }),
            suspended: false,
            suspended_at: None,
            suspended_reason: None,
            abuse_score: 0,
            abuse_level: "low".into(),
        };

        let mut rows = vec![
            mk("Zeta Corp", "zeta", "pro", "active", 2, 100, false),
            mk("Alpha Labs", "alpha", "ultra", "active", 9, 300, true),
            mk("Beta Works", "beta", "none", "none", 0, 200, false),
        ];
        let table = build_organizations_table(
            &mut rows,
            &AdminQuery {
                sort: "name".into(),
                dir: "asc".into(),
                ..Default::default()
            },
        );
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["Alpha Labs", "Beta Works", "Zeta Corp"]);
        assert_eq!(table.sort_name.aria_sort, "ascending");

        let mut filtered_rows = vec![
            mk("Zeta Corp", "zeta", "pro", "active", 2, 100, false),
            mk("Alpha Labs", "alpha", "ultra", "active", 9, 300, true),
            mk("Beta Works", "beta", "none", "none", 0, 200, false),
        ];
        let filtered = build_organizations_table(
            &mut filtered_rows,
            &AdminQuery {
                filter: "confidential".into(),
                q: "alpha".into(),
                ..Default::default()
            },
        );
        assert_eq!(filtered_rows.len(), 1);
        assert_eq!(filtered_rows[0].slug, "alpha");
        assert!(filtered.has_active_filters);
        assert_eq!(filtered.pagination.total_items, 1);
        assert_eq!(filtered.pagination.total_all, 3);
    }

    #[test]
    fn admin_secondary_sidebar_and_entry_points_match_settings() {
        use askama::Template as _;

        for (name, template, expects_back_link) in [
            (
                "admin-overview.html",
                include_str!("../../templates/admin-overview.html"),
                false,
            ),
            (
                "admin-accounts.html",
                include_str!("../../templates/admin-accounts.html"),
                false,
            ),
            (
                "admin-account-delete.html",
                include_str!("../../templates/admin-account-delete.html"),
                true,
            ),
            (
                "admin-organizations.html",
                include_str!("../../templates/admin-organizations.html"),
                false,
            ),
            (
                "admin-organization.html",
                include_str!("../../templates/admin-organization.html"),
                true,
            ),
            (
                "admin-organization-delete.html",
                include_str!("../../templates/admin-organization-delete.html"),
                true,
            ),
            (
                "admin-rate-limits.html",
                include_str!("../../templates/admin-rate-limits.html"),
                false,
            ),
            (
                "admin-billing.html",
                include_str!("../../templates/admin-billing.html"),
                false,
            ),
            (
                "admin-pricing.html",
                include_str!("../../templates/admin-pricing.html"),
                false,
            ),
            (
                "admin-audit.html",
                include_str!("../../templates/admin-audit.html"),
                false,
            ),
            (
                "admin-feedback.html",
                include_str!("../../templates/admin-feedback.html"),
                false,
            ),
        ] {
            assert!(
                template.contains(r#"include "admin-nav.html""#),
                "{name} missing admin-nav.html"
            );
            assert!(
                template.contains("cw-context-layout"),
                "{name} missing cw-context-layout"
            );
            assert!(
                template.contains("cw-context-main--wide"),
                "{name} missing cw-context-main--wide"
            );
            assert!(
                !template.contains("cw-main-inner"),
                "{name} still wraps in cw-main-inner"
            );
            assert_eq!(
                template.contains("cw-back-link"),
                expects_back_link,
                "{name} back-link mismatch"
            );
        }
        assert!(
            include_str!("../../templates/admin-nav.html").contains("settings-navigation.html")
        );
        assert!(
            include_str!("../../templates/settings-navigation.html")
                .contains("settings-admin-title")
        );

        let stats = crate::admin_connect::AdminStatsView {
            active_environments: "3".into(),
            monthly_cost: "$12.40".into(),
            monthly_cpu_hours: "18.5".into(),
            monthly_memory_hours: "64.0".into(),
        };
        let admin_view = crate::view::DashboardView {
            user_name: "Admin User".into(),
            is_admin: true,
            settings_url: "/settings/".into(),
            ..crate::view::DashboardView::default()
        };
        let admin_html = AdminOverviewTemplate {
            view: &admin_view,
            stats: &stats,
        }
        .render()
        .expect("render admin overview");
        assert!(!admin_html.contains("cw-console-admin"));
        assert!(!admin_html.contains(r##"class="cw-menu-item" href="/admin/""##));
        assert!(!admin_html.contains(r##"class="cw-mobile-dock-item" href="/admin/""##));
        assert!(admin_html.contains("settings-personal-title"));
        assert!(admin_html.contains("settings-admin-title"));
        assert!(
            admin_html.contains(
                r#"<a class="cw-nav-link" href="/admin/" aria-current="page">Overview</a>"#
            )
        );
        for expected in [
            r#"href="/admin/accounts/">Accounts</a>"#,
            r#"href="/admin/organizations/">Organizations</a>"#,
            r#"href="/admin/rate-limits/">Rate limits</a>"#,
            r#"href="/admin/billing/">Billing catalog</a>"#,
            r#"href="/admin/pricing/">Pricing</a>"#,
            r#"href="/admin/audit/">Audit log</a>"#,
            r#"href="/admin/feedback/">Feedback</a>"#,
            r#"href="/admin/notices/">Operational notices</a>"#,
        ] {
            assert!(admin_html.contains(expected), "missing {expected}");
        }

        let member_view = crate::view::DashboardView {
            user_name: "Member User".into(),
            is_admin: false,
            settings_url: "/settings/".into(),
            ..crate::view::DashboardView::default()
        };
        let member_home = crate::templates::AccountHomeTemplate { view: &member_view }
            .render()
            .expect("render non-admin home");
        assert!(!member_home.contains(r#"href="/admin/"#));
    }
}
