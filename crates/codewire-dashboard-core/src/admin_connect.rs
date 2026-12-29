use std::{collections::HashSet, time::Duration};

use axum::http::HeaderValue;
use codewire_admin_proto::codewire::admin::v1::{
    AdjustOrganizationCreditRequest, AdminServiceClient, AdminSuspendOrganizationRequest,
    AdminUnsuspendOrganizationRequest, ApproveNestedKvmAccessRequestRequest,
    BillingCatalogServiceClient, ClearOrganizationEnvironmentQuotaRequest, CreatePlanRequest,
    CreatePriceRequest, DenyNestedKvmAccessRequestRequest, EnvironmentQuota, FeedbackEntry,
    FeedbackSender, GetCatalogRequest, GetDefaultEnvironmentQuotaRequest,
    GetOrganizationDefaultCardRequest, GetOrganizationOverviewRequest, GetStatsRequest,
    GetStatsResponse, ListAuditLogsRequest, ListConfidentialOrganizationsRequest,
    ListFeedbackRequest, ListNestedKvmAccessRequestsRequest, ListOrganizationSandboxCountsRequest,
    ListOrganizationsRequest, ListSubscriptionMigrationsRequest, PlanSpec,
    PreviewSubscriptionMigrationRequest, RevokeOrganizationNestedKvmAccessRequest,
    RunSubscriptionMigrationRequest, SetDefaultEnvironmentQuotaRequest,
    SetOrganizationAgentChatRequest, SetOrganizationArtifactsRequest,
    SetOrganizationAssistantChannelsRequest, SetOrganizationAutomationsRequest,
    SetOrganizationBillingPlanRequest, SetOrganizationConfidentialEnvironmentsRequest,
    SetOrganizationDedicatedCpuRequest, SetOrganizationEnvironmentQuotaRequest,
    SetOrganizationGvisorEnvironmentsRequest, SetOrganizationMeshInboxRequest,
    SetOrganizationNestedKvmRequest, SetOrganizationOtelExportRequest,
    SetOrganizationRateCardRequest, SetOrganizationRexHubRequest,
    SetOrganizationUsageDiscountRequest, SetPlanArchivedRequest, SetPriceArchivedRequest,
    SuspendAccountRequest, UnsuspendAccountRequest, UpdatePlanRequest, UpdatePriceRequest,
    UpdateSettingRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    admin_sandbox_counts::{OrganizationSandboxes, SandboxCountsByOrganization, SandboxCountsView},
    mailto::mailto,
    state::AppState,
    time_display::calendar_datetime,
    transport::BrowserTransport,
};

mod billing_catalog;
pub mod fleet;
pub mod pricing;
pub mod rate_limits;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct AdminStatsView {
    pub active_environments: String,
    pub monthly_cost: String,
    pub monthly_cpu_hours: String,
    pub monthly_memory_hours: String,
}

#[derive(Debug)]
pub struct AuditLogRow {
    pub occurred: String,
    pub action: String,
    pub user: String,
    pub ip_address: String,
    pub severity: String,
    pub severity_tone: &'static str,
    pub metadata: String,
    pub has_metadata: bool,
}

/// Whose feedback the admin feedback list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FeedbackFilter {
    #[default]
    All,
    SignedIn,
    Anonymous,
}

/// Who sent one piece of `cw feedback`.
#[derive(Debug)]
pub enum FeedbackSenderView {
    Anonymous,
    SignedIn {
        /// The account's email, or its ID when the email could not be read.
        label: String,
        /// A `mailto:` link with a reply subject, when the email is known.
        mailto: Option<String>,
        /// The admin Accounts page narrowed to this account.
        account_url: String,
        /// The organization the sender named, if it still exists.
        organization: Option<String>,
    },
}

impl FeedbackSenderView {
    pub fn organization(&self) -> Option<&str> {
        match self {
            Self::Anonymous => None,
            Self::SignedIn { organization, .. } => organization.as_deref(),
        }
    }
}

#[derive(Debug)]
pub struct FeedbackRow {
    pub received: String,
    /// RFC 3339, for the `<time>` element.
    pub received_at: String,
    pub sender: FeedbackSenderView,
    pub message: String,
    pub cli_version: String,
    pub platform: String,
    /// "Local" or "Cloud"; empty when the CLI did not know.
    pub placement: &'static str,
    pub environment_id: Option<String>,
}

#[derive(Debug)]
pub struct FeedbackPage {
    pub rows: Vec<FeedbackRow>,
    /// Empty on the last page.
    pub next_page_token: String,
}

#[derive(Clone, Debug)]
pub struct CatalogPlanView {
    pub resource_type: String,
    pub plan_key: String,
    pub display_name: String,
    pub price_cents: i32,
    pub included_devs: i32,
    pub max_concurrent_ws: i32,
    pub max_team_members: i32,
    pub storage_gb: i32,
    pub is_contact_us: bool,
    pub is_admin_only: bool,
    pub included_cpu_hours: i32,
    pub included_mem_gb_hours: i32,
    pub included_disk_gb_hours: i32,
    pub cpu_overage_cents: f64,
    pub mem_overage_cents: f64,
    pub disk_overage_cents: f64,
    pub archived: bool,
}

#[derive(Clone, Debug)]
pub struct CatalogPriceView {
    pub resource_type: String,
    pub plan_key: String,
    pub stripe_mode: String,
    pub price_kind: String,
    pub stripe_price_id: String,
    pub archived: bool,
}

#[derive(Clone, Debug)]
pub struct CatalogSettingView {
    pub setting_key: String,
    pub int_value: i32,
}

#[derive(Debug)]
pub struct MigrationRunView {
    pub occurred: String,
    pub resource_type: String,
    pub source_plan_key: String,
    pub target_plan_key: String,
    pub proration_behavior: String,
    pub migrated_count: i32,
    pub skipped_count: i32,
    pub failed_count: i32,
    pub created_by: String,
}

#[derive(Debug)]
pub struct MigrationSampleView {
    pub scope: String,
    pub org_slug: String,
    pub subscription_id: String,
    pub status: String,
    pub current_plan_key: String,
    pub current_price_id: String,
}

#[derive(Debug)]
pub struct MigrationPreviewView {
    pub available: bool,
    pub resource_type: String,
    pub source_plan_key: String,
    pub target_plan_key: String,
    pub target_price_id: String,
    pub matching_count: i32,
    pub candidate_count: i32,
    pub already_on_target: i32,
    pub samples: Vec<MigrationSampleView>,
}

impl Default for MigrationPreviewView {
    fn default() -> Self {
        Self {
            available: false,
            resource_type: "org".to_owned(),
            source_plan_key: String::new(),
            target_plan_key: String::new(),
            target_price_id: String::new(),
            matching_count: 0,
            candidate_count: 0,
            already_on_target: 0,
            samples: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct AdminCatalogView {
    pub plans: Vec<CatalogPlanView>,
    pub prices: Vec<CatalogPriceView>,
    pub settings: Vec<CatalogSettingView>,
    pub migrations: Vec<MigrationRunView>,
    pub preview: MigrationPreviewView,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
}

#[derive(Debug)]
pub struct AdminOrganizationRow {
    pub name: String,
    pub slug: String,
    pub billing_plan: String,
    pub billing_status: String,
    pub has_payment_method: bool,
    pub credit_balance_nano_eur: i64,
    pub usage_discount_bps: i32,
    pub created: String,
    pub created_timestamp: i64,
    pub url: String,
    /// Opted in to confidential environments (#2497); `None` while the
    /// billing service that owns the opt-in cannot be read.
    pub confidential_environments: Option<bool>,
    /// Its Sandboxes (#6086); `None` while the counts cannot be read.
    pub sandboxes: Option<OrganizationSandboxes>,
    pub suspended: bool,
    pub suspended_at: Option<String>,
    pub suspended_reason: Option<String>,
    pub abuse_score: i32,
    pub abuse_level: String,
}

pub fn is_inactive_billing_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "past_due"
            | "canceled"
            | "cancelled"
            | "unpaid"
            | "incomplete"
            | "incomplete_expired"
            | "paused"
    )
}

impl AdminOrganizationRow {
    fn has_usable_credit(&self) -> bool {
        self.credit_balance_nano_eur > 0 && !is_inactive_billing_status(&self.billing_status)
    }

    pub fn billing_plan_label(&self) -> String {
        match self.billing_plan.trim().to_ascii_lowercase().as_str() {
            "" | "none" => {
                if !self.has_payment_method && self.has_usable_credit() {
                    "Pay as you go (credit)".to_owned()
                } else if self.has_payment_method && self.has_usable_credit() {
                    "Pay as you go".to_owned()
                } else {
                    "No plan".to_owned()
                }
            }
            "payg" => {
                if !self.has_payment_method && self.has_usable_credit() {
                    "Pay as you go (credit)".to_owned()
                } else {
                    "Pay as you go".to_owned()
                }
            }
            "pro" => "Pro".to_owned(),
            "max" => "Max".to_owned(),
            "ultra" => "Ultra".to_owned(),
            "standard" => "Standard".to_owned(),
            "discounted" => "Discounted".to_owned(),
            "unlimited" => "Unlimited".to_owned(),
            other => {
                let mut chars = other.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => "No plan".to_owned(),
                }
            }
        }
    }

    pub fn billing_status_label(&self) -> &'static str {
        match self.billing_status.trim().to_ascii_lowercase().as_str() {
            "active" => "Active",
            "trialing" => "Trialing",
            "past_due" => "Past due",
            "canceled" | "cancelled" => "Canceled",
            "unpaid" => "Unpaid",
            "incomplete" => "Incomplete",
            "" | "none" => {
                if self.has_usable_credit() {
                    "Active"
                } else {
                    "None"
                }
            }
            _ => "Other",
        }
    }

    pub fn billing_status_tone(&self) -> &'static str {
        match self.billing_status.trim().to_ascii_lowercase().as_str() {
            "active" | "trialing" => "success",
            "past_due" | "incomplete" => "warning",
            "canceled" | "cancelled" | "unpaid" => "danger",
            "" | "none" if self.has_usable_credit() => "success",
            _ => "",
        }
    }

    pub fn is_active_billing(&self) -> bool {
        matches!(
            self.billing_status.trim().to_ascii_lowercase().as_str(),
            "active" | "trialing"
        ) || self.has_usable_credit()
    }

    pub fn credit_display(&self) -> String {
        euro_text(self.credit_balance_nano_eur)
    }

    pub fn usage_discount_badge(&self) -> String {
        let pct = format_discount_percent(self.usage_discount_bps);
        if pct.is_empty() {
            String::new()
        } else {
            format!("{pct} off")
        }
    }

    pub fn running_sandboxes(&self) -> i64 {
        self.sandboxes
            .as_ref()
            .map(|s| s.counts.running)
            .unwrap_or(0)
    }

    pub fn total_sandboxes(&self) -> i64 {
        self.sandboxes
            .as_ref()
            .map(|s| s.counts.created)
            .unwrap_or(0)
    }

    pub fn last_sandbox_timestamp(&self) -> i64 {
        self.sandboxes
            .as_ref()
            .map(|s| s.last_created_timestamp)
            .unwrap_or(0)
    }

    pub fn abuse_level_label(&self) -> &'static str {
        abuse_level_label(&self.abuse_level)
    }

    pub fn abuse_level_tone(&self) -> &'static str {
        abuse_level_tone(&self.abuse_level)
    }
}

pub fn abuse_level_label(level: &str) -> &'static str {
    match level.trim().to_ascii_lowercase().as_str() {
        "critical" => "Critical",
        "high" => "High",
        "elevated" => "Elevated",
        _ => "Low",
    }
}

pub fn abuse_level_tone(level: &str) -> &'static str {
    match level.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => "danger",
        "elevated" => "warning",
        _ => "success",
    }
}

/// Admin → Organizations: every organization, and the Sandbox totals across
/// them, `None` while the counts cannot be read.
#[derive(Debug)]
pub struct AdminOrganizations {
    pub rows: Vec<AdminOrganizationRow>,
    pub sandbox_totals: Option<SandboxCountsView>,
}

#[derive(Debug)]
pub struct AdminMemberRow {
    pub email: String,
    pub role: String,
    pub joined: String,
}

#[derive(Debug)]
pub struct AdminSubscriptionRow {
    pub kind: String,
    pub plan: String,
    pub status: String,
    pub updated: String,
}

#[derive(Debug)]
pub struct AdminApiKeyRow {
    pub name: String,
    pub created: String,
    pub last_used: String,
    pub expires: String,
    pub disabled: bool,
}

/// One limit as the page shows it: the raw value for the form and a
/// readable one ("Unlimited", "32 vCPU").
#[derive(Debug, Clone, Default)]
pub struct QuotaLimitView {
    pub value: i32,
    pub display: String,
}

#[derive(Debug, Clone, Default)]
pub struct QuotaView {
    pub sandboxes: QuotaLimitView,
    pub cpu_millicores: QuotaLimitView,
    pub memory_mb: QuotaLimitView,
}

/// One rate card an administrator can choose (#3381).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateCardOption {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

/// The rate cards, in the order the page offers them.
pub const RATE_CARDS: [(&str, &str); 2] = [("regular", "Regular"), ("unlimited", "Unlimited")];

/// Formats a basis-point discount (`0..=10_000`) as a compact percentage
/// label (`"30%"`, `"12.5%"`), or empty string when `<= 0`.
pub fn format_discount_percent(bps: i32) -> String {
    let clamped = bps.clamp(0, 10_000);
    if clamped == 0 {
        return String::new();
    }
    format!("{}%", format_discount_input(clamped))
}

/// Formats a basis-point discount (`0..=10_000`) as a decimal number for an
/// HTML input (`"0"`, `"30"`, `"12.5"`, `"12.25"`).
pub fn format_discount_input(bps: i32) -> String {
    let clamped = bps.clamp(0, 10_000);
    let whole = clamped / 100;
    let frac = clamped % 100;
    if frac == 0 {
        whole.to_string()
    } else if frac % 10 == 0 {
        format!("{whole}.{}", frac / 10)
    } else {
        format!("{whole}.{frac:02}")
    }
}

/// Parses a percentage string (`"0"` to `"100"`, at most 2 decimal places)
/// into basis points (`0..=10_000`).
pub fn parse_discount_percent_bps(raw: &str) -> Option<i32> {
    let trimmed = raw.trim().strip_suffix('%').unwrap_or(raw.trim()).trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return None;
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    if whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || frac_str.len() > 2
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole: i32 = whole_str.parse().ok()?;
    if whole > 100 {
        return None;
    }
    let frac: i32 = match frac_str.len() {
        0 => 0,
        1 => frac_str.parse::<i32>().ok()? * 10,
        2 => frac_str.parse::<i32>().ok()?,
        _ => return None,
    };
    let bps = whole.checked_mul(100)?.checked_add(frac)?;
    (0..=10_000).contains(&bps).then_some(bps)
}

/// One billing plan an administrator can manually assign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingPlanOption {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

/// The manually assignable billing plans, in the order the page offers them.
pub const BILLING_PLANS: [(&str, &str); 4] = [
    ("payg", "Pay as you go"),
    ("pro", "Pro"),
    ("max", "Max"),
    ("ultra", "Ultra"),
];

pub fn billing_plan_options(effective_plan: &str, billing_plan: &str) -> Vec<BillingPlanOption> {
    let current = [effective_plan, billing_plan]
        .into_iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .find(|value| BILLING_PLANS.iter().any(|(key, _)| key == value))
        .unwrap_or_else(|| "payg".to_owned());
    BILLING_PLANS
        .iter()
        .map(|(value, label)| BillingPlanOption {
            value,
            label,
            selected: *value == current,
        })
        .collect()
}

/// One credit ledger entry as the page shows it.
#[derive(Debug)]
pub struct AdminCreditRow {
    pub kind: String,
    pub amount: String,
    pub when: String,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct AdminAbuseSignalItemView {
    pub code: String,
    pub label: String,
    pub severity: String,
    pub count: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct AdminAbuseSignalsView {
    pub score: i32,
    pub level: String,
    pub egress_refusals_24h: i64,
    pub anti_abuse_signals_24h: i64,
    pub rate_limit_bursts_24h: i64,
    pub failed_sandboxes_24h: i64,
    pub signals: Vec<AdminAbuseSignalItemView>,
    pub evaluated_at: String,
}

impl AdminAbuseSignalsView {
    pub fn level_label(&self) -> &'static str {
        abuse_level_label(&self.level)
    }

    pub fn level_tone(&self) -> &'static str {
        abuse_level_tone(&self.level)
    }
}

#[derive(Debug, Default)]
pub struct AdminOrganizationView {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created: String,
    pub suspended: bool,
    pub suspended_at: String,
    pub suspended_reason: String,
    pub suspended_by: String,
    pub abuse_signals: AdminAbuseSignalsView,
    pub members: Vec<AdminMemberRow>,
    pub billing_plan: String,
    pub billing_status: String,
    pub billing_exempt: bool,
    pub has_payment_method: bool,
    pub has_active_stripe_subscription: bool,
    pub effective_plan: String,
    pub billing_plans: Vec<BillingPlanOption>,
    pub subscriptions: Vec<AdminSubscriptionRow>,
    /// Agent chat tabs enabled in the Sandbox view (on by default; can be
    /// disabled per organization by a global admin).
    pub agent_chat: bool,
    pub automations: bool,
    pub gvisor_environments: bool,
    pub assistant_channels: bool,
    pub artifacts: bool,
    pub rex_hub: bool,
    pub mesh_inbox: bool,
    pub otel_export: bool,
    pub nested_kvm: bool,
    /// The card's name, as the page shows it.
    pub rate_card: String,
    pub rate_cards: Vec<RateCardOption>,
    pub usage_discount_display: String,
    pub usage_discount_input: String,
    /// Signed, in dollars.
    pub credit_balance: String,
    pub credit_negative: bool,
    /// The balance and automatic top-up an adjustment below zero is
    /// measured against (#4754).
    pub credit_balance_nano_eur: i64,
    pub auto_top_up_enabled: bool,
    pub auto_top_up_cents: i32,
    pub credit_entries: Vec<AdminCreditRow>,
    pub has_explicit_quota: bool,
    pub quota_source: String,
    pub effective_quota: QuotaView,
    /// Opted in to confidential environments (#2497); `None` while the
    /// billing service that owns the opt-in cannot be read.
    pub confidential_environments: Option<bool>,
    pub active_sandboxes: i64,
    pub used_cpu: String,
    pub used_memory: String,
    pub api_keys: Vec<AdminApiKeyRow>,
    pub rate_limit_overrides: Vec<rate_limits::OrgRateLimitOverrideView>,
    pub per_org_rate_limit_names: Vec<String>,
    pub rate_limits_unavailable: bool,
}

impl AdminOrganizationView {
    fn has_usable_credit(&self) -> bool {
        self.credit_balance_nano_eur > 0 && !is_inactive_billing_status(&self.billing_status)
    }

    pub fn active_plan_label(&self) -> String {
        let effective = self.effective_plan.trim().to_ascii_lowercase();
        let candidate = if effective.is_empty() || effective == "none" {
            self.billing_plan.trim().to_ascii_lowercase()
        } else {
            effective
        };
        match candidate.as_str() {
            "payg" => {
                if !self.has_payment_method && self.has_usable_credit() {
                    "Pay as you go (credit)".to_owned()
                } else {
                    "Pay as you go".to_owned()
                }
            }
            "pro" => "Pro ($40/month)".to_owned(),
            "max" => "Max ($100/month)".to_owned(),
            "ultra" => "Ultra ($500/month)".to_owned(),
            "unlimited" => "Unlimited".to_owned(),
            "" | "none" => {
                if self.rate_card.trim().eq_ignore_ascii_case("unlimited") {
                    "Unlimited".to_owned()
                } else if !self.has_payment_method && self.has_usable_credit() {
                    "Pay as you go (credit)".to_owned()
                } else if self.has_payment_method && self.has_usable_credit() {
                    "Pay as you go".to_owned()
                } else {
                    "No active plan".to_owned()
                }
            }
            other => {
                let mut chars = other.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => "No active plan".to_owned(),
                }
            }
        }
    }

    pub fn billing_status_label(&self) -> &'static str {
        match self.billing_status.trim().to_ascii_lowercase().as_str() {
            "active" => "Active",
            "trialing" => "Trialing",
            "past_due" => "Past due",
            "canceled" | "cancelled" => "Canceled",
            "unpaid" => "Unpaid",
            "incomplete" | "incomplete_expired" => "Incomplete",
            "paused" => "Paused",
            "" | "none" => "None",
            _ => "Other",
        }
    }

    pub fn billing_status_tone(&self) -> &'static str {
        match self.billing_status.trim().to_ascii_lowercase().as_str() {
            "active" | "trialing" => "success",
            "past_due" | "incomplete" | "paused" => "warning",
            "canceled" | "cancelled" | "unpaid" | "incomplete_expired" => "danger",
            _ => "",
        }
    }

    pub fn show_billing_status_badge(&self) -> bool {
        !matches!(
            self.billing_status.trim().to_ascii_lowercase().as_str(),
            "" | "none"
        )
    }
}

/// The three limits an operator submits; each -1 (unlimited) or positive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaMutation {
    pub sandboxes: i32,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
}

#[derive(Clone, Debug)]
pub struct PlanMutation {
    pub resource_type: String,
    pub plan_key: String,
    pub plan: CatalogPlanView,
}

#[derive(Clone, Debug)]
pub struct PriceMutation {
    pub resource_type: String,
    pub plan_key: String,
    pub stripe_mode: String,
    pub price_kind: String,
    pub stripe_price_id: String,
}

fn transport(state: &AppState, cookie: HeaderValue) -> BrowserTransport {
    BrowserTransport {
        http: state.http.clone(),
        cookie: Some(cookie),
        origin: None,
    }
}

fn admin_client(state: &AppState, cookie: HeaderValue) -> AdminServiceClient<BrowserTransport> {
    AdminServiceClient::new(
        transport(state, cookie),
        ClientConfig::new(state.api_origin.clone()).with_default_timeout(CLIENT_TIMEOUT),
    )
}

fn catalog_client(
    state: &AppState,
    cookie: HeaderValue,
) -> BillingCatalogServiceClient<BrowserTransport> {
    BillingCatalogServiceClient::new(
        transport(state, cookie),
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(CLIENT_TIMEOUT),
    )
}

pub async fn stats(state: &AppState, cookie: HeaderValue) -> Result<AdminStatsView, ConnectError> {
    let stats = admin_client(state, cookie)
        .get_stats(GetStatsRequest::default())
        .await?
        .into_owned();
    Ok(stats_view(&stats))
}

/// Monthly Cost is the compute credit usage drew, in dollars (#5318).
pub fn stats_view(stats: &GetStatsResponse) -> AdminStatsView {
    AdminStatsView {
        active_environments: stats.active_environments.to_string(),
        monthly_cost: euro_text(stats.monthly_usage_nano_eur),
        monthly_cpu_hours: format!("{:.1}", stats.monthly_cpu_hours),
        monthly_memory_hours: format!("{:.1}", stats.monthly_memory_gb_hours),
    }
}

pub async fn audit_logs(
    state: &AppState,
    cookie: HeaderValue,
    offset: i32,
    action: String,
    severity: String,
) -> Result<Vec<AuditLogRow>, ConnectError> {
    let response = admin_client(state, cookie)
        .list_audit_logs(ListAuditLogsRequest {
            limit: 50,
            offset,
            action,
            severity,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .audit_logs
        .into_iter()
        .map(|entry| {
            let metadata = entry
                .metadata
                .into_option()
                .map(|value| bounded(format!("{value:?}"), 4_096))
                .unwrap_or_default();
            AuditLogRow {
                occurred: entry
                    .timestamp
                    .into_option()
                    .map(|value| calendar_datetime(value.seconds))
                    .unwrap_or_else(|| "Unknown time".to_owned()),
                action: entry.action,
                user: entry.user_email.unwrap_or_else(|| "—".to_owned()),
                ip_address: entry.ip_address.unwrap_or_else(|| "—".to_owned()),
                severity_tone: severity_tone(&entry.severity),
                severity: entry.severity,
                has_metadata: !metadata.is_empty(),
                metadata,
            }
        })
        .collect())
}

pub async fn feedback(
    state: &AppState,
    cookie: HeaderValue,
    page_token: String,
    filter: FeedbackFilter,
) -> Result<FeedbackPage, ConnectError> {
    let sender = match filter {
        FeedbackFilter::All => FeedbackSender::FEEDBACK_SENDER_UNSPECIFIED,
        FeedbackFilter::SignedIn => FeedbackSender::FEEDBACK_SENDER_SIGNED_IN,
        FeedbackFilter::Anonymous => FeedbackSender::FEEDBACK_SENDER_ANONYMOUS,
    };
    let response = admin_client(state, cookie)
        .list_feedback(ListFeedbackRequest {
            limit: 50,
            page_token,
            sender: sender.into(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(FeedbackPage {
        rows: response.feedback.into_iter().map(feedback_row).collect(),
        next_page_token: response.next_page_token,
    })
}

fn feedback_row(entry: FeedbackEntry) -> FeedbackRow {
    let created_at = entry.created_at.into_option();
    let sender = match entry.user_id {
        None => FeedbackSenderView::Anonymous,
        Some(user_id) => FeedbackSenderView::SignedIn {
            mailto: entry
                .user_email
                .as_deref()
                .map(|email| mailto(email, "Re: your Codewire feedback")),
            account_url: format!(
                "/admin/accounts/?{}",
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("account", &user_id)
                    .finish()
            ),
            label: entry.user_email.unwrap_or(user_id),
            organization: entry.organization_name.or(entry.organization_id),
        },
    };
    FeedbackRow {
        received: created_at
            .as_ref()
            .map(|value| calendar_datetime(value.seconds))
            .unwrap_or_else(|| "Unknown time".to_owned()),
        received_at: created_at
            .map(|value| crate::time_display::format_rfc3339_secs_from_unix(value.seconds))
            .unwrap_or_default(),
        sender,
        message: bounded(entry.message, 10_240),
        cli_version: entry.cli_version,
        platform: format!("{} {}", entry.os, entry.arch),
        placement: match entry.placement.as_str() {
            "local" => "Local",
            "cloud" => "Cloud",
            _ => "",
        },
        environment_id: entry.environment_id,
    }
}

pub async fn catalog(
    state: &AppState,
    cookie: HeaderValue,
    csrf_token: String,
    message: String,
    error: String,
) -> Result<AdminCatalogView, ConnectError> {
    let catalog_rpc = catalog_client(state, cookie.clone());
    let migrations_rpc = catalog_client(state, cookie);
    let (catalog, migrations) = tokio::join!(
        catalog_rpc.get_catalog(GetCatalogRequest::default()),
        migrations_rpc.list_subscription_migrations(ListSubscriptionMigrationsRequest {
            limit: 25,
            ..Default::default()
        }),
    );
    let catalog = catalog?.into_owned();
    let migrations = migrations?.into_owned();
    Ok(AdminCatalogView {
        plans: catalog.plans.into_iter().map(plan_view).collect(),
        prices: catalog
            .prices
            .into_iter()
            .map(|price| CatalogPriceView {
                resource_type: price.resource_type,
                plan_key: price.plan_key,
                stripe_mode: price.stripe_mode,
                price_kind: price.price_kind,
                stripe_price_id: price.stripe_price_id,
                archived: price.archived,
            })
            .collect(),
        settings: catalog
            .settings
            .into_iter()
            .map(|setting| CatalogSettingView {
                setting_key: setting.setting_key,
                int_value: setting.int_value,
            })
            .collect(),
        migrations: migrations
            .migrations
            .into_iter()
            .map(migration_view)
            .collect(),
        preview: MigrationPreviewView::default(),
        csrf_token,
        message,
        error,
    })
}

pub async fn create_plan(
    state: &AppState,
    cookie: HeaderValue,
    mutation: PlanMutation,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .create_plan(CreatePlanRequest {
            resource_type: mutation.resource_type,
            plan_key: mutation.plan_key,
            plan: Some(plan_spec(mutation.plan)).into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn update_plan(
    state: &AppState,
    cookie: HeaderValue,
    mutation: PlanMutation,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .update_plan(UpdatePlanRequest {
            resource_type: mutation.resource_type,
            plan_key: mutation.plan_key,
            plan: Some(plan_spec(mutation.plan)).into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_plan_archived(
    state: &AppState,
    cookie: HeaderValue,
    resource_type: String,
    plan_key: String,
    archived: bool,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .set_plan_archived(SetPlanArchivedRequest {
            resource_type,
            plan_key,
            archived,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn create_price(
    state: &AppState,
    cookie: HeaderValue,
    mutation: PriceMutation,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .create_price(CreatePriceRequest {
            resource_type: mutation.resource_type,
            plan_key: mutation.plan_key,
            stripe_mode: mutation.stripe_mode,
            price_kind: mutation.price_kind,
            stripe_price_id: mutation.stripe_price_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn update_price(
    state: &AppState,
    cookie: HeaderValue,
    mutation: PriceMutation,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .update_price(UpdatePriceRequest {
            resource_type: mutation.resource_type,
            plan_key: mutation.plan_key,
            stripe_mode: mutation.stripe_mode,
            price_kind: mutation.price_kind,
            stripe_price_id: mutation.stripe_price_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_price_archived(
    state: &AppState,
    cookie: HeaderValue,
    mutation: PriceMutation,
    archived: bool,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .set_price_archived(SetPriceArchivedRequest {
            resource_type: mutation.resource_type,
            plan_key: mutation.plan_key,
            stripe_mode: mutation.stripe_mode,
            price_kind: mutation.price_kind,
            archived,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn update_setting(
    state: &AppState,
    cookie: HeaderValue,
    setting_key: String,
    int_value: i32,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .update_setting(UpdateSettingRequest {
            setting_key,
            int_value,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Opt an organization in to, or out of, confidential environments. The
/// billing service checks the global administrator and writes the audit
/// event.
pub async fn set_confidential_environments(
    state: &AppState,
    cookie: HeaderValue,
    organization_slug: String,
    enabled: bool,
) -> Result<(), ConnectError> {
    catalog_client(state, cookie)
        .set_organization_confidential_environments(
            SetOrganizationConfidentialEnvironmentsRequest {
                organization_slug,
                enabled,
                ..Default::default()
            },
        )
        .await?;
    Ok(())
}

/// Suspends an account and the organizations it alone owns (#3297). Returns
/// how many organizations it shares with another owner, which are left as
/// they were.
pub async fn suspend_account(
    state: &AppState,
    cookie: HeaderValue,
    account_id: String,
    reason: String,
) -> Result<usize, ConnectError> {
    let suspension = admin_client(state, cookie)
        .suspend_account(SuspendAccountRequest {
            account_id,
            reason,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(suspension.shared_organization_ids.len())
}

/// Clears an account's suspension and the marks it made on organizations.
pub async fn unsuspend_account(
    state: &AppState,
    cookie: HeaderValue,
    account_id: String,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .unsuspend_account(UnsuspendAccountRequest {
            account_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Suspends an organization directly (kill-switch): blocks creates/starts/sessions,
/// stops running Sandboxes, narrows exposed ports, and writes an audit entry.
/// Returns the number of running Sandboxes requested to stop.
pub async fn suspend_organization(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: String,
    reason: String,
) -> Result<usize, ConnectError> {
    let response = admin_client(state, cookie)
        .admin_suspend_organization(AdminSuspendOrganizationRequest {
            organization_id,
            reason,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.stopped_environment_ids.len())
}

/// Clears an organization's suspension and writes an audit entry.
pub async fn unsuspend_organization(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: String,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .admin_unsuspend_organization(AdminUnsuspendOrganizationRequest {
            organization_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn preview_migration(
    state: &AppState,
    cookie: HeaderValue,
    resource_type: String,
    source_plan_key: String,
    target_plan_key: String,
) -> Result<MigrationPreviewView, ConnectError> {
    let preview = catalog_client(state, cookie)
        .preview_subscription_migration(PreviewSubscriptionMigrationRequest {
            resource_type,
            source_plan_key,
            target_plan_key,
            sample_limit: 8,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(MigrationPreviewView {
        available: true,
        resource_type: preview.resource_type,
        source_plan_key: preview.source_plan_key,
        target_plan_key: preview.target_plan_key,
        target_price_id: preview.target_stripe_price_id,
        matching_count: preview.matching_count,
        candidate_count: preview.candidate_count,
        already_on_target: preview.already_on_target,
        samples: preview
            .samples
            .into_iter()
            .map(|sample| MigrationSampleView {
                scope: sample.scope,
                org_slug: sample.org_slug,
                subscription_id: sample.stripe_subscription_id,
                status: sample.status,
                current_plan_key: sample.current_plan_key,
                current_price_id: sample.current_stripe_price_id.unwrap_or_default(),
            })
            .collect(),
    })
}

pub async fn run_migration(
    state: &AppState,
    cookie: HeaderValue,
    resource_type: String,
    source_plan_key: String,
    target_plan_key: String,
    proration_behavior: String,
) -> Result<MigrationRunView, ConnectError> {
    let response = catalog_client(state, cookie)
        .run_subscription_migration(RunSubscriptionMigrationRequest {
            resource_type,
            source_plan_key,
            target_plan_key,
            proration_behavior,
            ..Default::default()
        })
        .await?
        .into_owned();
    response
        .migration
        .into_option()
        .map(migration_view)
        .ok_or_else(|| ConnectError::internal("migration result missing"))
}

/// The ids of the organizations opted in to confidential environments, from
/// the billing service that owns the opt-in (#2497). `None` when billing
/// cannot answer, so the Organizations pages still render without it.
async fn confidential_organization_ids(
    state: &AppState,
    cookie: HeaderValue,
) -> Option<HashSet<String>> {
    let response = catalog_client(state, cookie)
        .list_confidential_organizations(ListConfidentialOrganizationsRequest::default())
        .await
        .ok()?
        .into_owned();
    Some(
        response
            .organizations
            .into_iter()
            .map(|organization| organization.organization_id)
            .collect(),
    )
}

pub async fn organizations(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<AdminOrganizations, ConnectError> {
    let admin_rpc = admin_client(state, cookie.clone());
    let (response, confidential, sandboxes) = tokio::join!(
        admin_rpc.list_organizations(ListOrganizationsRequest::default()),
        confidential_organization_ids(state, cookie),
        admin_rpc.list_organization_sandbox_counts(ListOrganizationSandboxCountsRequest::default()),
    );
    let response = response?.into_owned();
    let sandboxes = sandboxes
        .inspect_err(|error| {
            tracing::warn!(
                error = %error,
                "Admin Organizations could not read the Sandbox counts and shows them as unavailable"
            );
        })
        .ok()
        .map(|sandboxes| SandboxCountsByOrganization::new(sandboxes.into_owned()));
    let rows = response
        .organizations
        .into_iter()
        .map(|organization| {
            let created_seconds = organization
                .created_at
                .into_option()
                .map(|value| value.seconds);
            let suspended_seconds = organization
                .suspended_at
                .into_option()
                .map(|value| value.seconds);
            AdminOrganizationRow {
                sandboxes: sandboxes
                    .as_ref()
                    .map(|sandboxes| sandboxes.organization(&organization.id)),
                confidential_environments: confidential
                    .as_ref()
                    .map(|ids| ids.contains(&organization.id)),
                url: format!("/admin/organizations/{}/", organization.id),
                name: organization.name,
                slug: organization.slug,
                billing_plan: organization.billing_plan,
                billing_status: organization.billing_status,
                has_payment_method: organization.has_payment_method,
                credit_balance_nano_eur: organization.credit_balance_nano_eur,
                usage_discount_bps: organization.usage_discount_bps,
                created: timestamp_text(created_seconds),
                created_timestamp: created_seconds.unwrap_or(0),
                suspended: suspended_seconds.is_some(),
                suspended_at: suspended_seconds.map(|s| timestamp_text(Some(s))),
                suspended_reason: organization.suspended_reason,
                abuse_score: organization.abuse_score,
                abuse_level: if organization.abuse_level.is_empty() {
                    "low".to_owned()
                } else {
                    organization.abuse_level
                },
            }
        })
        .collect();
    Ok(AdminOrganizations {
        rows,
        sandbox_totals: sandboxes.map(|sandboxes| sandboxes.totals),
    })
}

pub async fn organization(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
) -> Result<AdminOrganizationView, ConnectError> {
    let admin_rpc = admin_client(state, cookie.clone());
    let (response, confidential) = tokio::join!(
        admin_rpc.get_organization_overview(GetOrganizationOverviewRequest {
            organization_id: organization_id.to_owned(),
            ..Default::default()
        }),
        confidential_organization_ids(state, cookie),
    );
    let response = response?.into_owned();
    let organization = response.organization.into_option().unwrap_or_default();
    let billing = response.billing.into_option().unwrap_or_default();
    let quota = response.quota.into_option().unwrap_or_default();
    let usage = response.usage.into_option().unwrap_or_default();
    let abuse = response.abuse_signals.into_option().unwrap_or_default();
    let suspended_seconds = organization
        .suspended_at
        .into_option()
        .map(|value| value.seconds);
    let quota_source = quota_source_label(
        &billing.rate_card,
        quota.explicit.is_set(),
        &billing.effective_plan,
    );
    Ok(AdminOrganizationView {
        agent_chat: organization.agent_chat,
        automations: organization.automations,
        gvisor_environments: organization.gvisor_environments,
        assistant_channels: organization.assistant_channels,
        artifacts: organization.artifacts,
        rex_hub: organization.rex_hub,
        mesh_inbox: organization.mesh_inbox,
        otel_export: organization.otel_export,
        nested_kvm: organization.nested_kvm,
        confidential_environments: confidential
            .as_ref()
            .map(|ids| ids.contains(&organization.id)),
        id: organization.id,
        name: organization.name,
        slug: organization.slug,
        created: timestamp_text(
            organization
                .created_at
                .into_option()
                .map(|value| value.seconds),
        ),
        suspended: suspended_seconds.is_some(),
        suspended_at: suspended_seconds
            .map(|s| timestamp_text(Some(s)))
            .unwrap_or_default(),
        suspended_reason: organization.suspended_reason.unwrap_or_default(),
        suspended_by: organization.suspended_by.unwrap_or_default(),
        abuse_signals: AdminAbuseSignalsView {
            score: abuse.score,
            level: if abuse.level.is_empty() {
                "low".to_owned()
            } else {
                abuse.level
            },
            egress_refusals_24h: abuse.egress_refusals_24h,
            anti_abuse_signals_24h: abuse.anti_abuse_signals_24h,
            rate_limit_bursts_24h: abuse.rate_limit_bursts_24h,
            failed_sandboxes_24h: abuse.failed_sandboxes_24h,
            signals: abuse
                .signals
                .into_iter()
                .map(|item| AdminAbuseSignalItemView {
                    code: item.code,
                    label: item.label,
                    severity: item.severity,
                    count: item.count,
                    detail: item.detail,
                })
                .collect(),
            evaluated_at: timestamp_text(abuse.evaluated_at.into_option().map(|v| v.seconds)),
        },
        members: response
            .members
            .into_iter()
            .map(|member| AdminMemberRow {
                email: if member.email.is_empty() {
                    member.user_id
                } else {
                    member.email
                },
                role: member.role,
                joined: timestamp_text(member.joined_at.into_option().map(|value| value.seconds)),
            })
            .collect(),
        billing_plan: billing.billing_plan.clone(),
        billing_status: billing.billing_status,
        billing_exempt: billing.billing_exempt,
        has_payment_method: organization.has_payment_method,
        has_active_stripe_subscription: billing.has_active_stripe_subscription,
        effective_plan: if billing.effective_plan.is_empty() {
            "None".to_owned()
        } else {
            billing.effective_plan.clone()
        },
        billing_plans: billing_plan_options(&billing.effective_plan, &billing.billing_plan),
        rate_card: RATE_CARDS
            .iter()
            .find(|(value, _)| *value == billing.rate_card)
            .map_or_else(
                || billing.rate_card.clone(),
                |(_, label)| (*label).to_owned(),
            ),
        rate_cards: RATE_CARDS
            .iter()
            .map(|(value, label)| RateCardOption {
                value,
                label,
                selected: *value == billing.rate_card,
            })
            .collect(),
        usage_discount_display: {
            let pct = format_discount_percent(billing.usage_discount_bps);
            if pct.is_empty() {
                "None".to_owned()
            } else {
                format!("{pct} off")
            }
        },
        usage_discount_input: format_discount_input(billing.usage_discount_bps),
        credit_balance: euro_text(billing.credit_balance_nano_eur),
        credit_negative: billing.credit_balance_nano_eur < 0,
        credit_balance_nano_eur: billing.credit_balance_nano_eur,
        auto_top_up_enabled: billing.auto_top_up_enabled,
        auto_top_up_cents: billing.auto_top_up_cents,
        credit_entries: billing
            .recent_credit
            .into_iter()
            .map(|entry| AdminCreditRow {
                kind: credit_kind_text(&entry.kind).to_owned(),
                amount: euro_text(entry.amount_nano_eur),
                when: timestamp_text(entry.created_at.into_option().map(|value| value.seconds)),
                note: entry.reason,
            })
            .collect(),
        subscriptions: billing
            .subscriptions
            .into_iter()
            .map(|subscription| AdminSubscriptionRow {
                kind: subscription.kind,
                plan: subscription.plan,
                status: subscription.status,
                updated: timestamp_text(
                    subscription
                        .updated_at
                        .into_option()
                        .map(|value| value.seconds),
                ),
            })
            .collect(),
        has_explicit_quota: quota.explicit.is_set(),
        quota_source,
        effective_quota: quota_view(quota.effective.into_option().unwrap_or_default()),
        active_sandboxes: usage.active_sandboxes,
        used_cpu: cpu_text(usage.cpu_millicores),
        used_memory: memory_text(usage.memory_mb),
        rate_limit_overrides: Vec::new(),
        per_org_rate_limit_names: Vec::new(),
        rate_limits_unavailable: false,
        api_keys: response
            .api_keys
            .into_iter()
            .map(|key| AdminApiKeyRow {
                name: key.name,
                created: timestamp_text(key.created_at.into_option().map(|value| value.seconds)),
                last_used: key
                    .last_used_at
                    .into_option()
                    .map(|value| calendar_datetime(value.seconds))
                    .unwrap_or_else(|| "Never".to_owned()),
                expires: key
                    .expires_at
                    .into_option()
                    .map(|value| calendar_datetime(value.seconds))
                    .unwrap_or_else(|| "Never".to_owned()),
                disabled: key.disabled,
            })
            .collect(),
    })
}

pub async fn set_organization_rate_card(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    rate_card: &str,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_rate_card(SetOrganizationRateCardRequest {
            organization_id: organization_id.to_owned(),
            rate_card: rate_card.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_usage_discount(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    discount_bps: i32,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_usage_discount(SetOrganizationUsageDiscountRequest {
            organization_id: organization_id.to_owned(),
            discount_bps,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_billing_plan(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    plan: &str,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_billing_plan(SetOrganizationBillingPlanRequest {
            organization_id: organization_id.to_owned(),
            plan: plan.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_dedicated_cpu(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    dedicated_cpu: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_dedicated_cpu(SetOrganizationDedicatedCpuRequest {
            organization_id: organization_id.to_owned(),
            dedicated_cpu,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_agent_chat(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    agent_chat: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_agent_chat(SetOrganizationAgentChatRequest {
            organization_id: organization_id.to_owned(),
            agent_chat,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_automations(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    automations: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_automations(SetOrganizationAutomationsRequest {
            organization_id: organization_id.to_owned(),
            automations,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_gvisor_environments(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    gvisor_environments: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_gvisor_environments(SetOrganizationGvisorEnvironmentsRequest {
            organization_id: organization_id.to_owned(),
            gvisor_environments,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_assistant_channels(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    assistant_channels: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_assistant_channels(SetOrganizationAssistantChannelsRequest {
            organization_id: organization_id.to_owned(),
            assistant_channels,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_artifacts(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    artifacts: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_artifacts(SetOrganizationArtifactsRequest {
            organization_id: organization_id.to_owned(),
            artifacts,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_rex_hub(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    rex_hub: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_rex_hub(SetOrganizationRexHubRequest {
            organization_id: organization_id.to_owned(),
            rex_hub,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_mesh_inbox(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    mesh_inbox: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_mesh_inbox(SetOrganizationMeshInboxRequest {
            organization_id: organization_id.to_owned(),
            mesh_inbox,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_otel_export(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    otel_export: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_otel_export(SetOrganizationOtelExportRequest {
            organization_id: organization_id.to_owned(),
            otel_export,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_nested_kvm(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    nested_kvm: bool,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_nested_kvm(SetOrganizationNestedKvmRequest {
            organization_id: organization_id.to_owned(),
            nested_kvm,
            ..Default::default()
        })
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct AdminNestedKvmAccessRequestRow {
    pub id: String,
    pub organization_id: String,
    pub organization_name: String,
    pub organization_slug: String,
    pub requester_email: String,
    pub reason: String,
    pub status: String,
    pub review_note: String,
    pub created_at: String,
    pub reviewed_at: String,
    pub organization_nested_kvm_enabled: bool,
}

impl AdminNestedKvmAccessRequestRow {
    pub fn status_tone(&self) -> &'static str {
        match self.status.as_str() {
            "approved" => "success",
            "pending" => "warning",
            "denied" | "revoked" => "danger",
            _ => "",
        }
    }
}

pub async fn list_nested_kvm_access_requests(
    state: &AppState,
    cookie: HeaderValue,
    status: &str,
    organization_id: &str,
) -> Result<Vec<AdminNestedKvmAccessRequestRow>, ConnectError> {
    let response = admin_client(state, cookie)
        .list_nested_kvm_access_requests(ListNestedKvmAccessRequestsRequest {
            status: status.to_owned(),
            organization_id: organization_id.to_owned(),
            limit: 100,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .requests
        .into_iter()
        .map(|req| AdminNestedKvmAccessRequestRow {
            id: req.id,
            organization_id: req.organization_id,
            organization_name: req.organization_name,
            organization_slug: req.organization_slug,
            requester_email: req
                .requester_email
                .or(req.requester_user_id)
                .unwrap_or_else(|| "Unknown".to_owned()),
            reason: req.reason,
            status: req.status,
            review_note: req.review_note.unwrap_or_default(),
            created_at: timestamp_text(req.created_at.into_option().map(|v| v.seconds)),
            reviewed_at: timestamp_text(req.reviewed_at.into_option().map(|v| v.seconds)),
            organization_nested_kvm_enabled: req.organization_nested_kvm_enabled,
        })
        .collect())
}

pub async fn approve_nested_kvm_access_request(
    state: &AppState,
    cookie: HeaderValue,
    request_id: &str,
    review_note: &str,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .approve_nested_kvm_access_request(ApproveNestedKvmAccessRequestRequest {
            request_id: request_id.to_owned(),
            review_note: review_note.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn deny_nested_kvm_access_request(
    state: &AppState,
    cookie: HeaderValue,
    request_id: &str,
    review_note: &str,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .deny_nested_kvm_access_request(DenyNestedKvmAccessRequestRequest {
            request_id: request_id.to_owned(),
            review_note: review_note.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn revoke_organization_nested_kvm_access(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    review_note: &str,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .revoke_organization_nested_kvm_access(RevokeOrganizationNestedKvmAccessRequest {
            organization_id: organization_id.to_owned(),
            review_note: review_note.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn adjust_organization_credit(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    amount_nano_eur: i64,
    reason: &str,
    idempotency_key: &str,
    confirmed_balance_nano_eur: Option<i64>,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .adjust_organization_credit(AdjustOrganizationCreditRequest {
            organization_id: organization_id.to_owned(),
            amount_nano_eur,
            reason: reason.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            confirmed_balance_nano_eur,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn set_organization_quota(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
    quota: QuotaMutation,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_organization_environment_quota(SetOrganizationEnvironmentQuotaRequest {
            organization_id: organization_id.to_owned(),
            quota: Some(quota_message(quota)).into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// The defaults for organizations without their own quota.
pub async fn default_quota(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<QuotaView, ConnectError> {
    let response = admin_client(state, cookie)
        .get_default_environment_quota(GetDefaultEnvironmentQuotaRequest::default())
        .await?
        .into_owned();
    Ok(quota_view(response.quota.into_option().unwrap_or_default()))
}

pub async fn set_default_quota(
    state: &AppState,
    cookie: HeaderValue,
    quota: QuotaMutation,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_default_environment_quota(SetDefaultEnvironmentQuotaRequest {
            quota: Some(quota_message(quota)).into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

fn quota_message(quota: QuotaMutation) -> EnvironmentQuota {
    EnvironmentQuota {
        max_concurrent_environments: quota.sandboxes,
        max_concurrent_sandbox: quota.sandboxes,
        max_cpu_millicores: quota.cpu_millicores,
        max_memory_mb: quota.memory_mb,
        ..Default::default()
    }
}

pub async fn clear_organization_quota(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .clear_organization_environment_quota(ClearOrganizationEnvironmentQuotaRequest {
            organization_id: organization_id.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

fn timestamp_text(seconds: Option<i64>) -> String {
    seconds
        .map(calendar_datetime)
        .unwrap_or_else(|| "Unknown time".to_owned())
}

/// Admission enforces both `max_concurrent_environments` and
/// `max_concurrent_sandbox` (`-1` means unlimited), so when a legacy row has
/// different values the stricter finite limit governs.
fn effective_concurrent_sandboxes(environments: i32, sandboxes: i32) -> i32 {
    match (environments, sandboxes) {
        (-1, other) | (other, -1) => other,
        (a, b) if a > 0 && b > 0 => a.min(b),
        (_, b) if b > 0 => b,
        (a, _) if a > 0 => a,
        (_, b) => b,
    }
}

pub fn quota_source_label(
    rate_card: &str,
    has_explicit_quota: bool,
    effective_plan: &str,
) -> String {
    if rate_card.trim().eq_ignore_ascii_case("unlimited") {
        return "Unlimited rate card (no quota)".to_owned();
    }
    if has_explicit_quota {
        return "Custom organization override".to_owned();
    }
    match effective_plan.trim().to_ascii_lowercase().as_str() {
        "payg" => {
            "Derived from the Pay as you go plan (per-sandbox shape limits and Pay as you go plan rate limits still apply)"
                .to_owned()
        }
        "pro" => {
            "Derived from the Pro plan (per-sandbox shape limits and Pro plan rate limits still apply)"
                .to_owned()
        }
        "max" => {
            "Derived from the Max plan (unlimited concurrent sandboxes; per-sandbox shape limits and Max plan rate limits still apply)"
                .to_owned()
        }
        "ultra" => {
            "Derived from the Ultra plan (unlimited concurrent sandboxes; per-sandbox shape limits and Ultra plan rate limits still apply)"
                .to_owned()
        }
        _ => "Fallback defaults (no active plan)".to_owned(),
    }
}

fn quota_view(quota: EnvironmentQuota) -> QuotaView {
    let sandboxes = effective_concurrent_sandboxes(
        quota.max_concurrent_environments,
        quota.max_concurrent_sandbox,
    );
    QuotaView {
        sandboxes: limit(sandboxes, |value| value.to_string()),
        cpu_millicores: limit(quota.max_cpu_millicores, |value| cpu_text(i64::from(value))),
        memory_mb: limit(quota.max_memory_mb, |value| memory_text(i64::from(value))),
    }
}

pub const NANO_EUR_PER_CENT: i64 = 10_000_000;
const NANO_EUR_PER_EURO: i64 = 1_000_000_000;

/// A nano-dollar amount in US dollars: two decimals, or up to six when the
/// amount has more (a minute of usage is a fraction of a cent), never rounded up.
pub fn euro_text(nano_eur: i64) -> String {
    let sign = if nano_eur < 0 { "-" } else { "" };
    let magnitude = nano_eur.unsigned_abs();
    let whole = magnitude / NANO_EUR_PER_EURO as u64;
    let fraction = format!("{:09}", magnitude % NANO_EUR_PER_EURO as u64);
    let fraction = fraction[..6].trim_end_matches('0');
    let fraction = format!("{fraction:0<2}");
    format!("{sign}${whole}.{fraction}")
}

/// An adjustment the server refused until the administrator confirms the
/// balance it leaves, below zero: what the page asks, and what Confirm sends
/// again (#4754).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditConfirmationView {
    /// As entered, in dollars.
    pub amount: String,
    pub reason: String,
    pub idempotency_key: String,
    pub confirmed_balance_nano_eur: i64,
    pub question: String,
}

/// The organization's default card as the page names it, such as
/// "Visa •••• 4242": `Some(None)` when it has none, and `None` when billing
/// can't say (#5094).
pub async fn default_card(
    state: &AppState,
    cookie: HeaderValue,
    organization_id: &str,
) -> Option<Option<String>> {
    let response = catalog_client(state, cookie)
        .get_organization_default_card(GetOrganizationDefaultCardRequest {
            organization_id: organization_id.to_owned(),
            ..Default::default()
        })
        .await
        .ok()?
        .into_owned();
    Some(response.card.into_option().map(|card| {
        format!(
            "{} •••• {}",
            crate::billing_connect::card_brand_name(&card.brand),
            card.last4
        )
    }))
}

/// What confirming an adjustment that leaves `balance_nano_eur`, below zero,
/// sets off: a top-up charge to the card it names, or refused work (#4754,
/// #5094, journey `billing-admin-adjust`). `card` is [`default_card`]'s
/// answer; when billing can't say, the question names both outcomes. On
/// Unlimited nothing is charged or refused, whatever top-up says (#6503).
pub fn negative_balance_question(
    balance_nano_eur: i64,
    unlimited: bool,
    auto_top_up_enabled: bool,
    auto_top_up_cents: i32,
    card: Option<Option<&str>>,
) -> String {
    let balance = euro_text(balance_nano_eur);
    let top_up = euro_text(i64::from(auto_top_up_cents) * (NANO_EUR_PER_EURO / 100));
    if unlimited {
        return format!(
            "This leaves the balance at {balance}. The organization is on Unlimited, so nothing is charged or refused."
        );
    }
    match (auto_top_up_enabled, card) {
        (true, Some(Some(card))) => format!(
            "This leaves the balance at {balance}. Automatic top-up is on, so {card} is charged {top_up} within seconds."
        ),
        (true, None) => format!(
            "This leaves the balance at {balance}. Automatic top-up is on at {top_up}, so a saved card is charged within seconds; without one, new Sandboxes and starts are refused."
        ),
        _ => format!(
            "This leaves the balance at {balance}. New Sandboxes and starts are refused, and running Sandboxes stop after 24 hours; their storage is kept."
        ),
    }
}

/// An administrator's euro amount ("25", "-10.5", "+0.01") in nano-euros:
/// at most two decimals, non-zero, and at most EUR 100,000 either way.
pub fn euro_amount_nano(text: &str) -> Option<i64> {
    let text = text.trim();
    let (negative, digits) = match text.as_bytes().first()? {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.is_empty()
        || whole.len() > 6
        || fraction.len() > 2
        || (digits.contains('.') && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let cents = whole.parse::<i64>().ok()? * 100 + format!("{fraction:0<2}").parse::<i64>().ok()?;
    if cents == 0 || cents > 100_000 * 100 {
        return None;
    }
    let nano = cents * NANO_EUR_PER_CENT;
    Some(if negative { -nano } else { nano })
}

fn credit_kind_text(kind: &str) -> &'static str {
    match kind {
        "grant" => "Grant",
        "usage" => "Usage",
        "top_up" => "Top-up",
        "adjustment" => "Adjustment",
        _ => "Other",
    }
}

fn limit(value: i32, display: impl Fn(i32) -> String) -> QuotaLimitView {
    QuotaLimitView {
        value,
        display: if value == -1 {
            "Unlimited".to_owned()
        } else {
            display(value)
        },
    }
}

fn cpu_text(millicores: i64) -> String {
    if millicores % 1000 == 0 {
        format!("{} vCPU", millicores / 1000)
    } else {
        format!("{:.2} vCPU", millicores as f64 / 1000.0)
    }
}

fn memory_text(mebibytes: i64) -> String {
    if mebibytes % 1024 == 0 {
        format!("{} GiB", mebibytes / 1024)
    } else {
        format!("{:.1} GiB", mebibytes as f64 / 1024.0)
    }
}

fn plan_view(plan: codewire_admin_proto::codewire::admin::v1::CatalogPlan) -> CatalogPlanView {
    let spec = plan.plan.into_option().unwrap_or_default();
    CatalogPlanView {
        resource_type: plan.resource_type,
        plan_key: plan.plan_key,
        display_name: spec.display_name,
        price_cents: spec.price_cents,
        included_devs: spec.included_devs,
        max_concurrent_ws: spec.max_concurrent_ws,
        max_team_members: spec.max_team_members,
        storage_gb: spec.storage_gb,
        is_contact_us: spec.is_contact_us,
        is_admin_only: spec.is_admin_only,
        included_cpu_hours: spec.included_cpu_hours,
        included_mem_gb_hours: spec.included_mem_gb_hours,
        included_disk_gb_hours: spec.included_disk_gb_hours,
        cpu_overage_cents: spec.cpu_overage_cents,
        mem_overage_cents: spec.mem_overage_cents,
        disk_overage_cents: spec.disk_overage_cents,
        archived: plan.archived,
    }
}

fn plan_spec(plan: CatalogPlanView) -> PlanSpec {
    PlanSpec {
        display_name: plan.display_name,
        price_cents: plan.price_cents,
        included_devs: plan.included_devs,
        max_concurrent_ws: plan.max_concurrent_ws,
        max_team_members: plan.max_team_members,
        storage_gb: plan.storage_gb,
        is_contact_us: plan.is_contact_us,
        is_admin_only: plan.is_admin_only,
        included_cpu_hours: plan.included_cpu_hours,
        included_mem_gb_hours: plan.included_mem_gb_hours,
        included_disk_gb_hours: plan.included_disk_gb_hours,
        cpu_overage_cents: plan.cpu_overage_cents,
        mem_overage_cents: plan.mem_overage_cents,
        disk_overage_cents: plan.disk_overage_cents,
        ..Default::default()
    }
}

fn migration_view(
    run: codewire_admin_proto::codewire::admin::v1::MigrationRun,
) -> MigrationRunView {
    MigrationRunView {
        occurred: run
            .created_at
            .into_option()
            .map(|value| calendar_datetime(value.seconds))
            .unwrap_or_else(|| "Unknown time".to_owned()),
        resource_type: run.resource_type,
        source_plan_key: run.source_plan_key,
        target_plan_key: run.target_plan_key,
        proration_behavior: run.proration_behavior,
        migrated_count: run.migrated_count,
        skipped_count: run.skipped_count,
        failed_count: run.failed_count,
        created_by: run.created_by.unwrap_or_else(|| "—".to_owned()),
    }
}

fn bounded(mut value: String, limit: usize) -> String {
    if value.len() <= limit {
        return value;
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push('…');
    value
}

fn severity_tone(severity: &str) -> &'static str {
    match severity {
        "error" => "danger",
        "warn" => "warning",
        _ => "muted",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn euro_amounts_round_trip_as_operators_write_them() {
        use super::{euro_amount_nano, euro_text};
        assert_eq!(euro_text(50_000_000_000), "$50.00");
        assert_eq!(euro_text(-1_500_000_000), "-$1.50");
        assert_eq!(euro_text(0), "$0.00");
        // A minute of the default sandbox is a fraction of a cent.
        assert_eq!(euro_text(-3_385_000), "-$0.003385");
        assert_eq!(euro_text(-3_385_999), "-$0.003385");
        assert_eq!(euro_amount_nano("25"), Some(25_000_000_000));
        assert_eq!(euro_amount_nano(" -10.5 "), Some(-10_500_000_000));
        assert_eq!(euro_amount_nano("+0.01"), Some(10_000_000));
        assert_eq!(euro_amount_nano("100000"), Some(100_000_000_000_000));
        for invalid in [
            "",
            "-",
            "0",
            "0.00",
            "1.",
            ".5",
            "1.234",
            "100000.01",
            "1e3",
            "1,5",
            "--1",
            "abc",
            "9999999",
        ] {
            assert_eq!(euro_amount_nano(invalid), None, "{invalid:?}");
        }
    }

    use super::*;

    #[test]
    fn admin_display_values_are_bounded_and_safe() {
        // Monthly Cost is compute credit, in dollars (#5318).
        assert_eq!(euro_text(40_000_000), "$0.04");
        assert!(bounded("é".repeat(3_000), 4_096).len() <= 4_099);
        assert_eq!(severity_tone("error"), "danger");
        assert_eq!(severity_tone("unknown"), "muted");
    }

    #[test]
    fn quota_limits_read_as_operators_count_them() {
        let view = quota_view(EnvironmentQuota {
            max_concurrent_environments: -1,
            max_concurrent_sandbox: 50,
            max_cpu_millicores: 32_000,
            max_memory_mb: 65_536,
            ..Default::default()
        });
        assert_eq!(view.sandboxes.value, 50);
        assert_eq!(view.sandboxes.display, "50");
        assert_eq!(view.cpu_millicores.display, "32 vCPU");
        assert_eq!(view.memory_mb.display, "64 GiB");
        assert_eq!(cpu_text(2_500), "2.50 vCPU");
        assert_eq!(memory_text(1_536), "1.5 GiB");

        // Legacy rows with different limits show the stricter effective limit.
        for (environments, sandboxes, expected_value, expected_display) in [
            (-1, -1, -1, "Unlimited"),
            (10, -1, 10, "10"),
            (10, 50, 10, "10"),
            (50, 10, 10, "10"),
        ] {
            let view = quota_view(EnvironmentQuota {
                max_concurrent_environments: environments,
                max_concurrent_sandbox: sandboxes,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
                ..Default::default()
            });
            assert_eq!(view.sandboxes.value, expected_value);
            assert_eq!(view.sandboxes.display, expected_display);
        }

        // Saving writes the single concurrent sandboxes limit to both RPC fields.
        let message = quota_message(QuotaMutation {
            sandboxes: 25,
            cpu_millicores: 16_000,
            memory_mb: 32_768,
        });
        assert_eq!(message.max_concurrent_environments, 25);
        assert_eq!(message.max_concurrent_sandbox, 25);
        assert_eq!(message.max_cpu_millicores, 16_000);
        assert_eq!(message.max_memory_mb, 32_768);
    }

    #[test]
    fn quota_source_label_distinguishes_unlimited_override_plan_and_fallback() {
        assert_eq!(
            quota_source_label("unlimited", true, "payg"),
            "Unlimited rate card (no quota)"
        );
        assert_eq!(
            quota_source_label("regular", true, "payg"),
            "Custom organization override"
        );
        assert_eq!(
            quota_source_label("regular", false, "payg"),
            "Derived from the Pay as you go plan (per-sandbox shape limits and Pay as you go plan rate limits still apply)"
        );
        assert_eq!(
            quota_source_label("regular", false, "pro"),
            "Derived from the Pro plan (per-sandbox shape limits and Pro plan rate limits still apply)"
        );
        assert_eq!(
            quota_source_label("regular", false, "max"),
            "Derived from the Max plan (unlimited concurrent sandboxes; per-sandbox shape limits and Max plan rate limits still apply)"
        );
        assert_eq!(
            quota_source_label("regular", false, "ultra"),
            "Derived from the Ultra plan (unlimited concurrent sandboxes; per-sandbox shape limits and Ultra plan rate limits still apply)"
        );
        assert_eq!(
            quota_source_label("regular", false, ""),
            "Fallback defaults (no active plan)"
        );
    }

    #[test]
    fn admin_organization_view_formats_active_plan_and_status() {
        let mut org = AdminOrganizationView {
            effective_plan: "max".into(),
            billing_status: "active".into(),
            ..Default::default()
        };
        assert_eq!(org.active_plan_label(), "Max ($100/month)");
        assert_eq!(org.billing_status_label(), "Active");
        assert_eq!(org.billing_status_tone(), "success");
        assert!(org.show_billing_status_badge());

        org.effective_plan = "pro".into();
        assert_eq!(org.active_plan_label(), "Pro ($40/month)");

        org.effective_plan = "ultra".into();
        assert_eq!(org.active_plan_label(), "Ultra ($500/month)");

        org.effective_plan = "payg".into();
        assert_eq!(org.active_plan_label(), "Pay as you go");

        org.effective_plan = "None".into();
        org.billing_plan = "none".into();
        org.billing_status = "none".into();
        assert_eq!(org.active_plan_label(), "No active plan");
        assert!(!org.show_billing_status_badge());

        // No paid plan + no card + positive credit -> Pay as you go (credit).
        org.has_payment_method = false;
        org.credit_balance_nano_eur = 25_000_000_000;
        assert_eq!(org.active_plan_label(), "Pay as you go (credit)");

        // Active payg without card + positive credit agrees with the same wording.
        org.effective_plan = "payg".into();
        org.billing_plan = "payg".into();
        org.billing_status = "active".into();
        assert_eq!(org.active_plan_label(), "Pay as you go (credit)");

        // Once a card is attached, show Pay as you go.
        org.has_payment_method = true;
        assert_eq!(org.active_plan_label(), "Pay as you go");

        // Inactive billing status does not advertise Pay as you go even with credit.
        org.effective_plan = "None".into();
        org.billing_plan = "none".into();
        org.billing_status = "canceled".into();
        org.has_payment_method = false;
        assert_eq!(org.active_plan_label(), "No active plan");

        org.billing_status = "none".into();
        org.credit_balance_nano_eur = 0;
        org.rate_card = "Unlimited".into();
        assert_eq!(org.active_plan_label(), "Unlimited");
    }

    #[test]
    fn admin_organization_row_reflects_usable_credit_consistently() {
        let mk = |plan: &str, status: &str, card: bool, credit: i64| AdminOrganizationRow {
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            billing_plan: plan.into(),
            billing_status: status.into(),
            has_payment_method: card,
            credit_balance_nano_eur: credit,
            usage_discount_bps: 0,
            created: "Nov 1, 2026".into(),
            created_timestamp: 1_793_145_600,
            url: "/admin/organizations/org_synthetic/".into(),
            confidential_environments: Some(false),
            sandboxes: None,
            suspended: false,
            suspended_at: None,
            suspended_reason: None,
            abuse_score: 0,
            abuse_level: "low".into(),
        };

        let credit_only = mk("none", "none", false, 25_000_000_000);
        assert_eq!(credit_only.billing_plan_label(), "Pay as you go (credit)");
        assert_eq!(credit_only.billing_status_label(), "Active");
        assert_eq!(credit_only.billing_status_tone(), "success");
        assert!(credit_only.is_active_billing());

        let payg_credit_only = mk("payg", "active", false, 25_000_000_000);
        assert_eq!(
            payg_credit_only.billing_plan_label(),
            "Pay as you go (credit)"
        );

        let payg_with_card = mk("payg", "active", true, 25_000_000_000);
        assert_eq!(payg_with_card.billing_plan_label(), "Pay as you go");

        let canceled_credit = mk("none", "canceled", false, 25_000_000_000);
        assert_eq!(canceled_credit.billing_plan_label(), "No plan");
        assert_eq!(canceled_credit.billing_status_label(), "Canceled");
        assert!(!canceled_credit.is_active_billing());

        let empty = mk("none", "none", false, 0);
        assert_eq!(empty.billing_plan_label(), "No plan");
        assert_eq!(empty.billing_status_label(), "None");
        assert!(!empty.is_active_billing());
    }

    #[test]
    fn discount_percent_parsing_and_formatting_round_trip() {
        assert_eq!(parse_discount_percent_bps("0"), Some(0));
        assert_eq!(parse_discount_percent_bps("30"), Some(3_000));
        assert_eq!(parse_discount_percent_bps("30%"), Some(3_000));
        assert_eq!(parse_discount_percent_bps(" 12.5 "), Some(1_250));
        assert_eq!(parse_discount_percent_bps("12.25"), Some(1_225));
        assert_eq!(parse_discount_percent_bps("100"), Some(10_000));
        assert_eq!(parse_discount_percent_bps("100.00"), Some(10_000));
        for invalid in ["", "-1", "+10", "100.01", "101", "12.345", "abc", ".5"] {
            assert_eq!(parse_discount_percent_bps(invalid), None, "{invalid}");
        }

        assert_eq!(format_discount_percent(0), "");
        assert_eq!(format_discount_percent(3_000), "30%");
        assert_eq!(format_discount_percent(1_250), "12.5%");
        assert_eq!(format_discount_percent(1_225), "12.25%");
        assert_eq!(format_discount_input(0), "0");
        assert_eq!(format_discount_input(3_000), "30");
    }
}
