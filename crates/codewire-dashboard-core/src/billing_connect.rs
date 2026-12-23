use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderValue;
use codewire_proto::codewire::console::v1::{
    ActivatePaygPlanRequest, ActivatePendingPlanRequest, ActivatePendingPlanResponse,
    AddCreditRequest, AddCreditResponse, BeginCardSetupRequest, BillingServiceClient,
    CardSetupSettlement, CreateCheckoutSessionRequest, CreatePortalSessionRequest,
    FinishCardSetupRequest, GetBillingOverviewRequest, GetBillingOverviewResponse,
    GetEnvironmentUsageRequest, GetSignupCreditRequest, ListBillingEventsRequest,
    ListInvoicesRequest, ListPaymentMethodsRequest, ReconcilePlanCheckoutSessionRequest,
    RemovePaymentMethodRequest, ReservePlanRequest, SavedPaymentMethod,
    SetDefaultPaymentMethodRequest, SwitchOrganizationPlanRequest, SwitchOrganizationPlanResponse,
    UpdateAutoTopUpRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    admin_connect::euro_text,
    billing_banner::{CreditFacts, SandboxLoad, runway_text},
    dependency::{DependencyResult, PageDependency, resolve_connect},
    state::AppState,
    time_display::calendar_date,
    transport::BrowserTransport,
    usage_scale::{UsageScale, ZERO_Y},
    view::SandboxStartView,
};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the Billing page waits for the Sandboxes its runway reads.
const RUNWAY_SANDBOXES_TIMEOUT: Duration = Duration::from_secs(2);
/// A purchase charges the card through several Stripe calls, which billing
/// bounds at 30 seconds.
const ADD_CREDIT_TIMEOUT: Duration = Duration::from_secs(40);

/// How long the pricing page keeps the sign-up credit it read, and how long
/// it waits for billing before saying nothing about one.
const SIGNUP_CREDIT_TTL: Duration = Duration::from_secs(60);
const SIGNUP_CREDIT_TIMEOUT: Duration = Duration::from_secs(1);

/// The sign-up and card-added bonus credits the pricing/onboarding pages last
/// read, and when.
#[derive(Default)]
pub struct SignupCreditCache(tokio::sync::Mutex<Option<(std::time::Instant, i64, i64)>>);

/// The `(signup_credit_nano_eur, card_added_credit_nano_eur)` settings read
/// through billing's public method and cached for a minute. When billing
/// doesn't answer both are 0, so the page promises nothing.
pub async fn signup_credits_nano_eur(state: &AppState) -> (i64, i64) {
    let mut cached = state.signup_credit.0.lock().await;
    if let Some((read_at, signup, card_added)) = *cached
        && read_at.elapsed() < SIGNUP_CREDIT_TTL
    {
        return (signup, card_added);
    }
    let client = BillingServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: None,
            origin: None,
        },
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(SIGNUP_CREDIT_TIMEOUT),
    );
    let (signup, card_added) = match client
        .get_signup_credit(GetSignupCreditRequest::default())
        .await
    {
        Ok(response) => {
            let owned = response.into_owned();
            (
                owned.amount_nano_eur.max(0),
                owned.card_added_credit_nano_eur.max(0),
            )
        }
        Err(_) => (0, 0),
    };
    *cached = Some((std::time::Instant::now(), signup, card_added));
    (signup, card_added)
}

/// The credit a new organization is granted at sign-up, in nano-euros.
pub async fn signup_credit_nano_eur(state: &AppState) -> i64 {
    signup_credits_nano_eur(state).await.0
}

/// The bonus credit granted when adding a card, in nano-euros.
pub async fn card_added_credit_nano_eur(state: &AppState) -> i64 {
    signup_credits_nano_eur(state).await.1
}

/// The sign-up credit as the pricing page says it: whole euros without
/// cents ("$10"), otherwise to the cent ("$7.50"). `None` when there is none.
pub fn signup_credit_text(nano_eur: i64) -> Option<String> {
    const NANO_EUR_PER_CENT: i64 = 10_000_000;
    let cents = nano_eur / NANO_EUR_PER_CENT;
    (cents > 0).then(|| {
        if cents % 100 == 0 {
            format!("${}", cents / 100)
        } else {
            format!("${}.{:02}", cents / 100, cents % 100)
        }
    })
}

/// How long the billing banner and Create Sandbox wait for the overview
/// before saying nothing about credit.
const CREDIT_FACTS_TIMEOUT: Duration = Duration::from_secs(2);

/// Active cloud plan resource caps shown on the Create Sandbox form so users
/// see their plan's limits before submitting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanResourceLimits {
    pub plan_name: String,
    pub max_vcpu: u32,
    pub max_memory_gib: u32,
    pub max_disk_gib: u32,
}

/// Billing context loaded once for the Create Sandbox form (credit refusal +
/// active plan limits, reusing the single `GetBillingOverview` call).
#[derive(Debug)]
pub struct CreateBillingContext {
    pub credit: CreditFacts,
    pub plan_limits: Option<PlanResourceLimits>,
    pub overview: GetBillingOverviewResponse,
    pub reserved_cpu_allowed: bool,
}

/// The organization's credit and active plan limits, as Create Sandbox reads
/// them. `None` when billing does not answer within its budget.
pub async fn create_billing_context(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Option<CreateBillingContext> {
    let billing = client(state, cookie);
    let request = billing.get_billing_overview(GetBillingOverviewRequest {
        org_id: org_id.to_owned(),
        ..Default::default()
    });
    let Ok(Ok(overview)) = tokio::time::timeout(CREDIT_FACTS_TIMEOUT, request).await else {
        return None;
    };
    let overview = overview.into_owned();
    let plan_limits = plan_limits_of(&overview);
    let credit = facts_of(&overview);
    let reserved_cpu_allowed = reserved_cpu_allowed_of(&overview);
    Some(CreateBillingContext {
        credit,
        plan_limits,
        overview,
        reserved_cpu_allowed,
    })
}

pub fn reserved_cpu_allowed_of(overview: &GetBillingOverviewResponse) -> bool {
    if !overview.billing_enabled || overview.unmetered {
        return true;
    }
    let key = overview.plan.trim().to_ascii_lowercase();
    let status = overview.status.trim().to_ascii_lowercase();
    matches!(key.as_str(), "pro" | "max" | "ultra")
        && matches!(status.as_str(), "active" | "trialing" | "past_due")
}

fn plan_limits_of(overview: &GetBillingOverviewResponse) -> Option<PlanResourceLimits> {
    if !overview.billing_enabled || overview.unmetered {
        return None;
    }
    let max_vcpu = u32::try_from(overview.max_vcpu).ok().filter(|&v| v > 0)?;
    let max_memory_gib = u32::try_from(overview.max_memory_gib)
        .ok()
        .filter(|&v| v > 0)?;
    let max_disk_gib = u32::try_from(overview.max_disk_gib)
        .ok()
        .filter(|&v| v > 0)?;
    let plan_name = if !overview.plan_display_name.trim().is_empty() {
        overview.plan_display_name.clone()
    } else if !overview.plan.trim().is_empty() {
        overview.plan.clone()
    } else {
        "Current plan".to_owned()
    };
    Some(PlanResourceLimits {
        plan_name,
        max_vcpu,
        max_memory_gib,
        max_disk_gib,
    })
}

/// The organization's credit, as the billing banner reads it. `None` when
/// billing does not answer within its budget, which shows no banner.
pub async fn credit_facts(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Option<CreditFacts> {
    create_billing_context(state, cookie, org_id)
        .await
        .map(|ctx| ctx.credit)
}

/// The credit facts an overview states.
fn facts_of(overview: &GetBillingOverviewResponse) -> CreditFacts {
    let rates = overview.rates.as_option().cloned().unwrap_or_default();
    CreditFacts {
        balance_nano_eur: overview.credit_balance_nano_eur,
        has_card: overview.has_payment_method,
        card: overview
            .default_card
            .as_option()
            .map(|card| format!("{} •••• {}", card_brand_name(&card.brand), card.last4)),
        auto_top_up: overview.auto_top_up_enabled,
        auto_top_up_cents: overview.auto_top_up_cents,
        top_up_charging_cents: overview.top_up_charging_cents,
        enforced: overview.credit_enforced,
        billing_enabled: overview.billing_enabled,
        unmetered: overview.unmetered,
        cpu_nano_eur_per_vcpu_hour: rates.cpu_nano_eur_per_vcpu_hour,
        gvisor_cpu_nano_eur_per_vcpu_hour: rates.gvisor_cpu_nano_eur_per_vcpu_hour,
        reserved_cpu_nano_eur_per_vcpu_hour: rates.reserved_cpu_nano_eur_per_vcpu_hour,
        confidential_cpu_nano_eur_per_vcpu_hour: rates.confidential_cpu_nano_eur_per_vcpu_hour,
        memory_nano_eur_per_gib_hour: rates.memory_nano_eur_per_gib_hour,
        disk_nano_eur_per_gib_hour: rates.disk_nano_eur_per_gib_hour,
        exhausted_at: overview
            .credit_exhausted_at
            .as_option()
            .map(|value| value.seconds),
        cloud_activation_pending: overview.cloud_activation_pending,
        pending_plan: (!overview.pending_plan.trim().is_empty())
            .then(|| overview.pending_plan.clone()),
    }
}

#[derive(Debug)]
pub struct BillingUsageRow {
    pub name: String,
    pub cost: String,
}

#[derive(Debug)]
pub struct BillingInvoiceRow {
    pub period: String,
    pub amount: String,
    pub status: String,
    pub hosted_url: String,
    pub has_hosted_url: bool,
    pub pdf_url: String,
    pub has_pdf_url: bool,
}

#[derive(Debug)]
pub struct BillingEventRow {
    pub event_type: String,
    pub occurred: String,
    pub amount: String,
    pub has_amount: bool,
}

#[derive(Debug)]
pub struct BillingUsageBar {
    pub x: usize,
    pub y: usize,
    pub height: usize,
    pub label: String,
}

/// The default card as its row on the Billing page shows it.
#[derive(Debug, PartialEq, Eq)]
pub struct PaymentCardView {
    /// The brand as people name it, such as "American Express".
    pub brand: &'static str,
    pub last4: String,
    /// Month and year, such as "11/2026".
    pub expiry: String,
    /// The card's expiry month has ended.
    pub expired: bool,
}

impl PaymentCardView {
    /// A card is valid through the last day of its expiry month, so it is
    /// expired only once a later month has started (UTC).
    pub fn new(
        card: &codewire_proto::codewire::console::v1::PaymentCard,
        today: time::Date,
    ) -> Self {
        let now = (today.year(), u8::from(today.month()) as i32);
        Self {
            brand: card_brand_name(&card.brand),
            last4: card.last4.clone(),
            expiry: format!("{:02}/{}", card.exp_month, card.exp_year),
            expired: (card.exp_year, card.exp_month) < now,
        }
    }
}

/// One saved card as its row on the Billing page shows it.
#[derive(Debug, PartialEq, Eq)]
pub struct SavedCardView {
    /// Stripe's PaymentMethod id, which the card's actions name.
    pub id: String,
    pub card: PaymentCardView,
    pub default: bool,
    /// The card as the page names it: "Visa •••• 4242".
    pub label: String,
    /// The id of its Remove dialog, unique on the page.
    pub dialog_id: String,
}

impl SavedCardView {
    /// `None` for a payment method Stripe gave no card details for.
    pub fn new(
        saved: &SavedPaymentMethod,
        default_id: &str,
        index: usize,
        today: time::Date,
    ) -> Option<Self> {
        let card = PaymentCardView::new(saved.card.as_option()?, today);
        Some(Self {
            id: saved.id.clone(),
            default: !default_id.is_empty() && saved.id == default_id,
            label: format!("{} •••• {}", card.brand, card.last4),
            dialog_id: format!("remove-card-{index}"),
            card,
        })
    }
}

/// One amount the automatic top-up offers, in dollars.
#[derive(Debug, PartialEq, Eq)]
pub struct TopUpChoice {
    pub euros: String,
    pub selected: bool,
}

/// The amounts automatic top-up offers (v4, owner 2026-11-14, #4750), and
/// the organization's own amount when it is none of them.
const TOP_UP_EUROS: [i32; 4] = [10, 20, 50, 100];

pub fn top_up_choices(cents: i32) -> Vec<TopUpChoice> {
    let mut amounts: Vec<i32> = TOP_UP_EUROS.iter().map(|euros| euros * 100).collect();
    if !amounts.contains(&cents) && (500..=100_000).contains(&cents) {
        amounts.push(cents);
        amounts.sort_unstable();
    }
    amounts
        .into_iter()
        .map(|amount| TopUpChoice {
            euros: top_up_euros(amount),
            selected: amount == cents,
        })
        .collect()
}

/// Stripe's card brand codes as people name them; any other is "Card".
pub fn card_brand_name(code: &str) -> &'static str {
    match code {
        "amex" => "American Express",
        "cartes_bancaires" => "Cartes Bancaires",
        "diners" => "Diners Club",
        "discover" => "Discover",
        "eftpos_au" => "eftpos Australia",
        "interac" => "Interac",
        "jcb" => "JCB",
        "link" => "Link",
        "mastercard" => "Mastercard",
        "unionpay" => "UnionPay",
        "visa" => "Visa",
        _ => "Card",
    }
}

#[derive(Debug, Default)]
pub struct BillingPageView {
    pub billing_enabled: bool,
    pub has_payment_method: bool,
    /// Monthly subscription plan summary (#6659).
    pub has_plan: bool,
    pub plan_is_active: bool,
    pub plan_key: String,
    pub plan_title: String,
    pub plan_status_label: String,
    pub plan_status_tone: &'static str,
    pub plan_price_line: String,
    pub plan_limits_line: String,
    pub has_allowance: bool,
    pub allowance_used: String,
    pub allowance_granted: String,
    pub allowance_remaining: String,
    pub allowance_percent: u8,
    pub auto_top_up_summary: String,
    pub cancel_at_period_end: bool,
    /// True when the organization has an active paid Stripe subscription (not PAYG).
    pub has_stripe_subscription: bool,
    /// Live card-added bonus credit text (e.g. "$20") when eligible and no card is saved.
    pub card_added_credit_text: Option<String>,
    /// The organization's saved cards, newest first (#4750).
    pub cards: Vec<SavedCardView>,
    /// Billing answered with the cards; otherwise the list says it is
    /// unavailable.
    pub cards_available: bool,
    /// Stripe's publishable key, which the card form mounts with; empty when
    /// the form is not configured or the cards are unavailable, and then the
    /// form says adding a card isn't available.
    pub card_key: String,
    /// The default card as the page names it ("Visa •••• 4242"), or empty.
    pub default_card: String,
    /// Prepaid compute credit (#3381), in dollars.
    pub credit_balance: String,
    pub credit_negative: bool,
    /// No credit left: saving a card with top-up on charges it at once, so
    /// the button names the charge.
    pub balance_empty: bool,
    /// How long the credit lasts at the running Sandboxes' rate ("About 2
    /// days at current use"), or empty when nothing runs or it is unknown.
    pub runway: String,
    /// No charge at all: the rates are zero and there is no quota.
    pub unmetered: bool,
    /// Per-organization metered usage discount label (e.g. `"30%"`), or empty.
    pub usage_discount_label: String,
    pub cpu_rate: String,
    pub memory_rate: String,
    pub disk_rate: String,
    pub auto_top_up_enabled: bool,
    /// The automatic top-up in dollars, as the form shows it ("20").
    pub auto_top_up_euros: String,
    pub top_up_choices: Vec<TopUpChoice>,
    /// The key of this page's Add credit attempt: a resubmitted form never
    /// charges twice.
    pub add_credit_request: String,
    pub can_manage: bool,
    pub usage_available: bool,
    pub has_current_month: bool,
    pub current_cost: String,
    pub cpu_hours: String,
    pub memory_hours: String,
    pub usage: Vec<BillingUsageRow>,
    pub usage_bars: Vec<BillingUsageBar>,
    /// The euro scale the bars are drawn against; `None` when no hour cost
    /// anything.
    pub usage_scale: Option<UsageScale>,
    pub invoices_available: bool,
    pub invoices: Vec<BillingInvoiceRow>,
    pub events_available: bool,
    pub events: Vec<BillingEventRow>,
    pub csrf_token: String,
    pub message: String,
    pub message_pending: bool,
    pub error: String,
}

/// The standard cloud size the empty Sandboxes page prices, matching the
/// hosted Sandbox default (`2 vCPU · 8 GiB RAM · 120 GiB disk`).
const START_VCPU: i64 =
    (codewire_project::compute_defaults::CLOUD_DEFAULT_CPU_MILLICORES / 1_000) as i64;
const START_MEMORY_GIB: i64 =
    (codewire_project::compute_defaults::CLOUD_DEFAULT_MEMORY_MIB / 1_024) as i64;
const START_DISK_GIB: i64 = codewire_project::compute_defaults::CLOUD_DEFAULT_DISK_GIB as i64;
/// The empty Sandboxes page waits this long for billing, then shows its
/// panel without a price.
const START_TIMEOUT: Duration = Duration::from_secs(2);

/// What the empty Sandboxes page says about the cloud: the standard size's
/// hourly price on this organization's rate card and whether a card or positive
/// credit balance is on file. Billing that is off, unmetered or unavailable
/// gives no price.
pub async fn sandbox_start(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> SandboxStartView {
    let billing = client(state, cookie);
    let request = billing.get_billing_overview(GetBillingOverviewRequest {
        org_id: org_id.to_owned(),
        ..Default::default()
    });
    let Ok(Ok(overview)) = tokio::time::timeout(START_TIMEOUT, request).await else {
        return SandboxStartView::default();
    };
    let overview = overview.into_owned();
    let card_added_credit_nano_eur =
        if overview.card_added_credit_eligible && !overview.has_payment_method {
            card_added_credit_nano_eur(state).await
        } else {
            0
        };
    sandbox_start_from_overview_with_bonus(&overview, card_added_credit_nano_eur)
}

pub fn sandbox_start_from_overview(overview: &GetBillingOverviewResponse) -> SandboxStartView {
    sandbox_start_from_overview_with_bonus(overview, 0)
}

pub fn sandbox_start_from_overview_with_bonus(
    overview: &GetBillingOverviewResponse,
    card_added_credit_nano_eur: i64,
) -> SandboxStartView {
    let metered = overview.billing_enabled && !overview.unmetered;
    let hourly = overview.rates.as_option().map_or(0, |rates| {
        START_VCPU
            .saturating_mul(rates.cpu_nano_eur_per_vcpu_hour)
            .saturating_add(START_MEMORY_GIB.saturating_mul(rates.memory_nano_eur_per_gib_hour))
            .saturating_add(START_DISK_GIB.saturating_mul(rates.disk_nano_eur_per_gib_hour))
    });
    let is_payg = overview.plan.trim().eq_ignore_ascii_case("payg");
    let card_added_credit_text =
        if metered && !overview.has_payment_method && overview.card_added_credit_eligible {
            signup_credit_text(card_added_credit_nano_eur)
        } else {
            None
        };
    SandboxStartView {
        hourly: (metered && hourly > 0).then(|| euro_text(hourly)),
        has_payment_method: overview.has_payment_method,
        can_launch_cloud: overview.has_payment_method || overview.credit_balance_nano_eur > 0,
        has_active_plan: overview_has_active_plan(overview),
        metered,
        cloud_activation_pending: overview.cloud_activation_pending,
        pending_plan: pending_plan_display(&overview.pending_plan).map(str::to_owned),
        is_payg,
        card_added_credit_text,
    }
}

pub fn pending_plan_display(plan: &str) -> Option<&'static str> {
    match plan.trim().to_ascii_lowercase().as_str() {
        "pro" => Some("Pro"),
        "max" => Some("Max"),
        "ultra" => Some("Ultra"),
        "payg" => Some("Pay as you go"),
        _ => None,
    }
}

/// What the account home shows of an organization's billing overview.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BillingSummary {
    pub has_card: bool,
    /// The organization has an active Cloud plan (or is unmetered / billing-disabled).
    pub has_active_plan: bool,
    /// Normalized plan key (`payg`, `pro`, `max`, `ultra`, or empty).
    pub plan_key: String,
    /// True when adding a card to this organization is eligible for the bonus credit.
    pub card_added_credit_eligible: bool,
    /// Default saved card label ("Visa •••• 4242"), when present.
    pub default_card: Option<String>,
    /// The organization pays for cloud use: billing on and not unmetered.
    pub metered: bool,
    pub balance_nano_eur: i64,
    /// Drawn from credit since the start of the month.
    pub month_nano_eur: i64,
}

/// One hour of an organization's Sandbox cost, as the Billing page's chart
/// reads it: the hour's start in Unix seconds and its cost in nano-euros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HourCost {
    pub hour: i64,
    pub cost_nano_eur: i64,
}

pub async fn account_home_overview(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<BillingSummary, ConnectError> {
    let overview = client(state, cookie)
        .get_billing_overview(GetBillingOverviewRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let default_card = overview
        .default_card
        .as_option()
        .map(|card| format!("{} •••• {}", card_brand_name(&card.brand), card.last4));
    Ok(BillingSummary {
        has_card: overview.has_payment_method,
        has_active_plan: overview_has_active_plan(&overview),
        plan_key: overview.plan.trim().to_ascii_lowercase(),
        card_added_credit_eligible: overview.card_added_credit_eligible,
        default_card,
        metered: overview.billing_enabled && !overview.unmetered,
        balance_nano_eur: overview.credit_balance_nano_eur,
        month_nano_eur: overview.month_usage_nano_eur,
    })
}

/// The hourly cost billing reports for the organization's recent hours (the
/// last 72; hours without usage may be left out).
pub async fn account_home_hourly(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<HourCost>, ConnectError> {
    let usage = client(state, cookie)
        .get_environment_usage(GetEnvironmentUsageRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(usage
        .hourly_breakdown
        .into_iter()
        .filter_map(|entry| {
            Some(HourCost {
                hour: entry.hour.into_option()?.seconds,
                cost_nano_eur: entry.cost_nano_eur,
            })
        })
        .collect())
}

fn client(state: &AppState, cookie: HeaderValue) -> BillingServiceClient<BrowserTransport> {
    BillingServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(CLIENT_TIMEOUT),
    )
}

pub async fn billing_page(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    can_manage: bool,
    csrf_token: String,
    message: String,
    error: String,
) -> Result<BillingPageView, ConnectError> {
    let overview_client = client(state, cookie.clone());
    let usage_client = client(state, cookie.clone());
    let invoices_client = client(state, cookie.clone());
    let events_client = client(state, cookie.clone());
    let cards_client = client(state, cookie.clone());
    let (overview, usage, invoices, events, cards, sandboxes) = tokio::join!(
        overview_client.get_billing_overview(GetBillingOverviewRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        }),
        usage_client.get_environment_usage(GetEnvironmentUsageRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        }),
        invoices_client.list_invoices(ListInvoicesRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        }),
        events_client.list_billing_events(ListBillingEventsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        }),
        cards_client.list_payment_methods(ListPaymentMethodsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        }),
        // Only the balance's runway reads them; without them it says nothing.
        tokio::time::timeout(
            RUNWAY_SANDBOXES_TIMEOUT,
            crate::environment_connect::environments(state, cookie, org_id, false),
        ),
    );
    let overview = match resolve_connect(PageDependency::BillingOverview, overview)? {
        DependencyResult::Available(overview) => overview.into_owned(),
        DependencyResult::Unavailable => {
            unreachable!("required billing overview cannot degrade")
        }
    };
    let usage = resolve_connect(PageDependency::BillingUsage, usage)?
        .into_option()
        .map(|response| response.into_owned());
    let invoices = resolve_connect(PageDependency::BillingInvoices, invoices)?
        .into_option()
        .map(|response| response.into_owned());
    let events = resolve_connect(PageDependency::BillingEvents, events)?
        .into_option()
        .map(|response| response.into_owned());
    let cards = resolve_connect(PageDependency::BillingCards, cards)?
        .into_option()
        .map(|response| response.into_owned());
    let facts = facts_of(&overview);
    let runway = sandboxes
        .ok()
        .and_then(Result::ok)
        .and_then(|rows| {
            let loads: Vec<SandboxLoad> = rows.iter().map(SandboxLoad::from).collect();
            runway_text(&facts, &loads)
        })
        .unwrap_or_default();
    let today = time::OffsetDateTime::now_utc().date();
    let cards_available = cards.is_some();
    let card_key = cards
        .as_ref()
        .map(|list| list.publishable_key.clone())
        .unwrap_or_default();
    let cards: Vec<SavedCardView> = cards
        .map(|list| {
            list.payment_methods
                .iter()
                .enumerate()
                .filter_map(|(index, saved)| {
                    SavedCardView::new(saved, &list.default_id, index, today)
                })
                .collect()
        })
        .unwrap_or_default();
    let default_card = cards
        .iter()
        .find(|card| card.default)
        .map(|card| card.label.clone())
        .unwrap_or_default();

    let plan_summary = plan_card_summary(&overview, &default_card);
    let balance_empty = card_save_charges_immediately(&overview);
    let rates = overview.rates.into_option().unwrap_or_default();
    let usage_available = usage.is_some();
    let (current_month, hourly, usage_rows) = usage.map_or_else(
        || (None, Vec::new(), Vec::new()),
        |usage| {
            (
                usage.current_month.into_option(),
                usage.hourly_breakdown,
                usage.per_environment,
            )
        },
    );
    let hourly = hourly
        .into_iter()
        .rev()
        .take(24)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>();
    let usage_scale = UsageScale::for_max(
        hourly
            .iter()
            .map(|entry| entry.cost_nano_eur.max(0))
            .max()
            .unwrap_or(0),
    );
    let usage_bars = hourly
        .into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let height = usage_scale
                .as_ref()
                .map_or(0, |scale| scale.height(entry.cost_nano_eur))
                .max(2) as usize;
            let occurred = entry
                .hour
                .into_option()
                .map(|value| relative_time(value.seconds))
                .unwrap_or_else(|| "Unknown hour".to_owned());
            BillingUsageBar {
                x: 8 + index * 12,
                y: (ZERO_Y as usize).saturating_sub(height),
                height,
                label: format!("{occurred}: {}", euro_text(entry.cost_nano_eur)),
            }
        })
        .collect();
    let (has_current_month, cpu_hours, memory_hours) = current_month.map_or_else(
        || (false, "0.0".to_owned(), "0.0".to_owned()),
        |month| {
            (
                true,
                format!("{:.1}", month.cpu_hours),
                format!("{:.1}", month.mem_gb_hours),
            )
        },
    );
    // The month's cost is what was drawn from credit, not an estimate.
    let current_cost = euro_text(overview.month_usage_nano_eur);
    let card_added_credit_text = if overview.billing_enabled
        && !overview.unmetered
        && !overview.has_payment_method
        && overview.card_added_credit_eligible
    {
        signup_credit_text(card_added_credit_nano_eur(state).await)
    } else {
        None
    };
    let has_stripe_subscription = plan_summary.plan_is_active
        && matches!(plan_summary.plan_key.as_str(), "pro" | "max" | "ultra");

    Ok(BillingPageView {
        billing_enabled: overview.billing_enabled,
        has_payment_method: overview.has_payment_method,
        has_plan: plan_summary.has_plan,
        plan_is_active: plan_summary.plan_is_active,
        plan_key: plan_summary.plan_key,
        plan_title: plan_summary.plan_title,
        plan_status_label: plan_summary.plan_status_label,
        plan_status_tone: plan_summary.plan_status_tone,
        plan_price_line: plan_summary.plan_price_line,
        plan_limits_line: plan_summary.plan_limits_line,
        has_allowance: plan_summary.has_allowance,
        allowance_used: plan_summary.allowance_used,
        allowance_granted: plan_summary.allowance_granted,
        allowance_remaining: plan_summary.allowance_remaining,
        allowance_percent: plan_summary.allowance_percent,
        auto_top_up_summary: plan_summary.auto_top_up_summary,
        cancel_at_period_end: overview.cancel_at_period_end,
        has_stripe_subscription,
        card_added_credit_text,
        cards,
        cards_available,
        card_key,
        default_card,
        credit_balance: euro_text(overview.credit_balance_nano_eur),
        credit_negative: overview.credit_balance_nano_eur < 0,
        balance_empty,
        runway,
        unmetered: overview.unmetered,
        usage_discount_label: if overview.unmetered {
            String::new()
        } else {
            crate::admin_connect::format_discount_percent(overview.usage_discount_bps)
        },
        cpu_rate: euro_text(rates.cpu_nano_eur_per_vcpu_hour),
        memory_rate: euro_text(rates.memory_nano_eur_per_gib_hour),
        disk_rate: euro_text(rates.disk_nano_eur_per_gib_hour),
        auto_top_up_enabled: overview.auto_top_up_enabled,
        auto_top_up_euros: top_up_euros(overview.auto_top_up_cents),
        top_up_choices: top_up_choices(overview.auto_top_up_cents),
        add_credit_request: crate::security::new_csrf_token(),
        can_manage,
        usage_available,
        has_current_month,
        current_cost,
        cpu_hours,
        memory_hours,
        usage: usage_rows
            .into_iter()
            .map(|entry| BillingUsageRow {
                name: entry.name,
                cost: euro_text(entry.cost_nano_eur),
            })
            .collect(),
        usage_bars,
        usage_scale,
        invoices_available: invoices.is_some(),
        invoices: invoices
            .into_iter()
            .flat_map(|response| response.invoices)
            .map(|invoice| {
                let start = invoice
                    .period_start
                    .into_option()
                    .map(|value| calendar_date(value.seconds))
                    .unwrap_or_else(|| "Unknown start".to_owned());
                let end = invoice
                    .period_end
                    .into_option()
                    .map(|value| calendar_date(value.seconds))
                    .unwrap_or_else(|| "Unknown end".to_owned());
                let hosted_url = safe_stripe_url(invoice.hosted_invoice_url.unwrap_or_default());
                let pdf_url = safe_stripe_url(invoice.invoice_pdf.unwrap_or_default());
                BillingInvoiceRow {
                    // A one-off invoice, such as a top-up, covers one day.
                    period: if start == end {
                        start
                    } else {
                        format!("{start} – {end}")
                    },
                    amount: money(invoice.amount_paid, &invoice.currency),
                    status: invoice.status,
                    has_hosted_url: !hosted_url.is_empty(),
                    hosted_url,
                    has_pdf_url: !pdf_url.is_empty(),
                    pdf_url,
                }
            })
            .collect(),
        events_available: events.is_some(),
        events: events
            .into_iter()
            .flat_map(|response| response.events)
            .take(10)
            .map(|event| BillingEventRow {
                event_type: event.event_type,
                occurred: event
                    .created_at
                    .into_option()
                    .map(|value| calendar_date(value.seconds))
                    .unwrap_or_else(|| "Unknown time".to_owned()),
                amount: event
                    .amount_cents
                    .map(|value| money(value, &event.currency))
                    .unwrap_or_default(),
                has_amount: event.amount_cents.is_some(),
            })
            .collect(),
        csrf_token,
        message,
        message_pending: false,
        error,
    })
}

/// What saving a card chooses beside it. Billing keeps them in the
/// SetupIntent and reads them back only from there when it finishes.
pub struct CardSetupChoice {
    pub auto_top_up_enabled: bool,
    pub auto_top_up_cents: i32,
    /// Add credit with no card yet: the amount in cents.
    pub credit_cents: Option<i32>,
}

/// Starts adding a card once it is saved: the client secret the card form
/// confirms with. `client_hop` is the last `X-Forwarded-For` hop of the page
/// request, which the edge wrote; it is sent as the call's only
/// `X-Forwarded-For`, so billing counts its per-address cap under it and a
/// browser's own entries never reach billing (#4901). No other billing call
/// sends one.
pub async fn begin_card_setup(
    state: &AppState,
    cookie: HeaderValue,
    client_hop: Option<&str>,
    org_id: String,
    choice: CardSetupChoice,
) -> Result<String, ConnectError> {
    let transport = crate::transport::ForwardingTransport {
        inner: BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        forwarded_for: client_hop.and_then(|hop| HeaderValue::from_str(hop).ok()),
    };
    let client = BillingServiceClient::new(
        transport,
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(CLIENT_TIMEOUT),
    );
    let response = client
        .begin_card_setup(BeginCardSetupRequest {
            org_id,
            auto_top_up_enabled: choice.auto_top_up_enabled,
            auto_top_up_cents: choice.auto_top_up_cents,
            credit_cents: choice.credit_cents.unwrap_or_default(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.client_secret)
}

/// What finishing a card setup did.
pub struct CardSetupDone {
    pub settlement: CardSetupSettlement,
    /// How the credit chosen ended, when there was one.
    pub credit: Option<AddCreditResponse>,
    /// The top-up setting billing saved.
    pub auto_top_up_enabled: bool,
}

pub async fn finish_card_setup(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    setup_intent_id: String,
) -> Result<CardSetupDone, ConnectError> {
    // Settling can charge the card through several Stripe calls.
    let client = BillingServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(ADD_CREDIT_TIMEOUT),
    );
    let response = client
        .finish_card_setup(FinishCardSetupRequest {
            org_id,
            setup_intent_id,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(CardSetupDone {
        settlement: response
            .settlement
            .as_known()
            .unwrap_or(CardSetupSettlement::Unspecified),
        credit: response.credit.into_option(),
        auto_top_up_enabled: response.auto_top_up_enabled,
    })
}

pub async fn set_default_card(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    payment_method_id: String,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .set_default_payment_method(SetDefaultPaymentMethodRequest {
            org_id,
            payment_method_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn remove_card(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    payment_method_id: String,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .remove_payment_method(RemovePaymentMethodRequest {
            org_id,
            payment_method_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Turns automatic top-up on or off and sets its amount, in cents.
pub async fn update_auto_top_up(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    enabled: bool,
    amount_cents: i32,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .update_auto_top_up(UpdateAutoTopUpRequest {
            org_id,
            enabled,
            amount_cents,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Buys a one-time amount of credit, in cents. `return_url` is the Billing
/// page Stripe's payment page returns to, without its query.
pub async fn add_credit(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    amount_cents: i32,
    request_id: String,
    return_url: &str,
) -> Result<AddCreditResponse, ConnectError> {
    let client = BillingServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(ADD_CREDIT_TIMEOUT),
    );
    Ok(client
        .add_credit(AddCreditRequest {
            org_id,
            amount_cents,
            request_id,
            success_url: format!("{return_url}?message=credit-paid&amount={amount_cents}"),
            cancel_url: format!("{return_url}?error=credit-cancelled"),
            ..Default::default()
        })
        .await?
        .into_owned())
}

/// Starts Stripe Checkout for a paid monthly plan (`pro` or `max`) (#6659).
pub async fn create_plan_checkout(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    plan: String,
    success_url: String,
    cancel_url: String,
) -> Result<String, ConnectError> {
    let response = client(state, cookie)
        .create_checkout_session(CreateCheckoutSessionRequest {
            org_id,
            plan,
            success_url,
            cancel_url,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.checkout_url)
}

/// Synchronizes a completed Stripe Checkout subscription right after redirect (#6659).
pub async fn reconcile_plan_checkout(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    session_id: String,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .reconcile_plan_checkout_session(ReconcilePlanCheckoutSessionRequest {
            org_id,
            session_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Activates the Pay as you go ($0/mo) plan once a card is on file (#6659).
pub async fn activate_payg_plan(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .activate_payg_plan(ActivatePaygPlanRequest {
            org_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Reserves (or clears with `""`) an organization's pending plan while waiting
/// for cloud activation, charging $0 today (docs/journeys/onboarding.md).
pub async fn reserve_plan(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    plan: String,
) -> Result<String, ConnectError> {
    let response = client(state, cookie)
        .reserve_plan(ReservePlanRequest {
            org_id,
            plan,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.pending_plan)
}

/// Global-admin activation of an organization's reserved pending plan.
pub async fn activate_pending_plan(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
) -> Result<ActivatePendingPlanResponse, ConnectError> {
    let response = client(state, cookie)
        .activate_pending_plan(ActivatePendingPlanRequest {
            org_id,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response)
}

/// Switches an organization between `payg`, `pro`, and `max` (#6659).
pub async fn switch_organization_plan(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    plan: String,
    success_url: String,
    cancel_url: String,
) -> Result<SwitchOrganizationPlanResponse, ConnectError> {
    Ok(client(state, cookie)
        .switch_organization_plan(SwitchOrganizationPlanRequest {
            org_id,
            plan,
            success_url,
            cancel_url,
            ..Default::default()
        })
        .await?
        .into_owned())
}

/// Creates a Stripe Billing Portal session URL (#6659).
pub async fn create_portal_session(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    return_url: String,
) -> Result<String, ConnectError> {
    let response = client(state, cookie)
        .create_portal_session(CreatePortalSessionRequest {
            org_id,
            return_url,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.portal_url)
}

pub struct PlanCardSummary {
    pub has_plan: bool,
    pub plan_is_active: bool,
    pub plan_key: String,
    pub plan_title: String,
    pub plan_status_label: String,
    pub plan_status_tone: &'static str,
    pub plan_price_line: String,
    pub plan_limits_line: String,
    pub has_allowance: bool,
    pub allowance_used: String,
    pub allowance_granted: String,
    pub allowance_remaining: String,
    pub allowance_percent: u8,
    pub auto_top_up_summary: String,
}

pub fn plan_card_summary(
    overview: &GetBillingOverviewResponse,
    default_card: &str,
) -> PlanCardSummary {
    let key = overview.plan.trim().to_ascii_lowercase();
    let has_plan = matches!(key.as_str(), "payg" | "pro" | "max" | "ultra");
    let plan_title = match key.as_str() {
        "ultra" => "Ultra Plan",
        "max" => "Max Plan",
        "pro" => "Pro Plan",
        "payg" => "Pay as you go",
        _ => "",
    }
    .to_owned();
    let status = overview.status.trim().to_ascii_lowercase();
    let plan_is_active = matches!(status.as_str(), "active" | "trialing" | "past_due");
    let (plan_status_label, plan_status_tone) =
        match (status.as_str(), overview.cancel_at_period_end) {
            ("active" | "trialing", true) => ("Cancels at period end".to_owned(), "warning"),
            ("active", false) => ("Active".to_owned(), "success"),
            ("trialing", false) => ("Trial".to_owned(), "info"),
            ("past_due", _) => ("Past due".to_owned(), "warning"),
            ("canceled", _) => ("Canceled".to_owned(), "warning"),
            ("unpaid", _) => ("Unpaid".to_owned(), "warning"),
            ("incomplete" | "incomplete_expired", _) => ("Incomplete".to_owned(), "warning"),
            ("paused", _) => ("Paused".to_owned(), "warning"),
            _ => ("Inactive".to_owned(), "warning"),
        };
    let monthly_dollars = if overview.plan_price_cents > 0 {
        format!("${}", top_up_euros(overview.plan_price_cents))
    } else {
        match key.as_str() {
            "ultra" => "$500".to_owned(),
            "max" => "$100".to_owned(),
            "pro" => "$40".to_owned(),
            _ => "$0".to_owned(),
        }
    };
    let period_end = overview
        .allowance_period_end
        .as_option()
        .or(overview.current_period_end.as_option())
        .map(|ts| calendar_date(ts.seconds));
    let plan_price_line = if key == "payg" {
        "$0 / month · Pay per second".to_owned()
    } else {
        let verb = if overview.cancel_at_period_end {
            "Ends"
        } else {
            "Renews"
        };
        match (period_end, default_card.is_empty()) {
            (Some(date), false) => {
                format!("{monthly_dollars} / month · {verb} {date} on {default_card}")
            }
            (Some(date), true) => format!("{monthly_dollars} / month · {verb} {date}"),
            (None, false) => format!("{monthly_dollars} / month · Billed on {default_card}"),
            (None, true) => format!("{monthly_dollars} / month"),
        }
    };
    let (max_vcpu, max_mem, max_conc) = if overview.max_vcpu > 0 {
        (
            overview.max_vcpu,
            overview.max_memory_gib,
            overview.max_concurrent_sandboxes,
        )
    } else {
        match key.as_str() {
            "ultra" | "max" => (16, 32, -1),
            "pro" => (8, 16, 50),
            _ => (8, 16, 10),
        }
    };
    let plan_limits_line = if max_conc < 0 {
        format!("Unlimited concurrent sandboxes ({max_vcpu} vCPU / {max_mem} GB max).")
    } else {
        format!("Up to {max_conc} concurrent sandboxes ({max_vcpu} vCPU / {max_mem} GB max).")
    };
    let granted = overview.allowance_granted_nano_usd.max(0);
    let drawn = overview.allowance_drawn_nano_usd.clamp(0, granted);
    let remaining = granted.saturating_sub(drawn);
    let has_allowance = plan_is_active && granted > 0;
    let allowance_percent = if has_allowance {
        ((i128::from(drawn) * 100) / i128::from(granted)).clamp(0, 100) as u8
    } else {
        0
    };
    let auto_top_up_summary = if overview.auto_top_up_enabled {
        format!("On · ${}", top_up_euros(overview.auto_top_up_cents))
    } else {
        "Off".to_owned()
    };
    PlanCardSummary {
        has_plan,
        plan_is_active,
        plan_key: key,
        plan_title,
        plan_status_label,
        plan_status_tone,
        plan_price_line,
        plan_limits_line,
        has_allowance,
        allowance_used: euro_text(drawn),
        allowance_granted: euro_text(granted),
        allowance_remaining: euro_text(remaining),
        allowance_percent,
        auto_top_up_summary,
    }
}

/// Whether saving a card with automatic top-up enabled will charge immediately.
/// Mirrors `codewire-billing`'s settlement deferral guards so the Billing page
/// never displays "Save card and pay $20" when saving charges $0.
pub fn card_save_charges_immediately(overview: &GetBillingOverviewResponse) -> bool {
    if overview.unmetered || overview.cloud_activation_pending {
        return false;
    }
    if !overview.pending_plan.trim().is_empty() {
        return false;
    }
    let allowance_remaining = overview
        .allowance_granted_nano_usd
        .max(0)
        .saturating_sub(overview.allowance_drawn_nano_usd.max(0));
    if overview.credit_balance_nano_eur > 0 || allowance_remaining > 0 {
        return false;
    }
    if overview.credit_balance_nano_eur == 0 {
        let status = overview.status.trim().to_ascii_lowercase();
        if matches!(
            status.as_str(),
            "incomplete" | "incomplete_expired" | "canceled" | "unpaid" | "paused"
        ) {
            return false;
        }
        let plan = overview.plan.trim().to_ascii_lowercase();
        if matches!(plan.as_str(), "pro" | "max" | "ultra")
            && overview.allowance_granted_nano_usd <= 0
        {
            return false;
        }
    }
    true
}

/// Whether `overview` requires selecting or reactivating a plan before
/// creating Cloud Sandboxes (`Some("none")` or `Some("inactive")`), or
/// `None` when Cloud Sandboxes are plan-eligible (or gated by activation).
pub fn overview_plan_gate_state(overview: &GetBillingOverviewResponse) -> Option<&'static str> {
    if !overview.billing_enabled || overview.unmetered || overview.cloud_activation_pending {
        return None;
    }
    if overview_has_active_plan(overview) {
        return None;
    }
    let status = overview.status.trim().to_ascii_lowercase();
    if matches!(
        status.as_str(),
        "canceled" | "unpaid" | "incomplete" | "incomplete_expired" | "paused"
    ) {
        Some("inactive")
    } else {
        Some("none")
    }
}

/// Derives inline plan-gate facts from an already-fetched `GetBillingOverviewResponse`,
/// avoiding a duplicate `GetBillingOverview` round trip when the caller already
/// loaded billing context.
pub async fn plan_gate_from_overview(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    can_admin: bool,
    return_to: String,
    overview: &GetBillingOverviewResponse,
) -> Option<crate::view::PlanGateView> {
    let gate_state = overview_plan_gate_state(overview)?;
    let credit_balance = signup_credit_text(overview.credit_balance_nano_eur);
    let (signup_credit, stripe_publishable_key) = if !overview.has_payment_method {
        let billing = client(state, cookie);
        let signup_credit_fut = async {
            let amount = card_added_credit_nano_eur(state).await;
            signup_credit_text(amount)
        };
        let key_fut = async {
            if !can_admin {
                return String::new();
            }
            match tokio::time::timeout(
                START_TIMEOUT,
                billing.list_payment_methods(ListPaymentMethodsRequest {
                    org_id: org_id.to_owned(),
                    ..Default::default()
                }),
            )
            .await
            {
                Ok(Ok(response)) => response.into_owned().publishable_key,
                _ => String::new(),
            }
        };
        tokio::join!(signup_credit_fut, key_fut)
    } else {
        (None, String::new())
    };
    Some(crate::view::PlanGateView {
        state: gate_state.to_owned(),
        credit_balance,
        signup_credit,
        has_payment_method: overview.has_payment_method,
        stripe_publishable_key,
        return_to,
        error: String::new(),
    })
}

/// Loads inline plan-gate facts for Create Sandbox (`/{slug}/new/` and
/// `_fragments/create-options`). Returns `None` when the organization is
/// eligible for Cloud compute or billing is unreachable (backend admission
/// remains authoritative on create).
pub async fn create_plan_gate(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    can_admin: bool,
    return_to: String,
) -> Option<crate::view::PlanGateView> {
    let billing = client(state, cookie.clone());
    let overview = match tokio::time::timeout(
        START_TIMEOUT,
        billing.get_billing_overview(GetBillingOverviewRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        }),
    )
    .await
    {
        Ok(Ok(response)) => response.into_owned(),
        _ => return None,
    };
    plan_gate_from_overview(state, cookie, org_id, can_admin, return_to, &overview).await
}

/// Whether `overview` shows the organization has an active Cloud plan (billing
/// disabled/unmetered, a reserved pending plan, an active/trialing/past_due
/// named plan including default `payg`, or an active subscription). Used for
/// Cloud Sandbox eligibility and account-home summaries, not onboarding Step 2
/// prompting.
pub fn overview_has_active_plan(overview: &GetBillingOverviewResponse) -> bool {
    if !overview.billing_enabled || overview.unmetered {
        return true;
    }
    if !overview.pending_plan.trim().is_empty() {
        return true;
    }
    let plan = overview.plan.trim().to_ascii_lowercase();
    let status = overview.status.trim().to_ascii_lowercase();
    let has_named_plan = matches!(plan.as_str(), "payg" | "pro" | "max" | "ultra")
        && (status.is_empty() || matches!(status.as_str(), "active" | "trialing" | "past_due"));
    has_named_plan || overview.active_subscriptions > 0
}

/// Whether `overview` shows the organization has already satisfied onboarding
/// Step 2 (billing disabled/unmetered, a reserved pending plan, an
/// active/trialing/past_due paid or unlimited plan, `payg` with a saved
/// payment method, or a non-`payg` active subscription). Default `payg`
/// without a saved card still prompts Step 2 even though `codewire-billing`
/// reports `active_subscriptions = 1` for any active plan status.
pub fn overview_onboarding_plan_done(overview: &GetBillingOverviewResponse) -> bool {
    if !overview.billing_enabled || overview.unmetered {
        return true;
    }
    if !overview.pending_plan.trim().is_empty() {
        return true;
    }
    let plan = overview.plan.trim().to_ascii_lowercase();
    let status = overview.status.trim().to_ascii_lowercase();
    let status_ok =
        status.is_empty() || matches!(status.as_str(), "active" | "trialing" | "past_due");
    if plan == "payg" {
        return status_ok && overview.has_payment_method;
    }
    if overview.active_subscriptions > 0 {
        return true;
    }
    if !status_ok {
        return false;
    }
    matches!(plan.as_str(), "pro" | "max" | "ultra" | "unlimited")
}

/// Lightweight check for whether an organization has already satisfied the
/// onboarding plan step, without fetching Stripe payment methods.
pub async fn organization_onboarding_plan_done(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<bool, crate::error::WebError> {
    let billing = client(state, cookie);
    let overview = billing
        .get_billing_overview(GetBillingOverviewRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await
        .map_err(|error| match error.code {
            connectrpc::ErrorCode::Unauthenticated => crate::error::WebError::Unauthorized,
            _ => crate::error::WebError::Connect(error),
        })?
        .into_owned();
    Ok(overview_onboarding_plan_done(&overview))
}

/// Reads the minimal billing overview and Stripe publishable key for onboarding Step 2 (#6659).
pub struct OnboardingBillingFacts {
    pub billing_enabled: bool,
    pub plan_done: bool,
    pub has_payment_method: bool,
    pub credit_balance: Option<String>,
    pub pending_plan: String,
    pub cloud_activation_pending: bool,
    pub stripe_publishable_key: String,
}

pub async fn onboarding_billing_facts(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<OnboardingBillingFacts, crate::error::WebError> {
    let billing = client(state, cookie);
    let overview_call = billing.get_billing_overview(GetBillingOverviewRequest {
        org_id: org_id.to_owned(),
        ..Default::default()
    });
    let cards_call = billing.list_payment_methods(ListPaymentMethodsRequest {
        org_id: org_id.to_owned(),
        ..Default::default()
    });
    let (overview, cards) = tokio::join!(overview_call, cards_call);
    let overview = overview
        .map_err(|error| match error.code {
            connectrpc::ErrorCode::Unauthenticated => crate::error::WebError::Unauthorized,
            _ => crate::error::WebError::Connect(error),
        })?
        .into_owned();
    let plan_done = overview_onboarding_plan_done(&overview);
    let credit_balance = signup_credit_text(overview.credit_balance_nano_eur);
    if !overview.billing_enabled {
        return Ok(OnboardingBillingFacts {
            billing_enabled: false,
            plan_done,
            has_payment_method: false,
            credit_balance,
            pending_plan: overview.pending_plan,
            cloud_activation_pending: overview.cloud_activation_pending,
            stripe_publishable_key: String::new(),
        });
    }
    let publishable_key = match cards {
        Ok(response) => response.into_owned().publishable_key,
        Err(error) if overview.has_payment_method => {
            if error.code == connectrpc::ErrorCode::Unauthenticated {
                return Err(crate::error::WebError::Unauthorized);
            }
            String::new()
        }
        Err(error) => {
            return Err(match error.code {
                connectrpc::ErrorCode::Unauthenticated => crate::error::WebError::Unauthorized,
                _ => crate::error::WebError::Connect(error),
            });
        }
    };
    Ok(OnboardingBillingFacts {
        billing_enabled: overview.billing_enabled,
        plan_done,
        has_payment_method: overview.has_payment_method,
        credit_balance,
        pending_plan: overview.pending_plan,
        cloud_activation_pending: overview.cloud_activation_pending,
        stripe_publishable_key: publishable_key,
    })
}

/// A top-up amount in whole euros, or with cents when it has them.
pub fn top_up_euros(cents: i32) -> String {
    if cents % 100 == 0 {
        (cents / 100).to_string()
    } else {
        format!("{}.{:02}", cents / 100, cents % 100)
    }
}

/// A submitted top-up amount in dollars ("20", "7.50") in cents: EUR 5 to
/// EUR 1,000 with at most two decimals.
pub fn top_up_cents(text: &str) -> Option<i32> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty()
        || whole.len() > 4
        || fraction.len() > 2
        || (text.contains('.') && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let cents = whole.parse::<i32>().ok()? * 100 + format!("{fraction:0<2}").parse::<i32>().ok()?;
    (500..=100_000).contains(&cents).then_some(cents)
}

pub fn safe_stripe_url(raw: String) -> String {
    let Ok(url) = url::Url::parse(&raw) else {
        return String::new();
    };
    let host = url.host_str().unwrap_or_default();
    if url.scheme() == "https"
        && (host == "stripe.com" || host.ends_with(".stripe.com"))
        && url.username().is_empty()
        && url.password().is_none()
    {
        raw
    } else {
        String::new()
    }
}

pub fn money(cents: i32, currency: &str) -> String {
    let cents = i64::from(cents);
    let sign = if cents < 0 { "-" } else { "" };
    let absolute = cents.abs();
    if currency.eq_ignore_ascii_case("usd") || currency.trim().is_empty() {
        format!("{sign}${}.{:02}", absolute / 100, absolute % 100)
    } else if currency.eq_ignore_ascii_case("eur") {
        format!("{sign}€{}.{:02}", absolute / 100, absolute % 100)
    } else {
        format!(
            "{sign}{}.{:02} {}",
            absolute / 100,
            absolute % 100,
            currency.to_uppercase()
        )
    }
}

fn relative_time(seconds: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let elapsed = now.saturating_sub(seconds);
    match elapsed {
        ..=59 => "Just now".to_owned(),
        60..=3_599 => format!("{}m ago", elapsed / 60),
        3_600..=86_399 => format!("{}h ago", elapsed / 3_600),
        _ => format!("{}d ago", elapsed / 86_400),
    }
}
