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
pub(crate) struct SignupCreditCache(tokio::sync::Mutex<Option<(std::time::Instant, i64, i64)>>);

/// The `(signup_credit_nano_eur, card_added_credit_nano_eur)` settings read
/// through billing's public method and cached for a minute. When billing
/// doesn't answer both are 0, so the page promises nothing.
pub(crate) async fn signup_credits_nano_eur(state: &AppState) -> (i64, i64) {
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
pub(crate) async fn signup_credit_nano_eur(state: &AppState) -> i64 {
    signup_credits_nano_eur(state).await.0
}

/// The bonus credit granted when adding a card, in nano-euros.
pub(crate) async fn card_added_credit_nano_eur(state: &AppState) -> i64 {
    signup_credits_nano_eur(state).await.1
}

/// The sign-up credit as the pricing page says it: whole euros without
/// cents ("$10"), otherwise to the cent ("$7.50"). `None` when there is none.
pub(crate) fn signup_credit_text(nano_eur: i64) -> Option<String> {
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
pub(crate) struct PlanResourceLimits {
    pub(crate) plan_name: String,
    pub(crate) max_vcpu: u32,
    pub(crate) max_memory_gib: u32,
    pub(crate) max_disk_gib: u32,
}

/// Billing context loaded once for the Create Sandbox form (credit refusal +
/// active plan limits, reusing the single `GetBillingOverview` call).
#[derive(Debug)]
pub(crate) struct CreateBillingContext {
    pub(crate) credit: CreditFacts,
    pub(crate) plan_limits: Option<PlanResourceLimits>,
    pub(crate) overview: GetBillingOverviewResponse,
    pub(crate) reserved_cpu_allowed: bool,
}

/// The organization's credit and active plan limits, as Create Sandbox reads
/// them. `None` when billing does not answer within its budget.
pub(crate) async fn create_billing_context(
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

fn reserved_cpu_allowed_of(overview: &GetBillingOverviewResponse) -> bool {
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
pub(crate) async fn credit_facts(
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
pub(crate) struct BillingUsageRow {
    pub(crate) name: String,
    pub(crate) cost: String,
}

#[derive(Debug)]
pub(crate) struct BillingInvoiceRow {
    pub(crate) period: String,
    pub(crate) amount: String,
    pub(crate) status: String,
    pub(crate) hosted_url: String,
    pub(crate) has_hosted_url: bool,
    pub(crate) pdf_url: String,
    pub(crate) has_pdf_url: bool,
}

#[derive(Debug)]
pub(crate) struct BillingEventRow {
    pub(crate) event_type: String,
    pub(crate) occurred: String,
    pub(crate) amount: String,
    pub(crate) has_amount: bool,
}

#[derive(Debug)]
pub(crate) struct BillingUsageBar {
    pub(crate) x: usize,
    pub(crate) y: usize,
    pub(crate) height: usize,
    pub(crate) label: String,
}

/// The default card as its row on the Billing page shows it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PaymentCardView {
    /// The brand as people name it, such as "American Express".
    pub(crate) brand: &'static str,
    pub(crate) last4: String,
    /// Month and year, such as "11/2026".
    pub(crate) expiry: String,
    /// The card's expiry month has ended.
    pub(crate) expired: bool,
}

impl PaymentCardView {
    /// A card is valid through the last day of its expiry month, so it is
    /// expired only once a later month has started (UTC).
    pub(crate) fn new(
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
pub(crate) struct SavedCardView {
    /// Stripe's PaymentMethod id, which the card's actions name.
    pub(crate) id: String,
    pub(crate) card: PaymentCardView,
    pub(crate) default: bool,
    /// The card as the page names it: "Visa •••• 4242".
    pub(crate) label: String,
    /// The id of its Remove dialog, unique on the page.
    pub(crate) dialog_id: String,
}

impl SavedCardView {
    /// `None` for a payment method Stripe gave no card details for.
    pub(crate) fn new(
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
pub(crate) struct TopUpChoice {
    pub(crate) euros: String,
    pub(crate) selected: bool,
}

/// The amounts automatic top-up offers (v4, owner 2026-11-14, #4750), and
/// the organization's own amount when it is none of them.
const TOP_UP_EUROS: [i32; 4] = [10, 20, 50, 100];

pub(crate) fn top_up_choices(cents: i32) -> Vec<TopUpChoice> {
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
pub(crate) fn card_brand_name(code: &str) -> &'static str {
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
pub(crate) struct BillingPageView {
    pub(crate) billing_enabled: bool,
    pub(crate) has_payment_method: bool,
    /// Monthly subscription plan summary (#6659).
    pub(crate) has_plan: bool,
    pub(crate) plan_is_active: bool,
    pub(crate) plan_key: String,
    pub(crate) plan_title: String,
    pub(crate) plan_status_label: String,
    pub(crate) plan_status_tone: &'static str,
    pub(crate) plan_price_line: String,
    pub(crate) plan_limits_line: String,
    pub(crate) has_allowance: bool,
    pub(crate) allowance_used: String,
    pub(crate) allowance_granted: String,
    pub(crate) allowance_remaining: String,
    pub(crate) allowance_percent: u8,
    pub(crate) auto_top_up_summary: String,
    pub(crate) cancel_at_period_end: bool,
    /// The organization's saved cards, newest first (#4750).
    pub(crate) cards: Vec<SavedCardView>,
    /// Billing answered with the cards; otherwise the list says it is
    /// unavailable.
    pub(crate) cards_available: bool,
    /// Stripe's publishable key, which the card form mounts with; empty when
    /// the form is not configured or the cards are unavailable, and then the
    /// form says adding a card isn't available.
    pub(crate) card_key: String,
    /// The default card as the page names it ("Visa •••• 4242"), or empty.
    pub(crate) default_card: String,
    /// Prepaid compute credit (#3381), in dollars.
    pub(crate) credit_balance: String,
    pub(crate) credit_negative: bool,
    /// No credit left: saving a card with top-up on charges it at once, so
    /// the button names the charge.
    pub(crate) balance_empty: bool,
    /// How long the credit lasts at the running Sandboxes' rate ("About 2
    /// days at current use"), or empty when nothing runs or it is unknown.
    pub(crate) runway: String,
    /// No charge at all: the rates are zero and there is no quota.
    pub(crate) unmetered: bool,
    pub(crate) cpu_rate: String,
    pub(crate) memory_rate: String,
    pub(crate) disk_rate: String,
    pub(crate) auto_top_up_enabled: bool,
    /// The automatic top-up in dollars, as the form shows it ("20").
    pub(crate) auto_top_up_euros: String,
    pub(crate) top_up_choices: Vec<TopUpChoice>,
    /// The key of this page's Add credit attempt: a resubmitted form never
    /// charges twice.
    pub(crate) add_credit_request: String,
    pub(crate) can_manage: bool,
    pub(crate) usage_available: bool,
    pub(crate) has_current_month: bool,
    pub(crate) current_cost: String,
    pub(crate) cpu_hours: String,
    pub(crate) memory_hours: String,
    pub(crate) usage: Vec<BillingUsageRow>,
    pub(crate) usage_bars: Vec<BillingUsageBar>,
    /// The euro scale the bars are drawn against; `None` when no hour cost
    /// anything.
    pub(crate) usage_scale: Option<UsageScale>,
    pub(crate) invoices_available: bool,
    pub(crate) invoices: Vec<BillingInvoiceRow>,
    pub(crate) events_available: bool,
    pub(crate) events: Vec<BillingEventRow>,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) message_pending: bool,
    pub(crate) error: String,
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
pub(crate) async fn sandbox_start(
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
    sandbox_start_from_overview(&overview.into_owned())
}

pub(crate) fn sandbox_start_from_overview(
    overview: &GetBillingOverviewResponse,
) -> SandboxStartView {
    let metered = overview.billing_enabled && !overview.unmetered;
    let hourly = overview.rates.as_option().map_or(0, |rates| {
        START_VCPU
            .saturating_mul(rates.cpu_nano_eur_per_vcpu_hour)
            .saturating_add(START_MEMORY_GIB.saturating_mul(rates.memory_nano_eur_per_gib_hour))
            .saturating_add(START_DISK_GIB.saturating_mul(rates.disk_nano_eur_per_gib_hour))
    });
    SandboxStartView {
        hourly: (metered && hourly > 0).then(|| euro_text(hourly)),
        has_payment_method: overview.has_payment_method,
        can_launch_cloud: overview.has_payment_method || overview.credit_balance_nano_eur > 0,
        has_active_plan: overview_has_active_plan(overview),
        metered,
        cloud_activation_pending: overview.cloud_activation_pending,
        pending_plan: pending_plan_display(&overview.pending_plan).map(str::to_owned),
    }
}

pub(crate) fn pending_plan_display(plan: &str) -> Option<&'static str> {
    match plan.trim().to_ascii_lowercase().as_str() {
        "pro" => Some("Pro"),
        "max" => Some("Max"),
        "ultra" => Some("Ultra"),
        "payg" => Some("Pay as you go"),
        _ => None,
    }
}

/// What the account home shows of an organization's billing overview.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BillingSummary {
    pub(crate) has_card: bool,
    /// The organization has an active Cloud plan (or is unmetered / billing-disabled).
    pub(crate) has_active_plan: bool,
    /// The organization pays for cloud use: billing on and not unmetered.
    pub(crate) metered: bool,
    pub(crate) balance_nano_eur: i64,
    /// Drawn from credit since the start of the month.
    pub(crate) month_nano_eur: i64,
}

/// One hour of an organization's Sandbox cost, as the Billing page's chart
/// reads it: the hour's start in Unix seconds and its cost in nano-euros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HourCost {
    pub(crate) hour: i64,
    pub(crate) cost_nano_eur: i64,
}

pub(crate) async fn account_home_overview(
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
    Ok(BillingSummary {
        has_card: overview.has_payment_method,
        has_active_plan: overview_has_active_plan(&overview),
        metered: overview.billing_enabled && !overview.unmetered,
        balance_nano_eur: overview.credit_balance_nano_eur,
        month_nano_eur: overview.month_usage_nano_eur,
    })
}

/// The hourly cost billing reports for the organization's recent hours (the
/// last 72; hours without usage may be left out).
pub(crate) async fn account_home_hourly(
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

pub(crate) async fn billing_page(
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
        cards,
        cards_available,
        card_key,
        default_card,
        credit_balance: euro_text(overview.credit_balance_nano_eur),
        credit_negative: overview.credit_balance_nano_eur < 0,
        balance_empty,
        runway,
        unmetered: overview.unmetered,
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
pub(crate) struct CardSetupChoice {
    pub(crate) auto_top_up_enabled: bool,
    pub(crate) auto_top_up_cents: i32,
    /// Add credit with no card yet: the amount in cents.
    pub(crate) credit_cents: Option<i32>,
}

/// Starts adding a card once it is saved: the client secret the card form
/// confirms with. `client_hop` is the last `X-Forwarded-For` hop of the page
/// request, which the edge wrote; it is sent as the call's only
/// `X-Forwarded-For`, so billing counts its per-address cap under it and a
/// browser's own entries never reach billing (#4901). No other billing call
/// sends one.
pub(crate) async fn begin_card_setup(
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
pub(crate) struct CardSetupDone {
    pub(crate) settlement: CardSetupSettlement,
    /// How the credit chosen ended, when there was one.
    pub(crate) credit: Option<AddCreditResponse>,
    /// The top-up setting billing saved.
    pub(crate) auto_top_up_enabled: bool,
}

pub(crate) async fn finish_card_setup(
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

pub(crate) async fn set_default_card(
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

pub(crate) async fn remove_card(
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
pub(crate) async fn update_auto_top_up(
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
pub(crate) async fn add_credit(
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
pub(crate) async fn create_plan_checkout(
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
pub(crate) async fn reconcile_plan_checkout(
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
pub(crate) async fn activate_payg_plan(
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
pub(crate) async fn reserve_plan(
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
pub(crate) async fn activate_pending_plan(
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
pub(crate) async fn switch_organization_plan(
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
pub(crate) async fn create_portal_session(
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

struct PlanCardSummary {
    has_plan: bool,
    plan_is_active: bool,
    plan_key: String,
    plan_title: String,
    plan_status_label: String,
    plan_status_tone: &'static str,
    plan_price_line: String,
    plan_limits_line: String,
    has_allowance: bool,
    allowance_used: String,
    allowance_granted: String,
    allowance_remaining: String,
    allowance_percent: u8,
    auto_top_up_summary: String,
}

fn plan_card_summary(overview: &GetBillingOverviewResponse, default_card: &str) -> PlanCardSummary {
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
        if default_card.is_empty() {
            "$0 / month · Pay per second".to_owned()
        } else {
            format!("$0 / month · Pay per second on {default_card}")
        }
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
fn card_save_charges_immediately(overview: &GetBillingOverviewResponse) -> bool {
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
pub(crate) fn overview_plan_gate_state(
    overview: &GetBillingOverviewResponse,
) -> Option<&'static str> {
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
pub(crate) async fn plan_gate_from_overview(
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
pub(crate) async fn create_plan_gate(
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
pub(crate) fn overview_has_active_plan(overview: &GetBillingOverviewResponse) -> bool {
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
pub(crate) fn overview_onboarding_plan_done(overview: &GetBillingOverviewResponse) -> bool {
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
pub(crate) async fn organization_onboarding_plan_done(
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
pub(crate) struct OnboardingBillingFacts {
    pub(crate) billing_enabled: bool,
    pub(crate) plan_done: bool,
    pub(crate) has_payment_method: bool,
    pub(crate) credit_balance: Option<String>,
    pub(crate) pending_plan: String,
    pub(crate) cloud_activation_pending: bool,
    pub(crate) stripe_publishable_key: String,
}

pub(crate) async fn onboarding_billing_facts(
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
pub(crate) fn top_up_euros(cents: i32) -> String {
    if cents % 100 == 0 {
        (cents / 100).to_string()
    } else {
        format!("{}.{:02}", cents / 100, cents % 100)
    }
}

/// A submitted top-up amount in dollars ("20", "7.50") in cents: EUR 5 to
/// EUR 1,000 with at most two decimals.
pub(crate) fn top_up_cents(text: &str) -> Option<i32> {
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

pub(crate) fn safe_stripe_url(raw: String) -> String {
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

fn money(cents: i32, currency: &str) -> String {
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

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::*;
    use crate::{
        templates::OrganizationBillingTemplate,
        view::{DashboardView, OrganizationContext, OrganizationRow},
    };

    type BillingOutage = (&'static str, fn(&mut BillingPageView), &'static str);

    fn dashboard_view() -> DashboardView {
        DashboardView {
            account_id: "synthetic-account".to_owned(),
            user_name: "Dashboard User".into(),
            csrf_token: Default::default(),
            is_admin: false,
            organizations: Vec::new(),
            has_organizations: false,
            organization_navigation_unavailable: false,
            new_organization_url: "/organizations/new/".into(),
            settings_url: "/settings/".into(),
            has_selected_organization: false,
            selected_organization_name: String::new(),
            selected_organization_slug: String::new(),
            selected_organization_url: String::new(),
            selected_organization_can_admin: false,
            selected_organization_automations: false,
            selected_organization_assistant_channels: false,
            selected_organization_tailscale: false,
            selected_organization_artifacts: false,
            selected_organization_mesh_inbox: false,
            selected_organization_otel_export: false,
            sandboxes: Vec::new(),
            recent_sandboxes: Vec::new(),
            sandbox_rail_available: false,
            sandbox_rail_loading: false,
            sandbox_total: 0,
            sandbox_running: 0,
            sandbox_stopped: 0,
            sandbox_attention: 0,
            provisioned_cpu_millicores: 0,
            provisioned_memory_mb: 0,
            provisioned_disk_gb: 0,
            sidebar_collapsed: false,
            support_mailto: String::new(),
            updates_enabled: false,
            updates_active: false,
            i18n: Default::default(),
        }
    }

    #[test]
    fn stripe_redirects_fail_closed() {
        assert_eq!(
            safe_stripe_url("https://checkout.stripe.com/session/test".into()),
            "https://checkout.stripe.com/session/test"
        );
        for unsafe_url in [
            "http://checkout.stripe.com/session",
            "https://stripe.com.evil.test/session",
            "https://user:password@billing.stripe.com/session",
            "javascript:alert(1)",
        ] {
            assert!(safe_stripe_url(unsafe_url.into()).is_empty());
        }
    }

    #[test]
    fn money_formatting_is_bounded_and_currency_aware() {
        assert_eq!(money(1234, "usd"), "$12.34");
        assert_eq!(money(-50, "eur"), "-€0.50");
        assert_eq!(money(-50, ""), "-$0.50");
        assert_eq!(money(50, "gbp"), "0.50 GBP");
    }

    #[test]
    fn top_up_amounts_are_euros_between_five_and_a_thousand() {
        assert_eq!(top_up_cents("20"), Some(2000));
        assert_eq!(top_up_cents(" 7.5 "), Some(750));
        assert_eq!(top_up_cents("1000"), Some(100_000));
        for invalid in ["", "4.99", "1000.01", "20.", "1e3", "-20", "20,00", "abc"] {
            assert_eq!(top_up_cents(invalid), None, "{invalid:?}");
        }
        assert_eq!(top_up_euros(2000), "20");
        assert_eq!(top_up_euros(750), "7.50");
    }

    #[test]
    fn plan_card_summary_renders_max_pro_and_payg_views() {
        let max_overview = GetBillingOverviewResponse {
            plan: "max".into(),
            status: "active".into(),
            plan_price_cents: 10_000,
            allowance_granted_nano_usd: 250_000_000_000,
            allowance_drawn_nano_usd: 72_500_000_000,
            max_vcpu: 16,
            max_memory_gib: 32,
            max_concurrent_sandboxes: -1,
            auto_top_up_enabled: true,
            auto_top_up_cents: 2_000,
            ..Default::default()
        };
        let summary = plan_card_summary(&max_overview, "Visa •••• 4242");
        assert!(summary.has_plan);
        assert!(summary.plan_is_active);
        assert_eq!(summary.plan_title, "Max Plan");
        assert_eq!(summary.plan_status_label, "Active");
        assert_eq!(summary.plan_status_tone, "success");
        assert!(summary.plan_price_line.contains("$100 / month"));
        assert!(summary.plan_price_line.contains("Visa •••• 4242"));
        assert_eq!(
            summary.plan_limits_line,
            "Unlimited concurrent sandboxes (16 vCPU / 32 GB max)."
        );
        assert!(summary.has_allowance);
        assert_eq!(summary.allowance_used, "$72.50");
        assert_eq!(summary.allowance_granted, "$250.00");
        assert_eq!(summary.allowance_remaining, "$177.50");
        assert_eq!(summary.allowance_percent, 29);
        assert_eq!(summary.auto_top_up_summary, "On · $20");

        let payg_overview = GetBillingOverviewResponse {
            plan: "payg".into(),
            status: "active".into(),
            max_vcpu: 8,
            max_memory_gib: 16,
            max_concurrent_sandboxes: 10,
            ..Default::default()
        };
        let payg = plan_card_summary(&payg_overview, "");
        assert!(payg.has_plan);
        assert_eq!(payg.plan_title, "Pay as you go");
        assert!(!payg.has_allowance);
        assert_eq!(payg.plan_price_line, "$0 / month · Pay per second");
        assert_eq!(
            payg.plan_limits_line,
            "Up to 10 concurrent sandboxes (8 vCPU / 16 GB max)."
        );
        assert_eq!(payg.auto_top_up_summary, "Off");

        let ultra_overview = GetBillingOverviewResponse {
            plan: "ultra".into(),
            status: "active".into(),
            plan_price_cents: 50_000,
            max_vcpu: 16,
            max_memory_gib: 32,
            max_concurrent_sandboxes: -1,
            allowance_granted_nano_usd: 1_250_000_000_000,
            allowance_drawn_nano_usd: 250_000_000_000,
            ..Default::default()
        };
        let ultra = plan_card_summary(&ultra_overview, "Visa •••• 4242");
        assert!(ultra.has_plan);
        assert_eq!(ultra.plan_title, "Ultra Plan");
        assert!(ultra.plan_price_line.contains("$500 / month"));
        assert_eq!(
            ultra.plan_limits_line,
            "Unlimited concurrent sandboxes (16 vCPU / 32 GB max)."
        );
        assert!(ultra.has_allowance);
        assert_eq!(ultra.allowance_granted, "$1250.00");
        assert_eq!(ultra.allowance_remaining, "$1000.00");
        assert_eq!(ultra.allowance_percent, 20);
    }

    #[test]
    fn plan_card_summary_marks_inactive_statuses_non_active_without_allowance() {
        for (status, expected_label) in [
            ("canceled", "Canceled"),
            ("unpaid", "Unpaid"),
            ("incomplete", "Incomplete"),
            ("incomplete_expired", "Incomplete"),
            ("paused", "Paused"),
            ("", "Inactive"),
            ("mystery_status", "Inactive"),
        ] {
            let overview = GetBillingOverviewResponse {
                plan: "pro".into(),
                status: status.into(),
                plan_price_cents: 4_000,
                allowance_granted_nano_usd: 100_000_000_000,
                allowance_drawn_nano_usd: 25_000_000_000,
                max_vcpu: 8,
                max_memory_gib: 16,
                max_concurrent_sandboxes: 10,
                ..Default::default()
            };
            let summary = plan_card_summary(&overview, "");
            assert!(summary.has_plan, "{status}");
            assert!(!summary.plan_is_active, "{status}");
            assert_eq!(summary.plan_status_label, expected_label, "{status}");
            assert_eq!(summary.plan_status_tone, "warning", "{status}");
            assert!(!summary.has_allowance, "{status}");
            assert_eq!(summary.allowance_percent, 0, "{status}");
        }

        let past_due = plan_card_summary(
            &GetBillingOverviewResponse {
                plan: "pro".into(),
                status: "past_due".into(),
                allowance_granted_nano_usd: 100_000_000_000,
                ..Default::default()
            },
            "",
        );
        assert!(past_due.plan_is_active);
        assert!(past_due.has_allowance);
        assert_eq!(past_due.plan_status_label, "Past due");
        assert_eq!(past_due.plan_status_tone, "warning");
    }

    #[test]
    fn switch_plan_dialog_allows_resubscribing_when_plan_inactive() {
        let mut active_pro = credit_view(true);
        active_pro.has_plan = true;
        active_pro.plan_is_active = true;
        active_pro.plan_key = "pro".into();
        active_pro.plan_title = "Pro Plan".into();
        let active_html = render(&active_pro);
        assert!(active_html.contains("disabled>Current</button>"));
        assert!(!active_html.contains(">Choose Pro</button>"));

        let mut canceled_pro = active_pro;
        canceled_pro.plan_is_active = false;
        let canceled_html = render(&canceled_pro);
        assert!(!canceled_html.contains("disabled>Current</button>"));
        assert!(canceled_html.contains(">Choose Pro</button>"));
    }

    fn test_organization() -> OrganizationContext {
        OrganizationContext::from_row(&OrganizationRow {
            id: "org-test".into(),
            name: "Test organization".into(),
            slug: "test".into(),
            billing_plan: "none".into(),
            role: "Owner",
            can_admin: true,
            url: "/test/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        })
    }

    fn render(billing: &BillingPageView) -> String {
        OrganizationBillingTemplate {
            view: &dashboard_view(),
            organization: &test_organization(),
            billing,
            active_tab: "billing",
        }
        .render()
        .expect("render billing")
    }

    fn credit_view(has_payment_method: bool) -> BillingPageView {
        BillingPageView {
            billing_enabled: true,
            can_manage: true,
            has_payment_method,
            cards_available: true,
            card_key: "pk_test_synthetic".into(),
            credit_balance: "$4.20".into(),
            auto_top_up_enabled: true,
            auto_top_up_euros: "20".into(),
            top_up_choices: top_up_choices(2000),
            add_credit_request: "add-credit-request-synthetic".into(),
            csrf_token: "csrf".into(),
            ..Default::default()
        }
    }

    /// One of the page's parts, from its opening tag to the next `</section>`.
    fn part<'a>(body: &'a str, opening: &str) -> &'a str {
        let start = body.find(opening).unwrap_or_else(|| panic!("{opening}"));
        let end = start + body[start..].find("</section>").unwrap();
        &body[start..end]
    }

    #[test]
    fn billing_reads_balance_cards_top_up_add_credit_then_invoices() {
        let body = render(&BillingPageView {
            runway: "About 2 days at current use".into(),
            ..credit_view(true)
        });
        let order: Vec<usize> = [
            r#"<section class="cw-section cw-plan-card" aria-labelledby="plan-heading">"#,
            r#"<h2 id="payment-methods-heading" class="cw-section-title">Payment methods</h2>"#,
            r#"<h2 id="top-up-heading" class="cw-section-title">Automatic top-up</h2>"#,
            r#"<h2 id="add-credit-heading" class="cw-section-title">Add credit</h2>"#,
            r#"<h2 id="invoices-heading" class="cw-section-title">Invoices</h2>"#,
            r#"<h2 id="usage-heading" class="cw-section-title">Sandbox Usage</h2>"#,
        ]
        .iter()
        .map(|part| body.find(part).unwrap_or_else(|| panic!("{part}")))
        .collect();
        assert!(order.is_sorted(), "{order:?}");
        assert!(body.contains("No plan selected"));
        assert!(body.contains("Choose a plan"));
        assert!(body.contains("$4.20"));
        assert!(body.contains(r#"<p class="cw-muted">About 2 days at current use</p>"#));
        // Add card is on the payment methods section.
        assert!(body.contains(
            r#"<button class="cw-button" type="button" data-dialog-open="add-card-dialog">Add card</button>"#
        ));
        // The stack re-renders itself when the credit changes (#4762).
        assert!(body.contains(
            r#"hx-get="/test/_fragments/billing" hx-trigger="codewire:live:credit from:body, codewire:live:resync from:body""#
        ));
        // No seat or trial language is left, and no hosted setup.
        for retired in [
            "trial",
            "Trial",
            "seat",
            "_actions/setup",
            "_actions/portal",
            "Manage in Stripe",
        ] {
            assert!(!body.contains(retired), "{retired}");
        }
    }

    #[test]
    fn automatic_top_up_is_one_line_with_its_card_and_amount() {
        let mut view = credit_view(true);
        view.default_card = "Visa •••• 4242".into();
        let on = render(&view);
        let line = part(
            &on,
            r#"<section class="cw-section" aria-labelledby="top-up-heading">"#,
        );
        assert!(line.contains(r#"action="/test/billing/_actions/auto-top-up""#));
        assert!(line.contains(
            r#"<input class="cw-switch" type="checkbox" role="switch" id="top-up-enabled" name="enabled" value="true" aria-describedby="top-up-help" data-submit-on-change checked>"#
        ));
        assert!(line.contains("Charge Visa •••• 4242 when the balance reaches $0"));
        assert!(
            line.contains(
                r#"aria-label="About automatic top-up" data-field-help-trigger>i</button>"#
            )
        );
        for (euros, selected) in [("10", ""), ("20", " selected"), ("50", ""), ("100", "")] {
            assert!(
                line.contains(&format!(
                    r#"<option value="{euros}"{selected}>${euros}</option>"#
                )),
                "{euros}"
            );
        }
        // No card yet: the setting shows, ready for the first card, and its
        // help says saving one charges at once when the balance is empty.
        let mut none = credit_view(false);
        none.balance_empty = true;
        none.credit_balance = "$0.00".into();
        let none = render(&none);
        let line = part(
            &none,
            r#"<section class="cw-section" aria-labelledby="top-up-heading">"#,
        );
        assert!(line.contains("Charge your card when the balance reaches $0"));
        assert!(line.contains("Starts when you save a card. With the balance at $0.00, saving the card charges $20 at once."));
        assert!(!line.contains("disabled"));
        // An amount of its own is offered beside the presets.
        let choices = top_up_choices(2_500);
        assert_eq!(
            choices
                .iter()
                .map(|choice| choice.euros.as_str())
                .collect::<Vec<_>>(),
            ["10", "20", "25", "50", "100"]
        );
        assert!(choices[2].selected);
    }

    #[test]
    fn card_save_charges_immediately_defers_for_waiting_pending_plan_and_pro_allowance() {
        let base = || GetBillingOverviewResponse {
            billing_enabled: true,
            credit_balance_nano_eur: 0,
            ..Default::default()
        };

        // Waiting activation and reserved pending_plan never charge on card save.
        assert!(!card_save_charges_immediately(
            &GetBillingOverviewResponse {
                cloud_activation_pending: true,
                ..base()
            }
        ));
        assert!(!card_save_charges_immediately(
            &GetBillingOverviewResponse {
                pending_plan: "pro".into(),
                ..base()
            }
        ));

        // Active Pro with remaining allowance or awaiting initial allowance does not charge.
        assert!(!card_save_charges_immediately(
            &GetBillingOverviewResponse {
                plan: "pro".into(),
                status: "active".into(),
                allowance_granted_nano_usd: 100_000_000_000,
                allowance_drawn_nano_usd: 10_000_000_000,
                ..base()
            }
        ));
        assert!(!card_save_charges_immediately(
            &GetBillingOverviewResponse {
                plan: "pro".into(),
                status: "active".into(),
                allowance_granted_nano_usd: 0,
                ..base()
            }
        ));

        // Incomplete Pro subscription at $0 does not charge.
        assert!(!card_save_charges_immediately(
            &GetBillingOverviewResponse {
                plan: "pro".into(),
                status: "incomplete".into(),
                ..base()
            }
        ));

        // Active PAYG at $0 or Pro with exhausted allowance and $0 credit DOES charge.
        assert!(card_save_charges_immediately(&GetBillingOverviewResponse {
            plan: "payg".into(),
            status: "active".into(),
            ..base()
        }));
        assert!(card_save_charges_immediately(&GetBillingOverviewResponse {
            plan: "pro".into(),
            status: "active".into(),
            allowance_granted_nano_usd: 100_000_000_000,
            allowance_drawn_nano_usd: 100_000_000_000,
            ..base()
        }));
    }

    #[test]
    fn add_card_names_the_charge_only_when_the_balance_is_empty() {
        let mut empty = credit_view(false);
        empty.balance_empty = true;
        empty.credit_balance = "$0.00".into();
        let body = render(&empty);
        let dialog = &body[body
            .find(r#"<dialog class="cw-dialog" id="add-card-dialog""#)
            .unwrap()..];
        let dialog = &dialog[..dialog.find("</dialog>").unwrap()];
        assert!(dialog.contains(r#"<div class="cw-card-element" data-card-element></div>"#));
        assert!(dialog.contains(
            r#"<input class="cw-switch" type="checkbox" role="switch" id="add-card-top-up" name="top_up" value="true" checked"#
        ));
        assert!(dialog.contains("<strong>Your balance is $0.00, so saving charges"));
        assert!(dialog.contains(r#"data-card-submit data-card-pays>Save card</button>"#));
        let funded = render(&credit_view(true));
        let dialog = &funded[funded.find(r#"id="add-card-dialog""#).unwrap()..];
        let dialog = &dialog[..dialog.find("</dialog>").unwrap()];
        assert!(dialog.contains("Nothing is charged now."));
        assert!(dialog.contains(r#"data-card-submit>Save card</button>"#));
        // The card form's script, its endpoints and Stripe.js's address; the
        // script fetches Stripe only once a card form opens.
        assert!(
            funded
                .contains(r#"<script src="/assets/codewire/billing-cards-v1.js" defer></script>"#)
        );
        assert!(funded.contains(r#"data-card-begin="/test/billing/_actions/card-setup""#));
        // The key the form mounts with, before any SetupIntent exists.
        assert!(funded.contains(r#"data-card-key="pk_test_synthetic""#));
        assert!(funded.contains(r#"data-card-finish="/test/billing/_actions/card-setup/finish""#));
        assert!(!funded.contains(r#"<script src="https://js.stripe.com"#));
    }

    #[test]
    fn add_credit_offers_chips_other_and_pay() {
        let body = render(&credit_view(true));
        let add = part(
            &body,
            r#"<section class="cw-section" aria-labelledby="add-credit-heading">"#,
        );
        assert!(add.contains(
            r#"<form class="cw-add-credit" method="post" action="/test/billing/_actions/add-credit" aria-labelledby="add-credit-heading" data-add-credit>"#
        ));
        assert!(add.contains(
            r#"<input type="hidden" name="request" value="add-credit-request-synthetic">"#
        ));
        for (value, checked) in [("50", ""), ("100", " checked"), ("250", ""), ("500", "")] {
            assert!(add.contains(&format!(
                r#"<label class="cw-toggle-chip"><input class="cw-radio" type="radio" name="choice" value="{value}"{checked}><span>${value}</span></label>"#
            )), "{value}");
        }
        assert!(add.contains(r#"placeholder="Other $" data-add-credit-other>"#));
        // Without script the button says what it does without an amount.
        assert!(add.contains(
            r#"<button class="cw-button" type="submit" data-add-credit-submit data-umami-event="billing-add-credit-click">Pay</button>"#
        ));
        assert!(!add.contains("data-card-form"));
        // With no card yet, Stripe's form opens under it in the page.
        let none = render(&credit_view(false));
        let add = part(
            &none,
            r#"<section class="cw-section" aria-labelledby="add-credit-heading">"#,
        );
        assert!(add.contains(r#"data-add-credit data-add-credit-new-card="add-credit-card">"#));
        assert!(
            add.contains(
                r#"<div class="cw-card-form" id="add-credit-card" data-card-form hidden>"#
            )
        );
        assert!(add.contains("The card is saved for next time."));
    }

    #[test]
    fn add_credit_and_cards_are_only_for_those_who_manage_a_charged_organization() {
        for (name, view) in [
            (
                "member",
                BillingPageView {
                    can_manage: false,
                    ..credit_view(true)
                },
            ),
            (
                "unmetered",
                BillingPageView {
                    unmetered: true,
                    ..credit_view(true)
                },
            ),
            (
                "billing off",
                BillingPageView {
                    billing_enabled: false,
                    ..credit_view(true)
                },
            ),
        ] {
            let body = render(&view);
            assert!(!body.contains("add-credit"), "{name}");
            assert!(!body.contains("auto-top-up"), "{name}");
        }
        let member = render(&BillingPageView {
            can_manage: false,
            ..credit_view(true)
        });
        assert!(!member.contains("add-card-dialog"));
        assert!(!member.contains("billing-cards-v1.js"));
        assert!(member.contains("No card yet. An owner or admin can add one."));
        let unmetered = render(&BillingPageView {
            unmetered: true,
            ..credit_view(true)
        });
        assert!(unmetered.contains("not charged for compute"));
        assert!(!unmetered.contains("cw-balance-head"));
    }

    fn card(brand: &str, exp_month: i32, exp_year: i32) -> PaymentCardView {
        PaymentCardView::new(
            &codewire_proto::codewire::console::v1::PaymentCard {
                brand: brand.into(),
                last4: "4242".into(),
                exp_month,
                exp_year,
                ..Default::default()
            },
            time::Date::from_calendar_date(2026, time::Month::November, 11).unwrap(),
        )
    }

    #[test]
    fn a_card_reads_by_brand_and_expires_after_its_month() {
        assert_eq!(
            card("visa", 11, 2026),
            PaymentCardView {
                brand: "Visa",
                last4: "4242".into(),
                expiry: "11/2026".into(),
                expired: false,
            }
        );
        assert!(card("visa", 10, 2026).expired);
        assert!(card("visa", 12, 2025).expired);
        assert!(!card("visa", 1, 2027).expired);
        assert_eq!(card("mastercard", 3, 2030).expiry, "03/2030");
        for (code, name) in [
            ("amex", "American Express"),
            ("mastercard", "Mastercard"),
            ("diners", "Diners Club"),
            ("unionpay", "UnionPay"),
            ("unknown", "Card"),
            ("", "Card"),
            ("<visa>", "Card"),
        ] {
            assert_eq!(card_brand_name(code), name, "{code}");
        }
    }

    fn saved(id: &str, brand: &str, last4: &str, default: bool, index: usize) -> SavedCardView {
        SavedCardView::new(
            &SavedPaymentMethod {
                id: id.into(),
                card: codewire_proto::codewire::console::v1::PaymentCard {
                    brand: brand.into(),
                    last4: last4.into(),
                    exp_month: 8,
                    exp_year: 2028,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            },
            if default { id } else { "" },
            index,
            time::Date::from_calendar_date(2026, time::Month::November, 11).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn saved_cards_show_the_default_and_a_menu_to_change_or_remove_one() {
        let billing = BillingPageView {
            cards: vec![
                saved("pm_visa", "visa", "4242", true, 0),
                saved("pm_mc", "mastercard", "5454", false, 1),
            ],
            default_card: "Visa •••• 4242".into(),
            ..credit_view(true)
        };
        let body = render(&billing);
        let list = part(
            &body,
            r#"<section class="cw-section" aria-labelledby="payment-methods-heading">"#,
        );
        assert!(list.contains(
            r#"<p class="cw-badge-row"><strong>Visa</strong> <span class="cw-mono"><span aria-hidden="true">•••• </span><span class="cw-sr-only">ending in </span>4242</span><span class="cw-badge" data-tone="info">Default</span></p>"#
        ));
        assert!(list.contains(r#"<p class="cw-muted">Expires 08/2028</p>"#));
        assert!(list.contains(r#"aria-label="Actions for Visa ending in 4242""#));
        // Make default is offered only for a card that isn't the default.
        assert_eq!(list.matches(">Make default</button>").count(), 1);
        assert!(list.contains(r#"<input type="hidden" name="payment_method" value="pm_mc"><button class="cw-menu-item" type="submit" role="menuitem">Make default</button>"#));
        assert!(list.contains(r#"action="/test/billing/_actions/cards/default""#));
        // Removing says what changes.
        assert!(list.contains(r#"<h2 id="remove-card-0-title">Remove Visa •••• 4242?</h2>"#));
        assert!(list.contains(
            "It's your default card. Your most recently added other card becomes the default"
        ));
        assert!(list.contains(r#"action="/test/billing/_actions/cards/remove""#));
        let only = render(&BillingPageView {
            cards: vec![saved("pm_visa", "visa", "4242", true, 0)],
            ..credit_view(true)
        });
        assert!(only.contains("Automatic top-up stops until you add another card."));
        // A member sees the cards and no actions.
        let member = render(&BillingPageView {
            can_manage: false,
            ..billing
        });
        let list = part(
            &member,
            r#"<section class="cw-section" aria-labelledby="payment-methods-heading">"#,
        );
        assert!(list.contains("4242"));
        assert!(!list.contains("<button") && !list.contains("<form"));
        // Billing couldn't list them: said, and Add card still works.
        let down = render(&BillingPageView {
            cards_available: false,
            ..credit_view(true)
        });
        assert!(
            down.contains("Saved cards are temporarily unavailable. Adding a card still works.")
        );
        assert!(down.contains(r#"data-dialog-open="add-card-dialog""#));
    }

    #[test]
    fn the_signup_credit_reads_as_euros_and_none_is_silent() {
        assert_eq!(signup_credit_text(0), None);
        assert_eq!(signup_credit_text(-1), None);
        assert_eq!(signup_credit_text(10_000_000_000).as_deref(), Some("$10"));
        assert_eq!(signup_credit_text(7_500_000_000).as_deref(), Some("$7.50"));
        assert_eq!(signup_credit_text(10_000_000).as_deref(), Some("$0.01"));
    }

    #[test]
    fn the_pricing_page_promises_a_signup_credit_only_while_there_is_one() {
        use askama::Template;

        let render = |signup_credit: Option<&str>| {
            crate::templates::PricingTemplate {
                public_origin: "https://codewire.sh".into(),
                signup_credit: signup_credit.map(str::to_owned),
                rates: Some(crate::public_rates::fixture_rates()),
                i18n: Default::default(),
                csrf_token: Default::default(),
            }
            .render()
            .unwrap()
        };
        let off = render(None);
        for promise in ["of compute", "sign up", "$50 "] {
            assert!(!off.contains(promise), "{promise}");
        }
        assert!(off.contains(
            "<p class=\"pricing-plan-copy\">Pay per second only while your sandboxes run, with zero billing while idle. Card required.</p>"
        ));
        assert!(off.contains("<h2 id=\"access-title\">Start building.</h2>"));
        assert!(off.contains("Local sandboxes are always free."));

        let on = render(Some("$20"));
        assert!(on.contains(
            "Add a card to unlock $20 free compute credit, then pay per second only while your sandboxes run, with zero billing while idle."
        ));
        assert!(!on.contains("no card required"));
        assert!(!on.contains("Card required."));
        assert!(on.contains("Start with $20 of free compute<svg"));
        assert!(on.contains("<h2 id=\"access-title\">Add a card to unlock $20 free compute.</h2>"));
        assert!(on.contains(
            "Local sandboxes are always free. Add a card to unlock $20 free compute credit in the cloud ($0 charged when you save your first card)."
        ));
    }

    #[test]
    fn optional_outages_keep_credit_and_payment_controls() {
        let organization = test_organization();
        let outages: [BillingOutage; 3] = [
            (
                "usage",
                |billing| billing.usage_available = false,
                "Usage is temporarily unavailable",
            ),
            (
                "invoices",
                |billing| billing.invoices_available = false,
                "Invoice history is temporarily unavailable",
            ),
            (
                "events",
                |billing| billing.events_available = false,
                "Recent billing activity is temporarily unavailable",
            ),
        ];

        for (name, inject, notice) in outages {
            let mut billing = BillingPageView {
                billing_enabled: true,
                can_manage: true,
                credit_balance: "$42.50".into(),
                usage_available: true,
                invoices_available: true,
                events_available: true,
                cards_available: true,
                csrf_token: "csrf".into(),
                ..Default::default()
            };
            inject(&mut billing);
            let body = OrganizationBillingTemplate {
                view: &dashboard_view(),
                organization: &organization,
                billing: &billing,
                active_tab: "billing",
            }
            .render()
            .expect("render degraded billing");

            assert!(body.contains(notice), "{name}");
            assert!(body.contains("$42.50"), "{name}");
            assert!(body.contains("/test/billing/_actions/card-setup"), "{name}");
            assert!(!body.contains("upstream-sensitive-detail"), "{name}");
        }
    }

    /// Billing's per-address card-setup cap counts the hop the dashboard sends
    /// (#4901): the page request's last hop, which the edge wrote, as the
    /// call's only `X-Forwarded-For`, on BeginCardSetup and no other call.
    #[tokio::test]
    async fn only_begin_card_setup_carries_the_edge_hop_never_the_browser_chain() {
        use std::sync::{Arc, Mutex};

        use axum::{Router, body::Body, http::header, response::Response, routing::any};
        use buffa::Message as _;
        use codewire_proto::codewire::console::v1::BeginCardSetupResponse;

        type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;
        let seen: Seen = Arc::default();
        let captured = seen.clone();
        let router = Router::new().fallback(any(move |request: axum::extract::Request| {
            let captured = captured.clone();
            async move {
                let path = request.uri().path().to_owned();
                let forwarded = request
                    .headers()
                    .get_all("x-forwarded-for")
                    .iter()
                    .map(|value| value.to_str().unwrap().to_owned())
                    .reduce(|all, next| format!("{all} | {next}"));
                captured.lock().unwrap().push((path.clone(), forwarded));
                let body = if path.ends_with("/BeginCardSetup") {
                    BeginCardSetupResponse {
                        client_secret: "seti_synthetic_secret".into(),
                        ..Default::default()
                    }
                    .encode_to_vec()
                } else {
                    Vec::new()
                };
                Response::builder()
                    .header(header::CONTENT_TYPE, "application/proto")
                    .body(Body::from(body))
                    .unwrap()
            }
        }));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let state = AppState::new(crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: "https://app.example.test".into(),
            api_origin: origin.parse().unwrap(),
            credential_origin: origin.parse().unwrap(),
            identity_origin_string: origin.clone(),
            browser_api_origin: origin.clone(),
            billing_origin: origin.parse().unwrap(),
            docs_root: Default::default(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        });
        let cookie = HeaderValue::from_static("codewire.session_token=synthetic");
        // The browser wrote its own entries; the edge appended the last one.
        let mut page = axum::http::HeaderMap::new();
        page.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.66, 192.0.2.1, 203.0.113.7"),
        );
        let hop = codewire_server_core::client_address::forwarded_client_hop(&page);
        let choice = || CardSetupChoice {
            auto_top_up_enabled: true,
            auto_top_up_cents: 2_000,
            credit_cents: None,
        };
        let secret = begin_card_setup(&state, cookie.clone(), hop, "org-1".into(), choice())
            .await
            .unwrap();
        assert_eq!(secret, "seti_synthetic_secret");
        // No hop at all sends none, for billing to refuse.
        begin_card_setup(&state, cookie.clone(), None, "org-1".into(), choice())
            .await
            .unwrap();
        set_default_card(&state, cookie, "org-1".into(), "pm_1".into())
            .await
            .unwrap();
        server.abort();

        let seen = seen.lock().unwrap();
        let begin = "/codewire.console.v1.BillingService/BeginCardSetup";
        assert_eq!(
            *seen,
            [
                (begin.to_owned(), Some("203.0.113.7".to_owned())),
                (begin.to_owned(), None),
                (
                    "/codewire.console.v1.BillingService/SetDefaultPaymentMethod".to_owned(),
                    None
                ),
            ]
        );
    }

    #[test]
    fn sandbox_start_counts_positive_credit_as_ready_to_create() {
        let overview = |has_payment_method, credit_balance_nano_eur| GetBillingOverviewResponse {
            billing_enabled: true,
            unmetered: false,
            has_payment_method,
            credit_balance_nano_eur,
            ..Default::default()
        };

        // (a) No card + 0 credit (or negative) -> needs a card.
        let empty = sandbox_start_from_overview(&overview(false, 0));
        assert!(!empty.has_payment_method);
        assert!(!empty.can_launch_cloud);
        let negative = sandbox_start_from_overview(&overview(false, -10_000_000));
        assert!(!negative.has_payment_method);
        assert!(!negative.can_launch_cloud);

        // (b) No card + positive credit balance -> ready to create a cloud sandbox,
        //     but NEVER reported as having a saved payment method.
        let credit_only = sandbox_start_from_overview(&overview(false, 25_000_000_000));
        assert!(!credit_only.has_payment_method);
        assert!(credit_only.can_launch_cloud);

        // (c) Saved card + 0 credit -> ready to create a cloud sandbox AND has payment method.
        let card_only = sandbox_start_from_overview(&overview(true, 0));
        assert!(card_only.has_payment_method);
        assert!(card_only.can_launch_cloud);
    }

    #[test]
    fn reserved_cpu_allowed_gates_payg_and_allows_paid_or_unmetered_plans() {
        let overview = |plan: &str, status: &str, unmetered: bool| GetBillingOverviewResponse {
            billing_enabled: true,
            unmetered,
            plan: plan.to_owned(),
            status: status.to_owned(),
            ..Default::default()
        };

        assert!(!reserved_cpu_allowed_of(&overview("payg", "active", false)));
        assert!(!reserved_cpu_allowed_of(&overview("none", "none", false)));
        assert!(!reserved_cpu_allowed_of(&overview("", "", false)));
        assert!(!reserved_cpu_allowed_of(&overview(
            "pro", "canceled", false
        )));

        for plan in ["pro", "max", "ultra"] {
            for status in ["active", "trialing", "past_due"] {
                assert!(
                    reserved_cpu_allowed_of(&overview(plan, status, false)),
                    "{plan}/{status} should allow Reserved CPU"
                );
            }
        }

        assert!(reserved_cpu_allowed_of(&overview("none", "none", true)));
        assert!(reserved_cpu_allowed_of(&GetBillingOverviewResponse {
            billing_enabled: false,
            plan: "payg".to_owned(),
            status: "active".to_owned(),
            ..Default::default()
        }));
    }

    #[test]
    fn overview_onboarding_plan_done_prompts_uncarded_default_payg_without_blocking_cloud_create() {
        // Real `codewire-billing/src/overview.rs` shape: default active payg
        // reports `active_subscriptions = 1` even with no saved payment method.
        let default_payg_with_signup_credit = GetBillingOverviewResponse {
            billing_enabled: true,
            unmetered: false,
            plan: "payg".to_owned(),
            status: "active".to_owned(),
            has_payment_method: false,
            active_subscriptions: 1,
            pending_plan: String::new(),
            credit_balance_nano_eur: 3_000_000_000,
            ..Default::default()
        };

        // Onboarding Step 2 must still prompt uncarded default-payg orgs
        // regardless of whether `active_subscriptions` is 1 or 0.
        assert!(!overview_onboarding_plan_done(
            &default_payg_with_signup_credit
        ));
        assert!(!overview_onboarding_plan_done(
            &GetBillingOverviewResponse {
                active_subscriptions: 0,
                ..default_payg_with_signup_credit.clone()
            }
        ));
        // Cloud Sandbox creation and account home must NOT treat default-payg as plan-gated.
        assert!(overview_has_active_plan(&default_payg_with_signup_credit));
        assert_eq!(
            overview_plan_gate_state(&default_payg_with_signup_credit),
            None
        );
        let start = sandbox_start_from_overview(&default_payg_with_signup_credit);
        assert!(start.has_active_plan);
        assert!(!start.has_payment_method);
        assert!(start.can_launch_cloud);

        // PAYG with a saved card on file satisfies Step 2.
        let payg_with_card = GetBillingOverviewResponse {
            has_payment_method: true,
            ..default_payg_with_signup_credit.clone()
        };
        assert!(overview_onboarding_plan_done(&payg_with_card));

        // Paid / unlimited plans (active/trialing/past_due), pending plans,
        // non-payg active subscriptions, unmetered, and billing-disabled orgs
        // all satisfy Step 2.
        for plan in ["pro", "max", "ultra", "unlimited"] {
            for status in ["active", "trialing", "past_due"] {
                let paid = GetBillingOverviewResponse {
                    billing_enabled: true,
                    plan: plan.to_owned(),
                    status: status.to_owned(),
                    ..Default::default()
                };
                assert!(
                    overview_onboarding_plan_done(&paid),
                    "{plan}/{status} should mark onboarding plan done"
                );
            }
        }
        assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
            pending_plan: "pro".to_owned(),
            ..default_payg_with_signup_credit.clone()
        }));
        assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
            plan: String::new(),
            active_subscriptions: 1,
            ..default_payg_with_signup_credit.clone()
        }));
        assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
            unmetered: true,
            ..default_payg_with_signup_credit.clone()
        }));
        assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
            billing_enabled: false,
            ..default_payg_with_signup_credit.clone()
        }));

        // Canceled / inactive plans with no active subscription still need Step 2.
        assert!(!overview_onboarding_plan_done(
            &GetBillingOverviewResponse {
                billing_enabled: true,
                plan: "pro".to_owned(),
                status: "canceled".to_owned(),
                has_payment_method: true,
                active_subscriptions: 0,
                ..Default::default()
            }
        ));
    }
}
