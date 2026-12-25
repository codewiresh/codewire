//! `/admin/pricing/`: each rate card's prices, which a platform admin
//! reviews before saving (docs/dev/BILLING.md "Prices", journey
//! `billing-admin-prices`, #5782).

use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use super::{admin_action_page_context_for, admin_context, admin_error, mutation_error};
use crate::{
    admin_connect::pricing::{
        self, CardVersion, DEFAULT_GVISOR_MULTIPLIER_BPS, MAX_GVISOR_MULTIPLIER_BPS,
        PlanDefinitionView, PlanLimitsUpdate, PriceReviewView, PricingPageView, RateCardView,
        Rates, has_large_increase, percent_bps, rate_nano,
    },
    response::{login_redirect, redirect, render_template},
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::AdminPricingTemplate,
    view::DashboardView,
};

const PRICING_PATH: &str = "/admin/pricing/";
const UNAVAILABLE: &str = "Prices can't be loaded right now.";
const STALE: &str = "These prices changed since you opened them. Review them again.";
const PLAN_STALE: &str = "This plan changed since you opened it. Reload and try again.";
/// The confirmation a large increase needs, as the review's checkbox sends it.
const CONFIRMED: &str = "yes";

fn default_gvisor_bps() -> i32 {
    DEFAULT_GVISOR_MULTIPLIER_BPS
}

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct PricingQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
    /// After a save, the card whose prices were saved.
    #[serde(default)]
    card: String,
    /// After a plan-limit save, the plan whose limits were saved.
    #[serde(default)]
    plan: String,
}

/// The edit form: the euro amounts as typed, and the card as the page showed
/// it, so the review compares with what the admin saw without reading again.
#[derive(Debug, Deserialize)]
pub(in crate::routes) struct ReviewSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    rate_card: String,
    display_name: String,
    expected_updated_at: String,
    now_cpu: i64,
    #[serde(default)]
    now_gvisor_cpu: i64,
    #[serde(default)]
    now_reserved_cpu: i64,
    #[serde(default)]
    now_confidential_cpu: i64,
    now_memory: i64,
    now_disk: i64,
    now_storage: i64,
    #[serde(default)]
    now_snapshot_storage: i64,
    #[serde(default = "default_gvisor_bps")]
    now_gvisor_bps: i32,
    cpu: String,
    #[serde(default)]
    gvisor_cpu: Option<String>,
    #[serde(default)]
    reserved_cpu: Option<String>,
    #[serde(default)]
    confidential_cpu: Option<String>,
    memory: String,
    disk: String,
    storage: String,
    #[serde(default)]
    snapshot_storage: Option<String>,
    #[serde(default)]
    gvisor_percent: Option<String>,
}

/// The review's form: the new rates in nano-euros and optional gVisor multiplier in bps.
#[derive(Debug, Deserialize)]
pub(in crate::routes) struct UpdateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    rate_card: String,
    expected_updated_at: String,
    cpu_nano: i64,
    #[serde(default)]
    gvisor_cpu_nano: Option<i64>,
    #[serde(default)]
    reserved_cpu_nano: Option<i64>,
    #[serde(default)]
    confidential_cpu_nano: Option<i64>,
    memory_nano: i64,
    disk_nano: i64,
    storage_nano: i64,
    #[serde(default)]
    snapshot_storage_nano: Option<i64>,
    #[serde(default)]
    gvisor_bps: Option<i32>,
    #[serde(default)]
    confirm_increase: String,
}

/// The plan-limits form for one self-serve cloud plan row.
#[derive(Debug, Deserialize)]
pub(in crate::routes) struct PlanUpdateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    plan_key: String,
    expected_updated_at: String,
    max_vcpu: String,
    max_memory_gib: String,
    max_disk_gib: String,
    #[serde(default)]
    max_concurrent_sandboxes: String,
    #[serde(default)]
    max_team_members: String,
}

pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Query(query): Query<PricingQuery>,
    headers: HeaderMap,
) -> Response {
    let (dashboard, cookie) = match admin_context(&state, &headers, PRICING_PATH, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let token = page_csrf_token(&headers);
    let mut page = PricingPageView {
        csrf_token: token.clone(),
        ..Default::default()
    };
    match pricing::rate_cards(&state, cookie.clone()).await {
        Ok(cards) => page.cards = cards,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(PRICING_PATH, &headers);
        }
        Err(_) => page.unavailable = true,
    }
    if !page.unavailable {
        match pricing::plan_definitions(&state, cookie).await {
            Ok(plans) => page.plans = plans,
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(PRICING_PATH, &headers);
            }
            Err(_) => page.plans_unavailable = true,
        }
    }
    page.message = message_text(
        &query.message,
        &query.card,
        &query.plan,
        &page.cards,
        &page.plans,
    );
    page.error = if page.unavailable {
        UNAVAILABLE.to_owned()
    } else {
        error_text(&query.error).to_owned()
    };
    with_csrf_cookie(
        render(&dashboard, &page, StatusCode::OK),
        csrf_cookie(&state.public_origin, &token),
    )
}

/// Show the changed rates beside the current ones. It reads and saves
/// nothing: the current rates are the ones the page showed.
pub(in crate::routes) async fn review(
    State(state): State<AppState>,
    Query(query): Query<PricingQuery>,
    headers: HeaderMap,
    Form(submission): Form<ReviewSubmission>,
) -> Response {
    let (dashboard, _) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        PRICING_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(mut card) = submitted_card(&submission) else {
        return pricing_redirect(&[("error", "invalid")], &headers);
    };
    let gvisor_cpu_text = submission
        .gvisor_cpu
        .clone()
        .unwrap_or_else(|| card.fields[1].value.clone());
    let reserved_cpu_text = submission
        .reserved_cpu
        .clone()
        .unwrap_or_else(|| card.fields[2].value.clone());
    let confidential_cpu_text = submission
        .confidential_cpu
        .clone()
        .unwrap_or_else(|| card.fields[3].value.clone());
    let snapshot_storage_text = submission
        .snapshot_storage
        .clone()
        .unwrap_or_else(|| card.fields[7].value.clone());
    let typed = [
        &submission.cpu,
        &gvisor_cpu_text,
        &reserved_cpu_text,
        &confidential_cpu_text,
        &submission.memory,
        &submission.disk,
        &submission.storage,
        &snapshot_storage_text,
    ];
    let amounts = typed.map(|text| rate_nano(text));
    let gvisor_multiplier_bps = match submission.gvisor_percent.as_deref() {
        Some(text) => percent_bps(text),
        None => Some(card.rates.gvisor_multiplier_bps),
    };
    let (
        [
            Some(cpu),
            Some(gvisor_cpu),
            Some(reserved_cpu),
            Some(confidential_cpu),
            Some(memory),
            Some(disk),
            Some(storage),
            Some(snapshot_storage),
        ],
        Some(gvisor_multiplier_bps),
    ) = (amounts, gvisor_multiplier_bps)
    else {
        // The edit form again, as typed, with each refused amount marked.
        for ((field, text), amount) in card.fields.iter_mut().zip(typed).zip(amounts) {
            field.value = text.chars().take(64).collect();
            field.invalid = amount.is_none();
        }
        if let Some(text) = submission.gvisor_percent.as_deref() {
            card.gvisor_value = text.chars().take(64).collect();
            card.gvisor_invalid = gvisor_multiplier_bps.is_none();
        }
        let page = PricingPageView {
            csrf_token: submission.csrf,
            cards: vec![card],
            ..Default::default()
        };
        return render(&dashboard, &page, StatusCode::UNPROCESSABLE_ENTITY);
    };
    let new = Rates {
        cpu,
        gvisor_cpu,
        reserved_cpu,
        confidential_cpu,
        memory,
        disk,
        storage,
        snapshot_storage,
        gvisor_multiplier_bps,
    };
    let Some(review) = PriceReviewView::new(&card, new) else {
        return pricing_redirect(&[("message", "unchanged")], &headers);
    };
    let page = PricingPageView {
        csrf_token: submission.csrf,
        review: Some(review),
        ..Default::default()
    };
    render(&dashboard, &page, StatusCode::OK)
}

/// Save the reviewed rates. A large increase is checked again against the
/// card as it is now, never the browser's copy; the server's stale-read
/// check decides whether the write happens.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    Query(query): Query<PricingQuery>,
    headers: HeaderMap,
    Form(submission): Form<UpdateSubmission>,
) -> Response {
    let (dashboard, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        PRICING_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let gvisor_bps_valid = submission
        .gvisor_bps
        .is_none_or(|bps| (0..=MAX_GVISOR_MULTIPLIER_BPS).contains(&bps));
    let provisional = Rates {
        cpu: submission.cpu_nano,
        gvisor_cpu: submission.gvisor_cpu_nano.unwrap_or(0),
        reserved_cpu: submission.reserved_cpu_nano.unwrap_or(0),
        confidential_cpu: submission.confidential_cpu_nano.unwrap_or(0),
        memory: submission.memory_nano,
        disk: submission.disk_nano,
        storage: submission.storage_nano,
        snapshot_storage: submission.snapshot_storage_nano.unwrap_or(0),
        gvisor_multiplier_bps: submission
            .gvisor_bps
            .unwrap_or(DEFAULT_GVISOR_MULTIPLIER_BPS),
    };
    let version = CardVersion::parse(&submission.expected_updated_at).filter(|_| {
        valid_rate_card(&submission.rate_card) && gvisor_bps_valid && provisional.valid()
    });
    let Some(version) = version else {
        return pricing_redirect(&[("error", "invalid")], &headers);
    };
    let cards = match pricing::rate_cards(&state, cookie.clone()).await {
        Ok(cards) => cards,
        Err(error) => return save_error(&error, &headers),
    };
    let Some(current) = cards
        .iter()
        .find(|card| card.rate_card == submission.rate_card)
    else {
        return pricing_redirect(&[("error", "not-found")], &headers);
    };
    if !current.charged() {
        return pricing_redirect(&[("error", "invalid")], &headers);
    }
    let new = Rates {
        gvisor_cpu: submission
            .gvisor_cpu_nano
            .unwrap_or(current.rates.gvisor_cpu),
        reserved_cpu: submission
            .reserved_cpu_nano
            .unwrap_or(current.rates.reserved_cpu),
        confidential_cpu: submission
            .confidential_cpu_nano
            .unwrap_or(current.rates.confidential_cpu),
        snapshot_storage: submission
            .snapshot_storage_nano
            .unwrap_or(current.rates.snapshot_storage),
        gvisor_multiplier_bps: submission
            .gvisor_bps
            .unwrap_or(current.rates.gvisor_multiplier_bps),
        ..provisional
    };
    if has_large_increase(current.rates, new) && submission.confirm_increase != CONFIRMED {
        // Refused: the review again, against the card as it is now.
        let page = PricingPageView {
            csrf_token: submission.csrf,
            review: PriceReviewView::new(current, new),
            ..Default::default()
        };
        return render(&dashboard, &page, StatusCode::UNPROCESSABLE_ENTITY);
    }
    match pricing::update_rate_card(&state, cookie, submission.rate_card.clone(), new, version)
        .await
    {
        Ok(()) => pricing_redirect(
            &[("message", "saved"), ("card", &submission.rate_card)],
            &headers,
        ),
        Err(error) if error.code == ErrorCode::FailedPrecondition => {
            pricing_redirect(&[("error", "stale")], &headers)
        }
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            let page = PricingPageView {
                csrf_token: submission.csrf,
                error: error
                    .message
                    .filter(|message| !message.trim().is_empty())
                    .map(|message| message.chars().take(512).collect())
                    .unwrap_or_else(|| admin_error("invalid").to_owned()),
                cards,
                ..Default::default()
            };
            render(&dashboard, &page, StatusCode::UNPROCESSABLE_ENTITY)
        }
        Err(error) => save_error(&error, &headers),
    }
}

/// Save one self-serve cloud plan's resource and concurrency limits.
pub(in crate::routes) async fn update_plan(
    State(state): State<AppState>,
    Query(query): Query<PricingQuery>,
    headers: HeaderMap,
    Form(submission): Form<PlanUpdateSubmission>,
) -> Response {
    let (dashboard, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        PRICING_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(version) = CardVersion::parse(&submission.expected_updated_at)
        .filter(|_| valid_rate_card(&submission.plan_key))
    else {
        return pricing_redirect(&[("error", "invalid")], &headers);
    };
    let parsed_limits = (
        parse_positive_i32(&submission.max_vcpu),
        parse_positive_i32(&submission.max_memory_gib),
        parse_positive_i32(&submission.max_disk_gib),
        parse_optional_positive_i32(&submission.max_concurrent_sandboxes),
        parse_optional_positive_i32(&submission.max_team_members),
    );
    let (
        Some(max_vcpu),
        Some(max_memory_gib),
        Some(max_disk_gib),
        Ok(max_concurrent_sandboxes),
        Ok(max_team_members),
    ) = parsed_limits
    else {
        return render_plan_validation_error(
            &state,
            cookie,
            &dashboard,
            submission.csrf,
            "Plan limits must be positive whole numbers (leave concurrent sandboxes or teammates blank for unlimited)."
                .to_owned(),
            &headers,
        )
        .await;
    };
    let limits = PlanLimitsUpdate {
        max_vcpu,
        max_memory_gib,
        max_disk_gib,
        max_concurrent_sandboxes,
        max_team_members,
        max_creates_per_minute: None,
        max_creates_per_hour: None,
        max_starts_per_minute: None,
    };
    match pricing::update_plan_definition(
        &state,
        cookie.clone(),
        submission.plan_key.clone(),
        limits,
        version,
    )
    .await
    {
        Ok(()) => pricing_redirect(
            &[("message", "plan-saved"), ("plan", &submission.plan_key)],
            &headers,
        ),
        Err(error) if error.code == ErrorCode::FailedPrecondition => {
            pricing_redirect(&[("error", "plan-stale")], &headers)
        }
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            let message = error
                .message
                .filter(|message| !message.trim().is_empty())
                .map(|message| message.chars().take(512).collect())
                .unwrap_or_else(|| admin_error("invalid").to_owned());
            render_plan_validation_error(
                &state,
                cookie,
                &dashboard,
                submission.csrf,
                message,
                &headers,
            )
            .await
        }
        Err(error) => save_error(&error, &headers),
    }
}

async fn render_plan_validation_error(
    state: &AppState,
    cookie: axum::http::HeaderValue,
    dashboard: &DashboardView,
    csrf_token: String,
    error: String,
    headers: &HeaderMap,
) -> Response {
    let mut page = PricingPageView {
        csrf_token,
        error,
        ..Default::default()
    };
    match pricing::rate_cards(state, cookie.clone()).await {
        Ok(cards) => page.cards = cards,
        Err(err) if err.code == ErrorCode::Unauthenticated => {
            return login_redirect(PRICING_PATH, headers);
        }
        Err(_) => {}
    }
    match pricing::plan_definitions(state, cookie).await {
        Ok(plans) => page.plans = plans,
        Err(err) if err.code == ErrorCode::Unauthenticated => {
            return login_redirect(PRICING_PATH, headers);
        }
        Err(_) => page.plans_unavailable = true,
    }
    render(dashboard, &page, StatusCode::UNPROCESSABLE_ENTITY)
}

fn parse_positive_i32(value: &str) -> Option<i32> {
    let parsed = value.trim().parse::<i32>().ok()?;
    (parsed > 0).then_some(parsed)
}

fn parse_optional_positive_i32(value: &str) -> Result<Option<i32>, ()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    parse_positive_i32(trimmed).map(Some).ok_or(())
}

fn render(dashboard: &DashboardView, page: &PricingPageView, status: StatusCode) -> Response {
    render_template(
        status,
        AdminPricingTemplate {
            view: dashboard,
            page,
        },
    )
}

/// The card the edit form showed, or `None` when a field is not one the page
/// writes.
fn submitted_card(submission: &ReviewSubmission) -> Option<RateCardView> {
    let version = CardVersion::parse(&submission.expected_updated_at)?;
    let rates = Rates {
        cpu: submission.now_cpu,
        gvisor_cpu: submission.now_gvisor_cpu,
        reserved_cpu: submission.now_reserved_cpu,
        confidential_cpu: submission.now_confidential_cpu,
        memory: submission.now_memory,
        disk: submission.now_disk,
        storage: submission.now_storage,
        snapshot_storage: submission.now_snapshot_storage,
        gvisor_multiplier_bps: submission.now_gvisor_bps,
    };
    let display_name = submission.display_name.trim();
    if !valid_rate_card(&submission.rate_card)
        || display_name.is_empty()
        || display_name.chars().count() > 128
        || display_name.chars().any(char::is_control)
        || !rates.valid()
    {
        return None;
    }
    let card = RateCardView::new(
        submission.rate_card.clone(),
        display_name.to_owned(),
        version,
        rates,
    );
    card.charged().then_some(card)
}

/// Rate card keys are short lowercase words, such as "regular".
fn valid_rate_card(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn save_error(error: &ConnectError, headers: &HeaderMap) -> Response {
    if error.code == ErrorCode::Unauthenticated {
        return login_redirect(PRICING_PATH, headers);
    }
    pricing_redirect(&[("error", mutation_error(error))], headers)
}

fn pricing_redirect(pairs: &[(&str, &str)], headers: &HeaderMap) -> Response {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    redirect(format!("{PRICING_PATH}?{query}"), headers)
}

/// The message a redirect asks for. A saved card or plan is named from the
/// records just read, so nothing from the URL is shown.
fn message_text(
    message: &str,
    card: &str,
    plan: &str,
    cards: &[RateCardView],
    plans: &[PlanDefinitionView],
) -> String {
    match message {
        "unchanged" => "Nothing changed.".to_owned(),
        "saved" => cards
            .iter()
            .find(|candidate| candidate.rate_card == card)
            .map(|card| format!("{}'s prices are saved.", card.display_name))
            .unwrap_or_default(),
        "plan-saved" => plans
            .iter()
            .find(|candidate| candidate.plan_key == plan)
            .map(|plan| format!("{}'s plan limits are saved.", plan.display_name))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn error_text(error: &str) -> &'static str {
    match error {
        "stale" => STALE,
        "plan-stale" => PLAN_STALE,
        other => admin_error(other),
    }
}

#[cfg(test)]
mod tests;
