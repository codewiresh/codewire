//! Regular's rates on the public pricing page (#5782), read through billing's
//! public `GetPublicRates`. The page never shows a copied number: it shows the
//! last rates billing answered, or none.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use codewire_proto::codewire::console::v1::{BillingServiceClient, GetPublicRatesRequest};
use connectrpc::client::ClientConfig;

use crate::{state::AppState, transport::BrowserTransport};

/// How long the pricing page keeps the rates it read before asking billing
/// again, and how long it waits for billing's answer.
const PUBLIC_RATES_TTL: Duration = Duration::from_secs(60);
const PUBLIC_RATES_TIMEOUT: Duration = Duration::from_secs(1);

const NANO_EUR_PER_EURO: u64 = 1_000_000_000;
const NANO_EUR_PER_CENT: u64 = 10_000_000;

/// The calculator's default size, matching hosted Sandbox compute defaults
/// (`2 vCPU · 8 GiB RAM · 120 GiB disk`).
const DEFAULT_CPU: u64 =
    (codewire_project::compute_defaults::CLOUD_DEFAULT_CPU_MILLICORES / 1_000) as u64;
const DEFAULT_MEMORY_GB: u64 = codewire_project::compute_defaults::CLOUD_DEFAULT_MEMORY_MIB / 1_024;
const DEFAULT_DISK_GB: u64 = codewire_project::compute_defaults::CLOUD_DEFAULT_DISK_GIB;
const DEFAULT_GVISOR_MULTIPLIER_BPS: u32 = 5_000;

/// Public resource limits for one self-serve cloud plan (`payg`, `pro`, `max`,
/// `ultra`), shown on `/pricing` and kept live via `GetPublicRates`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublicPlanLimits {
    pub(crate) plan_key: String,
    pub(crate) max_concurrent_sandboxes: Option<i32>,
    pub(crate) max_vcpu: i32,
    pub(crate) max_memory_gib: i32,
    pub(crate) max_disk_gib: i32,
    pub(crate) max_team_members: Option<i32>,
    pub(crate) max_creates_per_minute: i32,
    pub(crate) max_creates_per_hour: i32,
    pub(crate) max_starts_per_minute: i32,
}

fn plan_rate_limit_defaults(plan_key: &str) -> (i32, i32, i32) {
    match plan_key {
        "payg" => (20, 200, 20),
        "pro" => (120, 1_200, 120),
        "ultra" => (720, 15_000, 720),
        _ => (360, 4_500, 360),
    }
}

fn format_thousands(n: i32) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

impl PublicPlanLimits {
    pub(crate) fn fallback_for(plan_key: &str) -> Self {
        let (max_creates_per_minute, max_creates_per_hour, max_starts_per_minute) =
            plan_rate_limit_defaults(plan_key);
        match plan_key {
            "payg" => Self {
                plan_key: "payg".to_owned(),
                max_concurrent_sandboxes: Some(10),
                max_vcpu: 8,
                max_memory_gib: 16,
                max_disk_gib: DEFAULT_DISK_GB as i32,
                max_team_members: Some(1),
                max_creates_per_minute,
                max_creates_per_hour,
                max_starts_per_minute,
            },
            "pro" => Self {
                plan_key: "pro".to_owned(),
                max_concurrent_sandboxes: Some(50),
                max_vcpu: 8,
                max_memory_gib: 16,
                max_disk_gib: DEFAULT_DISK_GB as i32,
                max_team_members: Some(5),
                max_creates_per_minute,
                max_creates_per_hour,
                max_starts_per_minute,
            },
            "ultra" => Self {
                plan_key: "ultra".to_owned(),
                max_concurrent_sandboxes: None,
                max_vcpu: codewire_project::compute_defaults::HOSTED_MAX_VCPU as i32,
                max_memory_gib: codewire_project::compute_defaults::HOSTED_MAX_MEMORY_GIB as i32,
                max_disk_gib: codewire_project::compute_defaults::HOSTED_MAX_DISK_GIB as i32,
                max_team_members: None,
                max_creates_per_minute,
                max_creates_per_hour,
                max_starts_per_minute,
            },
            _ => Self {
                plan_key: "max".to_owned(),
                max_concurrent_sandboxes: None,
                max_vcpu: codewire_project::compute_defaults::HOSTED_MAX_VCPU as i32,
                max_memory_gib: codewire_project::compute_defaults::HOSTED_MAX_MEMORY_GIB as i32,
                max_disk_gib: codewire_project::compute_defaults::HOSTED_MAX_DISK_GIB as i32,
                max_team_members: None,
                max_creates_per_minute,
                max_creates_per_hour,
                max_starts_per_minute,
            },
        }
    }

    pub(crate) fn create_rate_card_line(&self) -> String {
        format!(
            "Up to {} creates/min · {}/hr",
            format_thousands(self.max_creates_per_minute),
            format_thousands(self.max_creates_per_hour),
        )
    }

    pub(crate) fn create_rate_table_cell(&self) -> String {
        format!(
            "{} / min · {} / hr",
            format_thousands(self.max_creates_per_minute),
            format_thousands(self.max_creates_per_hour),
        )
    }

    pub(crate) fn start_rate_table_cell(&self) -> String {
        format!("{} / min", format_thousands(self.max_starts_per_minute))
    }

    pub(crate) fn sandboxes_card_line(&self) -> String {
        match self.max_concurrent_sandboxes {
            Some(limit) => format!("Up to {limit} concurrent sandboxes"),
            None => "Unlimited concurrent sandboxes".to_owned(),
        }
    }

    pub(crate) fn sandboxes_table_cell(&self) -> String {
        match self.max_concurrent_sandboxes {
            Some(limit) => format!("Up to {limit}"),
            None => "Unlimited".to_owned(),
        }
    }

    pub(crate) fn machine_card_line(&self) -> String {
        format!(
            "Up to {} vCPU · {} GB RAM · {} GB disk",
            self.max_vcpu, self.max_memory_gib, self.max_disk_gib
        )
    }

    pub(crate) fn machine_table_cell(&self) -> String {
        format!(
            "{} vCPU · {} GB · {} GB",
            self.max_vcpu, self.max_memory_gib, self.max_disk_gib
        )
    }

    pub(crate) fn teammates_card_line(&self) -> String {
        match self.max_team_members {
            Some(1) => "1 member".to_owned(),
            Some(limit) => format!("Up to {limit} teammates"),
            None => "Unlimited teammates".to_owned(),
        }
    }

    pub(crate) fn teammates_table_cell(&self) -> String {
        match self.max_team_members {
            Some(1) => "1".to_owned(),
            Some(limit) => format!("Up to {limit}"),
            None => "Unlimited".to_owned(),
        }
    }
}

/// Regular's running rates, in nano-euros per unit-hour, plus live gVisor
/// compute multiplier and self-serve plan limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rates {
    cpu: u64,
    gvisor_cpu: u64,
    reserved_cpu: u64,
    confidential_cpu: u64,
    memory: u64,
    disk: u64,
    gvisor_compute_multiplier_bps: u32,
    plans: Vec<PublicPlanLimits>,
}

/// The one entry the pricing page keeps: when it last asked billing, and the
/// last rates billing answered, if it ever has.
#[derive(Default)]
pub(crate) struct PublicRatesCache(tokio::sync::Mutex<Option<(Instant, Option<Rates>)>>);

impl PublicRatesCache {
    /// The rates to show at `now`. Asks `read` at most once a minute; when it
    /// fails, keeps the last rates it answered.
    async fn rates<F>(&self, now: Instant, read: impl FnOnce() -> F) -> Option<Rates>
    where
        F: Future<Output = Option<Rates>>,
    {
        let mut cached = self.0.lock().await;
        let last = match cached.as_ref() {
            Some((asked_at, rates)) if now.duration_since(*asked_at) < PUBLIC_RATES_TTL => {
                return rates.clone();
            }
            Some((_, rates)) => rates.clone(),
            None => None,
        };
        let rates = read().await.or(last);
        *cached = Some((now, rates.clone()));
        rates
    }
}

/// Regular's rates for the pricing page, or `None` when billing has never
/// answered since the dashboard started.
pub(crate) async fn public_rates(state: &AppState) -> Option<PricingRatesView> {
    state
        .public_rates
        .rates(Instant::now(), || read(state))
        .await
        .map(PricingRatesView::of)
}

/// Cached gVisor compute discount percentage (`0..=100`, defaulting to `50`
/// when billing has not answered yet), for the Create Sandbox isolation label.
pub(crate) async fn gvisor_discount_percent(state: &AppState) -> u32 {
    state
        .public_rates
        .rates(Instant::now(), || read(state))
        .await
        .map(|rates| discount_percent(rates.gvisor_compute_multiplier_bps))
        .unwrap_or_else(|| discount_percent(DEFAULT_GVISOR_MULTIPLIER_BPS))
}

pub(crate) fn discount_percent(multiplier_bps: u32) -> u32 {
    10_000_u32.saturating_sub(multiplier_bps.min(10_000)) / 100
}

async fn read(state: &AppState) -> Option<Rates> {
    let client = BillingServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: None,
            origin: None,
        },
        ClientConfig::new(state.billing_origin.clone()).with_default_timeout(PUBLIC_RATES_TIMEOUT),
    );
    let response = client
        .get_public_rates(GetPublicRatesRequest::default())
        .await
        .ok()?
        .into_owned();
    let gvisor_compute_multiplier_bps =
        if response.gvisor_compute_multiplier_bps == 0 && response.plans.is_empty() {
            DEFAULT_GVISOR_MULTIPLIER_BPS
        } else {
            u32::try_from(response.gvisor_compute_multiplier_bps)
                .ok()
                .filter(|&bps| bps <= 10_000)
                .unwrap_or(DEFAULT_GVISOR_MULTIPLIER_BPS)
        };
    let plans = response
        .plans
        .into_iter()
        .map(|plan| {
            let (default_cpm, default_cph, default_spm) = plan_rate_limit_defaults(&plan.plan_key);
            // Zero means an older billing server omitted fields 10..12 during
            // a rolling deploy; billing_plan_definitions enforces > 0.
            let max_creates_per_minute = if plan.max_creates_per_minute > 0 {
                plan.max_creates_per_minute
            } else {
                default_cpm
            };
            let max_creates_per_hour = if plan.max_creates_per_hour > 0 {
                plan.max_creates_per_hour
            } else {
                default_cph
            };
            let max_starts_per_minute = if plan.max_starts_per_minute > 0 {
                plan.max_starts_per_minute
            } else {
                default_spm
            };
            PublicPlanLimits {
                plan_key: plan.plan_key,
                max_concurrent_sandboxes: plan.max_concurrent_sandboxes,
                max_vcpu: plan.max_vcpu,
                max_memory_gib: plan.max_memory_gib,
                max_disk_gib: plan.max_disk_gib,
                max_team_members: plan.max_team_members,
                max_creates_per_minute,
                max_creates_per_hour,
                max_starts_per_minute,
            }
        })
        .collect();
    let cpu = u64::try_from(response.cpu_nano_eur_per_vcpu_hour).ok()?;
    let gvisor_cpu = u64::try_from(response.gvisor_cpu_nano_eur_per_vcpu_hour)
        .ok()
        .filter(|&v| v > 0 || cpu == 0)
        .unwrap_or(cpu / 2);
    let reserved_cpu = u64::try_from(response.reserved_cpu_nano_eur_per_vcpu_hour)
        .ok()
        .filter(|&v| v > 0 || cpu == 0)
        .unwrap_or(cpu);
    let confidential_cpu = u64::try_from(response.confidential_cpu_nano_eur_per_vcpu_hour)
        .ok()
        .filter(|&v| v > 0 || cpu == 0)
        .unwrap_or(cpu);
    Some(Rates {
        cpu,
        gvisor_cpu,
        reserved_cpu,
        confidential_cpu,
        memory: u64::try_from(response.memory_nano_eur_per_gib_hour).ok()?,
        disk: u64::try_from(response.disk_nano_eur_per_gib_hour).ok()?,
        gvisor_compute_multiplier_bps,
        plans,
    })
}

/// Regular's rates as the pricing page shows them.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PricingRatesView {
    /// Each rate in dollars per unit-hour, exactly, for the calculator
    /// ("0.010").
    pub(crate) cpu: String,
    pub(crate) gvisor_cpu: String,
    pub(crate) reserved_cpu: String,
    pub(crate) confidential_cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    /// The default size's hourly cost of each resource and their total, as
    /// the calculator writes them ("$0.072").
    pub(crate) cpu_cost: String,
    pub(crate) memory_cost: String,
    pub(crate) disk_cost: String,
    pub(crate) total: String,
    /// Example hourly totals for the 4 compute tiers (2/8/120 and 4/8/120).
    pub(crate) gvisor_2_8_120: String,
    pub(crate) shared_2_8_120: String,
    pub(crate) reserved_2_8_120: String,
    pub(crate) confidential_2_8_120: String,
    pub(crate) gvisor_4_8_120: String,
    pub(crate) shared_4_8_120: String,
    pub(crate) reserved_4_8_120: String,
    pub(crate) confidential_4_8_120: String,
    pub(crate) gvisor_compute_multiplier_bps: u32,
    pub(crate) plans: Vec<PublicPlanLimits>,
}

impl PricingRatesView {
    fn of(rates: Rates) -> Self {
        let cpu_cost = rates.cpu * DEFAULT_CPU;
        let memory_cost = rates.memory * DEFAULT_MEMORY_GB;
        let disk_cost = rates.disk * DEFAULT_DISK_GB;
        let base_8_120 = rates.memory * 8 + rates.disk * 120;
        Self {
            cpu: rate_euros(rates.cpu),
            gvisor_cpu: rate_euros(rates.gvisor_cpu),
            reserved_cpu: rate_euros(rates.reserved_cpu),
            confidential_cpu: rate_euros(rates.confidential_cpu),
            memory: rate_euros(rates.memory),
            disk: rate_euros(rates.disk),
            cpu_cost: cost_text(cpu_cost),
            memory_cost: cost_text(memory_cost),
            disk_cost: cost_text(disk_cost),
            total: cost_text(cpu_cost + memory_cost + disk_cost),
            gvisor_2_8_120: cost_text(rates.gvisor_cpu * 2 + base_8_120),
            shared_2_8_120: cost_text(rates.cpu * 2 + base_8_120),
            reserved_2_8_120: cost_text(rates.reserved_cpu * 2 + base_8_120),
            confidential_2_8_120: cost_text(rates.confidential_cpu * 2 + base_8_120),
            gvisor_4_8_120: cost_text(rates.gvisor_cpu * 4 + base_8_120),
            shared_4_8_120: cost_text(rates.cpu * 4 + base_8_120),
            reserved_4_8_120: cost_text(rates.reserved_cpu * 4 + base_8_120),
            confidential_4_8_120: cost_text(rates.confidential_cpu * 4 + base_8_120),
            gvisor_compute_multiplier_bps: rates.gvisor_compute_multiplier_bps,
            plans: rates.plans,
        }
    }

    pub(crate) fn plan_limits(&self, plan_key: &str) -> PublicPlanLimits {
        self.plans
            .iter()
            .find(|plan| plan.plan_key == plan_key)
            .cloned()
            .unwrap_or_else(|| PublicPlanLimits::fallback_for(plan_key))
    }
}

/// A rate in dollars, exactly, with at least two decimals: "0.0438" for
/// 43,800,000 nano-euros.
fn rate_euros(nano_eur: u64) -> String {
    let fraction = format!("{:09}", nano_eur % NANO_EUR_PER_EURO);
    let fraction = fraction.trim_end_matches('0');
    format!("{}.{fraction:0<2}", nano_eur / NANO_EUR_PER_EURO)
}

/// A cost as `pricing.js` writes it: two decimals from one euro up, and
/// below that four significant digits without trailing zeros.
fn cost_text(nano_eur: u64) -> String {
    if nano_eur >= NANO_EUR_PER_EURO {
        let cents = (nano_eur + NANO_EUR_PER_CENT / 2) / NANO_EUR_PER_CENT;
        return format!("${}.{:02}", cents / 100, cents % 100);
    }
    if nano_eur == 0 {
        return "$0".into();
    }
    // The fourth significant digit of an amount under $1 is decimal
    // 12 - floor(log10(nano-dollars)), from the fourth to the twelfth.
    let decimals = 12 - nano_eur.ilog10();
    let digits = if decimals >= 9 {
        format!("{nano_eur:09}")
    } else {
        let step = 10u64.pow(9 - decimals);
        let rounded = (nano_eur + step / 2) / step;
        if rounded == 10u64.pow(decimals) {
            return "$1".into();
        }
        format!("{rounded:0width$}", width = decimals as usize)
    };
    format!("$0.{}", digits.trim_end_matches('0'))
}

/// The rates the `pricing.html` design fixture shows, as an example.
#[cfg(test)]
pub(crate) fn fixture_rates() -> PricingRatesView {
    PricingRatesView::of(Rates {
        cpu: 10_000_000,
        gvisor_cpu: 5_000_000,
        reserved_cpu: 35_000_000,
        confidential_cpu: 55_000_000,
        memory: 5_000_000,
        disk: 100_000,
        gvisor_compute_multiplier_bps: DEFAULT_GVISOR_MULTIPLIER_BPS,
        plans: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use codewire_proto::codewire::console::v1::{GetPublicRatesResponse, PublicPlanDefinition};

    use super::*;

    fn regular_rates() -> Rates {
        Rates {
            cpu: 43_800_000,
            gvisor_cpu: 5_000_000,
            reserved_cpu: 35_000_000,
            confidential_cpu: 55_000_000,
            memory: 14_100_000,
            disk: 87_000,
            gvisor_compute_multiplier_bps: DEFAULT_GVISOR_MULTIPLIER_BPS,
            plans: Vec::new(),
        }
    }

    fn raised_rates() -> Rates {
        Rates {
            cpu: 50_000_000,
            gvisor_cpu: 5_000_000,
            reserved_cpu: 35_000_000,
            confidential_cpu: 55_000_000,
            memory: 14_100_000,
            disk: 87_000,
            gvisor_compute_multiplier_bps: DEFAULT_GVISOR_MULTIPLIER_BPS,
            plans: Vec::new(),
        }
    }

    #[test]
    fn rates_read_exactly_in_euros() {
        assert_eq!(rate_euros(43_800_000), "0.0438");
        assert_eq!(rate_euros(87_000), "0.000087");
        assert_eq!(rate_euros(1), "0.000000001");
        assert_eq!(rate_euros(0), "0.00");
        assert_eq!(rate_euros(10_000_000_000), "10.00");
        assert_eq!(rate_euros(1_250_000_000), "1.25");
    }

    #[test]
    fn costs_read_as_the_calculator_writes_them() {
        assert_eq!(cost_text(87_600_000), "$0.0876");
        assert_eq!(cost_text(112_800_000), "$0.1128");
        assert_eq!(cost_text(8_700_000), "$0.0087");
        assert_eq!(cost_text(209_100_000), "$0.2091");
        assert_eq!(cost_text(123_456_789), "$0.1235");
        assert_eq!(cost_text(87), "$0.000000087");
        assert_eq!(cost_text(999_960_000), "$1");
        assert_eq!(cost_text(298_935_000_000), "$298.94");
        assert_eq!(cost_text(1_005_000_000), "$1.01");
        assert_eq!(cost_text(0), "$0");
    }

    #[test]
    fn the_default_size_is_priced_per_hour() {
        let view = fixture_rates();
        assert_eq!(
            (view.cpu.as_str(), view.memory.as_str(), view.disk.as_str()),
            ("0.01", "0.005", "0.0001")
        );
        assert_eq!(
            [view.cpu_cost, view.memory_cost, view.disk_cost, view.total],
            ["$0.02", "$0.04", "$0.012", "$0.072"]
        );
    }

    /// A read that answers `answer` and counts its calls.
    fn reader(
        calls: &Arc<AtomicUsize>,
        answer: Option<Rates>,
    ) -> impl FnOnce() -> std::future::Ready<Option<Rates>> {
        let calls = calls.clone();
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(answer)
        }
    }

    #[tokio::test]
    async fn the_page_shows_no_rates_until_billing_first_answers() {
        let cache = PublicRatesCache::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();

        assert_eq!(cache.rates(start, reader(&calls, None)).await, None);
        // A failure is kept for a minute too, so an outage costs billing one
        // call a minute, not one a page view.
        assert_eq!(
            cache
                .rates(
                    start + Duration::from_secs(59),
                    reader(&calls, Some(regular_rates()))
                )
                .await,
            None
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            cache
                .rates(
                    start + PUBLIC_RATES_TTL,
                    reader(&calls, Some(regular_rates()))
                )
                .await,
            Some(regular_rates())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_page_keeps_the_last_rates_while_billing_is_down_and_follows_a_change() {
        let cache = PublicRatesCache::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let minute = |n: u32| start + PUBLIC_RATES_TTL * n;

        assert_eq!(
            cache
                .rates(start, reader(&calls, Some(regular_rates())))
                .await,
            Some(regular_rates())
        );
        assert_eq!(
            cache
                .rates(
                    start + Duration::from_secs(30),
                    reader(&calls, Some(raised_rates()))
                )
                .await,
            Some(regular_rates())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        for n in 1..=3 {
            assert_eq!(
                cache.rates(minute(n), reader(&calls, None)).await,
                Some(regular_rates())
            );
        }
        assert_eq!(
            cache
                .rates(minute(4), reader(&calls, Some(raised_rates())))
                .await,
            Some(raised_rates())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    /// The pricing page from a dashboard whose billing answers
    /// `GetPublicRates` with `answer`, or with 503 when it is `None`.
    async fn pricing_page(answer: Option<GetPublicRatesResponse>) -> String {
        use axum::{Router, http::header, response::IntoResponse as _, routing::any};
        use buffa::Message as _;

        async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            (origin, task)
        }

        let billing = Router::new().fallback(any(move |request: axum::extract::Request| {
            let answer = answer.clone();
            async move {
                match answer {
                    Some(rates) if request.uri().path().ends_with("/GetPublicRates") => (
                        [(header::CONTENT_TYPE, "application/proto")],
                        rates.encode_to_vec(),
                    )
                        .into_response(),
                    _ => axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            }
        }));
        let (billing_origin, billing_task) = serve(billing).await;
        let mut config = crate::test_support::unreachable_config();
        config.billing_origin = billing_origin.parse().unwrap();
        let (dashboard, dashboard_task) = serve(crate::app(config)).await;
        let html = reqwest::Client::builder()
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap()
            .get(format!("{dashboard}/pricing"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        dashboard_task.abort();
        billing_task.abort();
        html
    }

    #[tokio::test]
    async fn the_pricing_page_shows_billings_rates_or_none() {
        let html = pricing_page(Some(GetPublicRatesResponse {
            cpu_nano_eur_per_vcpu_hour: 50_000_000,
            memory_nano_eur_per_gib_hour: 14_100_000,
            disk_nano_eur_per_gib_hour: 87_000,
            gvisor_compute_multiplier_bps: 6_000,
            plans: vec![
                PublicPlanDefinition {
                    plan_key: "payg".into(),
                    display_name: "Pay as you go".into(),
                    max_concurrent_sandboxes: Some(10),
                    max_vcpu: 8,
                    max_memory_gib: 16,
                    max_disk_gib: 120,
                    max_team_members: Some(1),
                    ..Default::default()
                },
                PublicPlanDefinition {
                    plan_key: "pro".into(),
                    display_name: "Pro".into(),
                    monthly_price_cents: 4_000,
                    included_compute_nano_usd: 100_000_000_000,
                    max_concurrent_sandboxes: Some(75),
                    max_vcpu: 12,
                    max_memory_gib: 24,
                    max_disk_gib: 160,
                    max_team_members: Some(8),
                    max_creates_per_minute: 180,
                    max_creates_per_hour: 1_800,
                    max_starts_per_minute: 150,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }))
        .await;
        assert!(html.contains(r#"data-rate-cpu="0.05""#));
        assert!(html.contains(r#"data-rate-memory="0.0141""#));
        assert!(html.contains(r#"data-rate-disk="0.000087""#));
        assert!(html.contains("$0.05 per vCPU-hour"));
        assert!(html.contains(r#"data-pricing-cost="total">$0.2232</output>"#));
        assert!(html.contains("Up to 75 concurrent sandboxes"));
        assert!(html.contains("Up to 180 creates/min · 1,800/hr"));
        assert!(html.contains("Up to 360 creates/min · 4,500/hr"));
        assert!(html.contains("Up to 720 creates/min · 15,000/hr"));
        assert!(html.contains("20 / min · 200 / hr"));
        assert!(html.contains("180 / min · 1,800 / hr"));
        assert!(html.contains("150 / min"));
        assert!(html.contains("360 / min · 4,500 / hr"));
        assert!(html.contains("720 / min · 15,000 / hr"));
        assert!(html.contains("Up to 12 vCPU · 24 GB RAM · 160 GB disk"));
        assert!(html.contains("Up to 8 teammates"));
        assert!(!html.contains("Prices can’t be shown right now."));

        let html = pricing_page(None).await;
        assert!(html.contains("<p class=\"statement-sub\">Prices can’t be shown right now.</p>"));
        for price in ["data-pricing-estimator", "per vCPU-hour", "$0."] {
            assert!(!html.contains(price), "{price}");
        }
    }

    #[tokio::test]
    async fn every_plan_level_on_pricing_lists_zero_data_retention() {
        use askama::Template as _;

        let html = pricing_page(Some(GetPublicRatesResponse {
            cpu_nano_eur_per_vcpu_hour: 43_800_000,
            memory_nano_eur_per_gib_hour: 14_100_000,
            disk_nano_eur_per_gib_hour: 87_000,
            gvisor_compute_multiplier_bps: 5_000,
            ..Default::default()
        }))
        .await;

        let plan_markers = [
            "plan-local-title",
            "plan-payg-title",
            "plan-pro-title",
            "plan-max-title",
            "plan-ultra-title",
            "plan-custom-title",
        ];
        for (idx, marker) in plan_markers.iter().enumerate() {
            let start = html
                .find(marker)
                .unwrap_or_else(|| panic!("missing plan marker {marker}"));
            let end = plan_markers
                .get(idx + 1)
                .and_then(|next| html[start..].find(next).map(|off| start + off))
                .or_else(|| html[start..].find(r#"id="compare""#).map(|off| start + off))
                .unwrap_or(html.len());
            let card = &html[start..end];
            assert!(
                card.contains("<li>Zero data retention</li>"),
                "plan card {marker} must list Zero data retention"
            );
        }

        let compare_start = html
            .find(r#"id="compare""#)
            .expect("missing compare section");
        let compare_html = &html[compare_start..];
        let zdr_row_start = compare_html
            .find("<th scope=\"row\">Zero data retention")
            .expect("compare table must include Zero data retention row");
        let zdr_row_end = compare_html[zdr_row_start..]
            .find("</tr>")
            .expect("unclosed Zero data retention row");
        let zdr_row = &compare_html[zdr_row_start..zdr_row_start + zdr_row_end];
        assert_eq!(
            zdr_row.matches(">Included<").count(),
            6,
            "Zero data retention must be included on all 6 plan columns"
        );

        for (lang, expected) in [
            (crate::i18n::Locale::En, "Zero data retention"),
            (crate::i18n::Locale::Ja, "ゼロデータ保持"),
            (crate::i18n::Locale::ZhCn, "零数据留存"),
        ] {
            let rendered = crate::templates::PricingTemplate {
                public_origin: "https://codewire.sh".into(),
                signup_credit: None,
                rates: Some(fixture_rates()),
                i18n: crate::i18n::I18n::new(lang),
                csrf_token: Default::default(),
            }
            .render()
            .unwrap();
            assert_eq!(
                rendered.matches(&format!("<li>{expected}</li>")).count(),
                6,
                "locale {lang:?} must render {expected} on all 6 plan cards"
            );
        }
    }
}
