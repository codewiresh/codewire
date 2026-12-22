//! Billing proves its Stripe webhook delivery end to end (#3263 item 4).
//!
//! The endpoint check ([`crate::stripe_endpoint_check`]) proves the endpoint
//! is configured; this proves Stripe's deliveries arrive and pass signature
//! verification with the secret billing holds. Once a day, on the billing
//! leader:
//!
//! 1. **sentinel:** find the one customer marked
//!    `metadata.codewire_sentinel = delivery`;
//! 2. **touch:** set its `codewire_probe` metadata, which Stripe answers with
//!    a `customer.updated` event and no charge;
//! 3. **delivery:** within [`DELIVERY_WAIT`], see a `customer.updated` row in
//!    `stripe_webhook_events` recorded after the touch whose event, read back
//!    from Stripe, is the sentinel's and carries this touch's probe. Billing
//!    records an event only after verifying its signature, and another
//!    customer's update in the same minutes proves nothing (#4862);
//! 4. **forged:** post one event signed with a wrong secret to billing's own
//!    webhook route and get 400.
//!
//! A failure logs one ERROR line naming the sentinel and the step, sets
//! `codewire_billing_stripe_webhook_delivery_healthy` to 0 and reports
//! `degraded` at billing's internal `/healthz/stripe-webhook-delivery`. Like
//! the endpoint check it never touches readiness or liveness. With no
//! sentinel customer the check reports `disabled`: a deployment opts in by
//! creating one (infra's checked-in helper does, for Production).

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::Json;
use prometheus::{IntCounter, IntGauge, register_int_counter, register_int_gauge};
use serde::Serialize;
use sqlx::PgPool;
use time::PrimitiveDateTime;

use crate::stripe_client::StripeHandle;
use crate::stripe_endpoint_check::DELIVERY_SENTINEL_EVENT;

/// How often the leader runs the check.
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// How long after start the first check runs, so a deploy that restarts
/// billing every day still gets one.
pub const FIRST_RUN_AFTER: Duration = Duration::from_secs(10 * 60);
/// How long Stripe has to deliver the sentinel's event.
pub const DELIVERY_WAIT: Duration = Duration::from_secs(10 * 60);
const POLL: Duration = Duration::from_secs(15);
/// The id of the forged event step 4 posts. Billing's webhook logs its
/// refusal apart from other signature failures only when the request also
/// carries the single-use per-run nonce armed by [`post_forged_event`], and
/// counts each recognised probe refusal in [`FORGED_PROBE_REFUSALS_METRIC`]
/// (#4862, #5348).
pub const FORGED_EVENT_ID: &str = "evt_codewire_forged_probe";
/// Header carrying the per-run nonce that binds a forged-probe request to the
/// delivery check run that issued it (#5348).
pub const FORGED_PROBE_NONCE_HEADER: &str = "x-codewire-forged-probe-nonce";
/// Metric counting Stripe webhook signature failures recognised as the
/// delivery check's forged probe (#5348).
pub const FORGED_PROBE_REFUSALS_METRIC: &str =
    "codewire_billing_stripe_webhook_forged_probe_refusals_total";
const FORGED_PROBE_NONCE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Stripe delivered, and a forged event was refused.
    Ok,
    /// A step failed; `step` names it.
    Degraded,
    /// No check has completed: the first is pending or Stripe could not be
    /// reached.
    Unknown,
    /// Stripe is not configured, or no sentinel customer exists.
    Disabled,
}

/// The step that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    Sentinel,
    Touch,
    Delivery,
    Forged,
}

impl Step {
    /// The name the report and the ERROR line give the step.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sentinel => "sentinel",
            Self::Touch => "touch",
            Self::Delivery => "delivery",
            Self::Forged => "forged",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub status: Status,
    pub sentinel: Option<String>,
    pub step: Option<Step>,
    pub failure: Option<String>,
}

impl Report {
    fn new(status: Status) -> Self {
        Self {
            status,
            sentinel: None,
            step: None,
            failure: None,
        }
    }

    fn degraded(sentinel: Option<&str>, step: Step, failure: String) -> Self {
        Self {
            status: Status::Degraded,
            sentinel: sentinel.map(str::to_owned),
            step: Some(step),
            failure: Some(failure),
        }
    }
}

static LATEST: Mutex<Option<Report>> = Mutex::new(None);
static PENDING_FORGED_PROBES: Mutex<Vec<PendingForgedProbe>> = Mutex::new(Vec::new());

struct PendingForgedProbe {
    nonce: String,
    expires_at: Instant,
}

/// A per-run forged-probe nonce armed in memory for one delivery check run.
/// Dropping it disarms the nonce if the webhook handler has not consumed it.
pub struct ArmedForgedProbeNonce {
    nonce: String,
}

impl ArmedForgedProbeNonce {
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
}

impl Drop for ArmedForgedProbeNonce {
    fn drop(&mut self) {
        let mut pending = PENDING_FORGED_PROBES
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.retain(|entry| entry.nonce != self.nonce);
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Arms a fresh single-use nonce for one forged-probe request.
pub fn arm_forged_probe_nonce() -> ArmedForgedProbeNonce {
    let nonce = uuid::Uuid::new_v4().to_string();
    let now = Instant::now();
    let mut pending = PENDING_FORGED_PROBES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    pending.retain(|entry| entry.expires_at > now);
    pending.push(PendingForgedProbe {
        nonce: nonce.clone(),
        expires_at: now + FORGED_PROBE_NONCE_TTL,
    });
    ArmedForgedProbeNonce { nonce }
}

/// Consumes `nonce` if it matches an unexpired armed forged-probe nonce.
/// Non-matching values leave every armed nonce intact.
pub fn consume_forged_probe_nonce(nonce: &str) -> bool {
    if nonce.is_empty() {
        return false;
    }
    let now = Instant::now();
    let mut pending = PENDING_FORGED_PROBES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    pending.retain(|entry| entry.expires_at > now);
    if let Some(index) = pending
        .iter()
        .position(|entry| constant_time_eq(entry.nonce.as_bytes(), nonce.as_bytes()))
    {
        pending.swap_remove(index);
        true
    } else {
        false
    }
}

fn forged_probe_refusals_counter() -> &'static IntCounter {
    static COUNTER: OnceLock<IntCounter> = OnceLock::new();
    COUNTER.get_or_init(|| {
        register_int_counter!(
            FORGED_PROBE_REFUSALS_METRIC,
            "Total Stripe webhook signature failures recognised as the delivery check's forged probe"
        )
        .expect("register Stripe webhook forged probe refusals counter")
    })
}

/// Registers the forged-probe refusal counter at 0 on `/metrics` at startup so
/// `increase()` alerts see the first refusal after a restart.
pub fn expose_metrics() {
    forged_probe_refusals_counter();
}

/// Records one recognised forged-probe refusal.
pub fn record_forged_probe_refusal() {
    forged_probe_refusals_counter().inc();
}

/// Current value of the forged-probe refusal counter.
pub fn forged_probe_refusals_count() -> u64 {
    forged_probe_refusals_counter().get()
}

fn healthy_gauge() -> &'static IntGauge {
    static HEALTHY: OnceLock<IntGauge> = OnceLock::new();
    HEALTHY.get_or_init(|| {
        register_int_gauge!(
            "codewire_billing_stripe_webhook_delivery_healthy",
            "1 when the last completed check saw Stripe deliver the sentinel's event and a forged event refused, else 0"
        )
        .expect("register Stripe webhook delivery gauge")
    })
}

fn publish(report: &Report) {
    match report.status {
        Status::Ok => healthy_gauge().set(1),
        Status::Degraded => healthy_gauge().set(0),
        // The last completed result stands.
        Status::Unknown | Status::Disabled => {}
    }
    *LATEST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(report.clone());
}

/// The ids of the `customer.updated` events billing's webhook recorded after
/// `since`, a database time from the same clock that stamps the rows, oldest
/// first. Any customer's update is one; [`is_this_touch`] picks the
/// sentinel's.
pub async fn customer_updates_since(
    pool: &PgPool,
    since: PrimitiveDateTime,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT id FROM stripe_webhook_events \
          WHERE event_type = $1 AND processed_at >= $2 \
          ORDER BY processed_at, id LIMIT 100",
    )
    .bind(DELIVERY_SENTINEL_EVENT)
    .bind(since)
    .fetch_all(pool)
    .await
}

/// Whether an event Stripe reports about `customer` with `event_probe` is
/// this run's touch: the sentinel, carrying the probe this run set. Another
/// customer's update, or the sentinel's from an earlier run, is not.
pub fn is_this_touch(
    customer: &str,
    event_probe: Option<&str>,
    sentinel: &str,
    probe: &str,
) -> bool {
    customer == sentinel && event_probe == Some(probe)
}

/// Posts one event signed with a wrong secret to `webhook_url`; `Ok` with
/// the status code. Billing must answer 400 without recording it.
pub async fn post_forged_event(webhook_url: &str) -> Result<u16, reqwest::Error> {
    let timestamp = time::OffsetDateTime::now_utc().unix_timestamp();
    let armed = arm_forged_probe_nonce();
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?
        .post(webhook_url)
        .header("content-type", "application/json")
        .header(
            "stripe-signature",
            format!("t={timestamp},v1={}", "0".repeat(64)),
        )
        .header(FORGED_PROBE_NONCE_HEADER, armed.nonce())
        .body(forged_event_body(timestamp))
        .send()
        .await?;
    Ok(response.status().as_u16())
}

/// The body of the forged event, created at `timestamp`.
pub fn forged_event_body(timestamp: i64) -> String {
    format!(
        r#"{{"id":"{FORGED_EVENT_ID}","object":"event","type":"{DELIVERY_SENTINEL_EVENT}","created":{timestamp},"data":{{"object":{{}}}}}}"#
    )
}

/// Runs the check once, records it and returns the report.
pub async fn run_once(stripe: &StripeHandle, pool: &PgPool, webhook_url: &str) -> Report {
    let report = check(stripe, pool, webhook_url).await;
    match report.status {
        Status::Degraded => tracing::error!(
            sentinel = report.sentinel.as_deref().unwrap_or(""),
            step = report.step.map_or("", Step::name),
            failure = report.failure.as_deref().unwrap_or(""),
            "billing: Stripe webhook delivery check failed"
        ),
        Status::Ok => tracing::info!(
            sentinel = report.sentinel.as_deref().unwrap_or(""),
            "billing: Stripe webhook delivery check passed"
        ),
        Status::Unknown | Status::Disabled => {}
    }
    publish(&report);
    report
}

async fn check(stripe: &StripeHandle, pool: &PgPool, webhook_url: &str) -> Report {
    let sentinels = match stripe.delivery_sentinels().await {
        Ok(sentinels) => sentinels,
        Err(error) => {
            tracing::warn!(error = %error, "billing: Stripe webhook delivery check could not search customers");
            return Report::new(Status::Unknown);
        }
    };
    let sentinel = match sentinels.as_slice() {
        [] => return Report::new(Status::Disabled),
        [one] => one.clone(),
        _ => {
            return Report::degraded(
                None,
                Step::Sentinel,
                "more than one customer is marked codewire_sentinel=delivery".into(),
            );
        }
    };
    let since: PrimitiveDateTime = match sqlx::query_scalar("SELECT now()::timestamp")
        .fetch_one(pool)
        .await
    {
        Ok(now) => now,
        Err(error) => {
            tracing::warn!(error = %error, "billing: Stripe webhook delivery check could not read the database clock");
            return Report::new(Status::Unknown);
        }
    };
    let probe = uuid::Uuid::new_v4().to_string();
    if let Err(error) = stripe.touch_delivery_sentinel(&sentinel, &probe).await {
        return Report::degraded(Some(&sentinel), Step::Touch, error.to_string());
    }
    let deadline = tokio::time::Instant::now() + DELIVERY_WAIT;
    let mut read_back = HashSet::new();
    'wait: loop {
        match customer_updates_since(pool, since).await {
            Ok(ids) => {
                for id in ids {
                    if read_back.contains(&id) {
                        continue;
                    }
                    match stripe.customer_event_probe(&id).await {
                        Ok((customer, event_probe)) => {
                            if is_this_touch(&customer, event_probe.as_deref(), &sentinel, &probe) {
                                break 'wait;
                            }
                            read_back.insert(id);
                        }
                        // Read it again at the next poll.
                        Err(error) => {
                            tracing::warn!(event = %id, error = %error, "billing: Stripe webhook delivery check could not read an event back");
                        }
                    }
                }
            }
            Err(error) => {
                tracing::warn!(error = %error, "billing: Stripe webhook delivery check could not read deliveries");
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Report::degraded(
                Some(&sentinel),
                Step::Delivery,
                format!(
                    "no {DELIVERY_SENTINEL_EVENT} delivery of the sentinel's touch recorded within {}s",
                    DELIVERY_WAIT.as_secs()
                ),
            );
        }
        tokio::time::sleep(POLL).await;
    }
    match post_forged_event(webhook_url).await {
        Ok(400) => Report {
            sentinel: Some(sentinel),
            ..Report::new(Status::Ok)
        },
        Ok(status) => Report::degraded(
            Some(&sentinel),
            Step::Forged,
            format!("a wrongly signed event got {status}, not 400"),
        ),
        Err(error) => Report::degraded(Some(&sentinel), Step::Forged, error.to_string()),
    }
}

/// The latest report. Always 200: this is a report, not a probe.
pub async fn status() -> Json<Report> {
    let latest = LATEST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    Json(latest.unwrap_or_else(|| Report::new(Status::Unknown)))
}

#[cfg(test)]
mod tests;
