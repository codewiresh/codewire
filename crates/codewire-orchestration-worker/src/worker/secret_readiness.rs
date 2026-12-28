//! Cached readiness of the tenant-secret KEK authority.
//!
//! Kubelet probes `/readyz` every few seconds under a short deadline, while
//! verifying the persisted Transit canary costs several OpenBao round trips
//! across the network, plus a TokenRequest and an OpenBao login whenever the
//! short-lived OpenBao token is refreshed.
//!
//! One background loop per Pod (not only the leader: readiness is per Pod)
//! verifies the canary on a jittered schedule, and exposes two distinct
//! signals:
//!
//! - [`SecretReadiness::is_service_ready`]: used by `/readyz`. It fails closed
//!   until the Pod has verified the canary at least once at startup (preventing
//!   misconfigured deployments from rolling out), and thereafter stays `true`
//!   across transient or upstream OpenBao blips so all orchestration Pods do
//!   not flip `0/1` (503) and break non-secret sandbox operations.
//! - [`SecretReadiness::status`] / [`SecretReadiness::is_ready`]: tracks the
//!   live dependency state (`initializing`, `ready`, `degraded` within a
//!   bounded grace window, or `unavailable`) for strict callers, alerts, and
//!   dashboards. Tenant-secret operations themselves always call the KEK
//!   provider directly and remain strictly fail-closed when OpenBao is
//!   unreachable.
//!
//! Prometheus metrics (`codewire_tenant_secret_readiness_verify_seconds`,
//! `codewire_tenant_secret_readiness_status`,
//! `codewire_tenant_secret_readiness_state`, and
//! `codewire_tenant_secret_readiness_consecutive_failures`) and structured
//! warnings surface any OpenBao degradation immediately without causing a
//! self-inflicted 503 outage across all tenants.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use futures::FutureExt as _;
use prometheus::{
    HistogramOpts, HistogramVec, IntGauge, IntGaugeVec, Opts, register_histogram_vec,
    register_int_gauge, register_int_gauge_vec,
};
use rand::RngCore;

/// Timing for the background verification loop.
#[derive(Clone, Copy, Debug)]
pub struct SecretReadinessPolicy {
    /// Base wait after a successful verification before the next one.
    pub interval: Duration,
    /// Base wait after a failed verification before retrying.
    pub retry_interval: Duration,
    /// Upper bound for random jitter added to each loop wait so replicas do
    /// not poll OpenBao in lockstep.
    pub jitter: Duration,
    /// Upper bound for one verification.
    pub timeout: Duration,
    /// Age after which a success is considered stale for strict dependency
    /// readiness, measured from the start of the verification that succeeded.
    /// Exceeds `interval + jitter + 2 * timeout`, so consecutive slow but
    /// successful verifications do not flap to degraded.
    pub freshness: Duration,
    /// Bounded grace window after `last_success` during which failures or
    /// staleness report [`SecretDependencyStatus::Degraded`] before escalating
    /// to [`SecretDependencyStatus::Unavailable`].
    pub degraded_grace: Duration,
    /// Verifications at least this slow are logged.
    pub slow: Duration,
}

impl Default for SecretReadinessPolicy {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(15),
            retry_interval: Duration::from_secs(5),
            jitter: Duration::from_secs(3),
            timeout: Duration::from_secs(20),
            freshness: Duration::from_secs(60),
            degraded_grace: Duration::from_secs(300),
            slow: Duration::from_secs(1),
        }
    }
}

/// Live health state of the tenant-secret KEK authority on this Pod.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretDependencyStatus {
    /// No canary verification has succeeded since this Pod started.
    Initializing,
    /// The canary was verified within the freshness bound and has not failed since.
    Ready,
    /// The canary succeeded previously, but the latest verification failed,
    /// timed out, or is stale within the bounded grace window.
    Degraded,
    /// The canary succeeded previously, but failures or staleness have
    /// exceeded the bounded grace window.
    Unavailable,
}

impl SecretDependencyStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initializing => "initializing",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }

    const ALL: [Self; 4] = [
        Self::Initializing,
        Self::Ready,
        Self::Degraded,
        Self::Unavailable,
    ];
}

/// The latest tenant-secret readiness verdict, shared with `/readyz`.
#[derive(Clone)]
pub struct SecretReadiness {
    freshness: Duration,
    degraded_grace: Duration,
    verdict: Arc<Mutex<Verdict>>,
}

#[derive(Default)]
struct Verdict {
    last_success: Option<Instant>,
    failed: bool,
    consecutive_failures: u64,
    first_failure_at: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Outcome {
    Ready,
    Failed,
    TimedOut,
    Panicked,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Panicked => "panicked",
        }
    }
}

impl SecretReadiness {
    fn new(freshness: Duration, degraded_grace: Duration) -> Self {
        Self {
            freshness,
            degraded_grace,
            verdict: Arc::new(Mutex::new(Verdict::default())),
        }
    }

    /// Start the verification loop and return the verdict it maintains. The
    /// first verification starts immediately.
    pub fn spawn<F, Fut>(policy: SecretReadinessPolicy, verify: F) -> Self
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let readiness = Self::new(policy.freshness, policy.degraded_grace);
        publish_status_metrics(SecretDependencyStatus::Initializing, 0);
        tokio::spawn(readiness.clone().run(policy, verify));
        readiness
    }

    /// Whether the Pod has completed initial KEK canary verification and may
    /// serve `/readyz`.
    ///
    /// Fails closed at startup so misconfigured replicas never enter the
    /// Service. Once verified, remains `true` across transient OpenBao blips so
    /// non-secret sandbox operations are not taken down with 503s while
    /// tenant-secret operations fail closed on their own path.
    pub fn is_service_ready(&self) -> bool {
        self.verdict.lock().unwrap().last_success.is_some()
    }

    /// Whether the KEK authority was verified within the freshness bound and
    /// has not failed since.
    pub fn is_ready(&self) -> bool {
        self.is_ready_at(Instant::now())
    }

    /// Whether the KEK authority is either fresh or within its bounded
    /// degraded grace window after an earlier verification succeeded.
    pub fn is_ready_or_degraded(&self) -> bool {
        matches!(
            self.status_at(Instant::now()),
            SecretDependencyStatus::Ready | SecretDependencyStatus::Degraded
        )
    }

    /// Current dependency status of the KEK authority.
    pub fn status(&self) -> SecretDependencyStatus {
        self.status_at(Instant::now())
    }

    fn is_ready_at(&self, now: Instant) -> bool {
        self.status_at(now) == SecretDependencyStatus::Ready
    }

    fn status_at(&self, now: Instant) -> SecretDependencyStatus {
        let verdict = self.verdict.lock().unwrap();
        Self::evaluate_status(&verdict, now, self.freshness, self.degraded_grace)
    }

    fn evaluate_status(
        verdict: &Verdict,
        now: Instant,
        freshness: Duration,
        degraded_grace: Duration,
    ) -> SecretDependencyStatus {
        let Some(last_success) = verdict.last_success else {
            return SecretDependencyStatus::Initializing;
        };
        let age = now.saturating_duration_since(last_success);
        if !verdict.failed && age <= freshness {
            return SecretDependencyStatus::Ready;
        }
        let degraded_since = verdict.first_failure_at.unwrap_or(last_success);
        let degraded_for = now.saturating_duration_since(degraded_since);
        if degraded_for <= degraded_grace && age <= freshness.saturating_add(degraded_grace) {
            SecretDependencyStatus::Degraded
        } else {
            SecretDependencyStatus::Unavailable
        }
    }

    /// Record a verification's result. A success counts from `started`, when
    /// the verification began observing the authority, not when it returned.
    /// Returns `(previous_status, new_status, consecutive_failures, outage_duration)`.
    fn record(
        &self,
        succeeded: bool,
        started: Instant,
    ) -> (
        SecretDependencyStatus,
        SecretDependencyStatus,
        u64,
        Option<Duration>,
    ) {
        let now = Instant::now();
        let mut verdict = self.verdict.lock().unwrap();
        let previous = Self::evaluate_status(&verdict, now, self.freshness, self.degraded_grace);
        let outage_duration = if succeeded {
            let duration = verdict
                .first_failure_at
                .map(|first| now.saturating_duration_since(first));
            verdict.failed = false;
            verdict.last_success = Some(started);
            verdict.consecutive_failures = 0;
            verdict.first_failure_at = None;
            duration
        } else {
            verdict.failed = true;
            verdict.consecutive_failures = verdict.consecutive_failures.saturating_add(1);
            if verdict.first_failure_at.is_none() {
                verdict.first_failure_at = Some(now);
            }
            verdict
                .first_failure_at
                .map(|first| now.saturating_duration_since(first))
        };
        let consecutive_failures = verdict.consecutive_failures;
        let current = Self::evaluate_status(&verdict, now, self.freshness, self.degraded_grace);
        (previous, current, consecutive_failures, outage_duration)
    }

    async fn run<F, Fut>(self, policy: SecretReadinessPolicy, verify: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = anyhow::Result<()>>,
    {
        loop {
            let started = Instant::now();
            // A panic must not end the loop: the last verdict would then
            // expire and never recover while `/healthz` keeps the Pod alive.
            let verification = AssertUnwindSafe(verify()).catch_unwind();
            let outcome = match tokio::time::timeout(policy.timeout, verification).await {
                Ok(Ok(Ok(()))) => Outcome::Ready,
                Ok(Ok(Err(error))) => {
                    tracing::warn!(%error, "tenant secret dependency is not ready");
                    Outcome::Failed
                }
                Ok(Err(_)) => {
                    tracing::error!("tenant secret readiness verification panicked");
                    Outcome::Panicked
                }
                Err(_) => {
                    tracing::warn!(
                        timeout_ms = u64::try_from(policy.timeout.as_millis()).unwrap_or(u64::MAX),
                        "tenant secret readiness verification timed out before dependency returned an error"
                    );
                    Outcome::TimedOut
                }
            };
            let elapsed = started.elapsed();
            verify_seconds_metric()
                .with_label_values(&[outcome.as_str()])
                .observe(elapsed.as_secs_f64());
            if elapsed >= policy.slow {
                tracing::warn!(
                    outcome = outcome.as_str(),
                    elapsed_ms = elapsed.as_millis() as u64,
                    "tenant secret readiness verification was slow"
                );
            }
            let succeeded = matches!(outcome, Outcome::Ready);
            let (previous, current, consecutive_failures, outage_duration) =
                self.record(succeeded, started);
            publish_status_metrics(current, consecutive_failures);

            if previous != current {
                match current {
                    SecretDependencyStatus::Ready => {
                        tracing::info!(
                            previous_state = previous.as_str(),
                            outage_ms = outage_duration
                                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                                .unwrap_or(0),
                            "tenant secret dependency recovered"
                        );
                    }
                    SecretDependencyStatus::Degraded => {
                        tracing::warn!(
                            previous_state = previous.as_str(),
                            consecutive_failures,
                            "tenant secret dependency entered degraded state; keeping /readyz up for non-secret traffic while tenant-secret operations fail closed"
                        );
                    }
                    SecretDependencyStatus::Unavailable => {
                        tracing::error!(
                            previous_state = previous.as_str(),
                            consecutive_failures,
                            degraded_for_secs = outage_duration.map(|d| d.as_secs()).unwrap_or(0),
                            "tenant secret dependency unavailable beyond grace window; keeping /readyz up for non-secret traffic while tenant-secret operations fail closed"
                        );
                    }
                    SecretDependencyStatus::Initializing => {}
                }
            }

            let base_wait = if succeeded {
                policy.interval
            } else {
                policy.retry_interval
            };
            tokio::time::sleep(jittered_duration(base_wait, policy.jitter)).await;
        }
    }
}

fn jittered_duration(base: Duration, max_jitter: Duration) -> Duration {
    if max_jitter.is_zero() {
        return base;
    }
    let max_ms = u64::try_from(max_jitter.as_millis()).unwrap_or(u64::MAX);
    if max_ms == 0 {
        return base;
    }
    let mut bytes = [0_u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let offset_ms = u64::from_le_bytes(bytes) % (max_ms.saturating_add(1));
    base.saturating_add(Duration::from_millis(offset_ms))
}

fn publish_status_metrics(status: SecretDependencyStatus, consecutive_failures: u64) {
    readiness_status_metric().set(i64::from(status == SecretDependencyStatus::Ready));
    consecutive_failures_metric().set(i64::try_from(consecutive_failures).unwrap_or(i64::MAX));
    let state_vec = readiness_state_metric();
    for candidate in SecretDependencyStatus::ALL {
        state_vec
            .with_label_values(&[candidate.as_str()])
            .set(i64::from(candidate == status));
    }
}

static VERIFY_SECONDS: OnceLock<HistogramVec> = OnceLock::new();
static READINESS_STATUS: OnceLock<IntGauge> = OnceLock::new();
static READINESS_STATE: OnceLock<IntGaugeVec> = OnceLock::new();
static CONSECUTIVE_FAILURES: OnceLock<IntGauge> = OnceLock::new();

/// From a warm round trip through a full token refresh to the timeout.
const VERIFY_BUCKETS: [f64; 10] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0, 20.0];

fn verify_seconds_metric() -> &'static HistogramVec {
    VERIFY_SECONDS.get_or_init(|| {
        register_histogram_vec!(
            HistogramOpts::new(
                "codewire_tenant_secret_readiness_verify_seconds",
                "Duration of background tenant-secret KEK canary verifications, by outcome",
            )
            .buckets(VERIFY_BUCKETS.to_vec()),
            &["outcome"]
        )
        .expect("register tenant secret readiness histogram")
    })
}

fn readiness_status_metric() -> &'static IntGauge {
    READINESS_STATUS.get_or_init(|| {
        register_int_gauge!(Opts::new(
            "codewire_tenant_secret_readiness_status",
            "1 when the tenant-secret KEK authority is fresh and verified, 0 when initializing, degraded, or unavailable",
        ))
        .expect("register tenant secret readiness status gauge")
    })
}

fn readiness_state_metric() -> &'static IntGaugeVec {
    READINESS_STATE.get_or_init(|| {
        register_int_gauge_vec!(
            Opts::new(
                "codewire_tenant_secret_readiness_state",
                "Current tenant-secret KEK readiness state (1 for active state, 0 otherwise)",
            ),
            &["state"]
        )
        .expect("register tenant secret readiness state gauge")
    })
}

fn consecutive_failures_metric() -> &'static IntGauge {
    CONSECUTIVE_FAILURES.get_or_init(|| {
        register_int_gauge!(Opts::new(
            "codewire_tenant_secret_readiness_consecutive_failures",
            "Number of consecutive failed or timed-out tenant-secret KEK canary verifications",
        ))
        .expect("register tenant secret consecutive failures gauge")
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures::future::BoxFuture;
    use tokio::sync::{Mutex as AsyncMutex, mpsc};

    use super::*;

    #[test]
    fn default_policy_outlasts_a_slow_successful_verification() {
        let policy = SecretReadinessPolicy::default();
        assert!(policy.freshness > policy.interval + policy.jitter + 2 * policy.timeout);
        assert!(policy.retry_interval <= policy.interval);
        assert!(policy.degraded_grace >= policy.freshness);
    }

    #[test]
    fn verdict_fails_closed_at_startup_and_degrades_with_bounded_grace() {
        let readiness = SecretReadiness::new(Duration::from_secs(60), Duration::from_secs(300));
        let start = Instant::now();
        assert!(!readiness.is_service_ready(), "no verification yet");
        assert!(!readiness.is_ready_at(start), "no verification yet");
        assert_eq!(
            readiness.status_at(start),
            SecretDependencyStatus::Initializing
        );

        readiness.record(true, start);
        assert!(readiness.is_service_ready());
        assert!(readiness.is_ready_at(start));
        assert_eq!(readiness.status_at(start), SecretDependencyStatus::Ready);
        assert!(readiness.is_ready_at(start + Duration::from_secs(60)));
        assert_eq!(
            readiness.status_at(start + Duration::from_secs(61)),
            SecretDependencyStatus::Degraded,
            "a stale success transitions to degraded within the grace window"
        );
        assert!(
            readiness.is_service_ready(),
            "service readiness stays up after startup verification"
        );
        assert_eq!(
            readiness.status_at(start + Duration::from_secs(361)),
            SecretDependencyStatus::Unavailable,
            "staleness past freshness + grace escalates to unavailable"
        );

        let later = start + Duration::from_secs(10);
        readiness.record(false, later);
        assert!(
            !readiness.is_ready_at(later),
            "a failure withdraws strict secret readiness immediately"
        );
        assert_eq!(
            readiness.status_at(later),
            SecretDependencyStatus::Degraded,
            "a failure after startup enters degraded state within grace"
        );
        assert!(
            readiness.is_service_ready(),
            "a transient failure does not flip /readyz 503 after startup"
        );

        readiness.record(true, later);
        assert!(readiness.is_ready_at(later));
        assert_eq!(readiness.status_at(later), SecretDependencyStatus::Ready);
    }

    #[test]
    fn startup_failure_never_marks_service_ready() {
        let readiness = SecretReadiness::new(Duration::from_secs(60), Duration::from_secs(300));
        let start = Instant::now();
        readiness.record(false, start);
        assert!(!readiness.is_service_ready());
        assert!(!readiness.is_ready_at(start));
        assert_eq!(
            readiness.status_at(start),
            SecretDependencyStatus::Initializing
        );
    }

    #[test]
    fn jittered_duration_stays_within_bounds() {
        let base = Duration::from_secs(15);
        let jitter = Duration::from_secs(3);
        for _ in 0..64 {
            let value = jittered_duration(base, jitter);
            assert!(value >= base);
            assert!(value <= base + jitter);
        }
        assert_eq!(jittered_duration(base, Duration::ZERO), base);
    }

    /// A verifier whose results the test hands out one at a time. While the
    /// test withholds a result, the loop's verification is in flight.
    fn scripted_verifier() -> (
        mpsc::UnboundedSender<anyhow::Result<()>>,
        impl Fn() -> BoxFuture<'static, anyhow::Result<()>> + Send + 'static,
    ) {
        let (results, receiver) = mpsc::unbounded_channel();
        let receiver = Arc::new(AsyncMutex::new(receiver));
        let verify = move || -> BoxFuture<'static, anyhow::Result<()>> {
            let receiver = receiver.clone();
            Box::pin(async move {
                receiver
                    .lock()
                    .await
                    .recv()
                    .await
                    .unwrap_or_else(|| Err(anyhow::anyhow!("script ended")))
            })
        };
        (results, verify)
    }

    async fn wait_until(condition: impl Fn() -> bool, what: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what} never happened"));
    }

    fn quick_policy() -> SecretReadinessPolicy {
        SecretReadinessPolicy {
            interval: Duration::ZERO,
            retry_interval: Duration::ZERO,
            jitter: Duration::ZERO,
            timeout: Duration::from_secs(60),
            freshness: Duration::from_secs(60),
            degraded_grace: Duration::from_secs(300),
            slow: Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn loop_keeps_service_ready_and_degrades_strict_status_on_transient_blip() {
        let (results, verify) = scripted_verifier();
        let readiness = SecretReadiness::spawn(quick_policy(), verify);
        assert!(
            !readiness.is_service_ready(),
            "not ready before the first verification"
        );
        assert!(
            !readiness.is_ready(),
            "not ready before the first verification"
        );

        results.send(Ok(())).unwrap();
        wait_until(|| readiness.is_ready(), "first success").await;
        assert!(readiness.is_service_ready());

        // The next verification is now in flight with no result: a stalled
        // OpenBao round trip. The previous success still counts.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(readiness.is_ready());
        assert!(readiness.is_service_ready());

        results
            .send(Err(anyhow::anyhow!("openbao-auth-unavailable")))
            .unwrap();
        wait_until(
            || readiness.status() == SecretDependencyStatus::Degraded,
            "degraded status on failure",
        )
        .await;
        assert!(!readiness.is_ready());
        assert!(readiness.is_ready_or_degraded());
        assert!(
            readiness.is_service_ready(),
            "transient OpenBao failure must not take /readyz down"
        );

        results.send(Ok(())).unwrap();
        wait_until(|| readiness.is_ready(), "recovery").await;
        assert_eq!(readiness.status(), SecretDependencyStatus::Ready);
        assert!(readiness.is_service_ready());
    }

    #[tokio::test]
    async fn loop_survives_a_panicking_verification() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let readiness = SecretReadiness::spawn(quick_policy(), {
            let calls = calls.clone();
            move || {
                let call = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if call == 0 {
                        panic!("verification bug");
                    }
                    Ok(())
                }
            }
        });
        wait_until(|| readiness.is_ready(), "recovery after a panic").await;
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn loop_records_a_timed_out_verification_as_a_failure() {
        // Keep the sender alive and send nothing: the channel never closes,
        // so only the timeout can end a verification.
        let (_results, verify) = scripted_verifier();
        let readiness = SecretReadiness::spawn(
            SecretReadinessPolicy {
                timeout: Duration::from_millis(20),
                ..quick_policy()
            },
            verify,
        );
        wait_until(
            || readiness.verdict.lock().unwrap().failed,
            "timed-out verification",
        )
        .await;
        assert!(!readiness.is_ready());
        assert!(!readiness.is_service_ready());
    }
}
