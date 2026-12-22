//! Non-blocking per-organization OTLP batching exporter and circuit breaker (`#7761`).
//!
//! Hot paths enqueue via [`OrgOtelExportHandle::try_enqueue`], which uses a
//! bounded `tokio::sync::mpsc::Sender::try_send` (`drop_newest` when full) so a
//! slow or failing customer receiver can never backpressure Codewire or leak
//! across tenants.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::otlp_wire::{
    LogRecord, Metric, OtelResourceContext, Span, encode_logs_batch, encode_metrics_batch,
    encode_traces_batch,
};
use super::transport::{OtelHttpClient, OtelSendOutcome, OtelSignal};

/// Consecutive failures before the per-org circuit breaker opens (`SPEC.md` §12).
pub const CIRCUIT_BREAKER_THRESHOLD: i32 = 5;
/// Initial circuit-open cooldown duration (`30 s`).
pub const CIRCUIT_BREAKER_BASE_BACKOFF_SECS: i64 = 30;
/// Maximum circuit-open cooldown duration (`15 m`).
pub const CIRCUIT_BREAKER_MAX_BACKOFF_SECS: i64 = 900;

/// Default batcher limits (`SPEC.md` §12: 5 s / 128 items / 256 KiB).
pub const DEFAULT_BATCH_MAX_ITEMS: usize = 128;
pub const DEFAULT_BATCH_MAX_BYTES: usize = 256 * 1024;
pub const DEFAULT_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_QUEUE_CAPACITY: usize = 512;
pub const DEFAULT_MAX_TRANSIENT_RETRIES: usize = 1;

/// Per-organization circuit breaker state mirrored to `org_otel_configs`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CircuitBreakerState {
    pub consecutive_failures: i32,
    pub circuit_open_until: Option<OffsetDateTime>,
}

impl CircuitBreakerState {
    /// Returns `true` when delivery is permitted (closed or half-open probe).
    pub fn should_attempt(&self, now: OffsetDateTime) -> bool {
        match self.circuit_open_until {
            Some(until) => now >= until,
            None => true,
        }
    }

    /// Resets failure counters and closes the circuit on a successful delivery.
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.circuit_open_until = None;
    }

    /// Increments failure count and opens/extends the circuit once the threshold
    /// (5 consecutive failures) is reached, using exponential backoff 30 s .. 15 m.
    pub fn record_failure(&mut self, now: OffsetDateTime) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
            let exponent = u32::try_from(self.consecutive_failures - CIRCUIT_BREAKER_THRESHOLD)
                .unwrap_or(0)
                .min(10);
            let factor = 1_i64.checked_shl(exponent).unwrap_or(i64::MAX);
            let backoff_secs = CIRCUIT_BREAKER_BASE_BACKOFF_SECS
                .saturating_mul(factor)
                .min(CIRCUIT_BREAKER_MAX_BACKOFF_SECS);
            self.circuit_open_until = Some(now + time::Duration::seconds(backoff_secs));
        }
    }
}

/// One telemetry item enqueued for a single organization.
#[derive(Clone, Debug)]
pub enum OrgOtelBatchItem {
    Metric {
        item: Metric,
        approx_bytes: usize,
    },
    Span {
        item: Span,
        approx_bytes: usize,
    },
    Log {
        item: LogRecord,
        approx_bytes: usize,
    },
}

impl OrgOtelBatchItem {
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Metric { approx_bytes, .. }
            | Self::Span { approx_bytes, .. }
            | Self::Log { approx_bytes, .. } => *approx_bytes,
        }
    }
}

/// Configuration for one organization's background OTLP batcher task.
#[derive(Clone)]
pub struct OrgOtelBatcherConfig {
    pub endpoint_url: String,
    pub headers: Vec<(String, Zeroizing<String>)>,
    pub resource: OtelResourceContext,
    pub max_items: usize,
    pub max_bytes: usize,
    pub flush_interval: Duration,
    pub queue_capacity: usize,
    pub max_transient_retries: usize,
}

impl OrgOtelBatcherConfig {
    pub fn new(
        endpoint_url: String,
        headers: Vec<(String, Zeroizing<String>)>,
        resource: OtelResourceContext,
    ) -> Self {
        Self {
            endpoint_url,
            headers,
            resource,
            max_items: DEFAULT_BATCH_MAX_ITEMS,
            max_bytes: DEFAULT_BATCH_MAX_BYTES,
            flush_interval: DEFAULT_BATCH_FLUSH_INTERVAL,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            max_transient_retries: DEFAULT_MAX_TRANSIENT_RETRIES,
        }
    }
}

/// Non-blocking enqueue handle owned by the control-plane exporter registry.
#[derive(Clone)]
pub struct OrgOtelExportHandle {
    tx: mpsc::Sender<OrgOtelBatchItem>,
    dropped_total: Arc<AtomicU64>,
}

impl OrgOtelExportHandle {
    /// Non-blocking enqueue with `drop_newest` semantics when the bounded queue
    /// is full or closed. Never awaits or blocks the caller.
    pub fn try_enqueue(&self, item: OrgOtelBatchItem) -> bool {
        match self.tx.try_send(item) {
            Ok(()) => true,
            Err(_) => {
                self.dropped_total.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }
}

/// Spawns one isolated per-organization batcher task and returns its non-blocking
/// enqueue handle.
pub fn spawn_org_otel_batcher<F>(
    client: OtelHttpClient,
    config: OrgOtelBatcherConfig,
    initial_breaker: CircuitBreakerState,
    on_delivery: F,
) -> OrgOtelExportHandle
where
    F: Fn(OtelSignal, &OtelSendOutcome, &CircuitBreakerState) + Send + Sync + 'static,
{
    let capacity = config.queue_capacity.max(1);
    let (tx, rx) = mpsc::channel(capacity);
    let dropped_total = Arc::new(AtomicU64::new(0));
    let runner = BatcherRunner {
        client,
        config,
        breaker: initial_breaker,
        metrics: Vec::new(),
        spans: Vec::new(),
        logs: Vec::new(),
        buffered_bytes: 0,
        on_delivery,
    };
    tokio::spawn(runner.run(rx));
    OrgOtelExportHandle { tx, dropped_total }
}

struct BatcherRunner<F> {
    client: OtelHttpClient,
    config: OrgOtelBatcherConfig,
    breaker: CircuitBreakerState,
    metrics: Vec<Metric>,
    spans: Vec<Span>,
    logs: Vec<LogRecord>,
    buffered_bytes: usize,
    on_delivery: F,
}

impl<F> BatcherRunner<F>
where
    F: Fn(OtelSignal, &OtelSendOutcome, &CircuitBreakerState) + Send + Sync + 'static,
{
    async fn run(mut self, mut rx: mpsc::Receiver<OrgOtelBatchItem>) {
        let mut ticker = tokio::time::interval(self.config.flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so empty batches don't spin on start.
        ticker.tick().await;

        loop {
            tokio::select! {
                maybe_item = rx.recv() => {
                    match maybe_item {
                        Some(item) => {
                            self.push_item(item);
                            if self.buffered_items() >= self.config.max_items
                                || self.buffered_bytes >= self.config.max_bytes
                            {
                                self.flush_all().await;
                            }
                        }
                        None => {
                            self.flush_all().await;
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if self.buffered_items() > 0 {
                        self.flush_all().await;
                    }
                }
            }
        }
    }

    fn buffered_items(&self) -> usize {
        self.metrics.len() + self.spans.len() + self.logs.len()
    }

    fn push_item(&mut self, item: OrgOtelBatchItem) {
        self.buffered_bytes = self.buffered_bytes.saturating_add(item.approx_bytes());
        match item {
            OrgOtelBatchItem::Metric { item, .. } => self.metrics.push(item),
            OrgOtelBatchItem::Span { item, .. } => self.spans.push(item),
            OrgOtelBatchItem::Log { item, .. } => self.logs.push(item),
        }
    }

    async fn flush_all(&mut self) {
        self.buffered_bytes = 0;
        let metrics = std::mem::take(&mut self.metrics);
        let spans = std::mem::take(&mut self.spans);
        let logs = std::mem::take(&mut self.logs);

        if !metrics.is_empty() {
            let body = encode_metrics_batch(&self.config.resource, metrics);
            self.deliver_with_breaker(OtelSignal::Metrics, body).await;
        }
        if !spans.is_empty() {
            let body = encode_traces_batch(&self.config.resource, spans);
            self.deliver_with_breaker(OtelSignal::Traces, body).await;
        }
        if !logs.is_empty() {
            let body = encode_logs_batch(&self.config.resource, logs);
            self.deliver_with_breaker(OtelSignal::Logs, body).await;
        }
    }

    async fn deliver_with_breaker(&mut self, signal: OtelSignal, body: Vec<u8>) {
        let now = OffsetDateTime::now_utc();
        if !self.breaker.should_attempt(now) {
            return;
        }

        let mut attempts = 0;
        let outcome = loop {
            let outcome = self
                .client
                .send_signal(
                    &self.config.endpoint_url,
                    signal,
                    &self.config.headers,
                    body.clone(),
                )
                .await;
            let should_retry = !outcome.ok
                && attempts < self.config.max_transient_retries
                && outcome
                    .error_code
                    .is_some_and(super::transport::OtelDeliveryErrorCode::is_transient);
            if !should_retry {
                break outcome;
            }
            attempts += 1;
            tokio::time::sleep(Duration::from_millis(200)).await;
        };

        if outcome.ok {
            self.breaker.record_success();
        } else {
            self.breaker.record_failure(OffsetDateTime::now_utc());
        }
        (self.on_delivery)(signal, &outcome, &self.breaker);
    }
}
