//! Bounded OTLP/gRPC span exporter with connect/export timeouts and an
//! exponential-backoff circuit breaker.
//!
//! `opentelemetry-otlp`'s default Tonic channel sets only a per-request timeout
//! and leaves `tonic::transport::Endpoint::connect_timeout` unset. When an OTLP
//! collector drops TCP SYNs (for example a dead ClusterIP or blocked NetworkPolicy),
//! `BatchSpanProcessor`'s worker thread otherwise hangs for the kernel's ~134 s
//! TCP SYN retransmit window and logs `BatchSpanProcessor.ExportError` every two
//! minutes. This wrapper bounds both TCP connect and total export wall time and
//! pauses export with exponential backoff while the collector is unreachable.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::trace::{SpanData, SpanExporter};

/// Default TCP connect timeout for OTLP/gRPC collector connections.
pub(super) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Default total wall-clock timeout for one OTLP batch export.
pub(super) const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// Lower bound for `OTEL_EXPORTER_OTLP_*_TIMEOUT` overrides.
pub(super) const MIN_EXPORT_TIMEOUT: Duration = Duration::from_millis(500);
/// Upper bound for `OTEL_EXPORTER_OTLP_*_TIMEOUT` overrides so an env misconfig
/// cannot reintroduce multi-minute export hangs.
pub(super) const MAX_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
/// Initial pause after the collector fails an export.
pub(super) const INITIAL_CIRCUIT_BACKOFF: Duration = Duration::from_secs(30);
/// Maximum pause between quiet reachability probes while the collector is down.
pub(super) const MAX_CIRCUIT_BACKOFF: Duration = Duration::from_secs(300);

const OTEL_EXPORTER_OTLP_TRACES_TIMEOUT: &str = "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT";
const OTEL_EXPORTER_OTLP_TIMEOUT: &str = "OTEL_EXPORTER_OTLP_TIMEOUT";

/// Resolve `(connect_timeout, export_timeout)` from standard OTLP millisecond
/// environment variables, clamped to `[MIN_EXPORT_TIMEOUT, MAX_EXPORT_TIMEOUT]`.
pub(super) fn resolve_export_timeouts_from_env() -> (Duration, Duration) {
    let traces = std::env::var(OTEL_EXPORTER_OTLP_TRACES_TIMEOUT).ok();
    let generic = std::env::var(OTEL_EXPORTER_OTLP_TIMEOUT).ok();
    resolve_export_timeouts(traces.as_deref(), generic.as_deref())
}

pub(super) fn resolve_export_timeouts(
    traces_timeout_ms: Option<&str>,
    generic_timeout_ms: Option<&str>,
) -> (Duration, Duration) {
    let parse_ms = |raw: Option<&str>| -> Option<Duration> {
        let ms: u64 = raw?.trim().parse().ok()?;
        (ms > 0).then(|| Duration::from_millis(ms))
    };
    let export_timeout = parse_ms(traces_timeout_ms)
        .or_else(|| parse_ms(generic_timeout_ms))
        .map(|dur| dur.clamp(MIN_EXPORT_TIMEOUT, MAX_EXPORT_TIMEOUT))
        .unwrap_or(DEFAULT_EXPORT_TIMEOUT);
    let connect_timeout = DEFAULT_CONNECT_TIMEOUT.min(export_timeout);
    (connect_timeout, export_timeout)
}

/// Build the production OTLP/gRPC exporter with explicit Tonic connect and
/// request timeouts, disabled internal retries, and a circuit-breaking wrapper.
pub(super) fn build_otlp_exporter(
    endpoint: &str,
    display_endpoint: String,
    probe_target: (String, u16),
) -> anyhow::Result<BoundedSpanExporter<opentelemetry_otlp::SpanExporter>> {
    use opentelemetry_otlp::{RetryPolicy, WithExportConfig as _, WithTonicConfig as _};

    let (connect_timeout, export_timeout) = resolve_export_timeouts_from_env();
    let channel = tonic::transport::Endpoint::from_shared(endpoint.to_owned())
        .map_err(|err| anyhow::anyhow!("invalid OTLP endpoint: {err}"))?
        .connect_timeout(connect_timeout)
        .timeout(export_timeout)
        .connect_lazy();

    let inner = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_channel(channel)
        .with_timeout(export_timeout)
        .with_retry_policy(RetryPolicy::disabled())
        .build()?;

    Ok(BoundedSpanExporter::new(
        inner,
        display_endpoint,
        ProbeMode::Tcp {
            host: probe_target.0,
            port: probe_target.1,
        },
        connect_timeout,
        export_timeout,
        INITIAL_CIRCUIT_BACKOFF,
        MAX_CIRCUIT_BACKOFF,
        tokio::runtime::Handle::try_current().ok(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CircuitState {
    Closed,
    Open {
        consecutive_failures: u32,
        next_probe_at: Instant,
        dropped_batches: u64,
        dropped_spans: u64,
    },
}

enum ProbeMode {
    Tcp {
        host: String,
        port: u16,
    },
    #[cfg(test)]
    Custom(Arc<dyn Fn() -> bool + Send + Sync>),
}

impl fmt::Debug for ProbeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp { host, port } => f
                .debug_struct("Tcp")
                .field("host", host)
                .field("port", port)
                .finish(),
            #[cfg(test)]
            Self::Custom(_) => f.write_str("Custom(..)"),
        }
    }
}

/// Wraps a [`SpanExporter`] with a hard wall-clock export timeout and an
/// exponential-backoff circuit breaker so an unreachable collector never stalls
/// `BatchSpanProcessor` or spams export errors.
pub(super) struct BoundedSpanExporter<E> {
    inner: Arc<E>,
    display_endpoint: String,
    probe: ProbeMode,
    connect_timeout: Duration,
    export_timeout: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
    runtime: Option<tokio::runtime::Handle>,
    circuit: Mutex<CircuitState>,
}

impl<E: fmt::Debug> fmt::Debug for BoundedSpanExporter<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSpanExporter")
            .field("endpoint", &self.display_endpoint)
            .field("connect_timeout", &self.connect_timeout)
            .field("export_timeout", &self.export_timeout)
            .finish()
    }
}

impl<E> BoundedSpanExporter<E> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        inner: E,
        display_endpoint: String,
        probe: ProbeMode,
        connect_timeout: Duration,
        export_timeout: Duration,
        initial_backoff: Duration,
        max_backoff: Duration,
        runtime: Option<tokio::runtime::Handle>,
    ) -> Self {
        Self {
            inner: Arc::new(inner),
            display_endpoint,
            probe,
            connect_timeout,
            export_timeout,
            initial_backoff,
            max_backoff,
            runtime,
            circuit: Mutex::new(CircuitState::Closed),
        }
    }

    fn compute_backoff(&self, consecutive_failures: u32) -> Duration {
        let shift = consecutive_failures.saturating_sub(1).min(16);
        let multiplier = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(multiplier)
            .min(self.max_backoff)
    }

    /// Returns `Some(was_open)` when the caller should attempt export, or
    /// `None` when the circuit is open and the batch was dropped.
    fn admit_batch(&self, batch_len: usize) -> Option<bool> {
        let now = Instant::now();
        let mut state = self.circuit.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *state {
            CircuitState::Closed => Some(false),
            CircuitState::Open {
                next_probe_at,
                dropped_batches,
                dropped_spans,
                ..
            } => {
                if now < *next_probe_at {
                    *dropped_batches = dropped_batches.saturating_add(1);
                    *dropped_spans = dropped_spans.saturating_add(batch_len as u64);
                    None
                } else {
                    Some(true)
                }
            }
        }
    }

    fn record_success(&self) {
        let recovered = {
            let mut state = self.circuit.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *state, CircuitState::Closed) {
                CircuitState::Closed => None,
                CircuitState::Open {
                    consecutive_failures,
                    dropped_batches,
                    dropped_spans,
                    ..
                } => Some((consecutive_failures, dropped_batches, dropped_spans)),
            }
        };
        if let Some((consecutive_failures, dropped_batches, dropped_spans)) = recovered {
            tracing::info!(
                endpoint = %self.display_endpoint,
                consecutive_failures,
                dropped_batches,
                dropped_spans,
                "OpenTelemetry OTLP collector reachable again; resuming trace export"
            );
        }
    }

    fn record_failure(&self, batch_len: usize, was_open: bool, error: &str) {
        let (backoff, consecutive_failures) = {
            let mut state = self.circuit.lock().unwrap_or_else(PoisonError::into_inner);
            let (prev_failures, prev_batches, prev_spans) = match &*state {
                CircuitState::Closed => (0, 0, 0),
                CircuitState::Open {
                    consecutive_failures,
                    dropped_batches,
                    dropped_spans,
                    ..
                } => (*consecutive_failures, *dropped_batches, *dropped_spans),
            };
            let failures = prev_failures.saturating_add(1);
            let backoff = self.compute_backoff(failures);
            *state = CircuitState::Open {
                consecutive_failures: failures,
                next_probe_at: Instant::now() + backoff,
                dropped_batches: prev_batches.saturating_add(1),
                dropped_spans: prev_spans.saturating_add(batch_len as u64),
            };
            (backoff, failures)
        };

        if !was_open {
            tracing::warn!(
                endpoint = %self.display_endpoint,
                error,
                backoff_secs = backoff.as_secs(),
                "OpenTelemetry OTLP collector unreachable; pausing trace export"
            );
        } else {
            tracing::debug!(
                endpoint = %self.display_endpoint,
                error,
                consecutive_failures,
                backoff_secs = backoff.as_secs(),
                "OpenTelemetry OTLP collector still unreachable; keeping trace export paused"
            );
        }
    }

    async fn probe_reachable(&self) -> bool {
        match &self.probe {
            ProbeMode::Tcp { host, port } => {
                let Some(handle) = &self.runtime else {
                    return false;
                };
                let host = host.clone();
                let port = *port;
                let timeout = self.connect_timeout;
                let join = handle.spawn(async move {
                    matches!(
                        tokio::time::timeout(
                            timeout,
                            tokio::net::TcpStream::connect((host.as_str(), port)),
                        )
                        .await,
                        Ok(Ok(_stream))
                    )
                });
                matches!(join.await, Ok(true))
            }
            #[cfg(test)]
            ProbeMode::Custom(probe) => probe(),
        }
    }
}

impl<E: SpanExporter + 'static> BoundedSpanExporter<E> {
    async fn export_with_timeout(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if let Some(handle) = &self.runtime {
            let inner = Arc::clone(&self.inner);
            let timeout = self.export_timeout;
            let join = handle.spawn(async move {
                match tokio::time::timeout(timeout, inner.export(batch)).await {
                    Ok(result) => result,
                    Err(_) => Err(OTelSdkError::Timeout(timeout)),
                }
            });
            match join.await {
                Ok(result) => result,
                Err(join_err) => Err(OTelSdkError::InternalFailure(format!(
                    "OTLP export task failed: {join_err}"
                ))),
            }
        } else {
            self.inner.export(batch).await
        }
    }
}

impl<E: SpanExporter + 'static> SpanExporter for BoundedSpanExporter<E> {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if batch.is_empty() {
            return Ok(());
        }
        let batch_len = batch.len();
        let Some(was_open) = self.admit_batch(batch_len) else {
            return Ok(());
        };
        if was_open && !self.probe_reachable().await {
            self.record_failure(batch_len, true, "collector TCP reachability probe failed");
            return Ok(());
        }

        match self.export_with_timeout(batch).await {
            Ok(()) => {
                self.record_success();
                Ok(())
            }
            Err(err) => {
                self.record_failure(batch_len, was_open, &err.to_string());
                // Return Ok so BatchSpanProcessor does not emit repeated
                // `BatchSpanProcessor.ExportError` logs while the circuit is open.
                Ok(())
            }
        }
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.set_resource(resource);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::SystemTime;

    use opentelemetry::InstrumentationScope;
    use opentelemetry::trace::{
        SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState,
    };
    use opentelemetry_sdk::trace::{SpanEvents, SpanLinks};

    use super::*;

    fn sample_span() -> SpanData {
        let now = SystemTime::now();
        SpanData {
            span_context: SpanContext::new(
                TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
                SpanId::from_hex("00f067aa0ba902b7").unwrap(),
                TraceFlags::SAMPLED,
                false,
                TraceState::default(),
            ),
            parent_span_id: SpanId::INVALID,
            parent_span_is_remote: false,
            span_kind: SpanKind::Server,
            name: "test-span".into(),
            start_time: now,
            end_time: now,
            attributes: Vec::new(),
            dropped_attributes_count: 0,
            events: SpanEvents::default(),
            links: SpanLinks::default(),
            status: Status::Unset,
            instrumentation_scope: InstrumentationScope::default(),
        }
    }

    #[derive(Debug)]
    struct MockExporter {
        calls: Arc<AtomicUsize>,
        exported_spans: Arc<AtomicUsize>,
        fail: Arc<AtomicBool>,
        delay: Duration,
    }

    impl SpanExporter for MockExporter {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(OTelSdkError::InternalFailure("connection refused".into()));
            }
            self.exported_spans.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn timeout_resolution_applies_precedence_defaults_and_bounds() {
        assert_eq!(
            resolve_export_timeouts(None, None),
            (DEFAULT_CONNECT_TIMEOUT, DEFAULT_EXPORT_TIMEOUT)
        );
        // Signal-specific env overrides generic env.
        assert_eq!(
            resolve_export_timeouts(Some("3000"), Some("8000")),
            (Duration::from_secs(2), Duration::from_secs(3))
        );
        // Generic env applies when signal-specific is unset or invalid.
        assert_eq!(
            resolve_export_timeouts(Some("bad"), Some("7000")),
            (Duration::from_secs(2), Duration::from_secs(7))
        );
        // Values above MAX_EXPORT_TIMEOUT are clamped so misconfig cannot cause 134s hangs.
        assert_eq!(
            resolve_export_timeouts(Some("120000"), None),
            (DEFAULT_CONNECT_TIMEOUT, MAX_EXPORT_TIMEOUT)
        );
        // Small values clamp to MIN_EXPORT_TIMEOUT and connect timeout never exceeds export timeout.
        assert_eq!(
            resolve_export_timeouts(Some("100"), None),
            (MIN_EXPORT_TIMEOUT, MIN_EXPORT_TIMEOUT)
        );
        assert_eq!(
            resolve_export_timeouts(Some("1200"), None),
            (Duration::from_millis(1200), Duration::from_millis(1200))
        );
    }

    #[tokio::test]
    async fn hanging_export_aborts_within_export_timeout_and_opens_circuit() {
        let calls = Arc::new(AtomicUsize::new(0));
        let exported = Arc::new(AtomicUsize::new(0));
        let inner = MockExporter {
            calls: Arc::clone(&calls),
            exported_spans: Arc::clone(&exported),
            fail: Arc::new(AtomicBool::new(false)),
            delay: Duration::from_secs(30),
        };
        let exporter = BoundedSpanExporter::new(
            inner,
            "http://192.0.2.1:4317".into(),
            ProbeMode::Custom(Arc::new(|| false)),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_secs(60),
            Duration::from_secs(300),
            Some(tokio::runtime::Handle::current()),
        );

        let start = Instant::now();
        // First export times out at ~100ms (never 30s) and returns Ok(()) while opening the circuit.
        exporter.export(vec![sample_span()]).await.unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "hanging export must abort within export_timeout; took {elapsed:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(exported.load(Ordering::SeqCst), 0);

        // Subsequent exports during backoff drop immediately without calling the inner exporter.
        let second_start = Instant::now();
        exporter
            .export(vec![sample_span(), sample_span()])
            .await
            .unwrap();
        assert!(
            second_start.elapsed() < Duration::from_secs(1),
            "open-circuit drop must not wait on the 30s inner exporter"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn circuit_breaker_backs_off_quietly_and_recovers_when_collector_returns() {
        let calls = Arc::new(AtomicUsize::new(0));
        let exported = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(true));
        let reachable = Arc::new(AtomicBool::new(false));
        let inner = MockExporter {
            calls: Arc::clone(&calls),
            exported_spans: Arc::clone(&exported),
            fail: Arc::clone(&fail),
            delay: Duration::ZERO,
        };
        let probe_flag = Arc::clone(&reachable);
        let exporter = BoundedSpanExporter::new(
            inner,
            "http://alloy.monitoring.svc:4317".into(),
            ProbeMode::Custom(Arc::new(move || probe_flag.load(Ordering::SeqCst))),
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::from_millis(40),
            Duration::from_millis(160),
            Some(tokio::runtime::Handle::current()),
        );

        // 1. First failure trips the circuit open (calls = 1).
        exporter.export(vec![sample_span()]).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. While backoff (40ms) is active, inner exporter is not called.
        exporter.export(vec![sample_span()]).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3. After backoff elapses, probe still reports unreachable -> inner exporter
        //    is skipped (preventing opentelemetry-otlp internal warn spam) and backoff doubles.
        tokio::time::sleep(Duration::from_millis(55)).await;
        exporter.export(vec![sample_span()]).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 4. Collector comes back reachable; after the doubled backoff (80ms) elapses,
        //    half-open probe succeeds and closes the circuit.
        reachable.store(true, Ordering::SeqCst);
        fail.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(95)).await;
        exporter.export(vec![sample_span()]).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(exported.load(Ordering::SeqCst), 1);

        // 5. Circuit is closed: next batch exports immediately.
        exporter.export(vec![sample_span()]).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(exported.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tcp_probe_detects_unreachable_and_reachable_local_ports() {
        // Bind an ephemeral listener so we have a guaranteed reachable local port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let exporter = BoundedSpanExporter::new(
            MockExporter {
                calls: Arc::new(AtomicUsize::new(0)),
                exported_spans: Arc::new(AtomicUsize::new(0)),
                fail: Arc::new(AtomicBool::new(false)),
                delay: Duration::ZERO,
            },
            format!("http://{addr}"),
            ProbeMode::Tcp {
                host: addr.ip().to_string(),
                port: addr.port(),
            },
            Duration::from_millis(200),
            Duration::from_millis(500),
            Duration::from_millis(20),
            Duration::from_millis(100),
            Some(tokio::runtime::Handle::current()),
        );
        assert!(exporter.probe_reachable().await);

        drop(listener);
        assert!(!exporter.probe_reachable().await);
    }

    #[tokio::test]
    async fn otlp_exporter_fails_fast_against_unreachable_endpoint_without_blocking_shutdown() {
        // Bind and immediately release an ephemeral port so connections fail fast.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let endpoint = format!("http://{addr}");
        let exporter = build_otlp_exporter(
            &endpoint,
            endpoint.clone(),
            (addr.ip().to_string(), addr.port()),
        )
        .expect("build OTLP exporter");

        let start = Instant::now();
        exporter.export(vec![sample_span()]).await.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "unreachable OTLP export must fail fast, took {:?}",
            start.elapsed()
        );
        exporter.shutdown().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batch_span_processor_thread_bounds_hanging_exporter_and_shuts_down_fast() {
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};
        use opentelemetry_sdk::trace::{BatchSpanProcessor, SdkTracerProvider};

        let calls = Arc::new(AtomicUsize::new(0));
        let inner = MockExporter {
            calls: Arc::clone(&calls),
            exported_spans: Arc::new(AtomicUsize::new(0)),
            fail: Arc::new(AtomicBool::new(false)),
            delay: Duration::from_secs(30),
        };
        let exporter = BoundedSpanExporter::new(
            inner,
            "http://192.0.2.1:4317".into(),
            ProbeMode::Custom(Arc::new(|| false)),
            Duration::from_millis(50),
            Duration::from_millis(120),
            Duration::from_secs(60),
            Duration::from_secs(300),
            Some(tokio::runtime::Handle::current()),
        );
        let provider = SdkTracerProvider::builder()
            .with_span_processor(BatchSpanProcessor::builder(exporter).build())
            .build();
        let tracer = provider.tracer("test");
        tracer.in_span("hang-probe", |_| {});

        let start = Instant::now();
        tokio::task::spawn_blocking(move || provider.shutdown())
            .await
            .unwrap()
            .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "BatchSpanProcessor shutdown with hanging exporter must stay bounded, took {elapsed:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
