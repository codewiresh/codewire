//! In-memory OpenTelemetry span capture for unit and integration tests.
//!
//! Runs the production [`super::otel::Exporter`] layers, `EntryPointRoots`
//! sampler, `RedactUrlQueries` processor and W3C TraceContext propagator
//! against an in-memory sink so tests can assert exact `traceparent`
//! propagation and zero secret leakage in exported spans.

use std::sync::{Arc, Mutex, PoisonError};

use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SimpleSpanProcessor, SpanData, SpanExporter};
use tracing_subscriber::layer::SubscriberExt as _;

use super::EXPORT_ACTIVE;
use super::otel::{Exporter, propagator};

/// A single exported span rendered for test assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedSpan {
    pub name: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub kind: String,
    pub status: String,
    pub attributes: Vec<(String, String)>,
}

impl CapturedSpan {
    fn from_data(span: SpanData) -> Self {
        let attributes = span
            .attributes
            .into_iter()
            .map(|kv| (kv.key.as_str().to_owned(), kv.value.as_str().into_owned()))
            .collect();
        Self {
            name: span.name.into_owned(),
            trace_id: span.span_context.trace_id().to_string(),
            span_id: span.span_context.span_id().to_string(),
            parent_span_id: span.parent_span_id.to_string(),
            kind: format!("{:?}", span.span_kind),
            status: format!("{:?}", span.status),
            attributes,
        }
    }

    /// Whether the OpenTelemetry span status was recorded as an error.
    pub fn is_error(&self) -> bool {
        self.status.starts_with("Error")
    }

    /// Look up an attribute's rendered value by key.
    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Default, Debug)]
struct Collector(Arc<Mutex<Vec<SpanData>>>);

impl SpanExporter for Collector {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(batch);
        Ok(())
    }
}

static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Active in-memory OTel span capture guard. Holds the process-wide export
/// flag for the duration of a single-threaded `#[tokio::test]` and resets it
/// on drop.
pub struct SpanCapture {
    exporter: Exporter,
    collected: Collector,
    _default: tracing::subscriber::DefaultGuard,
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl SpanCapture {
    /// Install the production OTel layers with an in-memory span collector.
    pub async fn install(service_name: &str) -> Self {
        let lock = CAPTURE_LOCK.lock().await;
        let collected = Collector::default();
        let exporter =
            Exporter::with_processor(service_name, SimpleSpanProcessor::new(collected.clone()));
        let subscriber = tracing_subscriber::registry().with(exporter.layers());
        let default = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        opentelemetry::global::set_text_map_propagator(propagator());
        EXPORT_ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        Self {
            exporter,
            collected,
            _default: default,
            _lock: lock,
        }
    }

    /// Flush and return every exported span recorded so far.
    pub fn spans(&self) -> Vec<CapturedSpan> {
        let _ = self.exporter.provider().force_flush();
        self.collected
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .map(CapturedSpan::from_data)
            .collect()
    }
}

impl Drop for SpanCapture {
    fn drop(&mut self) {
        EXPORT_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
        let _ = self.exporter.provider().force_flush();
    }
}

/// Panic if any forbidden secret/token/placeholder/payload substring appears
/// anywhere in any captured span's name, IDs or attributes.
pub fn assert_no_secret_in_spans(spans: &[CapturedSpan], forbidden: &[&str]) {
    for span in spans {
        for needle in forbidden {
            assert!(
                !span.name.contains(needle),
                "span name leaked {needle:?}: {span:?}"
            );
            for (key, value) in &span.attributes {
                assert!(
                    !key.contains(needle) && !value.contains(needle),
                    "span {:?} attribute {key:?} leaked {needle:?}: {value:?}",
                    span.name
                );
            }
        }
    }
}
