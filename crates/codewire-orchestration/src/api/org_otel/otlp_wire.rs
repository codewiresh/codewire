//! Minimal OTLP/HTTP binary protobuf wire types (`application/x-protobuf`) for
//! organization-level Metrics, Traces, and Audit/Lifecycle Logs export (`#7761`).
//!
//! Field tags match `opentelemetry/proto/{common,resource,metrics,trace,logs}/v1`.

use prost::Message;

/// Required Codewire `Resource` attributes attached to every exported OTLP batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OtelResourceContext {
    pub org_id: String,
    pub org_slug: String,
    pub deployment_env: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct AnyValue {
    #[prost(oneof = "any_value::Value", tags = "1, 2, 3, 4")]
    pub value: Option<any_value::Value>,
}

pub mod any_value {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Value {
        #[prost(string, tag = "1")]
        StringValue(String),
        #[prost(bool, tag = "2")]
        BoolValue(bool),
        #[prost(int64, tag = "3")]
        IntValue(i64),
        #[prost(double, tag = "4")]
        DoubleValue(f64),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct KeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(message, optional, tag = "2")]
    pub value: Option<AnyValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Resource {
    #[prost(message, repeated, tag = "1")]
    pub attributes: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct InstrumentationScope {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub version: String,
}

// ── Metrics ──────────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Message)]
pub struct NumberDataPoint {
    #[prost(message, repeated, tag = "7")]
    pub attributes: Vec<KeyValue>,
    #[prost(fixed64, tag = "2")]
    pub start_time_unix_nano: u64,
    #[prost(fixed64, tag = "3")]
    pub time_unix_nano: u64,
    #[prost(oneof = "number_data_point::Value", tags = "4, 6")]
    pub value: Option<number_data_point::Value>,
}

pub mod number_data_point {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Value {
        #[prost(double, tag = "4")]
        AsDouble(f64),
        #[prost(sfixed64, tag = "6")]
        AsInt(i64),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Gauge {
    #[prost(message, repeated, tag = "1")]
    pub data_points: Vec<NumberDataPoint>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Metric {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub description: String,
    #[prost(string, tag = "3")]
    pub unit: String,
    #[prost(oneof = "metric::Data", tags = "5")]
    pub data: Option<metric::Data>,
}

pub mod metric {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Data {
        #[prost(message, tag = "5")]
        Gauge(super::Gauge),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ScopeMetrics {
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    pub metrics: Vec<Metric>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResourceMetrics {
    #[prost(message, optional, tag = "1")]
    pub resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    pub scope_metrics: Vec<ScopeMetrics>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsServiceRequest {
    #[prost(message, repeated, tag = "1")]
    pub resource_metrics: Vec<ResourceMetrics>,
}

// ── Traces ───────────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Message)]
pub struct SpanStatus {
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(int32, tag = "3")]
    pub code: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Span {
    #[prost(bytes = "vec", tag = "1")]
    pub trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub span_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub parent_span_id: Vec<u8>,
    #[prost(string, tag = "5")]
    pub name: String,
    #[prost(int32, tag = "6")]
    pub kind: i32,
    #[prost(fixed64, tag = "7")]
    pub start_time_unix_nano: u64,
    #[prost(fixed64, tag = "8")]
    pub end_time_unix_nano: u64,
    #[prost(message, repeated, tag = "9")]
    pub attributes: Vec<KeyValue>,
    #[prost(message, optional, tag = "15")]
    pub status: Option<SpanStatus>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScopeSpans {
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    pub spans: Vec<Span>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResourceSpans {
    #[prost(message, optional, tag = "1")]
    pub resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    pub scope_spans: Vec<ScopeSpans>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExportTraceServiceRequest {
    #[prost(message, repeated, tag = "1")]
    pub resource_spans: Vec<ResourceSpans>,
}

// ── Logs ─────────────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Message)]
pub struct LogRecord {
    #[prost(fixed64, tag = "1")]
    pub time_unix_nano: u64,
    #[prost(fixed64, tag = "11")]
    pub observed_time_unix_nano: u64,
    #[prost(int32, tag = "2")]
    pub severity_number: i32,
    #[prost(string, tag = "3")]
    pub severity_text: String,
    #[prost(message, optional, tag = "5")]
    pub body: Option<AnyValue>,
    #[prost(message, repeated, tag = "6")]
    pub attributes: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScopeLogs {
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    pub log_records: Vec<LogRecord>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResourceLogs {
    #[prost(message, optional, tag = "1")]
    pub resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    pub scope_logs: Vec<ScopeLogs>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExportLogsServiceRequest {
    #[prost(message, repeated, tag = "1")]
    pub resource_logs: Vec<ResourceLogs>,
}

// ── Builders ─────────────────────────────────────────────────────────────

pub fn kv_string(key: impl Into<String>, value: impl Into<String>) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.into())),
        }),
    }
}

pub fn kv_bool(key: impl Into<String>, value: bool) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::BoolValue(value)),
        }),
    }
}

pub fn kv_int(key: impl Into<String>, value: i64) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(value)),
        }),
    }
}

pub fn build_codewire_resource(ctx: &OtelResourceContext) -> Resource {
    Resource {
        attributes: vec![
            kv_string("service.name", "codewire"),
            kv_string("service.namespace", "codewire.cloud"),
            kv_string("codewire.org.id", &ctx.org_id),
            kv_string("codewire.org.slug", &ctx.org_slug),
            kv_string("deployment.environment.name", &ctx.deployment_env),
        ],
    }
}

fn codewire_scope() -> InstrumentationScope {
    InstrumentationScope {
        name: "codewire.org.otel".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// Encodes a batch of metrics into OTLP/HTTP `application/x-protobuf` bytes.
pub fn encode_metrics_batch(ctx: &OtelResourceContext, metrics: Vec<Metric>) -> Vec<u8> {
    let request = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(build_codewire_resource(ctx)),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(codewire_scope()),
                metrics,
            }],
        }],
    };
    request.encode_to_vec()
}

/// Encodes a batch of spans into OTLP/HTTP `application/x-protobuf` bytes.
pub fn encode_traces_batch(ctx: &OtelResourceContext, spans: Vec<Span>) -> Vec<u8> {
    let request = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(build_codewire_resource(ctx)),
            scope_spans: vec![ScopeSpans {
                scope: Some(codewire_scope()),
                spans,
            }],
        }],
    };
    request.encode_to_vec()
}

/// Encodes a batch of log records into OTLP/HTTP `application/x-protobuf` bytes.
pub fn encode_logs_batch(ctx: &OtelResourceContext, log_records: Vec<LogRecord>) -> Vec<u8> {
    let request = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(build_codewire_resource(ctx)),
            scope_logs: vec![ScopeLogs {
                scope: Some(codewire_scope()),
                log_records,
            }],
        }],
    };
    request.encode_to_vec()
}

/// Synthetic `codewire.otel.test` metric payload for `TestOrgOtelConnection`.
pub fn encode_test_metrics(ctx: &OtelResourceContext, now_unix_nanos: u64) -> Vec<u8> {
    let metric = Metric {
        name: "codewire.otel.test".to_owned(),
        description: "Synthetic Codewire OpenTelemetry connectivity check".to_owned(),
        unit: "1".to_owned(),
        data: Some(metric::Data::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                attributes: vec![kv_bool("codewire.otel.test", true)],
                start_time_unix_nano: now_unix_nanos,
                time_unix_nano: now_unix_nanos,
                value: Some(number_data_point::Value::AsInt(1)),
            }],
        })),
    };
    encode_metrics_batch(ctx, vec![metric])
}

/// Synthetic `codewire.otel.test` trace payload for `TestOrgOtelConnection`.
pub fn encode_test_traces(ctx: &OtelResourceContext, now_unix_nanos: u64) -> Vec<u8> {
    let trace_id = uuid::Uuid::new_v4().as_bytes().to_vec();
    let span_id = uuid::Uuid::new_v4().as_bytes()[..8].to_vec();
    let span = Span {
        trace_id,
        span_id,
        parent_span_id: Vec::new(),
        name: "codewire.otel.test".to_owned(),
        kind: 1, // SPAN_KIND_INTERNAL
        start_time_unix_nano: now_unix_nanos,
        end_time_unix_nano: now_unix_nanos.saturating_add(1_000_000),
        attributes: vec![kv_bool("codewire.otel.test", true)],
        status: Some(SpanStatus {
            message: String::new(),
            code: 1, // STATUS_CODE_OK
        }),
    };
    encode_traces_batch(ctx, vec![span])
}

/// Synthetic `codewire.otel.test` log payload for `TestOrgOtelConnection`.
pub fn encode_test_logs(ctx: &OtelResourceContext, now_unix_nanos: u64) -> Vec<u8> {
    let record = LogRecord {
        time_unix_nano: now_unix_nanos,
        observed_time_unix_nano: now_unix_nanos,
        severity_number: 9, // SEVERITY_NUMBER_INFO
        severity_text: "INFO".to_owned(),
        body: Some(AnyValue {
            value: Some(any_value::Value::StringValue(
                "codewire.otel.test".to_owned(),
            )),
        }),
        attributes: vec![kv_bool("codewire.otel.test", true)],
    };
    encode_logs_batch(ctx, vec![record])
}
