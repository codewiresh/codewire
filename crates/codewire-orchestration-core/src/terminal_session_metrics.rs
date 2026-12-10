//! Bounded OpenTelemetry span attributes and Prometheus telemetry for
//! `EnvironmentSessionService` (`LaunchSession` and `ListSessions`).
//!
//! Every metric label and span attribute is a closed, compile-time
//! `&'static str` category: RPC method, outcome, Connect error code, bounded
//! failure reason, and whether the caller is classified as synthetic traffic.
//! Organization IDs, user IDs, environment IDs, session IDs, and free-form
//! error messages never become metric labels or failure-reason attributes.

use std::sync::OnceLock;
use std::time::Duration;

use codewire_server_core::connect_error::ConnectCode;
use prometheus::{
    HistogramOpts, HistogramVec, IntCounterVec, Opts, register_histogram_vec,
    register_int_counter_vec,
};

static LAUNCH_DURATION_SECONDS: OnceLock<HistogramVec> = OnceLock::new();
static LIST_DURATION_SECONDS: OnceLock<HistogramVec> = OnceLock::new();
static SESSION_FAILURES: OnceLock<IntCounterVec> = OnceLock::new();

/// Sub-second normal launches through `DaemonRequestBudget::Launch` (40 s) and
/// beyond, with explicit outlier buckets at `1s, 2s, 5s, 10s, 20s, 30s`.
pub const LAUNCH_DURATION_BUCKETS: [f64; 12] = [
    0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 45.0, 60.0,
];

/// Sub-second normal session listings through slow control-path outliers.
pub const LIST_DURATION_BUCKETS: [f64; 10] =
    [0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0];

/// Closed RPC method label for terminal session failure counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalSessionMethod {
    LaunchSession,
    ListSessions,
}

impl TerminalSessionMethod {
    pub const ALL: [Self; 2] = [Self::LaunchSession, Self::ListSessions];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LaunchSession => "launch_session",
            Self::ListSessions => "list_sessions",
        }
    }
}

/// Closed outcome label for terminal session latency histograms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalSessionOutcome {
    Ok,
    Error,
}

impl TerminalSessionOutcome {
    pub const ALL: [Self; 2] = [Self::Ok, Self::Error];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

fn launch_duration_metric() -> &'static HistogramVec {
    LAUNCH_DURATION_SECONDS.get_or_init(|| {
        register_histogram_vec!(
            HistogramOpts::new(
                "codewire_terminal_session_launch_duration_seconds",
                "Duration of EnvironmentSessionService.LaunchSession RPCs in seconds, by outcome and synthetic flag.",
            )
            .buckets(LAUNCH_DURATION_BUCKETS.to_vec()),
            &["outcome", "synthetic"]
        )
        .expect("terminal session launch duration metric registration must be unique")
    })
}

fn list_duration_metric() -> &'static HistogramVec {
    LIST_DURATION_SECONDS.get_or_init(|| {
        register_histogram_vec!(
            HistogramOpts::new(
                "codewire_terminal_session_list_duration_seconds",
                "Duration of EnvironmentSessionService.ListSessions RPCs in seconds, by outcome and synthetic flag.",
            )
            .buckets(LIST_DURATION_BUCKETS.to_vec()),
            &["outcome", "synthetic"]
        )
        .expect("terminal session list duration metric registration must be unique")
    })
}

fn session_failures_metric() -> &'static IntCounterVec {
    SESSION_FAILURES.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_terminal_session_failures_total",
                "EnvironmentSessionService LaunchSession and ListSessions RPC failures, by method, Connect code, bounded reason, and synthetic flag.",
            ),
            &["method", "code", "reason", "synthetic"]
        )
        .expect("terminal session failures metric registration must be unique")
    })
}

const fn synthetic_label(synthetic: bool) -> &'static str {
    if synthetic { "true" } else { "false" }
}

/// Pre-initializes the latency histogram series and common non-synthetic
/// operational failure series at zero so Prometheus records a baseline sample
/// immediately after startup and `increase(...[5m])` catches the very first
/// outlier or failure on a newly rolled-out Pod.
pub fn init() {
    let launch_duration = launch_duration_metric();
    let list_duration = list_duration_metric();
    for outcome in TerminalSessionOutcome::ALL {
        for synthetic in [false, true] {
            let labels = [outcome.as_str(), synthetic_label(synthetic)];
            launch_duration.with_label_values(&labels);
            list_duration.with_label_values(&labels);
        }
    }

    let failures = session_failures_metric();
    let common_operational = [
        (ConnectCode::Unavailable, "upstream_unavailable"),
        (ConnectCode::Unavailable, "service_unavailable"),
        (ConnectCode::Internal, "internal_error"),
        (ConnectCode::DeadlineExceeded, "deadline_exceeded"),
        (ConnectCode::FailedPrecondition, "precondition_failed"),
    ];
    for method in TerminalSessionMethod::ALL {
        for (code, reason) in common_operational {
            failures.with_label_values(&[
                method.as_str(),
                code.as_str(),
                reason,
                synthetic_label(false),
            ]);
        }
    }
}

/// Records one successful `EnvironmentSessionService.LaunchSession` RPC.
pub fn record_launch_success(duration: Duration, synthetic: bool) {
    launch_duration_metric()
        .with_label_values(&[
            TerminalSessionOutcome::Ok.as_str(),
            synthetic_label(synthetic),
        ])
        .observe(duration.as_secs_f64());
    tracing::Span::current().record("codewire.synthetic", synthetic);
}

/// Records one failed `EnvironmentSessionService.LaunchSession` RPC on the
/// duration histogram, the failure counter, and the current OpenTelemetry span.
pub fn record_launch_failure(
    duration: Duration,
    code: ConnectCode,
    reason: &'static str,
    synthetic: bool,
) {
    record_rpc_failure(
        TerminalSessionMethod::LaunchSession,
        duration,
        code,
        reason,
        synthetic,
    );
}

/// Records one successful `EnvironmentSessionService.ListSessions` RPC.
pub fn record_list_success(duration: Duration, synthetic: bool) {
    list_duration_metric()
        .with_label_values(&[
            TerminalSessionOutcome::Ok.as_str(),
            synthetic_label(synthetic),
        ])
        .observe(duration.as_secs_f64());
    tracing::Span::current().record("codewire.synthetic", synthetic);
}

/// Records one failed `EnvironmentSessionService.ListSessions` RPC on the
/// duration histogram, the failure counter, and the current OpenTelemetry span.
pub fn record_list_failure(
    duration: Duration,
    code: ConnectCode,
    reason: &'static str,
    synthetic: bool,
) {
    record_rpc_failure(
        TerminalSessionMethod::ListSessions,
        duration,
        code,
        reason,
        synthetic,
    );
}

fn record_rpc_failure(
    method: TerminalSessionMethod,
    duration: Duration,
    code: ConnectCode,
    reason: &'static str,
    synthetic: bool,
) {
    let synthetic_str = synthetic_label(synthetic);
    let histogram = match method {
        TerminalSessionMethod::LaunchSession => launch_duration_metric(),
        TerminalSessionMethod::ListSessions => list_duration_metric(),
    };
    histogram
        .with_label_values(&[TerminalSessionOutcome::Error.as_str(), synthetic_str])
        .observe(duration.as_secs_f64());

    session_failures_metric()
        .with_label_values(&[method.as_str(), code.as_str(), reason, synthetic_str])
        .inc();

    let span = tracing::Span::current();
    span.record("otel.status_code", "ERROR");
    span.record("rpc.connect.error_code", code.as_str());
    span.record("codewire.error.reason", reason);
    span.record("codewire.synthetic", synthetic);
}

#[cfg(test)]
mod tests {
    use prometheus::{Encoder, TextEncoder};

    use super::*;

    fn rendered() -> String {
        let mut out = Vec::new();
        TextEncoder::new()
            .encode(&prometheus::gather(), &mut out)
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    fn failure_count(
        method: TerminalSessionMethod,
        code: ConnectCode,
        reason: &'static str,
        synthetic: bool,
    ) -> u64 {
        session_failures_metric()
            .with_label_values(&[
                method.as_str(),
                code.as_str(),
                reason,
                synthetic_label(synthetic),
            ])
            .get()
    }

    fn launch_count(outcome: TerminalSessionOutcome, synthetic: bool) -> u64 {
        launch_duration_metric()
            .with_label_values(&[outcome.as_str(), synthetic_label(synthetic)])
            .get_sample_count()
    }

    #[test]
    fn init_exports_zero_baselines_and_required_outlier_buckets() {
        init();
        let text = rendered();

        assert!(
            text.contains("# TYPE codewire_terminal_session_launch_duration_seconds histogram")
        );
        assert!(text.contains("# TYPE codewire_terminal_session_list_duration_seconds histogram"));
        assert!(text.contains("# TYPE codewire_terminal_session_failures_total counter"));

        for le in ["1", "2", "5", "10", "20", "30", "45", "60", "+Inf"] {
            let expected = format!(
                "codewire_terminal_session_launch_duration_seconds_bucket{{outcome=\"ok\",synthetic=\"false\",le=\"{le}\"}}"
            );
            assert!(
                text.contains(&expected),
                "missing expected launch outlier bucket {expected}"
            );
        }

        assert!(text.contains(
            "codewire_terminal_session_failures_total{code=\"unavailable\",method=\"launch_session\",reason=\"upstream_unavailable\",synthetic=\"false\"}"
        ));
        assert!(text.contains(
            "codewire_terminal_session_failures_total{code=\"unavailable\",method=\"list_sessions\",reason=\"upstream_unavailable\",synthetic=\"false\"}"
        ));
    }

    #[test]
    fn records_launch_duration_and_failure_with_closed_labels_only() {
        let ok_before = launch_count(TerminalSessionOutcome::Ok, false);
        let err_before = launch_count(TerminalSessionOutcome::Error, false);
        let fail_before = failure_count(
            TerminalSessionMethod::LaunchSession,
            ConnectCode::Unavailable,
            "upstream_unavailable",
            false,
        );
        let synth_fail_before = failure_count(
            TerminalSessionMethod::LaunchSession,
            ConnectCode::Unavailable,
            "upstream_unavailable",
            true,
        );

        record_launch_success(Duration::from_millis(28_572), false);
        record_launch_failure(
            Duration::from_secs(6),
            ConnectCode::Unavailable,
            "upstream_unavailable",
            false,
        );
        record_launch_failure(
            Duration::from_secs(1),
            ConnectCode::Unavailable,
            "upstream_unavailable",
            true,
        );

        assert_eq!(
            launch_count(TerminalSessionOutcome::Ok, false),
            ok_before + 1
        );
        assert_eq!(
            launch_count(TerminalSessionOutcome::Error, false),
            err_before + 1
        );
        assert_eq!(
            failure_count(
                TerminalSessionMethod::LaunchSession,
                ConnectCode::Unavailable,
                "upstream_unavailable",
                false,
            ),
            fail_before + 1
        );
        assert_eq!(
            failure_count(
                TerminalSessionMethod::LaunchSession,
                ConnectCode::Unavailable,
                "upstream_unavailable",
                true,
            ),
            synth_fail_before + 1
        );

        let text = rendered();
        for line in text
            .lines()
            .filter(|line| line.starts_with("codewire_terminal_session_failures_total{"))
        {
            let labels = line
                .split_once('{')
                .and_then(|(_, rest)| rest.split_once('}'))
                .map(|(labels, _)| labels)
                .unwrap_or_default();
            for pair in labels.split(',') {
                let name = pair.split_once('=').map(|(name, _)| name).unwrap_or(pair);
                assert!(
                    matches!(name, "method" | "code" | "reason" | "synthetic"),
                    "unexpected label {name:?} in {line}"
                );
            }
        }
        for line in text.lines().filter(|line| {
            line.starts_with("codewire_terminal_session_launch_duration_seconds_")
                || line.starts_with("codewire_terminal_session_list_duration_seconds_")
        }) {
            let labels = line
                .split_once('{')
                .and_then(|(_, rest)| rest.split_once('}'))
                .map(|(labels, _)| labels)
                .unwrap_or_default();
            for pair in labels.split(',') {
                let name = pair.split_once('=').map(|(name, _)| name).unwrap_or(pair);
                assert!(
                    matches!(name, "outcome" | "synthetic" | "le"),
                    "unexpected label {name:?} in {line}"
                );
            }
        }
    }

    #[tokio::test]
    async fn records_otel_span_attributes_for_launch_and_list_failures() {
        let capture =
            codewire_server_core::obs::test_support::SpanCapture::install("codewire-orchestration")
                .await;

        {
            let span = tracing::debug_span!(
                "launch_session_rpc",
                otel.kind = "server",
                otel.status_code = tracing::field::Empty,
                rpc.connect.error_code = tracing::field::Empty,
                codewire.error.reason = tracing::field::Empty,
                codewire.synthetic = tracing::field::Empty,
            );
            let _entered = span.enter();
            record_launch_failure(
                Duration::from_millis(28_572),
                ConnectCode::Unavailable,
                "upstream_unavailable",
                false,
            );
        }
        {
            let span = tracing::debug_span!(
                "list_sessions_rpc",
                otel.kind = "server",
                otel.status_code = tracing::field::Empty,
                rpc.connect.error_code = tracing::field::Empty,
                codewire.error.reason = tracing::field::Empty,
                codewire.synthetic = tracing::field::Empty,
            );
            let _entered = span.enter();
            record_list_failure(
                Duration::from_millis(500),
                ConnectCode::Internal,
                "internal_error",
                true,
            );
        }

        let spans = capture.spans();
        let launch_span = spans
            .iter()
            .find(|span| span.name == "launch_session_rpc")
            .expect("launch_session_rpc span must be exported");
        assert!(
            launch_span.is_error(),
            "expected OTel Error status, got {}",
            launch_span.status
        );
        assert_eq!(
            launch_span.attr("rpc.connect.error_code"),
            Some("unavailable")
        );
        assert_eq!(
            launch_span.attr("codewire.error.reason"),
            Some("upstream_unavailable")
        );
        assert_eq!(launch_span.attr("codewire.synthetic"), Some("false"));

        let list_span = spans
            .iter()
            .find(|span| span.name == "list_sessions_rpc")
            .expect("list_sessions_rpc span must be exported");
        assert!(
            list_span.is_error(),
            "expected OTel Error status, got {}",
            list_span.status
        );
        assert_eq!(list_span.attr("rpc.connect.error_code"), Some("internal"));
        assert_eq!(
            list_span.attr("codewire.error.reason"),
            Some("internal_error")
        );
        assert_eq!(list_span.attr("codewire.synthetic"), Some("true"));
    }
}
