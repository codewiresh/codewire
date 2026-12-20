//! Bounded OpenTelemetry span attributes and Prometheus counters for sandbox
//! creation and asynchronous startup failures.
//!
//! Every label and span attribute is a closed, compile-time `&'static str`
//! category: Connect error code, bounded failure reason, and whether the
//! caller is classified as synthetic traffic. Organization IDs, user IDs,
//! environment IDs, and free-form error messages never become metric labels
//! or failure-reason attributes.

use std::sync::OnceLock;

use codewire_server_core::AppError;
use codewire_server_core::connect_error::ConnectCode;
use prometheus::{IntCounterVec, Opts, register_int_counter_vec};

static SANDBOX_CREATE_FAILURES: OnceLock<IntCounterVec> = OnceLock::new();
static SANDBOX_STARTUP_FAILURES: OnceLock<IntCounterVec> = OnceLock::new();

/// High-level category for an asynchronous sandbox create or startup failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupFailureCode {
    /// Cluster scheduler had no room for the sandbox Pod.
    NoCapacity,
    /// Cluster scheduler refused placement during node maintenance.
    NodeMaintenance,
    /// Workspace container could not start (image pull, config error, crash).
    ContainerStartFailed,
    /// Front-door proxy did not serve all selected hosts.
    FrontDoorUnserved,
    /// Bound secrets were refused at the Pod's first bind.
    BoundSecretsRefused,
    /// Async create/runtime orchestration transitioned the sandbox to `error`.
    RuntimeError,
    /// Post-boot setup phase failed.
    SetupError,
}

impl StartupFailureCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCapacity => "no_capacity",
            Self::NodeMaintenance => "node_maintenance",
            Self::ContainerStartFailed => "container_start_failed",
            Self::FrontDoorUnserved => "front_door_unserved",
            Self::BoundSecretsRefused => "bound_secrets_refused",
            Self::RuntimeError => "runtime_error",
            Self::SetupError => "setup_error",
        }
    }
}

/// Closed, low-cardinality reason for an asynchronous sandbox startup failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupFailureReason {
    NoCapacity,
    NodeMaintenance,
    ImagePullFailed,
    CrashLoopBackOff,
    ContainerConfigError,
    ContainerStartFailed,
    OomKilled,
    FrontDoorHostsUnserved,
    BoundSecretsRefused,
    ResumeWorkspaceFailed,
    WaitForReadyFailed,
    KeyProvisioningFailed,
    ConfidentialCapacityFailed,
    TemplateConfigFailed,
    RuntimeProfileFailed,
    InitDataAuthorizationFailed,
    ClaimFailed,
    DirectWarmCreateFailed,
    DirectColdCreateFailed,
    GatewayStackFailed,
    ReplaceTerminalPodFailed,
    WorkspaceBindFailed,
    SetupFailed,
    Unknown,
}

impl StartupFailureReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCapacity => "no_capacity",
            Self::NodeMaintenance => "node_maintenance",
            Self::ImagePullFailed => "image_pull_failed",
            Self::CrashLoopBackOff => "crash_loop_back_off",
            Self::ContainerConfigError => "container_config_error",
            Self::ContainerStartFailed => "container_start_failed",
            Self::OomKilled => "oom_killed",
            Self::FrontDoorHostsUnserved => "front_door_hosts_unserved",
            Self::BoundSecretsRefused => "bound_secrets_refused",
            Self::ResumeWorkspaceFailed => "resume_workspace_failed",
            Self::WaitForReadyFailed => "wait_for_ready_failed",
            Self::KeyProvisioningFailed => "key_provisioning_failed",
            Self::ConfidentialCapacityFailed => "confidential_capacity_failed",
            Self::TemplateConfigFailed => "template_config_failed",
            Self::RuntimeProfileFailed => "runtime_profile_failed",
            Self::InitDataAuthorizationFailed => "init_data_authorization_failed",
            Self::ClaimFailed => "claim_failed",
            Self::DirectWarmCreateFailed => "direct_warm_create_failed",
            Self::DirectColdCreateFailed => "direct_cold_create_failed",
            Self::GatewayStackFailed => "gateway_stack_failed",
            Self::ReplaceTerminalPodFailed => "replace_terminal_pod_failed",
            Self::WorkspaceBindFailed => "workspace_bind_failed",
            Self::SetupFailed => "setup_failed",
            Self::Unknown => "unknown",
        }
    }

    /// Maps an async create error prefix into a closed snake_case label value
    /// so arbitrary error detail never enters Prometheus labels or OTel
    /// reason attributes.
    pub fn from_create_error(message: &str) -> Self {
        let trimmed = message.trim_start();
        if trimmed.starts_with("resume suspended workspace:") {
            Self::ResumeWorkspaceFailed
        } else if trimmed.starts_with("wait for sandbox ready:") {
            Self::WaitForReadyFailed
        } else if trimmed.starts_with("key provisioning:") {
            Self::KeyProvisioningFailed
        } else if trimmed.starts_with("confidential capacity:") {
            Self::ConfidentialCapacityFailed
        } else if trimmed.starts_with("template config:") {
            Self::TemplateConfigFailed
        } else if trimmed.starts_with("runtime profile:") {
            Self::RuntimeProfileFailed
        } else if trimmed.starts_with("init-data authorization:") {
            Self::InitDataAuthorizationFailed
        } else if trimmed.starts_with("claim:") {
            Self::ClaimFailed
        } else if trimmed.starts_with("direct warm create:") {
            Self::DirectWarmCreateFailed
        } else if trimmed.starts_with("direct cold create:") {
            Self::DirectColdCreateFailed
        } else if trimmed.starts_with("gateway stack:") {
            Self::GatewayStackFailed
        } else if trimmed.starts_with("replace terminal workspace Pod:") {
            Self::ReplaceTerminalPodFailed
        } else {
            Self::Unknown
        }
    }

    /// Maps a Kubernetes container waiting/terminated reason into a closed
    /// snake_case label value so arbitrary runtime strings cannot widen
    /// Prometheus cardinality.
    pub fn from_container_reason(reason: &str) -> Self {
        match reason.trim() {
            "ImagePullBackOff" | "ErrImagePull" | "InvalidImageName" | "ErrImageNeverPull" => {
                Self::ImagePullFailed
            }
            "CrashLoopBackOff" => Self::CrashLoopBackOff,
            "CreateContainerConfigError" | "CreateContainerError" | "RunContainerError" => {
                Self::ContainerConfigError
            }
            "OOMKilled" => Self::OomKilled,
            _ => Self::ContainerStartFailed,
        }
    }
}

/// Maps any [`AppError`] to a closed, static snake_case reason suitable for
/// Prometheus labels and OTel span attributes without exposing free-form text.
pub fn app_error_reason(error: &AppError) -> &'static str {
    match error {
        AppError::Coded { code, .. } | AppError::CodedWithMetadata { code, .. } => code,
        AppError::NotFound(_) => "not_found",
        AppError::BadRequest(_) => "bad_request",
        AppError::Precondition(_) => "precondition_failed",
        AppError::Unauthorized => "unauthorized",
        AppError::Forbidden => "forbidden",
        AppError::Conflict(_) => "conflict",
        AppError::Validation { .. } => "validation_failed",
        AppError::Upstream(_) => "upstream_unavailable",
        AppError::ServiceUnavailable(_) => "service_unavailable",
        AppError::InternalMsg(_) | AppError::Internal(_) => "internal_error",
    }
}

fn sandbox_create_failures_metric() -> &'static IntCounterVec {
    SANDBOX_CREATE_FAILURES.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_sandbox_create_failures_total",
                "Synchronous CreateEnvironment RPC failures, by Connect code, bounded error reason, and synthetic flag.",
            ),
            &["code", "reason", "synthetic"]
        )
        .expect("sandbox create failures metric registration must be unique")
    })
}

fn sandbox_startup_failures_metric() -> &'static IntCounterVec {
    SANDBOX_STARTUP_FAILURES.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_sandbox_startup_failures_total",
                "Asynchronous sandbox create and startup failure transitions, by bounded failure code, reason, and synthetic flag.",
            ),
            &["code", "reason", "synthetic"]
        )
        .expect("sandbox startup failures metric registration must be unique")
    })
}

const fn synthetic_label(synthetic: bool) -> &'static str {
    if synthetic { "true" } else { "false" }
}

/// Records one synchronous `CreateEnvironment` failure on both the Prometheus
/// counter and the current OpenTelemetry span (when its fields are declared).
pub fn record_create_failure(code: ConnectCode, reason: &'static str, synthetic: bool) {
    sandbox_create_failures_metric()
        .with_label_values(&[code.as_str(), reason, synthetic_label(synthetic)])
        .inc();

    let span = tracing::Span::current();
    span.record("otel.status_code", "ERROR");
    span.record("rpc.connect.error_code", code.as_str());
    span.record("codewire.error.reason", reason);
    span.record("codewire.synthetic", synthetic);
}

/// Records one asynchronous sandbox create or startup failure transition on
/// both the Prometheus counter and the current OpenTelemetry span (when its
/// fields are declared).
pub fn record_startup_failure(
    code: StartupFailureCode,
    reason: StartupFailureReason,
    synthetic: bool,
) {
    sandbox_startup_failures_metric()
        .with_label_values(&[code.as_str(), reason.as_str(), synthetic_label(synthetic)])
        .inc();

    let span = tracing::Span::current();
    span.record("otel.status_code", "ERROR");
    span.record("codewire.error.code", code.as_str());
    span.record("codewire.error.reason", reason.as_str());
    span.record("codewire.synthetic", synthetic);
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use prometheus::{Encoder, TextEncoder};

    use super::*;

    fn rendered() -> String {
        let mut out = Vec::new();
        TextEncoder::new()
            .encode(&prometheus::gather(), &mut out)
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    fn create_failure_count(code: ConnectCode, reason: &'static str, synthetic: bool) -> u64 {
        sandbox_create_failures_metric()
            .with_label_values(&[code.as_str(), reason, synthetic_label(synthetic)])
            .get()
    }

    fn startup_failure_count(
        code: StartupFailureCode,
        reason: StartupFailureReason,
        synthetic: bool,
    ) -> u64 {
        sandbox_startup_failures_metric()
            .with_label_values(&[code.as_str(), reason.as_str(), synthetic_label(synthetic)])
            .get()
    }

    #[test]
    fn renders_create_failure_counter_with_closed_labels_and_synthetic_distinction() {
        let real_before =
            create_failure_count(ConnectCode::PermissionDenied, "org_not_member", false);
        let synth_before =
            create_failure_count(ConnectCode::PermissionDenied, "org_not_member", true);

        record_create_failure(ConnectCode::PermissionDenied, "org_not_member", false);
        record_create_failure(ConnectCode::PermissionDenied, "org_not_member", true);

        assert_eq!(
            create_failure_count(ConnectCode::PermissionDenied, "org_not_member", false),
            real_before + 1
        );
        assert_eq!(
            create_failure_count(ConnectCode::PermissionDenied, "org_not_member", true),
            synth_before + 1
        );

        let text = rendered();
        assert!(text.contains("# TYPE codewire_sandbox_create_failures_total counter"));
        let series: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("codewire_sandbox_create_failures_total{"))
            .collect();
        assert!(!series.is_empty());
        for line in series {
            let labels = line
                .split_once('{')
                .and_then(|(_, rest)| rest.split_once('}'))
                .map(|(labels, _)| labels)
                .unwrap_or_default();
            for pair in labels.split(',') {
                let name = pair.split_once('=').map(|(name, _)| name).unwrap_or(pair);
                assert!(
                    matches!(name, "code" | "reason" | "synthetic"),
                    "unexpected label {name:?} in {line}"
                );
            }
        }
    }

    #[test]
    fn renders_startup_failure_counter_with_closed_labels_and_container_classification() {
        assert_eq!(
            StartupFailureReason::from_container_reason("ImagePullBackOff"),
            StartupFailureReason::ImagePullFailed
        );
        assert_eq!(
            StartupFailureReason::from_container_reason("ErrImagePull"),
            StartupFailureReason::ImagePullFailed
        );
        assert_eq!(
            StartupFailureReason::from_container_reason("CrashLoopBackOff"),
            StartupFailureReason::CrashLoopBackOff
        );
        assert_eq!(
            StartupFailureReason::from_container_reason("CreateContainerConfigError"),
            StartupFailureReason::ContainerConfigError
        );
        assert_eq!(
            StartupFailureReason::from_container_reason("OOMKilled"),
            StartupFailureReason::OomKilled
        );
        assert_eq!(
            StartupFailureReason::from_container_reason("secret-org-123-free-form-error"),
            StartupFailureReason::ContainerStartFailed
        );

        let real_before = startup_failure_count(
            StartupFailureCode::ContainerStartFailed,
            StartupFailureReason::ImagePullFailed,
            false,
        );
        let synth_before = startup_failure_count(
            StartupFailureCode::ContainerStartFailed,
            StartupFailureReason::ImagePullFailed,
            true,
        );

        record_startup_failure(
            StartupFailureCode::ContainerStartFailed,
            StartupFailureReason::ImagePullFailed,
            false,
        );
        record_startup_failure(
            StartupFailureCode::ContainerStartFailed,
            StartupFailureReason::ImagePullFailed,
            true,
        );

        assert_eq!(
            startup_failure_count(
                StartupFailureCode::ContainerStartFailed,
                StartupFailureReason::ImagePullFailed,
                false,
            ),
            real_before + 1
        );
        assert_eq!(
            startup_failure_count(
                StartupFailureCode::ContainerStartFailed,
                StartupFailureReason::ImagePullFailed,
                true,
            ),
            synth_before + 1
        );

        let text = rendered();
        assert!(text.contains("# TYPE codewire_sandbox_startup_failures_total counter"));
        let series: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("codewire_sandbox_startup_failures_total{"))
            .collect();
        assert!(!series.is_empty());
        for line in series {
            let labels = line
                .split_once('{')
                .and_then(|(_, rest)| rest.split_once('}'))
                .map(|(labels, _)| labels)
                .unwrap_or_default();
            for pair in labels.split(',') {
                let name = pair.split_once('=').map(|(name, _)| name).unwrap_or(pair);
                assert!(
                    matches!(name, "code" | "reason" | "synthetic"),
                    "unexpected label {name:?} in {line}"
                );
            }
        }
    }

    #[test]
    fn app_error_reason_never_leaks_free_form_detail() {
        let coded = AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: "quota_exceeded",
            detail: "org-secret-id exceeded sandbox limit".into(),
        };
        assert_eq!(app_error_reason(&coded), "quota_exceeded");
        assert_eq!(
            app_error_reason(&AppError::BadRequest("user-secret-input".into())),
            "bad_request"
        );
        assert_eq!(app_error_reason(&AppError::Forbidden), "forbidden");
        assert_eq!(
            app_error_reason(&AppError::Internal(anyhow::anyhow!(
                "postgres://user:pass@host/db"
            ))),
            "internal_error"
        );
    }

    #[tokio::test]
    async fn records_otel_span_attributes_for_sync_create_failure() {
        let capture =
            codewire_server_core::obs::test_support::SpanCapture::install("codewire-orchestration")
                .await;
        let before = create_failure_count(ConnectCode::ResourceExhausted, "quota_exceeded", false);

        {
            let span = tracing::debug_span!(
                "create_environment_rpc",
                otel.kind = "server",
                otel.status_code = tracing::field::Empty,
                rpc.connect.error_code = tracing::field::Empty,
                codewire.error.reason = tracing::field::Empty,
                codewire.synthetic = tracing::field::Empty,
            );
            let _entered = span.enter();
            record_create_failure(ConnectCode::ResourceExhausted, "quota_exceeded", false);
        }

        assert_eq!(
            create_failure_count(ConnectCode::ResourceExhausted, "quota_exceeded", false),
            before + 1
        );

        let spans = capture.spans();
        let rpc_span = spans
            .iter()
            .find(|span| span.name == "create_environment_rpc")
            .expect("create_environment_rpc span must be exported");
        assert!(
            rpc_span.is_error(),
            "expected OTel Error status, got {}",
            rpc_span.status
        );
        assert_eq!(
            rpc_span.attr("rpc.connect.error_code"),
            Some("resource_exhausted")
        );
        assert_eq!(
            rpc_span.attr("codewire.error.reason"),
            Some("quota_exceeded")
        );
        assert_eq!(rpc_span.attr("codewire.synthetic"), Some("false"));
    }

    #[tokio::test]
    async fn records_otel_span_attributes_for_async_startup_failure() {
        let capture =
            codewire_server_core::obs::test_support::SpanCapture::install("codewire-orchestration")
                .await;
        let before = startup_failure_count(
            StartupFailureCode::NoCapacity,
            StartupFailureReason::NoCapacity,
            true,
        );

        {
            let span = tracing::debug_span!(
                "handle_create",
                otel.kind = "consumer",
                otel.status_code = tracing::field::Empty,
                codewire.error.code = tracing::field::Empty,
                codewire.error.reason = tracing::field::Empty,
                codewire.synthetic = tracing::field::Empty,
            );
            let _entered = span.enter();
            record_startup_failure(
                StartupFailureCode::NoCapacity,
                StartupFailureReason::NoCapacity,
                true,
            );
        }

        assert_eq!(
            startup_failure_count(
                StartupFailureCode::NoCapacity,
                StartupFailureReason::NoCapacity,
                true,
            ),
            before + 1
        );

        let spans = capture.spans();
        let worker_span = spans
            .iter()
            .find(|span| span.name == "handle_create")
            .expect("handle_create span must be exported");
        assert!(
            worker_span.is_error(),
            "expected OTel Error status, got {}",
            worker_span.status
        );
        assert_eq!(worker_span.attr("codewire.error.code"), Some("no_capacity"));
        assert_eq!(
            worker_span.attr("codewire.error.reason"),
            Some("no_capacity")
        );
        assert_eq!(worker_span.attr("codewire.synthetic"), Some("true"));
    }
}
