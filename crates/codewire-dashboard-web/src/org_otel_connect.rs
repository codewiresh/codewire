//! Dashboard Connect adapter for `OrgOtelService` (`#7761`).

use axum::http::HeaderValue;
use buffa_types::Timestamp;
use chrono::{DateTime, SecondsFormat};
use codewire_proto::codewire::v1::{
    DeleteOrgOtelConfigRequest, GetOrgOtelConfigRequest, GetOrgOtelConfigResponse, OrgOtelConfig,
    OrgOtelDeliveryState, OrgOtelDeliveryStatus, OrgOtelHeaderMetadata, OrgOtelHeaderMutation,
    OrgOtelServiceClient, OrgOtelSignal, OrgOtelSignalTestResult, TestOrgOtelConnectionRequest,
    TestOrgOtelConnectionResponse, UpdateOrgOtelConfigRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{state::AppState, transport::BrowserTransport};

/// Write-only metadata row for one stored custom OTLP header (values never returned).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrgOtelHeaderRow {
    pub(crate) name: String,
    pub(crate) is_set: bool,
    pub(crate) updated_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgOtelDeliveryStatusView {
    pub(crate) state: &'static str,
    pub(crate) last_delivery_at: String,
    pub(crate) last_success_at: String,
    pub(crate) last_error_at: String,
    pub(crate) last_http_status: Option<i32>,
    pub(crate) last_error_code: String,
    pub(crate) last_error_summary: String,
    pub(crate) consecutive_failures: i32,
    pub(crate) circuit_open_until: String,
}

impl OrgOtelDeliveryStatusView {
    pub(crate) fn status_tone(&self) -> &'static str {
        match self.state {
            "healthy" => "success",
            "degraded" | "paused_plan_ineligible" => "warning",
            "circuit_open" => "danger",
            _ => "",
        }
    }

    pub(crate) fn status_i18n_key(&self) -> &'static str {
        match self.state {
            "healthy" => "org.otel.status_healthy",
            "degraded" => "org.otel.status_degraded",
            "circuit_open" => "org.otel.status_circuit_open",
            "paused_plan_ineligible" => "org.otel.status_paused_plan",
            "disabled" => "org.otel.status_disabled",
            _ => "org.otel.status_not_configured",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgOtelConfigData {
    pub(crate) enabled: bool,
    pub(crate) endpoint_url: String,
    pub(crate) metrics_enabled: bool,
    pub(crate) traces_enabled: bool,
    pub(crate) logs_enabled: bool,
    pub(crate) headers: Vec<OrgOtelHeaderRow>,
    pub(crate) updated_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgOtelPageData {
    pub(crate) plan_eligible: bool,
    pub(crate) current_plan_key: String,
    pub(crate) config: Option<OrgOtelConfigData>,
    pub(crate) delivery_status: OrgOtelDeliveryStatusView,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrgOtelSignalTestRow {
    pub(crate) signal_key: &'static str,
    pub(crate) ok: bool,
    pub(crate) http_status: Option<i32>,
    pub(crate) latency_ms: u32,
    pub(crate) error_code: String,
    pub(crate) error_summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgOtelTestResultData {
    pub(crate) ok: bool,
    pub(crate) results: Vec<OrgOtelSignalTestRow>,
    pub(crate) delivery_status: OrgOtelDeliveryStatusView,
}

fn client(state: &AppState, cookie: HeaderValue) -> OrgOtelServiceClient<BrowserTransport> {
    OrgOtelServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(std::time::Duration::from_secs(20)),
    )
}

fn format_timestamp(ts: Option<Timestamp>) -> String {
    let Some(ts) = ts else {
        return String::new();
    };
    let nanos = u32::try_from(ts.nanos).unwrap_or(0);
    DateTime::from_timestamp(ts.seconds, nanos)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_default()
}

fn delivery_status_from_proto(status: Option<OrgOtelDeliveryStatus>) -> OrgOtelDeliveryStatusView {
    let Some(status) = status else {
        return OrgOtelDeliveryStatusView {
            state: "not_configured",
            ..Default::default()
        };
    };
    let state = match status.state.as_known() {
        Some(OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_HEALTHY) => "healthy",
        Some(OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_DEGRADED) => "degraded",
        Some(OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_CIRCUIT_OPEN) => "circuit_open",
        Some(OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_PAUSED_PLAN_INELIGIBLE) => {
            "paused_plan_ineligible"
        }
        Some(OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_DISABLED) => "disabled",
        _ => "not_configured",
    };
    OrgOtelDeliveryStatusView {
        state,
        last_delivery_at: format_timestamp(status.last_delivery_at.into_option()),
        last_success_at: format_timestamp(status.last_success_at.into_option()),
        last_error_at: format_timestamp(status.last_error_at.into_option()),
        last_http_status: status.last_http_status,
        last_error_code: status.last_error_code,
        last_error_summary: status.last_error_summary,
        consecutive_failures: status.consecutive_failures,
        circuit_open_until: format_timestamp(status.circuit_open_until.into_option()),
    }
}

fn header_from_proto(header: OrgOtelHeaderMetadata) -> OrgOtelHeaderRow {
    OrgOtelHeaderRow {
        name: header.name,
        is_set: header.is_set,
        updated_at: format_timestamp(header.updated_at.into_option()),
    }
}

fn config_from_proto(config: OrgOtelConfig) -> OrgOtelConfigData {
    OrgOtelConfigData {
        enabled: config.enabled,
        endpoint_url: config.endpoint_url,
        metrics_enabled: config.metrics_enabled,
        traces_enabled: config.traces_enabled,
        logs_enabled: config.logs_enabled,
        headers: config.headers.into_iter().map(header_from_proto).collect(),
        updated_at: format_timestamp(config.updated_at.into_option()),
    }
}

fn signal_test_from_proto(result: OrgOtelSignalTestResult) -> OrgOtelSignalTestRow {
    let signal_key = match result.signal.as_known() {
        Some(OrgOtelSignal::ORG_OTEL_SIGNAL_METRICS) => "org.otel.signal_metrics",
        Some(OrgOtelSignal::ORG_OTEL_SIGNAL_TRACES) => "org.otel.signal_traces",
        Some(OrgOtelSignal::ORG_OTEL_SIGNAL_LOGS) => "org.otel.signal_logs",
        _ => "org.otel.signal_metrics",
    };
    OrgOtelSignalTestRow {
        signal_key,
        ok: result.ok,
        http_status: result.http_status,
        latency_ms: result.latency_ms,
        error_code: result.error_code,
        error_summary: result.error_summary,
    }
}

pub(crate) async fn get_config(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<OrgOtelPageData, ConnectError> {
    let response: GetOrgOtelConfigResponse = client(state, cookie)
        .get_org_otel_config(GetOrgOtelConfigRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(OrgOtelPageData {
        plan_eligible: response.plan_eligible,
        current_plan_key: response.current_plan_key,
        config: response.config.into_option().map(config_from_proto),
        delivery_status: delivery_status_from_proto(response.delivery_status.into_option()),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn update_config(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    enabled: bool,
    endpoint_url: String,
    metrics_enabled: bool,
    traces_enabled: bool,
    logs_enabled: bool,
    headers: Vec<OrgOtelHeaderMutation>,
) -> Result<(OrgOtelConfigData, OrgOtelDeliveryStatusView), ConnectError> {
    let response = client(state, cookie)
        .update_org_otel_config(UpdateOrgOtelConfigRequest {
            org_id: org_id.to_owned(),
            enabled,
            endpoint_url,
            metrics_enabled,
            traces_enabled,
            logs_enabled,
            headers,
            ..Default::default()
        })
        .await?
        .into_owned();
    let config = response
        .config
        .into_option()
        .map(config_from_proto)
        .ok_or_else(|| ConnectError::internal("OrgOtelService returned empty config"))?;
    let status = delivery_status_from_proto(response.delivery_status.into_option());
    Ok((config, status))
}

pub(crate) async fn delete_config(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<bool, ConnectError> {
    let response = client(state, cookie)
        .delete_org_otel_config(DeleteOrgOtelConfigRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.deleted)
}

pub(crate) async fn test_connection(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<OrgOtelTestResultData, ConnectError> {
    let response: TestOrgOtelConnectionResponse = client(state, cookie)
        .test_org_otel_connection(TestOrgOtelConnectionRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(OrgOtelTestResultData {
        ok: response.ok,
        results: response
            .results
            .into_iter()
            .map(signal_test_from_proto)
            .collect(),
        delivery_status: delivery_status_from_proto(response.delivery_status.into_option()),
    })
}
