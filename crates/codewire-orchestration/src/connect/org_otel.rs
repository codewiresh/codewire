//! Connect-RPC adapter for organization-level OpenTelemetry export (`#7761`).

use std::sync::Arc;

use buffa::MessageField;
use buffa_types::Timestamp;
use chrono::{DateTime, Utc};
use codewire_proto::codewire::v1::{
    DeleteOrgOtelConfigRequest, DeleteOrgOtelConfigResponse, GetOrgOtelConfigRequest,
    GetOrgOtelConfigResponse, OrgOtelConfig, OrgOtelDeliveryState, OrgOtelDeliveryStatus,
    OrgOtelHeaderMetadata, OrgOtelService, OrgOtelSignal, OrgOtelSignalTestResult,
    TestOrgOtelConnectionRequest, TestOrgOtelConnectionResponse, UpdateOrgOtelConfigRequest,
    UpdateOrgOtelConfigResponse, org_otel_header_mutation,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};
use zeroize::Zeroizing;

use crate::api::ApiState;
use crate::api::org_otel::service::{
    HeaderMutationAction, HeaderMutationInput, OrgOtelConfigView, OrgOtelDeliveryStateValue,
    OrgOtelDeliveryStatusView, OrgOtelHeaderMetadataView, OrgOtelSignalTestOutcome,
    UpdateOrgOtelConfigInput, delete_org_otel_config_core, get_org_otel_config_core,
    test_org_otel_connection_core, update_org_otel_config_core,
};
use crate::api::org_otel::transport::OtelSignal;

/// Registers every `OrgOtelService` RPC on its generated Connect route.
pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(OrgOtelConnectService { state }))
}

struct OrgOtelConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl OrgOtelService for OrgOtelConnectService {
    async fn get_org_otel_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetOrgOtelConfigRequest>,
    ) -> ServiceResult<GetOrgOtelConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = get_org_otel_config_core(&self.state, &user, request.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetOrgOtelConfigResponse {
            plan_eligible: result.plan_eligible,
            current_plan_key: result.current_plan_key,
            config: result.config.map(proto_config).into(),
            delivery_status: Some(proto_delivery_status(result.delivery_status)).into(),
            ..Default::default()
        })
    }

    async fn update_org_otel_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateOrgOtelConfigRequest>,
    ) -> ServiceResult<UpdateOrgOtelConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let mut headers = Vec::with_capacity(request.headers.len());
        for mutation in request.headers {
            let action = match mutation.action {
                Some(org_otel_header_mutation::Action::KeepExisting(true)) => {
                    HeaderMutationAction::KeepExisting
                }
                Some(org_otel_header_mutation::Action::SetValue(value)) => {
                    HeaderMutationAction::SetValue(Zeroizing::new(value))
                }
                Some(org_otel_header_mutation::Action::Remove(true)) => {
                    HeaderMutationAction::Remove
                }
                _ => {
                    return Err(ConnectError::invalid_argument(
                        "each header mutation must specify keep_existing=true, set_value, or remove=true",
                    ));
                }
            };
            headers.push(HeaderMutationInput {
                name: mutation.name,
                action,
            });
        }

        let saved = update_org_otel_config_core(
            &self.state,
            &user,
            UpdateOrgOtelConfigInput {
                org_id: request.org_id,
                enabled: request.enabled,
                endpoint_url: request.endpoint_url,
                metrics_enabled: request.metrics_enabled,
                traces_enabled: request.traces_enabled,
                logs_enabled: request.logs_enabled,
                headers,
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;

        connectrpc::Response::ok(UpdateOrgOtelConfigResponse {
            config: Some(proto_config(saved.config)).into(),
            delivery_status: Some(proto_delivery_status(saved.delivery_status)).into(),
            ..Default::default()
        })
    }

    async fn delete_org_otel_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteOrgOtelConfigRequest>,
    ) -> ServiceResult<DeleteOrgOtelConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let deleted = delete_org_otel_config_core(&self.state, &user, request.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DeleteOrgOtelConfigResponse {
            deleted,
            ..Default::default()
        })
    }

    async fn test_org_otel_connection(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, TestOrgOtelConnectionRequest>,
    ) -> ServiceResult<TestOrgOtelConnectionResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = test_org_otel_connection_core(&self.state, &user, request.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(TestOrgOtelConnectionResponse {
            ok: result.ok,
            results: result
                .results
                .into_iter()
                .map(proto_signal_result)
                .collect(),
            delivery_status: Some(proto_delivery_status(result.delivery_status)).into(),
            ..Default::default()
        })
    }
}

fn proto_timestamp(value: DateTime<Utc>) -> Timestamp {
    Timestamp::from_unix(
        value.timestamp(),
        i32::try_from(value.timestamp_subsec_nanos()).unwrap_or(0),
    )
}

fn opt_timestamp(
    value: Option<DateTime<Utc>>,
) -> MessageField<Timestamp, buffa::Inline<Timestamp>> {
    value.map(proto_timestamp).into()
}

fn proto_header(header: OrgOtelHeaderMetadataView) -> OrgOtelHeaderMetadata {
    OrgOtelHeaderMetadata {
        name: header.name,
        is_set: header.is_set,
        updated_at: Some(proto_timestamp(header.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_config(config: OrgOtelConfigView) -> OrgOtelConfig {
    OrgOtelConfig {
        org_id: config.org_id,
        enabled: config.enabled,
        endpoint_url: config.endpoint_url,
        metrics_enabled: config.metrics_enabled,
        traces_enabled: config.traces_enabled,
        logs_enabled: config.logs_enabled,
        headers: config.headers.into_iter().map(proto_header).collect(),
        updated_by_user_id: config.updated_by_user_id,
        created_at: Some(proto_timestamp(config.created_at)).into(),
        updated_at: Some(proto_timestamp(config.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_delivery_state(state: OrgOtelDeliveryStateValue) -> OrgOtelDeliveryState {
    match state {
        OrgOtelDeliveryStateValue::NotConfigured => {
            OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_NOT_CONFIGURED
        }
        OrgOtelDeliveryStateValue::Disabled => {
            OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_DISABLED
        }
        OrgOtelDeliveryStateValue::PausedPlanIneligible => {
            OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_PAUSED_PLAN_INELIGIBLE
        }
        OrgOtelDeliveryStateValue::Healthy => OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_HEALTHY,
        OrgOtelDeliveryStateValue::Degraded => {
            OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_DEGRADED
        }
        OrgOtelDeliveryStateValue::CircuitOpen => {
            OrgOtelDeliveryState::ORG_OTEL_DELIVERY_STATE_CIRCUIT_OPEN
        }
    }
}

fn proto_delivery_status(status: OrgOtelDeliveryStatusView) -> OrgOtelDeliveryStatus {
    OrgOtelDeliveryStatus {
        state: proto_delivery_state(status.state).into(),
        last_delivery_at: opt_timestamp(status.last_delivery_at),
        last_success_at: opt_timestamp(status.last_success_at),
        last_error_at: opt_timestamp(status.last_error_at),
        last_http_status: status.last_http_status,
        last_error_code: status.last_error_code,
        last_error_summary: status.last_error_summary,
        consecutive_failures: status.consecutive_failures,
        circuit_open_until: opt_timestamp(status.circuit_open_until),
        ..Default::default()
    }
}

fn proto_signal_result(result: OrgOtelSignalTestOutcome) -> OrgOtelSignalTestResult {
    let signal = match result.signal {
        OtelSignal::Metrics => OrgOtelSignal::ORG_OTEL_SIGNAL_METRICS,
        OtelSignal::Traces => OrgOtelSignal::ORG_OTEL_SIGNAL_TRACES,
        OtelSignal::Logs => OrgOtelSignal::ORG_OTEL_SIGNAL_LOGS,
    };
    OrgOtelSignalTestResult {
        signal: signal.into(),
        ok: result.ok,
        http_status: result.http_status,
        latency_ms: result.latency_ms,
        error_code: result.error_code,
        error_summary: result.error_summary,
        ..Default::default()
    }
}
