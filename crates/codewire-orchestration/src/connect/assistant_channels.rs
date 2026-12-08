//! Connect-RPC adapter for per-Sandbox Assistant inbound channels (#6875).

use std::sync::Arc;

use codewire_proto::codewire::v1::{
    AssistantChannelService, CheckSendbluePairingRequest, CheckSendbluePairingResponse,
    CompleteSendbluePairingRequest, CompleteSendbluePairingResponse, EnvironmentInboundChannels,
    GetEnvironmentInboundChannelsRequest, GetEnvironmentInboundChannelsResponse,
    SetEnvironmentInboundChannelsRequest, SetEnvironmentInboundChannelsResponse,
    StartSendbluePairingRequest, StartSendbluePairingResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::assistant_channels::{
    InboundChannelsConfig, check_sendblue_pairing_core, complete_sendblue_pairing_core,
    get_environment_inbound_channels_core, set_environment_inbound_channels_core,
    start_sendblue_pairing_core,
};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(AssistantChannelConnectService { state }))
}

struct AssistantChannelConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl AssistantChannelService for AssistantChannelConnectService {
    async fn get_environment_inbound_channels(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetEnvironmentInboundChannelsRequest>,
    ) -> ServiceResult<GetEnvironmentInboundChannelsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let config = get_environment_inbound_channels_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetEnvironmentInboundChannelsResponse {
            inbound_channels: Some(to_proto(config)).into(),
            ..Default::default()
        })
    }

    async fn set_environment_inbound_channels(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetEnvironmentInboundChannelsRequest>,
    ) -> ServiceResult<SetEnvironmentInboundChannelsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let Some(input) = request.inbound_channels.into_option() else {
            return Err(ConnectError::invalid_argument(
                "inbound_channels is required",
            ));
        };
        let saved = set_environment_inbound_channels_core(
            &self.state,
            &user,
            &request.org_id,
            from_proto(input),
            Some(request.messaging_webhook_secret.as_str()),
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetEnvironmentInboundChannelsResponse {
            inbound_channels: Some(to_proto(saved)).into(),
            ..Default::default()
        })
    }

    async fn start_sendblue_pairing(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, StartSendbluePairingRequest>,
    ) -> ServiceResult<StartSendbluePairingResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let started =
            start_sendblue_pairing_core(&self.state, &user, request.org_id, request.phone_number)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(StartSendbluePairingResponse {
            pairing_id: started.pairing_id,
            code: started.code,
            sendblue_number: started.sendblue_number,
            phone_number: started.phone_number,
            expires_at_unix: started.expires_at_unix,
            ..Default::default()
        })
    }

    async fn check_sendblue_pairing(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CheckSendbluePairingRequest>,
    ) -> ServiceResult<CheckSendbluePairingResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let status =
            check_sendblue_pairing_core(&self.state, &user, request.org_id, request.pairing_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CheckSendbluePairingResponse {
            status: status.status,
            phone_number: status.phone_number,
            sendblue_number: status.sendblue_number,
            expires_at_unix: status.expires_at_unix,
            ..Default::default()
        })
    }

    async fn complete_sendblue_pairing(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CompleteSendbluePairingRequest>,
    ) -> ServiceResult<CompleteSendbluePairingResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let phone_number =
            complete_sendblue_pairing_core(&self.state, &user, request.org_id, request.pairing_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CompleteSendbluePairingResponse {
            phone_number,
            ..Default::default()
        })
    }
}

fn to_proto(config: InboundChannelsConfig) -> EnvironmentInboundChannels {
    EnvironmentInboundChannels {
        environment_id: config.environment_id,
        enabled: config.enabled,
        agent: config.agent,
        wake_on_event: config.wake_on_event,
        gmail_enabled: config.gmail_enabled,
        gmail_filter: config.gmail_filter,
        slack_enabled: config.slack_enabled,
        slack_channel_ids: config.slack_channel_ids,
        messaging_enabled: config.messaging_enabled,
        messaging_allowed_senders: config.messaging_allowed_senders,
        messaging_webhook_path: config.messaging_webhook_path,
        messaging_webhook_secret_configured: config.messaging_webhook_secret_configured,
        messaging_verified_sender: config.messaging_verified_sender,
        messaging_default: config.messaging_default,
        ..Default::default()
    }
}

fn from_proto(proto: EnvironmentInboundChannels) -> InboundChannelsConfig {
    InboundChannelsConfig {
        environment_id: proto.environment_id,
        enabled: proto.enabled,
        agent: proto.agent,
        wake_on_event: proto.wake_on_event,
        gmail_enabled: proto.gmail_enabled,
        gmail_filter: proto.gmail_filter,
        slack_enabled: proto.slack_enabled,
        slack_channel_ids: proto.slack_channel_ids,
        messaging_enabled: proto.messaging_enabled,
        messaging_allowed_senders: proto.messaging_allowed_senders,
        messaging_webhook_path: proto.messaging_webhook_path,
        messaging_webhook_secret_configured: proto.messaging_webhook_secret_configured,
        messaging_verified_sender: proto.messaging_verified_sender,
        messaging_default: proto.messaging_default,
    }
}
