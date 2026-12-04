//! Connect-RPC client for per-Sandbox Assistant inbound channels (#6875).

use std::time::Duration;

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    AssistantChannelServiceClient, EnvironmentInboundChannels,
    GetEnvironmentInboundChannelsRequest, SetEnvironmentInboundChannelsRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{state::AppState, transport::BrowserTransport};

const UNARY_TIMEOUT: Duration = Duration::from_secs(10);

fn client(
    state: &AppState,
    cookie: HeaderValue,
) -> AssistantChannelServiceClient<BrowserTransport> {
    AssistantChannelServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone()).with_default_timeout(UNARY_TIMEOUT),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundChannelsView {
    pub(crate) environment_id: String,
    pub(crate) enabled: bool,
    pub(crate) agent: String,
    pub(crate) wake_on_event: bool,
    pub(crate) gmail_enabled: bool,
    pub(crate) gmail_filter: String,
    pub(crate) slack_enabled: bool,
    pub(crate) slack_channel_ids: String,
    pub(crate) messaging_enabled: bool,
    pub(crate) messaging_allowed_senders: String,
    pub(crate) messaging_webhook_path: String,
    pub(crate) messaging_webhook_secret_configured: bool,
}

impl InboundChannelsView {
    pub(crate) fn disabled_default(environment_id: String) -> Self {
        Self {
            environment_id,
            enabled: false,
            agent: "claude".to_owned(),
            wake_on_event: true,
            gmail_enabled: false,
            gmail_filter: String::new(),
            slack_enabled: false,
            slack_channel_ids: String::new(),
            messaging_enabled: false,
            messaging_allowed_senders: String::new(),
            messaging_webhook_path: String::new(),
            messaging_webhook_secret_configured: false,
        }
    }
}

fn from_proto(proto: EnvironmentInboundChannels) -> InboundChannelsView {
    InboundChannelsView {
        environment_id: proto.environment_id,
        enabled: proto.enabled,
        agent: if proto.agent.is_empty() {
            "claude".to_owned()
        } else {
            proto.agent
        },
        wake_on_event: proto.wake_on_event,
        gmail_enabled: proto.gmail_enabled,
        gmail_filter: proto.gmail_filter,
        slack_enabled: proto.slack_enabled,
        slack_channel_ids: proto.slack_channel_ids.join(", "),
        messaging_enabled: proto.messaging_enabled,
        messaging_allowed_senders: proto.messaging_allowed_senders.join(", "),
        messaging_webhook_path: proto.messaging_webhook_path,
        messaging_webhook_secret_configured: proto.messaging_webhook_secret_configured,
    }
}

fn split_list(input: &str) -> Vec<String> {
    input
        .split(|c: char| c == ',' || c == '\n' || c == '\r' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) async fn get_environment_inbound_channels(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
) -> Result<InboundChannelsView, ConnectError> {
    let client = client(state, cookie);
    let response = client
        .get_environment_inbound_channels(GetEnvironmentInboundChannelsRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .inbound_channels
        .into_option()
        .map(from_proto)
        .unwrap_or_else(|| InboundChannelsView::disabled_default(environment_id.to_owned())))
}

pub(crate) async fn set_environment_inbound_channels(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    view: &InboundChannelsView,
    messaging_webhook_secret: &str,
) -> Result<InboundChannelsView, ConnectError> {
    let client = client(state, cookie);
    let response = client
        .set_environment_inbound_channels(SetEnvironmentInboundChannelsRequest {
            org_id: org_id.to_owned(),
            inbound_channels: Some(EnvironmentInboundChannels {
                environment_id: view.environment_id.clone(),
                enabled: view.enabled,
                agent: view.agent.clone(),
                wake_on_event: view.wake_on_event,
                gmail_enabled: view.gmail_enabled,
                gmail_filter: view.gmail_filter.clone(),
                slack_enabled: view.slack_enabled,
                slack_channel_ids: split_list(&view.slack_channel_ids),
                messaging_enabled: view.messaging_enabled,
                messaging_allowed_senders: split_list(&view.messaging_allowed_senders),
                ..Default::default()
            })
            .into(),
            messaging_webhook_secret: messaging_webhook_secret.trim().to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .inbound_channels
        .into_option()
        .map(from_proto)
        .unwrap_or_else(|| view.clone()))
}
