//! A Sandbox's audit log (#6189): one page of its events through
//! `AuditService`, as the signed-in member. The service decides who may read
//! it; anyone else is told the Sandbox does not exist.

use axum::http::HeaderValue;
use buffa_types::google::protobuf::Timestamp;
use codewire_proto::codewire::v1::__buffa::oneof::list_audit_events_request;
use codewire_proto::codewire::v1::{
    AuditEventKind, AuditServiceClient, ListAuditEventsRequest, ListAuditEventsResponse,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{state::AppState, transport::BrowserTransport};

/// What the page asks for: some kinds (none is every kind), the events
/// that began since a time, a page size (`0` means the server default of 100),
/// and where a previous page stopped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuditRead {
    pub(crate) kinds: Vec<AuditEventKind>,
    pub(crate) since_seconds: i64,
    pub(crate) limit: u32,
    pub(crate) cursor: String,
}

fn client(state: &AppState, cookie: HeaderValue) -> AuditServiceClient<BrowserTransport> {
    AuditServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        // The read itself stops at 5 seconds.
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(std::time::Duration::from_secs(10)),
    )
}

async fn list_for_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment: list_audit_events_request::Environment,
    read: &AuditRead,
) -> Result<ListAuditEventsResponse, ConnectError> {
    Ok(client(state, cookie)
        .list_audit_events(ListAuditEventsRequest {
            org_id: org_id.to_owned(),
            environment: Some(environment),
            kinds: read.kinds.iter().map(|kind| (*kind).into()).collect(),
            since: Timestamp {
                seconds: read.since_seconds,
                ..Default::default()
            }
            .into(),
            limit: read.limit,
            cursor: read.cursor.clone(),
            ..Default::default()
        })
        .await?
        .into_owned())
}

pub(crate) async fn list(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
    read: &AuditRead,
) -> Result<ListAuditEventsResponse, ConnectError> {
    list_for_environment(
        state,
        cookie,
        org_id,
        list_audit_events_request::Environment::EnvironmentId(environment_id.to_owned()),
        read,
    )
    .await
}

pub(crate) async fn list_by_name(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_name: &str,
    read: &AuditRead,
) -> Result<ListAuditEventsResponse, ConnectError> {
    list_for_environment(
        state,
        cookie,
        org_id,
        list_audit_events_request::Environment::EnvironmentName(environment_name.to_owned()),
        read,
    )
    .await
}
