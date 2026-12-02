//! End-to-end span tests for proxied credential requests on the bridge
//! (docs/CONFIGURATION.md, "Tracing"; #5634).

use async_trait::async_trait;
use bytes::Bytes;
use codewire_daemon_proto::codewire::bridge::v1;
use codewire_server_core::obs::test_support::{SpanCapture, assert_no_secret_in_spans};
use futures::stream;
use http::{HeaderMap, StatusCode};
use tokio::sync::mpsc;

use super::{
    BrokerBridgeError, BrokerRequestExecutor, CredentialBridgeResponseSink, serve_request,
};
use crate::{BrokerHttpResponse, BrokerRequestError, timing};

struct SyntheticExecutor;

#[async_trait]
impl BrokerRequestExecutor for SyntheticExecutor {
    async fn execute_request(
        &self,
        _request: v1::CredentialBridgeRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        timing::timed(timing::Phase::Authority, async {}).await;
        timing::timed(timing::Phase::Unwrap, async {}).await;
        timing::timed(timing::Phase::Provider, async {}).await;
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-upstream-echo",
            http::HeaderValue::from_static("SYNTHETIC_RESPONSE_SECRET"),
        );
        Ok(BrokerHttpResponse::new(
            StatusCode::CREATED,
            headers,
            Box::pin(stream::once(async {
                Ok(Bytes::from_static(b"SYNTHETIC_RESPONSE_BODY_SECRET"))
            })),
        ))
    }
}

#[derive(Clone)]
struct Sink(mpsc::UnboundedSender<v1::credential_bridge_host_message::Payload>);

#[async_trait]
impl CredentialBridgeResponseSink for Sink {
    async fn send(
        &self,
        payload: v1::credential_bridge_host_message::Payload,
    ) -> Result<(), BrokerBridgeError> {
        self.0
            .send(payload)
            .map_err(|_| BrokerBridgeError::Unavailable)
    }
}

#[tokio::test]
async fn proxied_request_emits_phase_spans_with_zero_secret_leakage() {
    let capture = SpanCapture::install("codewire-credential-service").await;

    let request_id = uuid::Uuid::new_v4().to_string();
    let request = v1::CredentialBridgeRequest {
        request_id: request_id.clone(),
        capability_slot: "anthropic".to_owned(),
        route: "anthropic-api".to_owned(),
        method: "POST".to_owned(),
        path: "/v1/messages".to_owned(),
        query: "api_key=SYNTHETIC_QUERY_SECRET".to_owned(),
        intercepted_host: "secret-placeholder-target.internal".to_owned(),
        headers: vec![v1::CredentialHttpHeader {
            name: "authorization".to_owned(),
            value: b"Bearer SYNTHETIC_PLACEHOLDER_TOKEN_XYZ".to_vec(),
        }],
        body: b"SYNTHETIC_PROMPT_USER_BODY_SECRET".to_vec(),
        ..Default::default()
    };

    let (tx, mut rx) = mpsc::unbounded_channel();
    serve_request(&SyntheticExecutor, &Sink(tx), &request_id, request, None)
        .await
        .expect("serve_request succeeds");
    // Drain sent frames to confirm response completed.
    let mut saw_start = false;
    while let Ok(frame) = rx.try_recv() {
        if matches!(
            frame,
            v1::credential_bridge_host_message::Payload::ResponseStart(_)
        ) {
            saw_start = true;
        }
    }
    assert!(saw_start);

    let spans = capture.spans();
    assert_no_secret_in_spans(
        &spans,
        &[
            "SYNTHETIC_QUERY_SECRET",
            "SYNTHETIC_PLACEHOLDER_TOKEN_XYZ",
            "SYNTHETIC_PROMPT_USER_BODY_SECRET",
            "SYNTHETIC_RESPONSE_SECRET",
            "SYNTHETIC_RESPONSE_BODY_SECRET",
            "secret-placeholder-target.internal",
        ],
    );

    let root = spans
        .iter()
        .find(|s| s.name == "credential_broker.proxy_request")
        .expect("credential_broker.proxy_request span exported");
    assert_eq!(root.kind, "Server");
    assert_eq!(root.attr("request_id"), Some(request_id.as_str()));
    assert_eq!(root.attr("slot"), Some("anthropic"));
    assert_eq!(root.attr("route"), Some("anthropic-api"));
    assert_eq!(root.attr("outcome"), Some("response"));
    assert_eq!(root.attr("http.response.status_code"), Some("201"));

    for phase_name in ["broker.authority", "broker.unwrap", "broker.provider"] {
        let child = spans
            .iter()
            .find(|s| s.name == phase_name)
            .unwrap_or_else(|| panic!("missing {phase_name} in {spans:?}"));
        assert_eq!(child.trace_id, root.trace_id);
        assert_eq!(child.parent_span_id, root.span_id);
    }
}
