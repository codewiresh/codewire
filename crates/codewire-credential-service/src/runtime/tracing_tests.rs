//! Integration tests for W3C `traceparent` propagation and zero secret
//! leakage across `codewire-credential-service`'s private gRPC broker listener
//! and public HTTP/Connect listener (docs/CONFIGURATION.md, "Tracing"; #5634).

use std::sync::Arc;

use async_trait::async_trait;
use codewire_access::builtin_provider_catalog;
use codewire_credential_broker::platform::bridge::{
    InterceptionCaError, InterceptionCas, LeafRequest, PlatformBridgeAuthenticationError,
    PlatformBridgeAuthenticator, PlatformCredentialBridgeService, RelayCaller, SignedLeaf,
};
use codewire_credential_broker::platform::{
    PlatformRuntimeAuthority, PlatformRuntimeError, PlatformRuntimeSession,
};
use codewire_credential_broker::{
    BrokerUpstreamError, BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport,
};
use codewire_daemon_proto::broker::v1::EnsureInterceptionCaRequest;
use codewire_daemon_proto::broker::v1::credential_broker_service_client::CredentialBrokerServiceClient;
use codewire_platform_credentials::{PlatformAccessProfileStore, PlatformCredentialStore};
use codewire_protected_store::secret_envelope::TestKekProvider;
use codewire_server_core::http::{AppBuilder, TRACE_ID_HEADER, grpc_request_trace_layer};
use codewire_server_core::obs::test_support::{SpanCapture, assert_no_secret_in_spans};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tonic::metadata::{MetadataMap, MetadataValue};
use uuid::Uuid;

const SYNTHETIC_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const SYNTHETIC_PARENT_SPAN_ID: &str = "00f067aa0ba902b7";
const SYNTHETIC_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const SYNTHETIC_RELAY_BEARER: &str = "SYNTHETIC_RELAY_JWT_SECRET_9999";
const SYNTHETIC_CA_BYTES: &[u8] = b"SYNTHETIC_CA_CERT_MATERIAL_BYTES";

struct DummyAuthority;

#[async_trait]
impl PlatformRuntimeAuthority for DummyAuthority {
    async fn current_session(&self) -> Result<PlatformRuntimeSession, PlatformRuntimeError> {
        Err(PlatformRuntimeError::Denied)
    }
}

struct RelayAuth {
    relay_pod_uid: Uuid,
}

#[async_trait]
impl PlatformBridgeAuthenticator for RelayAuth {
    type Authority = DummyAuthority;

    async fn authenticate(
        &self,
        _metadata: &MetadataMap,
    ) -> Result<Arc<Self::Authority>, PlatformBridgeAuthenticationError> {
        Err(PlatformBridgeAuthenticationError::Denied)
    }

    async fn authenticate_relay(
        &self,
        metadata: &MetadataMap,
    ) -> Result<RelayCaller, PlatformBridgeAuthenticationError> {
        let auth = metadata
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or(PlatformBridgeAuthenticationError::Unauthenticated)?;
        if auth != format!("Bearer {SYNTHETIC_RELAY_BEARER}") {
            return Err(PlatformBridgeAuthenticationError::Unauthenticated);
        }
        Ok(RelayCaller {
            pod_uid: self.relay_pod_uid,
        })
    }
}

#[derive(Clone)]
struct UnusedUpstream;

#[async_trait]
impl BrokerUpstreamTransport for UnusedUpstream {
    async fn execute(
        &self,
        _request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        Err(BrokerUpstreamError::Connect)
    }
}

struct FakeInterceptionCas;

#[async_trait]
impl InterceptionCas for FakeInterceptionCas {
    async fn ensure(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
    ) -> Result<Vec<u8>, InterceptionCaError> {
        Ok(SYNTHETIC_CA_BYTES.to_vec())
    }

    async fn sign(&self, _request: LeafRequest<'_>) -> Result<SignedLeaf, InterceptionCaError> {
        Err(InterceptionCaError::Unavailable)
    }
}

#[tokio::test]
async fn private_grpc_broker_continues_traceparent_and_leaks_no_secrets() {
    let capture = SpanCapture::install("codewire-credential-service").await;

    let pool = PgPool::connect_lazy("postgres://unused@127.0.0.1:1/unused").unwrap();
    let store = Arc::new(PlatformCredentialStore::new(
        pool.clone(),
        Arc::new(TestKekProvider),
        builtin_provider_catalog(),
    ));
    let bridge = PlatformCredentialBridgeService::new(
        Arc::new(RelayAuth {
            relay_pod_uid: Uuid::new_v4(),
        }),
        store,
        PlatformAccessProfileStore::new(pool, builtin_provider_catalog()),
        UnusedUpstream,
    )
    .with_interception_cas(Arc::new(FakeInterceptionCas))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async move {
        let accepted = listener.accept().await.map(|(stream, _)| stream);
        Some((accepted, listener))
    });
    let server = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .layer(grpc_request_trace_layer())
            .add_service(bridge.into_server())
            .serve_with_incoming(incoming)
            .await;
    });

    let endpoint = format!("http://{addr}");
    let mut client = CredentialBrokerServiceClient::connect(endpoint)
        .await
        .unwrap();
    let pod_uid = Uuid::new_v4();
    let mut request = tonic::Request::new(EnsureInterceptionCaRequest {
        pod_uid: pod_uid.to_string(),
        pod_name: "sandbox-synthetic-pod".to_owned(),
    });
    request.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {SYNTHETIC_RELAY_BEARER}")).unwrap(),
    );
    request.metadata_mut().insert(
        "traceparent",
        MetadataValue::from_static(SYNTHETIC_TRACEPARENT),
    );

    let response = client.ensure_interception_ca(request).await.unwrap();
    assert_eq!(
        response
            .metadata()
            .get(TRACE_ID_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some(SYNTHETIC_TRACE_ID),
        "gRPC response must echo the server's trace id header"
    );
    assert_eq!(response.into_inner().ca_certificate_der, SYNTHETIC_CA_BYTES);

    server.abort();
    let _ = server.await;

    let spans = capture.spans();
    assert_no_secret_in_spans(
        &spans,
        &[
            SYNTHETIC_RELAY_BEARER,
            "SYNTHETIC_CA_CERT_MATERIAL_BYTES",
            "sandbox-synthetic-pod",
        ],
    );

    let rpc_span = spans
        .iter()
        .find(|s| s.name == "POST /broker.v1.CredentialBrokerService/EnsureInterceptionCa")
        .unwrap_or_else(|| panic!("missing gRPC server span in {spans:?}"));
    assert_eq!(rpc_span.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(rpc_span.parent_span_id, SYNTHETIC_PARENT_SPAN_ID);

    let child = spans
        .iter()
        .find(|s| s.name == "credential_broker.ensure_interception_ca")
        .unwrap_or_else(|| panic!("missing broker child span in {spans:?}"));
    assert_eq!(child.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(child.parent_span_id, rpc_span.span_id);
    assert_eq!(child.attr("pod_uid"), Some(pod_uid.to_string().as_str()));
}

#[tokio::test]
async fn public_http_listener_continues_traceparent_and_strips_query_secrets() {
    let capture = SpanCapture::install("codewire-credential-service").await;

    let app = AppBuilder::new("codewire-credential-service")
        .with_routes(axum::Router::new().route(
            "/api/v1/github/oauth/callback",
            axum::routing::get(|| async { http::StatusCode::NO_CONTENT }),
        ))
        .into_router();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let response = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/github/oauth/callback?code=SYNTHETIC_OAUTH_CODE_SECRET&state=SYNTHETIC_STATE_SECRET"
        ))
        .header("traceparent", SYNTHETIC_TRACEPARENT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        response
            .headers()
            .get(TRACE_ID_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some(SYNTHETIC_TRACE_ID)
    );

    server.abort();
    let _ = server.await;

    let spans = capture.spans();
    assert_no_secret_in_spans(
        &spans,
        &["SYNTHETIC_OAUTH_CODE_SECRET", "SYNTHETIC_STATE_SECRET"],
    );
    let server_span = spans
        .iter()
        .find(|s| s.name == "GET /api/v1/github/oauth/callback")
        .unwrap_or_else(|| panic!("missing public HTTP span in {spans:?}"));
    assert_eq!(server_span.trace_id, SYNTHETIC_TRACE_ID);
    assert_eq!(server_span.parent_span_id, SYNTHETIC_PARENT_SPAN_ID);
}
