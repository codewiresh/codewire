//! OpenTelemetry propagation and zero-secret-leakage tests for `cw-egress`
//! (docs/CONFIGURATION.md, "Tracing"; #5634).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use codewire_egress_policy::BuiltinPolicy;
use codewire_egress_policy::lease::RefusalReason;
use codewire_egress_policy::record::{Destination, EgressRecord, Outcome, PolicyLabel, Transport};
use codewire_network_session::EgressTrust;
use codewire_network_session::hosted::hello::{self, StreamPurpose};
use codewire_proto::codewire::internal::v1::{
    AdmitRequest, EgressRecord as WireRecord, EgressServiceClient,
};
use codewire_server_core::obs::test_support::{SpanCapture, assert_no_secret_in_spans};
use connectrpc::ConnectError;
use connectrpc::client::{BoxFuture, ClientBody, ClientConfig, ClientTransport};
use http::{HeaderMap, Request, Response};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::admission::{Admits, serve};
use crate::admitted::PodEvent;
use crate::leaves::{IssuedLeaves, LeafSigner, Renewal};
use crate::orchestration::{
    Admitted, Assignment, AssignmentError, CallError, Enforcement, Orchestration,
};
use crate::reporter::{Reporter, Reports};

const SYNTHETIC_NODE_TOKEN: &str = "SYNTHETIC_EGRESS_NODE_TOKEN_SECRET";
const SYNTHETIC_GUEST_TOKEN: &str = "SYNTHETIC_EGRESS_GUEST_TOKEN_SECRET";
const SYNTHETIC_CA_CERT: &[u8] = b"SYNTHETIC_EGRESS_CA_CERT_SECRET";
const SYNTHETIC_LEAF_PUBKEY: &[u8] = b"SYNTHETIC_FRONT_DOOR_PUBKEY_SECRET";
const SYNTHETIC_LEAF_CERT: &[u8] = b"SYNTHETIC_FRONT_DOOR_LEAF_CERT_SECRET";
const SYNTHETIC_REFUSED_HOST: &str = "secret-placeholder-target.internal";

#[derive(Clone, Default)]
struct CaptureTransport(Arc<Mutex<Vec<HeaderMap>>>);

impl ClientTransport for CaptureTransport {
    type ResponseBody = connectrpc::client::ClientBody;
    type Error = ConnectError;

    fn send(
        &self,
        request: Request<ClientBody>,
    ) -> BoxFuture<'static, Result<Response<Self::ResponseBody>, Self::Error>> {
        self.0.lock().unwrap().push(request.headers().clone());
        Box::pin(async { Err(ConnectError::unavailable("captured")) })
    }
}

#[tokio::test]
async fn orchestration_calls_propagate_traceparent_only_inside_exported_spans() {
    let capture = SpanCapture::install("codewire-egress").await;

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("node-token");
    std::fs::write(&token_path, SYNTHETIC_NODE_TOKEN).unwrap();

    let orchestration = Orchestration {
        url: "https://orchestration.example:8088".to_owned(),
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        roots: PathBuf::from("/unused"),
        token_path,
    };

    let transport = CaptureTransport::default();
    let config = ClientConfig::new("https://orchestration.example:8088".parse().unwrap());
    let client = EgressServiceClient::new(transport.clone(), config);

    // 1. Outside any exported span (e.g., periodic refresh): no traceparent.
    let opts = orchestration.options_for_test().unwrap();
    let _ = client
        .admit_with_options(AdmitRequest::default(), opts)
        .await;
    {
        let seen = transport.0.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            !seen[0].contains_key("traceparent"),
            "untraced call must not inject traceparent: {:?}",
            seen[0]
        );
    }

    // 2. Inside an exported server span: W3C traceparent matches the span.
    let pod_uid = Uuid::new_v4();
    let span = tracing::debug_span!(
        "egress.admit",
        otel.name = "egress.admit",
        otel.kind = "server",
        %pod_uid,
    );
    async {
        let opts = orchestration.options_for_test().unwrap();
        let _ = client
            .admit_with_options(AdmitRequest::default(), opts)
            .await;
    }
    .instrument(span)
    .await;

    let spans = capture.spans();
    assert_no_secret_in_spans(&spans, &[SYNTHETIC_NODE_TOKEN]);
    let admit_span = spans
        .iter()
        .find(|s| s.name == "egress.admit")
        .expect("egress.admit span exported");
    let seen = transport.0.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let traceparent = seen[1]
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .expect("traced call must inject W3C traceparent");
    assert_eq!(
        traceparent,
        format!("00-{}-{}-01", admit_span.trace_id, admit_span.span_id),
        "injected traceparent must match active egress span"
    );
}

struct FakeAdmits {
    pod_uid: Uuid,
    environment_id: String,
    seen_trace: Arc<Mutex<Option<String>>>,
}

impl Admits for FakeAdmits {
    async fn admit(
        &self,
        _guest_token: &str,
        _peer: IpAddr,
        _purpose: StreamPurpose,
    ) -> Result<Admitted, CallError> {
        *self.seen_trace.lock().unwrap() = codewire_server_core::obs::exported_trace_id();
        let policy = BuiltinPolicy::Locked.compile();
        Ok(Admitted {
            pod_uid: self.pod_uid.to_string(),
            pod_name: "sandbox-egress-test".to_owned(),
            assignment: Ok(Assignment::Bound {
                environment_id: self.environment_id.clone(),
                operation_generation: 1,
                policy: Box::new(crate::orchestration::AssignedPolicy {
                    reference: "locked".to_owned(),
                    revision: 2,
                    policy,
                }),
                platform: Vec::new(),
                interception: Box::new(crate::interception::Interception::Off),
            }),
            trust: EgressTrust::Ca(SYNTHETIC_CA_CERT.to_vec()),
        })
    }

    async fn watch(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _purpose: StreamPurpose,
        _on_change: impl FnMut(Result<Assignment, AssignmentError>) + Send,
    ) -> Result<(), CallError> {
        Ok(())
    }
}

struct NoopReports;

impl Reports for NoopReports {
    async fn enforcement(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _enforcement: &Enforcement,
    ) -> Result<(), CallError> {
        Ok(())
    }

    async fn records(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _records: Vec<WireRecord>,
        _dropped: u64,
    ) -> Result<(), CallError> {
        Ok(())
    }
}

#[tokio::test]
async fn admission_emits_egress_span_carries_trace_context_and_leaks_no_secrets() {
    let capture = SpanCapture::install("codewire-egress").await;

    let pod_uid = Uuid::new_v4();
    let environment_id = Uuid::new_v4().to_string();
    let seen_trace = Arc::new(Mutex::new(None));
    let admits = Arc::new(FakeAdmits {
        pod_uid,
        environment_id: environment_id.clone(),
        seen_trace: Arc::clone(&seen_trace),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (reporter, reporting) = Reporter::start(Arc::new(NoopReports));
    let (tx, mut rx) = mpsc::channel(4);
    let stop = CancellationToken::new();

    let server = tokio::spawn(serve(listener, admits, reporter.clone(), tx, stop.clone()));

    let mut guest = TcpStream::connect(addr).await.unwrap();
    let hello_bytes = hello::GuestHello {
        purpose: StreamPurpose::Workload,
        version: *hello::ACCEPTED_VERSIONS.start(),
        token: zeroize::Zeroizing::new(SYNTHETIC_GUEST_TOKEN.to_owned()),
        nonce: [0x5a; hello::NONCE_LEN],
    }
    .encode()
    .unwrap();
    guest.write_all(&hello_bytes).await.unwrap();
    let mut answer = [0_u8; hello::ADMITTED_ANSWER_LEN];
    guest.read_exact(&mut answer).await.unwrap();

    let admitted = rx.recv().await.expect("stream admitted");
    stop.cancel();
    let _ = server.await;
    drop(admitted.events);
    drop(reporter);
    let _ = reporting.await;

    let spans = capture.spans();
    assert_no_secret_in_spans(
        &spans,
        &[
            SYNTHETIC_GUEST_TOKEN,
            "SYNTHETIC_EGRESS_CA_CERT_SECRET",
            "sandbox-egress-test",
        ],
    );

    let admit_span = spans
        .iter()
        .find(|s| s.name == "egress.admit")
        .unwrap_or_else(|| panic!("missing egress.admit span in {spans:?}"));
    assert_eq!(admit_span.kind, "Server");
    assert_eq!(
        admit_span.attr("pod_uid"),
        Some(pod_uid.to_string().as_str())
    );
    assert_eq!(
        admit_span.attr("environment_id"),
        Some(environment_id.as_str())
    );
    assert_eq!(admit_span.attr("purpose"), Some("workload"));
    assert_eq!(admit_span.attr("outcome"), Some("admitted"));

    // Both orchestration's `Admit` call and `AdmittedStream.trace_context`
    // received the exact trace id of `egress.admit`.
    assert_eq!(
        seen_trace.lock().unwrap().as_deref(),
        Some(admit_span.trace_id.as_str())
    );
    let carried = admitted
        .trace_context
        .traceparent
        .as_deref()
        .expect("AdmittedStream carries traceparent");
    assert!(
        carried.starts_with(&format!("00-{}-", admit_span.trace_id)),
        "carried traceparent {carried} did not match {}",
        admit_span.trace_id
    );
}

struct FakeSigner;

impl LeafSigner for FakeSigner {
    async fn sign(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _public_key: &[u8],
    ) -> Result<IssuedLeaves, CallError> {
        Ok(IssuedLeaves {
            certificates: vec![SYNTHETIC_LEAF_CERT.to_vec()],
            renew_at_unix: 10_000,
        })
    }
}

#[tokio::test]
async fn leaf_signing_and_refusal_reporting_emit_spans_without_leaking_keys_or_hosts() {
    let capture = SpanCapture::install("codewire-egress").await;

    let pod_uid = Uuid::new_v4();
    let renewal = Renewal::new(
        Arc::new(FakeSigner),
        pod_uid.to_string(),
        "sandbox-leaf-pod".to_owned(),
        SYNTHETIC_LEAF_PUBKEY.to_vec(),
        1000,
    );
    let issued = renewal.ask().await.unwrap();
    assert_eq!(issued.certificates.len(), 1);

    // Report a refusal record whose destination is a sensitive hostname:
    // the span must carry only pod_uid and record_count, never the host.
    let (reporter, reporting) = Reporter::start(Arc::new(NoopReports));
    let events = reporter.admit(pod_uid, "sandbox-leaf-pod".to_owned());
    let refusal_span = tracing::debug_span!(
        "egress.report_refusals",
        otel.name = "egress.report_refusals",
        otel.kind = "producer",
        %pod_uid,
        record_count = 1_usize,
        dropped_count = 0_u64,
    );
    let policy = BuiltinPolicy::Locked.compile();
    let record = EgressRecord {
        destination: Destination::Name(SYNTHETIC_REFUSED_HOST.to_owned()),
        address: None,
        transport: Transport::Tcp { port: 443 },
        outcome: Outcome::Refused(RefusalReason::NameNotAllowed),
        policy: PolicyLabel {
            name: "locked".to_owned(),
            revision: 1,
            digest: policy.digest(),
        },
        first_seen_unix_ms: 1000,
        last_seen_unix_ms: 1000,
        count: 1,
    };
    async {
        assert!(
            events
                .send(PodEvent::Records {
                    records: vec![record],
                    dropped: 0,
                })
                .await
        );
        assert!(events.send(PodEvent::Ended { moved: false }).await);
    }
    .instrument(refusal_span)
    .await;
    drop(events);
    drop(reporter);
    let _ = reporting.await;

    let spans = capture.spans();
    assert_no_secret_in_spans(
        &spans,
        &[
            "SYNTHETIC_FRONT_DOOR_PUBKEY_SECRET",
            "SYNTHETIC_FRONT_DOOR_LEAF_CERT_SECRET",
            SYNTHETIC_REFUSED_HOST,
        ],
    );

    let leaf_span = spans
        .iter()
        .find(|s| s.name == "egress.sign_leaves")
        .unwrap_or_else(|| panic!("missing egress.sign_leaves in {spans:?}"));
    assert_eq!(leaf_span.kind, "Producer");
    assert_eq!(leaf_span.attr("leaves"), Some("1"));
    assert_eq!(leaf_span.attr("outcome"), Some("signed"));

    let report_span = spans
        .iter()
        .find(|s| s.name == "egress.report_refusals")
        .unwrap_or_else(|| panic!("missing egress.report_refusals in {spans:?}"));
    let flush_span = spans
        .iter()
        .find(|s| s.name == "egress.flush_records")
        .unwrap_or_else(|| panic!("missing egress.flush_records in {spans:?}"));
    assert_eq!(
        flush_span.trace_id, report_span.trace_id,
        "reporter flush must continue egress.report_refusals trace"
    );
    assert_eq!(flush_span.attr("record_count"), Some("1"));
}
