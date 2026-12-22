//! Tests for hosted Mesh's live Dial session revocation fence and relay (#3586).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use codewire_proto::codewire::internal::v1::{
    CredentialRevocationKind, CredentialRevocationRow, MeshAuthorizationContext,
    MeshAuthorizationCredentialKind, MeshAuthorizationPrincipalKind, MeshAuthorizationService,
    MeshCarriedAdmission, MeshCarriedCredentialKind, MeshCoordinateHello, MeshCoordinateRole,
    MeshCoordinatorServiceClient, MeshCoordinatorServiceCoordinateRequest, MeshRevocationService,
    ResolveMeshAuthorizationRequest, ResolveMeshAuthorizationResponse, RevocationLogSync,
    WatchCredentialRevocationsRequest, WatchCredentialRevocationsResponse,
    mesh_coordinator_service_coordinate_request, mesh_coordinator_service_coordinate_response,
    watch_credential_revocations_response,
};
use codewire_proto::codewire::v1::OrgRole;
use codewire_server_core::connect::InternalServiceLayer;
use codewire_server_core::http::AppBuilder;
use codewire_server_core::internal_hmac::derive_internal_hmac_secret;
use codewire_server_core::revocation::Revocation;
use connectrpc::client::{ClientConfig, ClientTransport, HttpClient};
use connectrpc::{
    ConnectError, ErrorCode, RequestContext, ServiceRequest, ServiceResult, ServiceStream,
};
use tokio::sync::mpsc;

use super::*;
use crate::config::{Config, MeshAuthorizationConfig};
use crate::mesh_authorization::FORWARDED_AUTHORIZATION_HEADER;
use crate::mesh_coordinate::recheck_store;
use crate::server::{AppState, router_from_state};
use crate::store::{MemoryStore, MeshStore, NETWORK_ROLE_MEMBER, NetworkMember};

const SECRET: &str = "mesh-revocation-relay-test-secret";
const ORG: &str = "org-mesh-revocation";
const NETWORK: &str = "net-mesh-revocation";
const USER_A: &str = "user-mesh-a";
const USER_B: &str = "user-mesh-b";
const KEY_A: &str = "key-mesh-a";
const KEY_B: &str = "key-mesh-b";

fn carried_api_key(user_id: &str, key_id: &str, through: i64) -> MeshCarriedAdmission {
    MeshCarriedAdmission {
        user_id: user_id.to_owned(),
        org_id: ORG.to_owned(),
        credential_kind: MeshCarriedCredentialKind::ApiKey.into(),
        authority_id: key_id.to_owned(),
        client_id: String::new(),
        through,
        ..Default::default()
    }
}

#[tokio::test]
async fn carried_position_bounds_and_lookback_enforce_fail_closed() {
    let fence = MeshRevocationFence::with_ahead_wait(Duration::from_millis(50));

    // Unsynced fence refuses as unavailable.
    assert_eq!(
        fence
            .admit_carried(&carried_api_key(USER_A, KEY_A, 0))
            .await
            .err(),
        Some(AdmitCarriedError::Unavailable)
    );

    // Sync with retained rows [10..=20], including an older revocation of USER_A at seq 15.
    fence.apply_row(&CredentialRevocationRow {
        seq: 15,
        kind: CredentialRevocationKind::User.into(),
        authority_id: USER_A.to_owned(),
        user_id: USER_A.to_owned(),
        org_id: String::new(),
        ..Default::default()
    });
    fence.apply_sync(&RevocationLogSync {
        oldest_seq: 10,
        newest_seq: 20,
        through: 20,
        retention_gap: false,
        ..Default::default()
    });

    // Stale position (< oldest_seq - 1 = 9) is refused immediately.
    assert_eq!(
        fence
            .admit_carried(&carried_api_key(USER_B, KEY_B, 8))
            .await
            .err(),
        Some(AdmitCarriedError::Refused)
    );
    // Position beyond newest_seq (21 > 20) is refused after ahead_wait expires.
    assert_eq!(
        fence
            .admit_carried(&carried_api_key(USER_B, KEY_B, 21))
            .await
            .err(),
        Some(AdmitCarriedError::Refused)
    );
    // Carried before seq 15 sees USER_A's revocation at seq 15 and is refused.
    assert_eq!(
        fence
            .admit_carried(&carried_api_key(USER_A, KEY_A, 14))
            .await
            .err(),
        Some(AdmitCarriedError::Refused)
    );
    // Carried at or after seq 15 (e.g. re-enabled user) is admitted!
    let mut watch_a = fence
        .admit_carried(&carried_api_key(USER_A, KEY_A, 15))
        .await
        .expect("re-enabled user admitted after seq 15");
    // Unrelated USER_B at seq 14 is also admitted.
    let mut watch_b = fence
        .admit_carried(&carried_api_key(USER_B, KEY_B, 14))
        .await
        .expect("unrelated user admitted");

    // Live organization membership removal for USER_A at seq 21 ends only USER_A.
    fence.apply_row(&CredentialRevocationRow {
        seq: 21,
        kind: CredentialRevocationKind::Membership.into(),
        authority_id: ORG.to_owned(),
        user_id: USER_A.to_owned(),
        org_id: ORG.to_owned(),
        ..Default::default()
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), watch_a.ended())
            .await
            .expect("user A ended"),
        DialEnd::Revoked(Revocation::Membership)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watch_b.ended())
            .await
            .is_err(),
        "user B must remain open when user A loses membership"
    );

    // Retention gap on reconnect ends every live Dial session and resets any
    // stale eviction floor so a reset onto lower sequence numbers admits again.
    {
        let mut guard = fence.state.lock().unwrap();
        guard.evicted_before = 500;
    }
    fence.apply_sync(&RevocationLogSync {
        oldest_seq: 100,
        newest_seq: 120,
        through: 120,
        retention_gap: true,
        ..Default::default()
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), watch_b.ended())
            .await
            .expect("user B ended on retention gap"),
        DialEnd::RetentionGap
    );
    let _post_reset = fence
        .admit_carried(&carried_api_key(USER_B, KEY_B, 120))
        .await
        .expect("evicted_before reset lets post-gap admissions succeed");

    // While disconnected, a carried position ahead of our last synced head is
    // Unavailable (503) rather than a hard authentication Refused (401).
    fence.set_disconnected();
    assert_eq!(
        fence
            .admit_carried(&carried_api_key(USER_B, KEY_B, 125))
            .await
            .err(),
        Some(AdmitCarriedError::Unavailable)
    );
}

#[test]
fn relay_retry_policy_rotates_without_sleep_and_backs_off_on_unhealthy_eof() {
    let (delay, next) = next_retry_delay(&Ok(StreamOutcome::Rotated), CONNECT_RETRY_MAX);
    assert_eq!(delay, None, "planned rotation reconnects immediately");
    assert_eq!(next, CONNECT_RETRY_MIN);

    let (delay, next) = next_retry_delay(
        &Ok(StreamOutcome::Ended { healthy: false }),
        CONNECT_RETRY_MIN,
    );
    assert_eq!(
        delay,
        Some(CONNECT_RETRY_MIN),
        "immediate post-sync EOF sleeps instead of hot-spinning"
    );
    assert_eq!(next, CONNECT_RETRY_MIN * 2);

    let (delay, next) = next_retry_delay(
        &Ok(StreamOutcome::Ended { healthy: true }),
        CONNECT_RETRY_MAX,
    );
    assert_eq!(delay, Some(CONNECT_RETRY_MIN));
    assert_eq!(next, CONNECT_RETRY_MIN);

    let (delay, next) = next_retry_delay(&Err(("boom".to_owned(), true)), CONNECT_RETRY_MAX);
    assert_eq!(delay, Some(CONNECT_RETRY_MIN));
    assert_eq!(next, CONNECT_RETRY_MIN);
}

struct FakeOrchestration {
    /// Each incoming WatchCredentialRevocations stream gets a sender from this queue.
    relay_streams:
        Mutex<Vec<mpsc::UnboundedSender<Result<WatchCredentialRevocationsResponse, ConnectError>>>>,
    seen_after_seqs: Mutex<Vec<i64>>,
    current_through: Mutex<i64>,
}

impl FakeOrchestration {
    fn new() -> Self {
        Self {
            relay_streams: Mutex::new(Vec::new()),
            seen_after_seqs: Mutex::new(Vec::new()),
            current_through: Mutex::new(0),
        }
    }

    fn send(&self, event: watch_credential_revocations_response::Event) {
        let streams = self.relay_streams.lock().unwrap();
        for tx in streams.iter() {
            let _ = tx.send(Ok(WatchCredentialRevocationsResponse {
                event: Some(event.clone()),
                ..Default::default()
            }));
        }
    }

    fn drop_streams(&self) {
        self.relay_streams.lock().unwrap().clear();
    }
}

#[allow(refining_impl_trait)]
impl MeshAuthorizationService for FakeOrchestration {
    async fn resolve_mesh_authorization(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ResolveMeshAuthorizationRequest>,
    ) -> ServiceResult<ResolveMeshAuthorizationResponse> {
        let raw = ctx
            .headers()
            .get(FORWARDED_AUTHORIZATION_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(v)
                    .ok()
            })
            .and_then(|b| String::from_utf8(b).ok());
        let through = *self.current_through.lock().unwrap();
        let (user_id, key_id) = match raw.as_deref() {
            Some("Bearer cw_user_a") => (USER_A, KEY_A),
            Some("Bearer cw_user_b") => (USER_B, KEY_B),
            _ => return Err(ConnectError::unauthenticated("unknown token")),
        };
        connectrpc::Response::ok(ResolveMeshAuthorizationResponse {
            context: Some(MeshAuthorizationContext {
                principal_id: user_id.to_owned(),
                principal_kind: MeshAuthorizationPrincipalKind::User.into(),
                org_id: request.view().org_id.to_owned(),
                role: OrgRole::Member.into(),
                credential_kind: MeshAuthorizationCredentialKind::ApiKey.into(),
                carried_admission: Some(carried_api_key(user_id, key_id, through)).into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
    }
}

#[allow(refining_impl_trait)]
impl MeshRevocationService for FakeOrchestration {
    async fn watch_credential_revocations(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, WatchCredentialRevocationsRequest>,
    ) -> ServiceResult<ServiceStream<WatchCredentialRevocationsResponse>> {
        self.seen_after_seqs
            .lock()
            .unwrap()
            .push(request.view().after_seq);
        let (tx, rx) = mpsc::unbounded_channel();
        let through = *self.current_through.lock().unwrap();
        let _ = tx.send(Ok(WatchCredentialRevocationsResponse {
            event: Some(watch_credential_revocations_response::Event::Sync(
                Box::new(RevocationLogSync {
                    oldest_seq: if through > 0 { 1 } else { 0 },
                    newest_seq: through,
                    through,
                    retention_gap: false,
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }));
        self.relay_streams.lock().unwrap().push(tx);
        let output = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        connectrpc::Response::stream_ok(output)
    }
}

async fn open_dial(
    addr: std::net::SocketAddr,
    bearer: &str,
) -> connectrpc::client::BidiStream<
    <HttpClient as ClientTransport>::ResponseBody,
    MeshCoordinatorServiceCoordinateRequest,
    codewire_proto::codewire::internal::v1::MeshCoordinatorServiceCoordinateResponseView<'static>,
> {
    let config = ClientConfig::new(format!("http://{addr}").parse().unwrap())
        .with_default_header(AUTHORIZATION, bearer);
    let client = MeshCoordinatorServiceClient::new(HttpClient::plaintext_http2_only(), config);
    let mut stream = client.coordinate().await.unwrap();
    stream
        .send(MeshCoordinatorServiceCoordinateRequest {
            msg: Some(mesh_coordinator_service_coordinate_request::Msg::Hello(
                Box::new(MeshCoordinateHello {
                    org_id: ORG.to_owned(),
                    network_id: NETWORK.to_owned(),
                    role: MeshCoordinateRole::Dial.into(),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        })
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("dial response timed out")
        .expect("dial admitted")
        .expect("derp map frame")
        .to_owned_message();
    assert!(matches!(
        first.msg,
        Some(mesh_coordinator_service_coordinate_response::Msg::DerpMap(
            _
        ))
    ));
    stream
}

#[tokio::test]
async fn live_dial_session_ends_on_relayed_revocation_and_survives_other_user_or_outage() {
    let fake = Arc::new(FakeOrchestration::new());
    let pki = codewire_tls::test_support::SyntheticPki::new("localhost");
    let derived_key = derive_internal_hmac_secret(SECRET, MESH_REVOCATION_HMAC_LABEL).unwrap();
    let revocation_layer = InternalServiceLayer::new(
        derived_key,
        MESH_REVOCATION_CALLER,
        [MESH_REVOCATION_METHOD],
    );
    let orchestration = AppBuilder::new("fake-orchestration")
        .with_connect_routes(connectrpc::Router::new().add_service::<
            FakeOrchestration,
            codewire_proto::codewire::internal::v1::MeshAuthorizationServiceRegisterMarker,
        >(Arc::clone(&fake)))
        .with_connect_routes_internal_service(
            connectrpc::Router::new().add_service::<
                FakeOrchestration,
                codewire_proto::codewire::internal::v1::MeshRevocationServiceRegisterMarker,
            >(Arc::clone(&fake)),
            revocation_layer,
        )
        .into_router();
    let orchestration_addr = pki.serve(orchestration).await;

    let store = Arc::new(MemoryStore::new());
    store
        .network_create_with_owner(NETWORK, ORG, USER_A, time::OffsetDateTime::now_utc())
        .await
        .unwrap();
    store
        .network_member_upsert(NetworkMember {
            network_id: NETWORK.to_owned(),
            subject: USER_B.to_owned(),
            role: NETWORK_ROLE_MEMBER.to_owned(),
            created_at: time::OffsetDateTime::now_utc(),
            created_by: USER_A.to_owned(),
        })
        .await
        .unwrap();

    let auth_cfg = MeshAuthorizationConfig::for_test(
        &format!("https://localhost:{}", orchestration_addr.port()),
        SECRET,
        &pki.roots,
    );
    let config = Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        base_url: "http://mesh.test".to_owned(),
        derp_url: None,
        derp_regions: Vec::new(),
        stun_servers: Vec::new(),
        database_url: None,
        mesh_authorization: Some(auth_cfg.clone()),
        derp_verify_addr: None,
        internal_tls: None,
        local_authorization: None,
        nats: None,
    };
    let state = AppState::new(config, store.clone());
    let fence = state.revocations.clone().expect("hosted Mesh has fence");
    let relay_task = fence.spawn_relay(&auth_cfg).expect("relay spawned");

    // Wait for initial relay sync over TLS + derived HMAC.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fake.seen_after_seqs.lock().unwrap().is_empty() && relay_metric().get() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("relay connected and synced");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mesh_addr = listener.local_addr().unwrap();
    let mesh_server = tokio::spawn(codewire_server_core::serve_with_listener(
        router_from_state(state.clone()),
        listener,
    ));

    let mut dial_a = open_dial(mesh_addr, "Bearer cw_user_a").await;
    let mut dial_b = open_dial(mesh_addr, "Bearer cw_user_b").await;

    // 1. Revoke USER_A's API key via the relay: dial_a ends with permission_denied,
    //    dial_b stays open.
    *fake.current_through.lock().unwrap() = 1;
    fake.send(watch_credential_revocations_response::Event::Row(Box::new(
        CredentialRevocationRow {
            seq: 1,
            kind: CredentialRevocationKind::ApiKey.into(),
            authority_id: KEY_A.to_owned(),
            user_id: USER_A.to_owned(),
            org_id: String::new(),
            ..Default::default()
        },
    )));
    fake.send(watch_credential_revocations_response::Event::Sync(
        Box::new(RevocationLogSync {
            oldest_seq: 1,
            newest_seq: 1,
            through: 1,
            retention_gap: false,
            ..Default::default()
        }),
    ));

    let ended_a = tokio::time::timeout(Duration::from_secs(5), dial_a.message())
        .await
        .expect("dial_a ended")
        .expect_err("dial_a closed with error");
    assert_eq!(ended_a.code, ErrorCode::PermissionDenied);
    assert_eq!(ended_a.message.as_deref(), Some("access revoked"));

    assert!(
        tokio::time::timeout(Duration::from_millis(100), dial_b.message())
            .await
            .is_err(),
        "dial_b must remain open when user A's key is revoked"
    );

    // 2. Relay outage: drop the relay stream; dial_b stays open and the relay
    //    reconnects resuming from after_seq = 1.
    fake.drop_streams();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fake.seen_after_seqs.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("relay reconnected");
    assert_eq!(fake.seen_after_seqs.lock().unwrap()[1], 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), dial_b.message())
            .await
            .is_err(),
        "dial_b must survive a relay reconnect without a retention gap"
    );

    // 3. Organization deletion ends dial_b with ORGANIZATION_DELETING.
    *fake.current_through.lock().unwrap() = 2;
    fake.send(watch_credential_revocations_response::Event::Row(Box::new(
        CredentialRevocationRow {
            seq: 2,
            kind: CredentialRevocationKind::Organization.into(),
            authority_id: ORG.to_owned(),
            user_id: String::new(),
            org_id: ORG.to_owned(),
            ..Default::default()
        },
    )));
    let ended_b = tokio::time::timeout(Duration::from_secs(5), dial_b.message())
        .await
        .expect("dial_b ended on org deletion")
        .expect_err("dial_b closed with org deleting error");
    assert_eq!(ended_b.code, ErrorCode::FailedPrecondition);
    assert_eq!(
        ended_b.message.as_deref(),
        Some(codewire_server_core::org::ORGANIZATION_DELETING)
    );

    // 4. Removing a member from the Mesh network ends their live Dial session.
    *fake.current_through.lock().unwrap() = 2;
    fake.send(watch_credential_revocations_response::Event::Sync(
        Box::new(RevocationLogSync {
            oldest_seq: 1,
            newest_seq: 2,
            through: 2,
            retention_gap: false,
            ..Default::default()
        }),
    ));
    let mut dial_b2 = open_dial(mesh_addr, "Bearer cw_user_b").await;
    store
        .network_member_upsert(NetworkMember {
            network_id: NETWORK.to_owned(),
            subject: USER_B.to_owned(),
            role: "removed".to_owned(),
            created_at: time::OffsetDateTime::now_utc(),
            created_by: USER_A.to_owned(),
        })
        .await
        .unwrap();
    recheck_store(&state).await;
    let closed = tokio::time::timeout(Duration::from_secs(5), dial_b2.message())
        .await
        .expect("dial_b2 closed after network member removal")
        .expect("clean close");
    assert!(closed.is_none());

    relay_task.abort();
    mesh_server.abort();
}
