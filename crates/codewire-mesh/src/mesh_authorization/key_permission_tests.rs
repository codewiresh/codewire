//! Hosted Mesh checks a product API key's permissions against the Connect
//! auth layer's method table (`docs/dev/AUTH-POLICY.md`, "API key
//! permissions and expiry"): Mesh against a scripted orchestration that
//! answers each test credential with its kind and permissions.

use std::sync::Arc;
use std::time::Duration;

use codewire_proto::codewire::internal::v1::{
    MeshAuthorizationService, MeshCarriedAdmission, MeshCarriedCredentialKind, MeshCoordinateHello,
    MeshCoordinateRole, MeshCoordinatorServiceClient, MeshCoordinatorServiceCoordinateRequest,
    ResolveMeshAuthorizationRequest, ResolveMeshAuthorizationResponse, RevocationLogSync,
    mesh_coordinator_service_coordinate_request, mesh_coordinator_service_coordinate_response,
};
use codewire_proto::codewire::v1::{
    ApiKeyPermissionList, CreateMeshNetworkRequest, GetMeshKeyValueRequest,
    ListMeshNetworksRequest, MeshKeyValueServiceClient, MeshNetworkServiceClient,
};
use codewire_server_core::auth::ApiKeyPermission;
use codewire_server_core::http::AppBuilder;
use connectrpc::client::{ClientConfig, HttpClient};
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};

use super::*;
use crate::config::{Config, MeshAuthorizationConfig};
use crate::server::AppState;
use crate::store::{MemoryStore, MeshStore};

const SECRET: &str = "synthetic-internal-secret";
const ORG: &str = "org-key-permissions";
const NETWORK: &str = "network-key-permissions";
const OWNER: &str = "user-owner";
const NAMESPACE: &str = "settings";
const KEY: &str = "region";

/// A credential the scripted orchestration knows. Every one is the
/// network's owner, so only the key's permissions decide.
#[derive(Clone, Copy, Debug)]
enum Caller {
    /// A key made with no permissions.
    NoPermissions,
    /// A key with `manage:mesh` only.
    ManageMesh,
    /// A key made before permissions existed: orchestration lists them all.
    Every,
    /// A key whose context carries no permissions field.
    Absent,
    /// A browser session.
    Session,
}

impl Caller {
    fn header(self) -> (axum::http::HeaderName, String) {
        let bearer = |key: &str| (AUTHORIZATION, format!("Bearer {key}"));
        match self {
            Self::NoPermissions => bearer("cw_none"),
            Self::ManageMesh => bearer("cw_mesh"),
            Self::Every => bearer("cw_every"),
            Self::Absent => bearer("cw_absent"),
            Self::Session => (COOKIE, format!("{SESSION_COOKIE_NAME}=session-owner")),
        }
    }
}

struct Authorization;

#[allow(refining_impl_trait)]
impl MeshAuthorizationService for Authorization {
    async fn resolve_mesh_authorization(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ResolveMeshAuthorizationRequest>,
    ) -> ServiceResult<ResolveMeshAuthorizationResponse> {
        let forwarded = |header: &str| {
            let value = ctx.headers().get(header)?.to_str().ok()?;
            let raw = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(value)
                .ok()?;
            String::from_utf8(raw).ok()
        };
        let session = forwarded(FORWARDED_SESSION_HEADER);
        let authorization = forwarded(FORWARDED_AUTHORIZATION_HEADER);
        let every = ApiKeyPermission::ALL.map(ApiKeyPermission::as_str);
        let (credential_kind, permissions): (_, Option<&[&str]>) =
            match (session.as_deref(), authorization.as_deref()) {
                (Some("session-owner"), None) => {
                    (MeshAuthorizationCredentialKind::SessionCookie, None)
                }
                (None, Some("Bearer cw_none")) => {
                    (MeshAuthorizationCredentialKind::ApiKey, Some(&[]))
                }
                (None, Some("Bearer cw_mesh")) => (
                    MeshAuthorizationCredentialKind::ApiKey,
                    Some(&["manage:mesh"]),
                ),
                (None, Some("Bearer cw_every")) => {
                    (MeshAuthorizationCredentialKind::ApiKey, Some(&every))
                }
                (None, Some("Bearer cw_absent")) => (MeshAuthorizationCredentialKind::ApiKey, None),
                _ => return Err(ConnectError::unauthenticated("unknown")),
            };
        let carried = MeshCarriedAdmission {
            user_id: OWNER.to_owned(),
            org_id: request.view().org_id.to_owned(),
            credential_kind: match credential_kind {
                MeshAuthorizationCredentialKind::SessionCookie => {
                    MeshCarriedCredentialKind::Session.into()
                }
                MeshAuthorizationCredentialKind::ApiKey => MeshCarriedCredentialKind::ApiKey.into(),
                _ => MeshCarriedCredentialKind::OauthToken.into(),
            },
            authority_id: "cred-key-perm-test".to_owned(),
            client_id: String::new(),
            through: 0,
            ..Default::default()
        };
        connectrpc::Response::ok(ResolveMeshAuthorizationResponse {
            context: Some(MeshAuthorizationContext {
                principal_id: OWNER.to_owned(),
                principal_kind: MeshAuthorizationPrincipalKind::User.into(),
                org_id: request.view().org_id.to_owned(),
                role: OrgRole::Member.into(),
                credential_kind: credential_kind.into(),
                api_key_permissions: permissions
                    .map(|names| ApiKeyPermissionList {
                        names: names.iter().map(|name| (*name).to_owned()).collect(),
                        ..Default::default()
                    })
                    .into(),
                carried_admission: Some(carried).into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
    }
}

struct Harness {
    address: std::net::SocketAddr,
    _pki: codewire_tls::test_support::SyntheticPki,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    // Orchestration's internal listener is TLS-only, as in production.
    let pki = codewire_tls::test_support::SyntheticPki::new("localhost");
    let orchestration = AppBuilder::new("synthetic-orchestration")
        .with_connect_routes(connectrpc::Router::new().add_service(Arc::new(Authorization)))
        .into_router();
    let orchestration_address = pki.serve(orchestration).await;

    let store = Arc::new(MemoryStore::new());
    store
        .network_create_with_owner(NETWORK, ORG, OWNER, time::OffsetDateTime::now_utc())
        .await
        .unwrap();
    store
        .kv_set(NETWORK, NAMESPACE, KEY, b"eu".to_vec(), None)
        .await
        .unwrap();
    let config = Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        base_url: "http://mesh.test".to_owned(),
        derp_url: None,
        derp_regions: Vec::new(),
        stun_servers: Vec::new(),
        database_url: None,
        mesh_authorization: Some(MeshAuthorizationConfig::for_test(
            &format!("https://localhost:{}", orchestration_address.port()),
            SECRET,
            &pki.roots,
        )),
        derp_verify_addr: None,
        internal_tls: None,
        local_authorization: None,
        nats: None,
    };
    let state = AppState::new(config, store);
    if let Some(fence) = state.revocations.as_ref() {
        fence.apply_sync(&RevocationLogSync {
            oldest_seq: 0,
            newest_seq: 0,
            through: 0,
            retention_gap: false,
            ..Default::default()
        });
    }
    let app = crate::server::router_from_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        codewire_server_core::serve_with_listener(app, listener)
            .await
            .unwrap();
    });
    Harness {
        address,
        _pki: pki,
        server,
    }
}

impl Harness {
    fn config(&self, caller: Caller) -> ClientConfig {
        let (name, value) = caller.header();
        ClientConfig::new(format!("http://{}", self.address).parse().unwrap())
            .with_default_timeout(Duration::from_secs(10))
            .with_default_header(name, value)
    }

    async fn create_network(&self, caller: Caller, network_id: &str) -> Result<(), ConnectError> {
        MeshNetworkServiceClient::new(HttpClient::plaintext_http2_only(), self.config(caller))
            .create_mesh_network(CreateMeshNetworkRequest {
                org_id: ORG.to_owned(),
                network_id: network_id.to_owned(),
                ..Default::default()
            })
            .await
            .map(drop)
    }

    async fn list_networks(&self, caller: Caller) -> Result<(), ConnectError> {
        MeshNetworkServiceClient::new(HttpClient::plaintext_http2_only(), self.config(caller))
            .list_mesh_networks(ListMeshNetworksRequest {
                org_id: ORG.to_owned(),
                ..Default::default()
            })
            .await
            .map(drop)
    }

    async fn get_value(&self, caller: Caller) -> Result<(), ConnectError> {
        MeshKeyValueServiceClient::new(HttpClient::plaintext_http2_only(), self.config(caller))
            .get_mesh_key_value(GetMeshKeyValueRequest {
                org_id: ORG.to_owned(),
                network_id: NETWORK.to_owned(),
                namespace: NAMESPACE.to_owned(),
                key: KEY.to_owned(),
                ..Default::default()
            })
            .await
            .map(drop)
    }
}

fn assert_lacks_manage_mesh(result: Result<(), ConnectError>, label: &str) {
    let error = result.expect_err(label);
    assert_eq!(
        error.code,
        ErrorCode::PermissionDenied,
        "{label}: {error:?}"
    );
    assert_eq!(
        error.message.as_deref(),
        Some("this API key lacks the manage:mesh permission"),
        "{label}"
    );
}

#[tokio::test]
async fn a_key_without_manage_mesh_lists_networks_but_cannot_change_them_or_read_values() {
    let harness = harness().await;
    for caller in [Caller::NoPermissions, Caller::Absent] {
        let label = format!("{caller:?}");
        assert_lacks_manage_mesh(
            harness.create_network(caller, "network-refused").await,
            &format!("{label} CreateMeshNetwork"),
        );
        assert_lacks_manage_mesh(
            harness.get_value(caller).await,
            &format!("{label} GetMeshKeyValue"),
        );
        harness
            .list_networks(caller)
            .await
            .unwrap_or_else(|error| panic!("{label} ListMeshNetworks: {error:?}"));
    }
}

#[tokio::test]
async fn a_key_with_manage_mesh_or_every_permission_and_a_session_pass() {
    let harness = harness().await;
    for (caller, network_id) in [
        (Caller::ManageMesh, "network-mesh-key"),
        (Caller::Every, "network-every-key"),
        (Caller::Session, "network-session"),
    ] {
        let label = format!("{caller:?}");
        harness
            .create_network(caller, network_id)
            .await
            .unwrap_or_else(|error| panic!("{label} CreateMeshNetwork: {error:?}"));
        harness
            .get_value(caller)
            .await
            .unwrap_or_else(|error| panic!("{label} GetMeshKeyValue: {error:?}"));
        harness
            .list_networks(caller)
            .await
            .unwrap_or_else(|error| panic!("{label} ListMeshNetworks: {error:?}"));
    }
}

/// The coordinate stream is not a public method, so the table does not
/// classify it; a key with no permissions still dials its creator's network.
#[tokio::test]
async fn a_key_with_no_permissions_still_dials_the_coordinate_stream() {
    let harness = harness().await;
    let client = MeshCoordinatorServiceClient::new(
        HttpClient::plaintext_http2_only(),
        harness.config(Caller::NoPermissions),
    );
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
        .expect("Mesh coordinate response timed out")
        .expect("the dial session is admitted")
        .expect("the stream ended")
        .to_owned_message();
    assert!(matches!(
        first.msg,
        Some(mesh_coordinator_service_coordinate_response::Msg::DerpMap(
            _
        ))
    ));
}
