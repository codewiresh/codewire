//! Native Connect-RPC adapter for the shared coordinator peer session.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::to_bytes;
use axum::http::{HeaderMap, StatusCode};
use codewire_proto::codewire::internal::v1::{
    CoordinateClientSurface, CoordinateDerpMap as DerpMap, CoordinateHello as Hello,
    CoordinateNode, CoordinatePeerRemove as PeerRemove, CoordinatePeerUpdate as PeerUpdate,
    CoordinatePing as Ping, CoordinateRequest, CoordinateResponse, CoordinatorService,
    coordinate_request,
};
use codewire_server_core::auth::{
    AuthState, AuthUser, Authentication, CredentialContext, authenticate_headers_with_context,
};
use codewire_server_core::connect::app_error_to_wire;
use codewire_server_core::error::AppError;
use codewire_server_core::revocation::{Admitted, Refused, ended_error};
use connectrpc::{ConnectError, InboundStream, RequestContext, ServiceResult, ServiceStream};
use futures_util::StreamExt;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::node_bindings::{Principal, Refusal};
use crate::peer::{DbPeerVerifier, PEER_RECHECK_INTERVAL, PeerProof, PeerVerifier, ProofError};
use crate::session::{
    ClientAccess, ClientRecheck, FencedClient, PeerChecks, Revocations, SessionContext,
    SessionInput, SessionOutput, SessionPeer, SessionRevocations, SessionSink, SessionSource,
    run_peer_session_with_audit,
};
use crate::{
    CoordinatorState, PeerEvent, PeerKind, Transport, authorize_client, bearer_token,
    client_environment_access,
};

pub(crate) fn router(state: CoordinatorState, auth: AuthState) -> axum::Router {
    production_router(state, auth, PEER_RECHECK_INTERVAL)
}

fn production_router(
    state: CoordinatorState,
    auth: AuthState,
    recheck: std::time::Duration,
) -> axum::Router {
    let verifier: Arc<dyn PeerVerifier> = Arc::new(DbPeerVerifier::new(
        state.pool.clone(),
        state.session_secret.clone(),
    ));
    let revocations = SessionRevocations::new(Revocations {
        fence: state.revocation.clone(),
        pool: state.pool.clone(),
    });
    router_with_authorizer(
        state.clone(),
        Arc::new(ProductionAuthorizer {
            state,
            auth,
            verifier: verifier.clone(),
        }),
        PeerChecks { verifier, recheck },
        revocations,
    )
}

fn router_with_authorizer(
    state: CoordinatorState,
    authorizer: Arc<dyn CoordinateAuthorizer>,
    checks: PeerChecks,
    revocations: SessionRevocations,
) -> axum::Router {
    let connect = connectrpc::Router::new().add_service(Arc::new(CoordinateService {
        context: SessionContext {
            peers: state.peers,
            coordination: state.coordination,
            derp_map: state.derp_map,
            revocations,
        },
        authorizer,
        checks,
        access_audit: state.access_audit,
    }));
    codewire_server_core::connect::connect_router_with_protocol_policy(
        connect,
        codewire_server_core::connect::ProtocolPolicy::ConnectAndGrpc,
    )
}

struct AuthorizedPeer {
    peer_id: Uuid,
    /// Who the peer's node key is bound to.
    principal: Principal,
    sidecar_id: Option<Uuid>,
    kind: PeerKind,
    /// An environment peer's connect-time proof.
    proof: Option<PeerProof>,
    /// A client's access, re-checked while its session lives.
    client_access: Option<Box<dyn ClientAccess>>,
    /// A client's admission, ended when its credential is lost.
    fenced: Option<FencedClient>,
    /// The audit record to report once this admitted client session starts
    /// (#6189).
    access_audit: Option<crate::access_audit::ClientAccessOpened>,
}

/// The message a client reads when a re-check refuses its access.
const ACCESS_REVOKED: &str = "environment access revoked";
/// The message a client reads when the credential it joined with is lost,
/// as every revoked stream reads (AUTH-POLICY, "Account access revocation").
const CREDENTIAL_REVOKED: &str = "access revoked";
/// The `ErrorInfo.reason` a peer reads when a node it announced fails to decode.
const INVALID_NODE_REASON: &str = "INVALID_NODE";
/// The message a peer reads when a node it announced fails to decode.
const INVALID_NODE_MESSAGE: &str = "coordinator refused invalid node";
/// The message a client reads when concurrent client session caps are reached.
const CLIENT_SESSION_LIMIT_EXCEEDED: &str =
    "too many concurrent client sessions for this environment";
/// The message a peer reads when inbound `Node` updates exceed its rate limit.
const NODE_UPDATE_RATE_LIMITED: &str = "node update rate limit exceeded";

/// The error a peer reads when a node frame it announced fails to decode.
fn invalid_node_error() -> ConnectError {
    let info = codewire_proto::google::rpc::ErrorInfo {
        reason: INVALID_NODE_REASON.into(),
        domain: codewire_server_core::connect_error::ERROR_INFO_DOMAIN.into(),
        ..Default::default()
    };
    ConnectError::invalid_argument(INVALID_NODE_MESSAGE).with_detail(
        connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &info),
    )
}

/// The error a peer reads when its node key is refused. A lost race and an
/// unreachable store are worth retrying; a key bound elsewhere is not.
fn node_key_refused(refusal: Refusal) -> ConnectError {
    match refusal {
        Refusal::BoundElsewhere => {
            ConnectError::permission_denied("node key is bound to another principal or environment")
        }
        Refusal::LostRace => {
            ConnectError::aborted("another session announced this node key at the same time")
        }
        Refusal::Unavailable => ConnectError::unavailable("node key binding unavailable"),
    }
}

/// A client's identity and target from its hello, re-checked against the
/// current records with the rule it joined under (#3828). Only access is
/// re-checked, not the credential: a long session outlives its access token
/// while the person keeps access (owner, 2026-11-01, on #3827).
struct DbClientAccess {
    state: CoordinatorState,
    user: AuthUser,
    org_id: String,
    environment_id: String,
}

impl ClientAccess for DbClientAccess {
    fn recheck(&self) -> Pin<Box<dyn Future<Output = ClientRecheck> + Send + '_>> {
        Box::pin(async move {
            match client_environment_access(
                &self.state,
                &self.user,
                &self.org_id,
                &self.environment_id,
            )
            .await
            {
                Ok(_) => ClientRecheck::Allowed,
                Err(response) if response.status().is_server_error() => ClientRecheck::Unavailable,
                Err(_) => ClientRecheck::Refused,
            }
        })
    }
}

type AuthorizationFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AuthorizedPeer, ConnectError>> + Send + 'a>>;

trait CoordinateAuthorizer: Send + Sync {
    fn authorize<'a>(&'a self, ctx: &'a RequestContext, hello: Hello) -> AuthorizationFuture<'a>;
}

struct ProductionAuthorizer {
    state: CoordinatorState,
    auth: AuthState,
    verifier: Arc<dyn PeerVerifier>,
}

impl CoordinateAuthorizer for ProductionAuthorizer {
    fn authorize<'a>(&'a self, ctx: &'a RequestContext, hello: Hello) -> AuthorizationFuture<'a> {
        Box::pin(async move {
            let request_id = ctx
                .headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok());
            self.authorize(ctx.headers(), request_id, hello).await
        })
    }
}

impl ProductionAuthorizer {
    /// Its span ends when the peer is admitted or refused, so that wait can
    /// be read at once (docs/CONFIGURATION.md, "Tracing").
    #[tracing::instrument(level = "debug", skip_all)]
    async fn authorize(
        &self,
        headers: &HeaderMap,
        request_id: Option<&str>,
        hello: Hello,
    ) -> Result<AuthorizedPeer, ConnectError> {
        if hello.environment_id.trim().is_empty() {
            return Err(ConnectError::invalid_argument(
                "hello.environment_id is required",
            ));
        }

        // A hello without an organization is an environment's own peer: it
        // authenticates only with a peer token for that environment at its
        // current operation generation. Legacy coordinate tokens are refused.
        if hello.org_id.trim().is_empty() {
            let environment_id = Uuid::parse_str(hello.environment_id.trim())
                .map_err(|_| ConnectError::invalid_argument("invalid environment id"))?;
            let token = bearer_token(headers)
                .ok_or_else(|| ConnectError::unauthenticated("peer token required"))?;
            let proof = match self.verifier.verify(environment_id, token).await {
                Ok(proof) => proof,
                Err(ProofError::Refused) => {
                    return Err(ConnectError::unauthenticated(
                        "invalid, expired or superseded peer token",
                    ));
                }
                Err(ProofError::Unavailable) => {
                    return Err(ConnectError::unavailable("peer token check unavailable"));
                }
            };
            return Ok(AuthorizedPeer {
                peer_id: environment_id,
                principal: Principal::Environment(environment_id),
                sidecar_id: None,
                kind: PeerKind::Sidecar,
                proof: Some(proof),
                client_access: None,
                fenced: None,
                access_audit: None,
            });
        }
        // A peer token never authenticates a client session.
        if let Some(token) = bearer_token(headers)
            && let Ok(environment_id) = Uuid::parse_str(hello.environment_id.trim())
            && self.verifier.verify(environment_id, token).await.is_ok()
        {
            return Err(ConnectError::invalid_argument(
                "peer hello must not include org_id",
            ));
        }

        if hello.org_id.trim().is_empty() {
            return Err(ConnectError::invalid_argument(
                "client hello must include org_id",
            ));
        }
        let authentication = authenticate_headers_with_context(&self.auth, headers)
            .await
            .map_err(|error| app_error_to_wire(&error, request_id))?;
        let authorized = match authorize_client(
            &self.state,
            &authentication,
            hello.org_id.trim(),
            hello.environment_id.trim(),
        )
        .await
        {
            Ok(authorized) => authorized,
            Err(response) => return Err(response_to_connect_error(response).await),
        };
        let environment_id = authorized.environment_id;
        let principal = Principal::User(authentication.user.user_id.clone());
        if self
            .state
            .peers
            .client_limit_reached(environment_id, &principal)
        {
            return Err(ConnectError::resource_exhausted(
                CLIENT_SESSION_LIMIT_EXCEEDED,
            ));
        }
        let fenced = self
            .fence_client(headers, &authentication, hello.org_id.trim())
            .await?;
        // A hello for a suspended Sandbox asks orchestration to wake it: its
        // daemon ended its coordinator session before the pause (#5529).
        // Only a hello asks, never a session's re-check. A failure logs
        // which Sandbox only, nothing of the client.
        if codewire_server_core::environment_wake::request_if_suspended(
            &self.state.pool,
            &environment_id.to_string(),
        )
        .await
        .is_err()
        {
            tracing::warn!(%environment_id, "coordinator could not ask for a suspended sandbox's wake");
        }
        let peer_id = Uuid::new_v4();
        let surface = crate::access_audit::surface_from_hello(
            hello
                .surface
                .as_known()
                .unwrap_or(CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_UNSPECIFIED),
        );
        let actor = match &authentication.credential {
            CredentialContext::ApiKey { key_id, .. } => {
                crate::access_audit::ClientAccessActor::ApiKey {
                    key_id: key_id.clone(),
                }
            }
            _ => crate::access_audit::ClientAccessActor::User {
                user_id: authentication.user.user_id.clone(),
                role: crate::access_audit::role_from_org_role(&authorized.org_role),
            },
        };
        let access_audit = Some(crate::access_audit::ClientAccessOpened {
            environment_id,
            surface,
            actor,
            client_ip: codewire_server_core::client_address::forwarded_client_ip(headers),
            opened_at: time::OffsetDateTime::now_utc(),
            session_key: peer_id,
        });
        Ok(AuthorizedPeer {
            peer_id,
            principal: Principal::User(authentication.user.user_id.clone()),
            sidecar_id: Some(environment_id),
            kind: PeerKind::Client,
            proof: None,
            client_access: Some(Box::new(DbClientAccess {
                state: self.state.clone(),
                user: authentication.user,
                org_id: hello.org_id.trim().to_owned(),
                environment_id: hello.environment_id.trim().to_owned(),
            })),
            fenced: Some(fenced),
            access_audit,
        })
    }

    /// Admits a client's session to the fence: registers it under its user,
    /// credential and `org_id`, then authenticates the hello's headers and
    /// re-reads its membership again, so a revocation, a removal or the
    /// organization's deletion either refuses it here or ends it later
    /// (#3586).
    async fn fence_client(
        &self,
        headers: &HeaderMap,
        authentication: &Authentication,
        org_id: &str,
    ) -> Result<FencedClient, ConnectError> {
        let admitted = admitted_by(authentication)
            .ok_or_else(|| ConnectError::unauthenticated(CREDENTIAL_REVOKED))?;
        let recheck = async {
            match authenticate_headers_with_context(&self.auth, headers).await {
                Ok(again) if admitted_by(&again).as_ref() == Some(&admitted) => Ok(()),
                Ok(_) | Err(AppError::Unauthorized | AppError::Forbidden) => Err(Refused::Revoked),
                Err(_) => Err(Refused::Unavailable),
            }
        };
        // The re-read compares the credential alone, so the organization
        // joins only the registration.
        let fenced = admitted.clone().in_organization(org_id);
        let watch = self
            .state
            .revocation
            .admit(&self.state.pool, &fenced, recheck)
            .await
            .map_err(|refused| match refused {
                Refused::Revoked | Refused::NotMember | Refused::OrganizationDeleting => {
                    ConnectError::unauthenticated(CREDENTIAL_REVOKED)
                }
                Refused::Unavailable => ConnectError::unavailable(
                    "coordinator session admission is unavailable; try again",
                ),
            })?;
        Ok(FencedClient::new(fenced, watch))
    }
}

fn admitted_by(authentication: &Authentication) -> Option<Admitted> {
    Admitted::from_request(
        &authentication.user,
        &authentication.credential,
        authentication.oauth_bearer_authority(),
    )
}

async fn response_to_connect_error(response: axum::response::Response) -> ConnectError {
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&body);
    let message = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("error")?.as_str().map(str::to_owned))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            let text = text.trim();
            if text.is_empty() {
                status
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_owned()
            } else {
                text.to_owned()
            }
        });

    match status {
        StatusCode::UNAUTHORIZED => ConnectError::unauthenticated(message),
        StatusCode::FORBIDDEN => ConnectError::permission_denied(message),
        StatusCode::NOT_FOUND => ConnectError::not_found(message),
        StatusCode::BAD_REQUEST if message == "environment must be running" => {
            ConnectError::failed_precondition(message)
        }
        StatusCode::BAD_REQUEST => ConnectError::invalid_argument(message),
        StatusCode::CONFLICT => ConnectError::failed_precondition(message),
        status if status.is_server_error() => ConnectError::internal("internal error"),
        _ => ConnectError::internal("internal error"),
    }
}

struct CoordinateService {
    context: SessionContext,
    authorizer: Arc<dyn CoordinateAuthorizer>,
    checks: PeerChecks,
    access_audit: Option<Arc<dyn crate::access_audit::AccessReports>>,
}

#[allow(refining_impl_trait)]
impl CoordinatorService for CoordinateService {
    async fn coordinate(
        &self,
        ctx: RequestContext,
        mut requests: InboundStream<CoordinateRequest>,
    ) -> ServiceResult<ServiceStream<CoordinateResponse>> {
        let first = requests
            .next()
            .await
            .ok_or_else(|| ConnectError::invalid_argument("hello is required"))??
            .to_owned_message();
        let hello = match first.msg {
            Some(coordinate_request::Msg::Hello(hello)) => *hello,
            _ => {
                return Err(ConnectError::invalid_argument(
                    "hello must be the first message",
                ));
            }
        };
        let peer = self.authorizer.authorize(&ctx, hello).await?;

        let (tx, rx) = mpsc::channel(16);
        let access_audit = self.access_audit.clone().zip(peer.access_audit);
        let session = run_peer_session_with_audit(
            ConnectSource {
                requests,
                peer_id: peer.peer_id,
            },
            ConnectSink {
                tx,
                peer_id: peer.peer_id,
            },
            self.context.clone(),
            SessionPeer {
                peer_id: peer.peer_id,
                principal: peer.principal,
                sidecar_id: peer.sidecar_id,
                kind: peer.kind,
                transport: Transport::Connect,
                proof: peer.proof,
            },
            Some(self.checks.clone()),
            peer.client_access,
            peer.fenced,
            access_audit,
        );
        // Outside this request's span on purpose: the session outlives its
        // admission, and inside the span every statement it ever runs would
        // join this one trace (docs/CONFIGURATION.md, "Tracing").
        tokio::spawn(session);

        let output = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        connectrpc::Response::stream_ok(output)
    }
}

struct ConnectSource {
    requests: InboundStream<CoordinateRequest>,
    peer_id: Uuid,
}

impl SessionSource for ConnectSource {
    async fn next(&mut self) -> Option<SessionInput> {
        match self.requests.next().await {
            Some(Ok(request)) => match request.to_owned_message().msg {
                Some(coordinate_request::Msg::Node(node)) => match proto_node_to_tailnet(*node) {
                    Ok(node) => Some(SessionInput::Node(node)),
                    Err(err) => {
                        tracing::warn!(error = ?err, peer_id = %self.peer_id, "coordinator Connect node decode failed");
                        Some(SessionInput::InvalidNode)
                    }
                },
                Some(coordinate_request::Msg::Ping(_)) => Some(SessionInput::Ping),
                Some(coordinate_request::Msg::Proof(proof)) => {
                    Some(SessionInput::Proof(proof.peer_token.clone()))
                }
                Some(coordinate_request::Msg::Hello(_)) | None => Some(SessionInput::Noop),
            },
            Some(Err(err)) => {
                tracing::warn!(error = ?err, peer_id = %self.peer_id, "coordinator Connect stream read failed");
                None
            }
            None => None,
        }
    }
}

struct ConnectSink {
    tx: mpsc::Sender<Result<CoordinateResponse, ConnectError>>,
    peer_id: Uuid,
}

impl SessionSink for ConnectSink {
    async fn send(&mut self, output: SessionOutput) -> bool {
        let response = match output {
            SessionOutput::AccessRevoked => Err(ConnectError::permission_denied(ACCESS_REVOKED)),
            SessionOutput::CredentialRevoked(revocation) => Err(ended_error(revocation)),
            SessionOutput::NodeKeyRefused(refusal) => Err(node_key_refused(refusal)),
            SessionOutput::AddressRefused(refusal) => {
                Err(ConnectError::invalid_argument(refusal.message()))
            }
            SessionOutput::InvalidNode => Err(invalid_node_error()),
            SessionOutput::SessionLimitExceeded => Err(ConnectError::resource_exhausted(
                CLIENT_SESSION_LIMIT_EXCEEDED,
            )),
            SessionOutput::RateLimited => {
                Err(ConnectError::resource_exhausted(NODE_UPDATE_RATE_LIMITED))
            }
            output => {
                let response = session_output_to_proto(output);
                if let Err(err) = &response {
                    tracing::warn!(error = ?err, peer_id = %self.peer_id, "coordinator Connect response encode failed");
                }
                response
            }
        };
        self.tx.send(response).await.is_ok()
    }
}

fn session_output_to_proto(output: SessionOutput) -> Result<CoordinateResponse, ConnectError> {
    let msg = match output {
        SessionOutput::DerpMap(value) => DerpMap {
            derp_map_json: serde_json::to_vec(&value)
                .map_err(|_| ConnectError::internal("encode DERP map"))?,
            ..Default::default()
        }
        .into(),
        SessionOutput::Peer(PeerEvent::Update(nodes)) => PeerUpdate {
            nodes: nodes
                .into_iter()
                .map(tailnet_node_to_proto)
                .collect::<Result<_, _>>()?,
            ..Default::default()
        }
        .into(),
        SessionOutput::Peer(PeerEvent::Remove(peer_id)) => PeerRemove {
            peer_id: peer_id.to_string(),
            ..Default::default()
        }
        .into(),
        SessionOutput::Heartbeat => Ping::default().into(),
        SessionOutput::AccessRevoked => {
            return Err(ConnectError::permission_denied(ACCESS_REVOKED));
        }
        SessionOutput::CredentialRevoked(revocation) => return Err(ended_error(revocation)),
        SessionOutput::NodeKeyRefused(refusal) => return Err(node_key_refused(refusal)),
        SessionOutput::AddressRefused(refusal) => {
            return Err(ConnectError::invalid_argument(refusal.message()));
        }
        SessionOutput::InvalidNode => return Err(invalid_node_error()),
        SessionOutput::SessionLimitExceeded => {
            return Err(ConnectError::resource_exhausted(
                CLIENT_SESSION_LIMIT_EXCEEDED,
            ));
        }
        SessionOutput::RateLimited => {
            return Err(ConnectError::resource_exhausted(NODE_UPDATE_RATE_LIMITED));
        }
    };
    Ok(CoordinateResponse {
        msg,
        ..Default::default()
    })
}

fn proto_node_to_tailnet(
    node: CoordinateNode,
) -> Result<codewire_tailnet::node::Node, ConnectError> {
    let mut value =
        serde_json::to_value(node).map_err(|_| ConnectError::invalid_argument("invalid node"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| ConnectError::invalid_argument("invalid node"))?;
    for (proto, tailnet) in [
        ("asOf", "as_of"),
        ("discoKey", "disco_key"),
        ("preferredDerp", "preferred_derp"),
        ("derpLatency", "derp_latency"),
    ] {
        if let Some(value) = object.remove(proto) {
            object.insert(tailnet.to_owned(), value);
        }
    }
    object
        .entry("endpoints".to_owned())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    object
        .entry("addresses".to_owned())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    serde_json::from_value(value).map_err(|_| ConnectError::invalid_argument("invalid node"))
}

fn tailnet_node_to_proto(
    node: codewire_tailnet::node::Node,
) -> Result<CoordinateNode, ConnectError> {
    serde_json::from_value(
        serde_json::to_value(node).map_err(|_| ConnectError::internal("encode node"))?,
    )
    .map_err(|_| ConnectError::internal("encode node"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoordinationPlane;
    use axum::body::Body;
    use axum::response::IntoResponse;
    use base64::Engine;
    use codewire_proto::codewire::internal::v1::{
        CoordinateNode as ProtoNode, CoordinatorServiceClient, coordinate_response,
    };
    use codewire_server_core::auth::{
        api_key_prefix, authenticate_headers, generate_api_key, hash_api_key, hash_oauth_token,
    };
    use codewire_tailnet::node::{DiscoPublic, NodePublic, prefix_from_uuid};
    use connectrpc::Protocol;
    use connectrpc::client::{ClientConfig, HttpClient};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use sqlx::postgres::PgPoolOptions;
    use tokio::task::JoinHandle;

    struct HermeticAuthorizer;

    /// Checks peer tokens like production against a fixed current
    /// generation, without a database.
    pub(crate) struct FixedGenerationVerifier {
        pub(crate) secret: &'static str,
        pub(crate) generation: Option<i64>,
    }

    impl PeerVerifier for FixedGenerationVerifier {
        fn verify<'a>(
            &'a self,
            env_id: Uuid,
            token: &'a str,
        ) -> crate::peer::BoxFuture<'a, Result<PeerProof, ProofError>> {
            Box::pin(async move {
                let claims = codewire_server_core::peer_token::validate(
                    self.secret,
                    token,
                    crate::peer::unix_now(),
                )
                .map_err(|_| ProofError::Refused)?;
                crate::peer::check_claims(&claims, env_id, self.generation)
            })
        }

        fn is_current<'a>(
            &'a self,
            _env_id: Uuid,
            generation: i64,
        ) -> crate::peer::BoxFuture<'a, Result<bool, ProofError>> {
            Box::pin(async move { Ok(self.generation == Some(generation)) })
        }
    }

    fn hermetic_checks() -> PeerChecks {
        PeerChecks {
            verifier: Arc::new(FixedGenerationVerifier {
                secret: "secret",
                generation: Some(1),
            }),
            recheck: PEER_RECHECK_INTERVAL,
        }
    }

    fn peer_token(environment_id: &str, generation: i64) -> String {
        codewire_server_core::peer_token::issue(
            "secret",
            environment_id,
            generation,
            crate::peer::unix_now() + codewire_server_core::peer_token::PEER_TOKEN_LIFETIME_SECS,
        )
        .unwrap()
    }

    impl CoordinateAuthorizer for HermeticAuthorizer {
        fn authorize<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            hello: Hello,
        ) -> AuthorizationFuture<'a> {
            Box::pin(async move {
                let environment_id = Uuid::parse_str(&hello.environment_id)
                    .map_err(|_| ConnectError::invalid_argument("invalid environment id"))?;
                if hello.org_id.is_empty() {
                    Ok(AuthorizedPeer {
                        peer_id: environment_id,
                        principal: Principal::Environment(environment_id),
                        sidecar_id: None,
                        kind: PeerKind::Sidecar,
                        proof: Some(PeerProof {
                            generation: 1,
                            expires_at: crate::peer::unix_now() + 600,
                        }),
                        client_access: None,
                        fenced: None,
                        access_audit: None,
                    })
                } else {
                    Ok(AuthorizedPeer {
                        peer_id: Uuid::new_v4(),
                        principal: Principal::User("hermetic-user".into()),
                        sidecar_id: Some(environment_id),
                        kind: PeerKind::Client,
                        proof: None,
                        client_access: None,
                        fenced: None,
                        access_audit: None,
                    })
                }
            })
        }
    }

    fn lazy_state() -> (CoordinatorState, AuthState) {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://codewire:codewire@127.0.0.1:1/codewire")
            .unwrap();
        (
            CoordinatorState::new(pool.clone(), "secret".into(), crate::test_derp_map()),
            AuthState { pool },
        )
    }

    async fn start_hermetic_app() -> (std::net::SocketAddr, JoinHandle<()>) {
        let (state, _) = lazy_state();
        start_hermetic_app_with_state(state).await
    }

    async fn start_hermetic_app_with_state(
        state: CoordinatorState,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        let routes = router_with_authorizer(
            state,
            Arc::new(HermeticAuthorizer),
            hermetic_checks(),
            SessionRevocations::disabled_for_test(),
        );
        let app = codewire_server_core::AppBuilder::new("coordinator-connect-test")
            .with_routes(routes)
            .into_router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            codewire_server_core::serve_with_listener_h2_keepalive(
                app,
                listener,
                codewire_server_core::Http2KeepaliveConfig::new(
                    std::time::Duration::from_secs(15),
                    std::time::Duration::from_secs(20),
                ),
            )
            .await
            .unwrap();
        });
        (addr, task)
    }

    async fn start_production_auth_app(
        pool: sqlx::PgPool,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        start_production_auth_app_with_recheck(pool, PEER_RECHECK_INTERVAL).await
    }

    async fn start_production_auth_app_with_recheck(
        pool: sqlx::PgPool,
        recheck: std::time::Duration,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        let state = CoordinatorState::new(
            pool.clone(),
            "protocol-parity-secret".into(),
            crate::test_derp_map(),
        );
        start_production_state(state, pool, recheck).await
    }

    async fn start_production_state(
        state: CoordinatorState,
        pool: sqlx::PgPool,
        recheck: std::time::Duration,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        let app = codewire_server_core::AppBuilder::new("coordinator-production-auth-parity-test")
            .with_routes(production_router(state, AuthState { pool }, recheck))
            .into_router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            codewire_server_core::serve_with_listener_h2_keepalive(
                app,
                listener,
                codewire_server_core::Http2KeepaliveConfig::new(
                    std::time::Duration::from_secs(15),
                    std::time::Duration::from_secs(20),
                ),
            )
            .await
            .unwrap();
        });
        (addr, task)
    }

    struct ProductionAuthFixtures {
        user_id: String,
        org_a: String,
        org_b: String,
        env_a: Uuid,
        env_b: Uuid,
        preset_id: String,
        session_token: String,
        api_key: String,
        oidc_token: String,
        identity_oidc_token: String,
        oidc_client_id: String,
    }

    async fn seed_production_auth_fixtures(pool: &sqlx::PgPool) -> ProductionAuthFixtures {
        let ns = Uuid::new_v4().simple().to_string();
        let user_id = format!("u_coord_protocol_{ns}");
        let org_a = format!("org_coord_protocol_a_{ns}");
        let org_b = format!("org_coord_protocol_b_{ns}");
        let preset_id = format!("preset_coord_protocol_{ns}");
        let session_token = format!("session_coord_protocol_{ns}");
        let oidc_token = format!("opaque_coord_protocol_{ns}");
        let identity_oidc_token = format!("identity_coord_protocol_{ns}");
        let oidc_client_id = format!("client_coord_protocol_{ns}");
        let env_a = Uuid::new_v4();
        let env_b = Uuid::new_v4();

        sqlx::query(
            "INSERT INTO users (id, email, name, email_verified, is_admin) \
             VALUES ($1, $2, $3, true, false)",
        )
        .bind(&user_id)
        .bind(format!("{ns}@coordinator-protocol.test"))
        .bind("Coordinator protocol parity")
        .execute(pool)
        .await
        .unwrap();

        for (org_id, suffix) in [(&org_a, "a"), (&org_b, "b")] {
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
            )
            .bind(org_id)
            .bind(format!("Coordinator protocol {suffix} {ns}"))
            .bind(format!("coord-{suffix}-{ns}"))
            .bind(&user_id)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
            )
            .bind(format!("om_coord_protocol_{suffix}_{ns}"))
            .bind(org_id)
            .bind(&user_id)
            .execute(pool)
            .await
            .unwrap();
        }

        sqlx::query(
            r#"INSERT INTO environment_presets (id, name, slug, official, project_spec)
               VALUES ($1, $2, $3, true,
                       '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&preset_id)
        .bind(format!("Coordinator protocol {ns}"))
        .bind(format!("coord-protocol-{ns}"))
        .execute(pool)
        .await
        .unwrap();

        for (environment_id, org_id, suffix) in [(env_a, &org_a, "a"), (env_b, &org_b, "b")] {
            sqlx::query(
                r#"INSERT INTO environments
                   (id, org_id, created_by, type, name, state, preset_id, project_spec)
                   VALUES ($1, $2, $3, 'sandbox', $4, 'running', $5,
                           '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
            )
            .bind(environment_id.to_string())
            .bind(org_id)
            .bind(&user_id)
            .bind(format!("Coordinator protocol {suffix}"))
            .bind(&preset_id)
            .execute(pool)
            .await
            .unwrap();
        }

        sqlx::query(
            "INSERT INTO sessions (id, user_id, expires_at, token_hash) \
             VALUES ($1, $2, NOW() + interval '1 hour', $3)",
        )
        .bind(format!("session_coord_protocol_{ns}"))
        .bind(&user_id)
        .bind(codewire_server_core::auth::hash_session_token(
            &session_token,
        ))
        .execute(pool)
        .await
        .unwrap();

        let api_key = generate_api_key();
        sqlx::query(
            "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(format!("api_key_coord_protocol_{ns}"))
        .bind(&user_id)
        .bind(&org_a)
        .bind(format!("Coordinator protocol {ns}"))
        .bind(hash_api_key(&api_key))
        .bind(api_key_prefix(&api_key))
        .execute(pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO oidc_clients \
             (id, name, application_type, auth_method, redirect_uris) \
             VALUES ($1, $2, 'native', 'none', ARRAY['http://localhost/callback'])",
        )
        .bind(&oidc_client_id)
        .bind(format!("Coordinator protocol {ns}"))
        .execute(pool)
        .await
        .unwrap();
        for (raw, scopes) in [
            (&oidc_token, vec!["openid", "codewire.api"]),
            (&identity_oidc_token, vec!["openid"]),
        ] {
            sqlx::query(
                "INSERT INTO oidc_access_tokens \
                 (token_hash, client_id, user_id, scopes, expires_at) \
                 VALUES ($1, $2, $3, $4, NOW() + interval '1 hour')",
            )
            .bind(hash_oauth_token(raw))
            .bind(&oidc_client_id)
            .bind(&user_id)
            .bind(scopes)
            .execute(pool)
            .await
            .unwrap();
        }

        ProductionAuthFixtures {
            user_id,
            org_a,
            org_b,
            env_a,
            env_b,
            preset_id,
            session_token,
            api_key,
            oidc_token,
            identity_oidc_token,
            oidc_client_id,
        }
    }

    async fn clean_production_auth_fixtures(
        pool: &sqlx::PgPool,
        fixtures: &ProductionAuthFixtures,
    ) {
        for environment_id in [fixtures.env_a, fixtures.env_b] {
            sqlx::query("DELETE FROM environments WHERE id = $1")
                .bind(environment_id.to_string())
                .execute(pool)
                .await
                .unwrap();
        }
        sqlx::query("DELETE FROM api_keys WHERE user_id = $1")
            .bind(&fixtures.user_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(&fixtures.user_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM oidc_access_tokens WHERE user_id = $1")
            .bind(&fixtures.user_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM oidc_user_tokens WHERE user_id = $1")
            .bind(&fixtures.user_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM oidc_clients WHERE id = $1")
            .bind(&fixtures.oidc_client_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE id = $1")
            .bind(&fixtures.preset_id)
            .execute(pool)
            .await
            .unwrap();
        for org_id in [&fixtures.org_a, &fixtures.org_b] {
            sqlx::query("DELETE FROM org_members WHERE org_id = $1")
                .bind(org_id)
                .execute(pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(pool)
                .await
                .unwrap();
        }
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&fixtures.user_id)
            .execute(pool)
            .await
            .unwrap();
    }

    fn h2c_client(addr: std::net::SocketAddr) -> CoordinatorServiceClient<HttpClient> {
        h2c_client_with_protocol(addr, Protocol::Connect)
    }

    fn h2c_client_with_protocol(
        addr: std::net::SocketAddr,
        protocol: Protocol,
    ) -> CoordinatorServiceClient<HttpClient> {
        CoordinatorServiceClient::new(
            HttpClient::plaintext_http2_only(),
            ClientConfig::new(format!("http://{addr}").parse().unwrap()).with_protocol(protocol),
        )
    }

    fn h2c_client_with_protocol_and_headers(
        addr: std::net::SocketAddr,
        protocol: Protocol,
        headers: HeaderMap,
    ) -> CoordinatorServiceClient<HttpClient> {
        let config = ClientConfig::new(format!("http://{addr}").parse().unwrap())
            .with_protocol(protocol)
            .with_default_headers(headers);
        CoordinatorServiceClient::new(HttpClient::plaintext_http2_only(), config)
    }

    fn request(message: impl Into<Option<coordinate_request::Msg>>) -> CoordinateRequest {
        CoordinateRequest {
            msg: message.into(),
            ..Default::default()
        }
    }

    async fn next_response(
        stream: &mut connectrpc::client::BidiStream<
            <HttpClient as connectrpc::client::ClientTransport>::ResponseBody,
            CoordinateRequest,
            codewire_proto::codewire::internal::v1::CoordinateResponseView<'static>,
        >,
    ) -> CoordinateResponse {
        let message: connectrpc::StreamMessage<CoordinateResponse> =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.message())
                .await
                .expect("Connect response timed out")
                .expect("Connect response failed")
                .expect("Connect response ended");
        message.to_owned_message()
    }

    fn sign_legacy_token(secret: &str, environment_id: &str, scope: &str) -> String {
        let payload = serde_json::to_vec(&serde_json::json!({
            "environment_id": environment_id,
            "scope": scope,
        }))
        .unwrap();
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = engine.encode(payload);
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload.as_bytes());
        format!("{payload}.{}", engine.encode(mac.finalize().into_bytes()))
    }

    fn fixed_authorizer(generation: Option<i64>) -> ProductionAuthorizer {
        let (state, auth) = lazy_state();
        ProductionAuthorizer {
            state,
            auth,
            verifier: Arc::new(FixedGenerationVerifier {
                secret: "secret",
                generation,
            }),
        }
    }

    #[tokio::test]
    async fn authorization_response_codes_follow_d3() {
        let cases = [
            (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                connectrpc::ErrorCode::Unauthenticated,
            ),
            (
                StatusCode::FORBIDDEN,
                "access denied",
                connectrpc::ErrorCode::PermissionDenied,
            ),
            (
                StatusCode::NOT_FOUND,
                "environment not found",
                connectrpc::ErrorCode::NotFound,
            ),
            (
                StatusCode::BAD_REQUEST,
                "environment must be running",
                connectrpc::ErrorCode::FailedPrecondition,
            ),
            (
                StatusCode::BAD_REQUEST,
                "invalid environment id",
                connectrpc::ErrorCode::InvalidArgument,
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "database exploded",
                connectrpc::ErrorCode::Internal,
            ),
        ];
        for (status, message, expected) in cases {
            let error = response_to_connect_error((status, message).into_response()).await;
            assert_eq!(error.code, expected, "{status} {message}");
        }
    }

    #[tokio::test]
    async fn environment_peers_need_a_current_peer_token() {
        let authorizer = fixed_authorizer(Some(4));
        let environment_id = Uuid::new_v4().to_string();
        let other_environment = Uuid::new_v4().to_string();
        let peer_hello = |environment_id: &str| Hello {
            environment_id: environment_id.into(),
            ..Default::default()
        };

        let current = peer_token(&environment_id, 4);
        let peer = match authorizer
            .authorize(
                &headers_with_bearer(&current),
                None,
                peer_hello(&environment_id),
            )
            .await
        {
            Ok(peer) => peer,
            Err(error) => panic!("a current peer token was refused: {error:?}"),
        };
        assert!(matches!(peer.kind, PeerKind::Sidecar));
        assert_eq!(peer.proof.map(|proof| proof.generation), Some(4));

        let expired = codewire_server_core::peer_token::issue(
            "secret",
            &environment_id,
            4,
            crate::peer::unix_now() - 120,
        )
        .unwrap();
        let cases = [
            ("no bearer", HeaderMap::new(), peer_hello(&environment_id)),
            (
                "legacy coordinate token",
                headers_with_bearer(&sign_legacy_token("secret", &environment_id, "coordinate")),
                peer_hello(&environment_id),
            ),
            (
                "daemon-scoped token",
                headers_with_bearer(&sign_legacy_token("secret", &environment_id, "daemon")),
                peer_hello(&environment_id),
            ),
            (
                "stale generation",
                headers_with_bearer(&peer_token(&environment_id, 3)),
                peer_hello(&environment_id),
            ),
            (
                "expired token",
                headers_with_bearer(&expired),
                peer_hello(&environment_id),
            ),
            (
                "another environment's token",
                headers_with_bearer(&current),
                peer_hello(&other_environment),
            ),
        ];
        for (label, headers, hello) in cases {
            match authorizer.authorize(&headers, None, hello).await {
                Err(error) => assert_eq!(
                    error.code,
                    connectrpc::ErrorCode::Unauthenticated,
                    "{label}"
                ),
                Ok(_) => panic!("{label} unexpectedly authorized an environment peer"),
            }
        }

        // A destroyed environment (no current generation) refuses its peer.
        let gone = fixed_authorizer(None);
        assert!(
            gone.authorize(
                &headers_with_bearer(&current),
                None,
                peer_hello(&environment_id)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn production_credential_dispatch_rejects_with_d3_codes_without_db() {
        let authorizer = fixed_authorizer(Some(1));
        let environment_id = Uuid::new_v4().to_string();
        let peer = peer_token(&environment_id, 1);

        let cases = [
            (
                HeaderMap::new(),
                Hello {
                    org_id: "org-1".into(),
                    environment_id: environment_id.clone(),
                    ..Default::default()
                },
                connectrpc::ErrorCode::Unauthenticated,
            ),
            (
                headers_with_bearer(&peer),
                Hello {
                    org_id: "org-1".into(),
                    environment_id: environment_id.clone(),
                    ..Default::default()
                },
                connectrpc::ErrorCode::InvalidArgument,
            ),
        ];

        for (headers, hello, expected) in cases {
            let error = match authorizer.authorize(&headers, None, hello).await {
                Err(error) => error,
                Ok(_) => panic!("authorization unexpectedly succeeded"),
            };
            assert_eq!(error.code, expected);
        }
    }

    #[derive(Debug, PartialEq)]
    enum ProductionAuthOutcome {
        DerpMap,
        Error {
            code: connectrpc::ErrorCode,
            message: Option<String>,
            details: serde_json::Value,
        },
    }

    /// A hang guard for the first response from the test's own coordinator on
    /// 127.0.0.1, not a speed expectation (docs/dev/AGENT-WORKFLOW.md "Failure
    /// convergence"). A starved CI guest failed a fixed 5 s (#4241, #4169).
    const PRODUCTION_AUTH_HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(60);

    mod hello_wake;
    mod invalid_node;
    mod org_deleting;
    mod revocation;

    async fn production_auth_outcome(
        pool: sqlx::PgPool,
        protocol: Protocol,
        headers: HeaderMap,
        org_id: &str,
        environment_id: Uuid,
    ) -> ProductionAuthOutcome {
        let (addr, server) = start_production_auth_app(pool).await;
        let mut stream = h2c_client_with_protocol_and_headers(addr, protocol, headers)
            .coordinate()
            .await
            .unwrap();
        stream
            .send(request(Hello {
                org_id: org_id.into(),
                environment_id: environment_id.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        stream.close_send();
        let outcome = match tokio::time::timeout(
            PRODUCTION_AUTH_HANG_GUARD,
            stream.message::<CoordinateResponse>(),
        )
        .await
        .expect("production auth response timed out")
        {
            Ok(Some(message)) => {
                assert!(matches!(
                    message.to_owned_message().msg,
                    Some(coordinate_response::Msg::DerpMap(_))
                ));
                ProductionAuthOutcome::DerpMap
            }
            Ok(None) => panic!("production auth stream closed before DERP map"),
            Err(error) => ProductionAuthOutcome::Error {
                code: error.code,
                message: error.message,
                details: serde_json::to_value(error.details).unwrap(),
            },
        };
        server.abort();
        outcome
    }

    fn session_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("codewire.session_token={token}").parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn production_user_credentials_match_for_connect_and_grpc() {
        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!(
                "DATABASE_URL unset — skipping coordinator production credential protocol matrix"
            );
            return;
        };
        let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
        let fixtures = seed_production_auth_fixtures(&pool).await;

        assert!(fixtures.api_key.starts_with("cw_"));
        assert_eq!(fixtures.api_key.len(), 67);
        let api_user = authenticate_headers(
            &AuthState { pool: pool.clone() },
            &headers_with_bearer(&fixtures.api_key),
        )
        .await
        .unwrap();
        assert_eq!(api_user.org_id.as_deref(), Some(fixtures.org_a.as_str()));

        let success_cases = [
            (
                "session org A",
                session_headers(&fixtures.session_token),
                fixtures.org_a.as_str(),
                fixtures.env_a,
            ),
            (
                "org-scoped API key org A",
                headers_with_bearer(&fixtures.api_key),
                fixtures.org_a.as_str(),
                fixtures.env_a,
            ),
            (
                "opaque OIDC bearer org A",
                headers_with_bearer(&fixtures.oidc_token),
                fixtures.org_a.as_str(),
                fixtures.env_a,
            ),
            (
                "session org B control",
                session_headers(&fixtures.session_token),
                fixtures.org_b.as_str(),
                fixtures.env_b,
            ),
        ];
        for (label, headers, org_id, environment_id) in success_cases {
            let connect = production_auth_outcome(
                pool.clone(),
                Protocol::Connect,
                headers.clone(),
                org_id,
                environment_id,
            )
            .await;
            let grpc = production_auth_outcome(
                pool.clone(),
                Protocol::Grpc,
                headers,
                org_id,
                environment_id,
            )
            .await;
            assert_eq!(connect, ProductionAuthOutcome::DerpMap, "{label}");
            assert_eq!(grpc, connect, "{label}");
        }

        for protocol in [Protocol::Connect, Protocol::Grpc] {
            let outcome = production_auth_outcome(
                pool.clone(),
                protocol,
                headers_with_bearer(&fixtures.identity_oidc_token),
                &fixtures.org_a,
                fixtures.env_a,
            )
            .await;
            let ProductionAuthOutcome::Error {
                code,
                message,
                details,
            } = outcome
            else {
                panic!("identity-only OIDC token reached coordinator product authorization");
            };
            assert_eq!(code, connectrpc::ErrorCode::PermissionDenied);
            assert_eq!(
                message.as_deref(),
                Some("OIDC access token lacks required codewire.api scope")
            );
            if protocol == Protocol::Connect {
                let details = details.as_array().expect("Connect error details");
                assert_eq!(details.len(), 1, "{protocol:?} details: {details:?}");
                assert_eq!(details[0]["type"], "google.rpc.ErrorInfo");
                assert!(
                    details[0]["value"]
                        .as_str()
                        .is_some_and(|value| !value.is_empty()),
                    "canonical ErrorInfo must carry encoded reason/hint metadata"
                );
            }
        }

        let wrong_org_headers = headers_with_bearer(&fixtures.api_key);
        let connect = production_auth_outcome(
            pool.clone(),
            Protocol::Connect,
            wrong_org_headers.clone(),
            &fixtures.org_b,
            fixtures.env_b,
        )
        .await;
        let grpc = production_auth_outcome(
            pool.clone(),
            Protocol::Grpc,
            wrong_org_headers,
            &fixtures.org_b,
            fixtures.env_b,
        )
        .await;
        let expected = ProductionAuthOutcome::Error {
            code: connectrpc::ErrorCode::NotFound,
            message: Some("organization not found".into()),
            details: serde_json::json!([]),
        };
        assert_eq!(connect, expected);
        assert_eq!(grpc, connect);

        clean_production_auth_fixtures(&pool, &fixtures).await;
    }

    /// How a client coordinate stream ended, or `None` if it was still open
    /// at the deadline. Messages that arrive meanwhile (pings, peer updates)
    /// are read and ignored.
    async fn stream_end_before(
        stream: &mut connectrpc::client::BidiStream<
            <HttpClient as connectrpc::client::ClientTransport>::ResponseBody,
            CoordinateRequest,
            codewire_proto::codewire::internal::v1::CoordinateResponseView<'static>,
        >,
        within: std::time::Duration,
    ) -> Option<Result<(), ConnectError>> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let message: Result<Option<connectrpc::StreamMessage<CoordinateResponse>>, _> =
                match tokio::time::timeout_at(deadline, stream.message()).await {
                    Err(_) => return None,
                    Ok(message) => message,
                };
            match message {
                Ok(Some(_)) => {}
                Ok(None) => return Some(Ok(())),
                Err(error) => return Some(Err(error)),
            }
        }
    }

    // #3828: a client is authorized when it joins, and again on every
    // re-check; losing access ends its session, so the environment drops it.
    #[tokio::test]
    async fn production_client_session_ends_when_its_access_is_revoked() {
        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset — skipping coordinator client re-check");
            return;
        };
        let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
        let fixtures = seed_production_auth_fixtures(&pool).await;
        let recheck = std::time::Duration::from_millis(100);
        let (addr, server) = start_production_auth_app_with_recheck(pool.clone(), recheck).await;

        let mut stream = h2c_client_with_protocol_and_headers(
            addr,
            Protocol::Connect,
            session_headers(&fixtures.session_token),
        )
        .coordinate()
        .await
        .unwrap();
        stream
            .send(request(Hello {
                org_id: fixtures.org_a.clone(),
                environment_id: fixtures.env_a.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(matches!(
            next_response(&mut stream).await.msg,
            Some(coordinate_response::Msg::DerpMap(_))
        ));

        // While the member keeps access, re-checks leave the session open.
        assert!(
            stream_end_before(&mut stream, recheck * 5).await.is_none(),
            "a client with access must stay connected across re-checks"
        );

        sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
            .bind(&fixtures.org_a)
            .bind(&fixtures.user_id)
            .execute(&pool)
            .await
            .unwrap();

        let end = stream_end_before(&mut stream, recheck * 30).await;
        server.abort();
        clean_production_auth_fixtures(&pool, &fixtures).await;
        let Some(Err(error)) = end else {
            panic!("a client removed from the organization kept its session: {end:?}");
        };
        assert_eq!(error.code, connectrpc::ErrorCode::PermissionDenied);
        assert_eq!(error.message.as_deref(), Some("environment access revoked"));
    }

    fn headers_with_bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    #[test]
    fn proto_node_boundary_round_trips_tailnet_shape() {
        let id = Uuid::new_v4();
        let node = codewire_tailnet::node::Node {
            id,
            as_of: time::OffsetDateTime::parse(
                "2026-07-11T12:00:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap(),
            key: NodePublic::from_raw([0x11; 32]),
            disco_key: DiscoPublic::from_raw([0x22; 32]),
            preferred_derp: 7,
            derp_latency: None,
            endpoints: vec![],
            addresses: vec![prefix_from_uuid(&id)],
        };
        let proto = tailnet_node_to_proto(node.clone()).unwrap();
        let roundtrip = proto_node_to_tailnet(proto).unwrap();
        assert_eq!(
            serde_json::to_value(roundtrip).unwrap(),
            serde_json::to_value(node).unwrap()
        );
    }

    #[test]
    fn malformed_proto_node_is_invalid_argument() {
        let error = proto_node_to_tailnet(ProtoNode {
            id: "not-a-uuid".into(),
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn session_heartbeat_is_a_typed_ping() {
        let response = session_output_to_proto(SessionOutput::Heartbeat).unwrap();
        assert!(matches!(
            response.msg,
            Some(coordinate_response::Msg::Ping(_))
        ));
    }

    #[tokio::test]
    async fn first_non_hello_error_is_identical_for_connect_and_grpc() {
        let mut outcomes = Vec::new();
        for protocol in [Protocol::Connect, Protocol::Grpc] {
            let (addr, server) = start_hermetic_app().await;
            let mut stream = h2c_client_with_protocol(addr, protocol)
                .coordinate()
                .await
                .unwrap();
            stream.send(request(ProtoNode::default())).await.unwrap();
            stream.close_send();
            let error = stream.message::<CoordinateResponse>().await.unwrap_err();
            assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
            outcomes.push((
                error.code,
                error.message,
                serde_json::to_value(error.details).unwrap(),
            ));
            server.abort();
        }
        assert_eq!(outcomes[0], outcomes[1]);
    }

    #[tokio::test]
    async fn empty_stream_requires_hello() {
        let (addr, server) = start_hermetic_app().await;
        let mut stream = h2c_client(addr).coordinate().await.unwrap();
        stream.close_send();
        let error = stream.message::<CoordinateResponse>().await.unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
        server.abort();
    }

    #[tokio::test]
    async fn connect_and_grpc_hello_derp_node_peer_update_roundtrip() {
        for protocol in [Protocol::Connect, Protocol::Grpc] {
            let (addr, server) = start_hermetic_app().await;
            let client = h2c_client_with_protocol(addr, protocol);
            let environment_id = Uuid::new_v4();
            let mut sidecar = client.coordinate().await.unwrap();
            let mut user = client.coordinate().await.unwrap();

            sidecar
                .send(request(Hello {
                    environment_id: environment_id.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap();
            user.send(request(Hello {
                org_id: "org-1".into(),
                environment_id: environment_id.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();

            for stream in [&mut sidecar, &mut user] {
                assert!(
                    matches!(
                        next_response(stream).await.msg,
                        Some(coordinate_response::Msg::DerpMap(_))
                    ),
                    "{protocol:?}"
                );
                assert_eq!(
                    stream
                        .headers()
                        .and_then(|headers| headers.get("x-accel-buffering"))
                        .and_then(|value| value.to_str().ok()),
                    Some("no"),
                    "{protocol:?} streaming responses must disable proxy buffering"
                );
            }

            let sidecar_node = codewire_tailnet::node::Node {
                id: environment_id,
                as_of: time::OffsetDateTime::parse(
                    "2026-07-11T12:00:00Z",
                    &time::format_description::well_known::Rfc3339,
                )
                .unwrap(),
                key: NodePublic::from_raw([0x11; 32]),
                disco_key: DiscoPublic::from_raw([0x22; 32]),
                preferred_derp: 7,
                derp_latency: None,
                endpoints: vec![],
                addresses: vec![prefix_from_uuid(&environment_id)],
            };
            sidecar
                .send(request(tailnet_node_to_proto(sidecar_node).unwrap()))
                .await
                .unwrap();
            let response = next_response(&mut user).await;
            let Some(coordinate_response::Msg::PeerUpdate(update)) = response.msg else {
                panic!("expected {protocol:?} peer_update, got {response:?}");
            };
            assert_eq!(update.nodes.len(), 1, "{protocol:?}");
            assert_eq!(
                update.nodes[0].id,
                environment_id.to_string(),
                "{protocol:?}"
            );

            sidecar.close_send();
            user.close_send();
            server.abort();
        }
    }

    #[tokio::test]
    #[ignore = "requires NATS_URL pointing at a JetStream-enabled NATS server"]
    async fn generated_protocol_cross_replica_fanout_round_trips_over_nats() {
        let nats_url =
            std::env::var("NATS_URL").expect("set NATS_URL to a JetStream-enabled NATS server");
        let sidecar_plane =
            CoordinationPlane::setup(async_nats::connect(nats_url.clone()).await.unwrap(), 1)
                .await
                .unwrap();
        let client_plane =
            CoordinationPlane::setup(async_nats::connect(nats_url).await.unwrap(), 1)
                .await
                .unwrap();

        let environment_id = Uuid::new_v4();
        // The bucket binds node keys for days, so every run announces fresh ones.
        let fresh_key = || {
            let mut raw = [0_u8; 32];
            raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
            raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
            NodePublic::from_raw(raw)
        };
        let (sidecar_key, client_key) = (fresh_key(), fresh_key());
        let (mut sidecar_state, _) = lazy_state();
        sidecar_state.coordination = Some(sidecar_plane.clone());
        let (sidecar_addr, sidecar_server) = start_hermetic_app_with_state(sidecar_state).await;
        let (mut client_state, _) = lazy_state();
        client_state.coordination = Some(client_plane);
        let (client_addr, client_server) = start_hermetic_app_with_state(client_state).await;

        let mut sidecar = h2c_client_with_protocol(sidecar_addr, Protocol::Connect)
            .coordinate()
            .await
            .unwrap();
        let mut client = h2c_client_with_protocol(client_addr, Protocol::Grpc)
            .coordinate()
            .await
            .unwrap();
        sidecar
            .send(request(Hello {
                environment_id: environment_id.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        client
            .send(request(Hello {
                org_id: "org-1".into(),
                environment_id: environment_id.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        for stream in [&mut sidecar, &mut client] {
            assert!(matches!(
                next_response(stream).await.msg,
                Some(coordinate_response::Msg::DerpMap(_))
            ));
        }

        let sidecar_node = codewire_tailnet::node::Node {
            id: environment_id,
            as_of: time::OffsetDateTime::parse(
                "2026-07-11T12:00:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap(),
            key: sidecar_key,
            disco_key: DiscoPublic::from_raw([0x32; 32]),
            preferred_derp: 11,
            derp_latency: None,
            endpoints: vec![],
            addresses: vec![prefix_from_uuid(&environment_id)],
        };
        sidecar
            .send(request(tailnet_node_to_proto(sidecar_node).unwrap()))
            .await
            .unwrap();
        let response = next_response(&mut client).await;
        let Some(coordinate_response::Msg::PeerUpdate(update)) = response.msg else {
            panic!("expected cross-replica sidecar peer update, got {response:?}");
        };
        assert_eq!(update.nodes.len(), 1);
        assert_eq!(update.nodes[0].id, environment_id.to_string());
        assert_eq!(update.nodes[0].preferred_derp, 11);
        let persisted = sidecar_plane
            .get_sidecar_node(environment_id)
            .await
            .unwrap()
            .expect("sidecar node must be persisted in coordinator KV");
        assert_eq!(persisted.0, 1, "the KV node is stamped with its generation");
        assert_eq!(persisted.1.id, environment_id);
        assert_eq!(persisted.1.preferred_derp, 11);

        let proposed_client_id = Uuid::new_v4();
        let client_node = codewire_tailnet::node::Node {
            id: proposed_client_id,
            as_of: time::OffsetDateTime::parse(
                "2026-07-11T12:00:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap(),
            key: client_key,
            disco_key: DiscoPublic::from_raw([0x42; 32]),
            preferred_derp: 7,
            derp_latency: None,
            endpoints: vec![],
            addresses: vec![prefix_from_uuid(&proposed_client_id)],
        };
        client
            .send(request(tailnet_node_to_proto(client_node).unwrap()))
            .await
            .unwrap();
        let response = next_response(&mut sidecar).await;
        let Some(coordinate_response::Msg::PeerUpdate(update)) = response.msg else {
            panic!("expected cross-replica client peer update, got {response:?}");
        };
        assert_eq!(update.nodes.len(), 1);
        assert_eq!(update.nodes[0].preferred_derp, 7);
        let assigned_client_id = Uuid::parse_str(&update.nodes[0].id).unwrap();
        assert_ne!(assigned_client_id, proposed_client_id);

        client.close_send();
        let response = next_response(&mut sidecar).await;
        let Some(coordinate_response::Msg::PeerRemove(remove)) = response.msg else {
            panic!("expected cross-replica client removal, got {response:?}");
        };
        assert_eq!(remove.peer_id, assigned_client_id.to_string());

        sidecar.close_send();
        sidecar_plane
            .kv
            .delete(crate::sidecar_key(environment_id))
            .await
            .ok();
        for key in [sidecar_key, client_key] {
            sidecar_plane
                .node_bindings
                .0
                .purge(crate::node_keys::key_hex(&key))
                .await
                .ok();
        }
        sidecar_server.abort();
        client_server.abort();
    }

    #[tokio::test]
    async fn coordinator_policy_rejects_grpc_web_and_unrelated_content_types() {
        let (state, _) = lazy_state();
        let router = router_with_authorizer(
            state,
            Arc::new(HermeticAuthorizer),
            hermetic_checks(),
            SessionRevocations::disabled_for_test(),
        );
        for content_type in [
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/grpc-web-text",
            "application/grpc+json",
            "application/connect+thrift",
            "text/plain",
        ] {
            let response = tower::ServiceExt::oneshot(
                router.clone(),
                axum::http::Request::post("/codewire.internal.v1.CoordinatorService/Coordinate")
                    .header("content-type", content_type)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert_eq!(
                response
                    .headers()
                    .get("accept-post")
                    .and_then(|value| value.to_str().ok()),
                Some(codewire_server_core::connect::ACCEPT_POST_WITH_GRPC),
                "{content_type}"
            );
        }
    }

    #[tokio::test]
    async fn generated_route_is_mounted_and_legacy_websocket_routes_are_absent() {
        let (state, auth) = lazy_state();
        let app = super::super::router(state, auth);
        let generated = tower::ServiceExt::oneshot(
            app.clone(),
            axum::http::Request::post("/codewire.internal.v1.CoordinatorService/Coordinate")
                .header("content-type", "application/connect+proto")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_ne!(generated.status(), StatusCode::NOT_FOUND);

        for path in [
            "/api/v1/internal/gateway/coordinate",
            "/api/v1/organizations/org/environments/env/coordinate",
        ] {
            let response = tower::ServiceExt::oneshot(
                app.clone(),
                axum::http::Request::get(path).body(Body::empty()).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
