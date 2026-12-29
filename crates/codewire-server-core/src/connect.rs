//! Connect-RPC mount helper.
//!
//! Design: `docs/dev/CONNECT-SERVER.md` (decisions D1, D6b, D7, D9). Connect
//! services mount into the same axum binaries as REST — same port, same
//! [`crate::AppBuilder`] middleware
//! stack — via [`crate::AppBuilder::with_connect_routes`], which delegates to
//! [`connect_router`] here.
//!
//! What the mount adds around the raw `connectrpc` service:
//!
//! - **Per-service routing.** One axum route per registered Connect service
//!   (`/{package}.{Service}/{*method}`), never a catch-all fallback, so the
//!   REST surface's 404 behavior is untouched and only real RPC paths reach
//!   the Connect dispatcher.
//! - **Content-type enforcement (D6b/D9).** POSTs whose `Content-Type` is
//!   not admitted by the mount's explicit protocol policy are rejected with
//!   `415 Unsupported Media Type` + `Accept-Post` before any handler or
//!   dispatcher code runs. The shared policy admits only Connect protocol
//!   content types (`application/json`, `application/proto`,
//!   `application/connect+json`, `application/connect+proto`); exactly the
//!   Coordinator, EnvironmentSessionService and CredentialDelegationService mounts opt into native gRPC
//!   (`application/grpc`, `application/grpc+proto`) for their public CLI edge.
//!   No policy admits gRPC-Web. This makes every accepted POST non-simple in the
//!   CSRF sense (a browser cannot emit one without a preflight) and
//!   mechanically enforces D9's default "Connect protocol only" posture.
//!   `Connect-Protocol-Version` is validated when present (the library
//!   rejects values other than `1`) but is **not required** — decision
//!   recorded at D6b: the content-type gate already closes the residual
//!   CSRF vector, and requiring the header would break the ADR's plain-curl
//!   property for no additional security.
//! - **Per-RPC log event (D7).** Every request to a mounted Connect path
//!   emits one INFO event (target `connect_rpc`) carrying the service,
//!   method, wire protocol (`connect` or `grpc` after admission; `unknown`
//!   for pre-admission rejection), Connect status code, duration, credential
//!   kind, privacy-conscious principal fingerprint, server-derived synthetic
//!   classification, and request user agent — the evidence substrate for the
//!   migration's production-rollout gates.
//! - **Auth layer (D3, WI-2).** [`ConnectAuthLayer`] wraps the existing
//!   [`authenticate()`](crate::auth::authenticate) credential stack (session
//!   cookie, `cw_` API key, opaque OIDC bearer)
//!   in front of the Connect dispatcher — mount modes `authenticated` and
//!   `admin`, plus an explicit per-method public allowlist. Rejections are
//!   rendered through 01's Connect error renderer (D4): canonical code +
//!   `google.rpc.ErrorInfo` detail carrying today's `code`/`hint` and the
//!   request id — never the REST JSON envelope. Every response the layer
//!   handles, rejections included, is `Cache-Control: no-store`. Handlers
//!   read the authenticated caller back via [`auth_user`].

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use http::{HeaderValue, Method, StatusCode, header};
use sha2::{Digest, Sha256};

use crate::auth::{
    AuthState, AuthUser, CredentialContext, CredentialMutationAuthority, OAuthBearerAuthority,
    bearer_token, require_product_access, resolve_authentication,
    resolve_credential_mutation_authentication, resolve_oauth_bearer_authentication,
    session_cookie,
};
use crate::error::AppError;

/// `Accept-Post` value advertised on a 415 rejection: the Connect protocol
/// content types this mount accepts (D9 — Connect only; gRPC and gRPC-Web
/// are deliberately absent).
pub const ACCEPT_POST: &str =
    "application/connect+json, application/connect+proto, application/json, application/proto";
/// `Accept-Post` for an explicit first-party native-gRPC exception.
pub const ACCEPT_POST_WITH_GRPC: &str = "application/connect+json, application/connect+proto, application/json, application/proto, application/grpc, application/grpc+proto";

/// Wire protocols admitted by one Connect-RPC mount.
///
/// Every mount defaults to [`Self::ConnectOnly`]. CoordinatorService and
/// EnvironmentSessionService and CredentialDelegationService are explicit exceptions: their public-edge
/// CLI legs need native gRPC while their direct h2c legs continue to use
/// Connect. gRPC-Web is never admitted.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProtocolPolicy {
    /// Connect protocol only (the shared default).
    #[default]
    ConnectOnly,
    /// Connect plus native gRPC; reserved for an evidence-approved first-party
    /// bidi service mount.
    ConnectAndGrpc,
}

impl ProtocolPolicy {
    fn accept_post(self) -> &'static str {
        match self {
            Self::ConnectOnly => ACCEPT_POST,
            Self::ConnectAndGrpc => ACCEPT_POST_WITH_GRPC,
        }
    }

    fn protocol_for(
        self,
        method: &Method,
        content_type: Option<&HeaderValue>,
    ) -> Option<&'static str> {
        if method == Method::GET {
            return Some("connect");
        }
        if method != Method::POST {
            return None;
        }
        let essence = content_type_essence(content_type?)?;
        if is_connect_essence(&essence) {
            return Some("connect");
        }
        if self == Self::ConnectAndGrpc && is_native_grpc_essence(&essence) {
            return Some("grpc");
        }
        None
    }
}

/// Cap for buffering unary error bodies in [`log_rpc`]'s Connect-code
/// sniffing. Connect unary errors are small JSON documents; anything larger
/// falls back to the HTTP-status mapping instead of being buffered.
const MAX_ERROR_SNIFF_BYTES: u64 = 64 * 1024;

const PRINCIPAL_FINGERPRINT_DOMAIN: &[u8] = b"codewire.connect_rpc.principal.v1\0";

/// Server-side default and maximum for bounded unary product RPCs.
///
/// Only all-unary services mounted through [`connect_unary_router_with_auth`]
/// receive this policy. Streaming, bidi, SSE, file-transfer, and exec paths
/// remain outside it.
pub const CONNECT_UNARY_SERVER_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum time spent resolving a Connect credential before dispatcher entry.
///
/// Authentication deliberately runs before method dispatch, so the
/// dispatcher [`connectrpc::DeadlinePolicy`] cannot cover this database work.
pub const CONNECT_AUTH_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Response extension carrying the validated credential kind for the
/// per-RPC log event (D7).
#[derive(Debug, Clone, Copy)]
pub struct RpcCredentialKind(pub &'static str);

/// Response extension carrying the server-validated principal evidence for
/// the per-RPC event (doc 05 D9).
#[derive(Debug, Clone)]
struct RpcPrincipalEvidence {
    principal_fingerprint: String,
    synthetic: bool,
}

/// Request extension mirroring [`RpcPrincipalEvidence::synthetic`] so Connect
/// handlers can tag telemetry with the exact same server-derived synthetic
/// classification as `connect_rpc`.
#[derive(Debug, Clone, Copy)]
struct RpcSyntheticTraffic(bool);

impl RpcPrincipalEvidence {
    fn authenticated(user_id: &str, synthetic_user_ids: &BTreeSet<String>) -> Self {
        Self {
            principal_fingerprint: principal_fingerprint(user_id),
            synthetic: synthetic_user_ids.contains(user_id),
        }
    }
}

fn principal_fingerprint(user_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PRINCIPAL_FINGERPRINT_DOMAIN);
    hasher.update(user_id.as_bytes());
    let digest = hasher.finalize();
    let mut fingerprint = String::with_capacity(32);
    for byte in &digest[..16] {
        write!(&mut fingerprint, "{byte:02x}").expect("writing to a String cannot fail");
    }
    fingerprint
}

#[derive(Debug, Clone, Copy)]
struct ValidatedRpcProtocol(&'static str);

/// Builds the axum router that serves a [`connectrpc::Router`] behind the
/// standard middleware stack.
///
/// Registers one route per Connect service present in `connect`
/// (`/{package}.{Service}/{*method}`) and layers the D6b content-type gate
/// and the D7 per-RPC log event around the Connect dispatcher. Merge the
/// result into an [`AppBuilder`](crate::AppBuilder) via
/// [`with_connect_routes`](crate::AppBuilder::with_connect_routes) so
/// request-id, tracing, CORS, panic recovery, and the `x-codewire-service`
/// header apply to RPCs exactly as they do to REST (D1).
///
/// Unknown *methods* of a mounted service reach the Connect dispatcher and
/// get a Connect-shaped `unimplemented` error; unknown *services* fall
/// through to the enclosing router (today's 404 behavior) until the edge
/// work (WI-4) routes them.
///
/// This mount carries **no user-auth layer** — D3's third mode (internal /
/// self-authenticating services, where the handler validates its own
/// credential). User-facing mounts go through
/// [`connect_router_with_auth`].
pub fn connect_router(connect: connectrpc::Router) -> axum::Router {
    build_connect_router(connect, None, None, ProtocolPolicy::ConnectOnly, None, None)
}

/// [`connect_router`] with an explicit wire-protocol policy.
///
/// This exists for a documented native-gRPC public-edge exception. Callers
/// must opt in per mount; the shared default stays Connect-only and no policy
/// admits gRPC-Web.
pub fn connect_router_with_protocol_policy(
    connect: connectrpc::Router,
    protocol_policy: ProtocolPolicy,
) -> axum::Router {
    build_connect_router(connect, None, None, protocol_policy, None, None)
}

/// [`connect_router`] with a [`ConnectAuthLayer`] in front of the dispatcher
/// (D3 mount modes `authenticated` / `admin`, plus the per-method public
/// allowlist). The layer sits inside the D6b content-type gate — a
/// non-Connect POST is 415 before any credential is examined — and inside
/// the D7 log event, which reads the layer's validated credential kind from
/// the [`RpcCredentialKind`] response extension and its principal evidence
/// from a separate response extension.
pub fn connect_router_with_auth(
    connect: connectrpc::Router,
    auth: ConnectAuthLayer,
) -> axum::Router {
    build_connect_router(
        connect,
        Some(auth),
        None,
        ProtocolPolicy::ConnectOnly,
        None,
        None,
    )
}

/// [`connect_router_with_auth`] with `inner` applied to the service routes
/// inside the auth layer, so it sees only authenticated requests, with the
/// layer's [`AuthUser`] in their extensions. For a mount-specific admission
/// that must never run for an unauthenticated request.
pub fn connect_router_with_auth_and_inner(
    connect: connectrpc::Router,
    auth: ConnectAuthLayer,
    inner: impl FnOnce(axum::Router) -> axum::Router,
) -> axum::Router {
    let routes = inner(mount_services(connect, None, None));
    wrap_mount(routes, Some(auth), None, ProtocolPolicy::ConnectOnly)
}

/// [`connect_router_with_auth`] with an explicit wire-protocol policy.
///
/// This is reserved for an evidence-approved authenticated first-party bidi
/// mount. The policy changes only protocol admission; the same auth layer,
/// canonical error renderer, generated handler, and state serve both admitted
/// protocols.
pub fn connect_router_with_auth_and_protocol_policy(
    connect: connectrpc::Router,
    auth: ConnectAuthLayer,
    protocol_policy: ProtocolPolicy,
) -> axum::Router {
    build_connect_router(connect, Some(auth), None, protocol_policy, None, None)
}

/// An explicitly bounded authenticated streaming mount. The caller supplies
/// its checked protocol envelope ceiling; other mounts retain the unchanged
/// dispatcher defaults. This changes neither authentication nor deadline policy.
pub fn connect_router_with_auth_protocol_and_limits(
    connect: connectrpc::Router,
    auth: ConnectAuthLayer,
    protocol_policy: ProtocolPolicy,
    limits: connectrpc::Limits,
) -> axum::Router {
    build_connect_router(
        connect,
        Some(auth),
        None,
        protocol_policy,
        None,
        Some(limits),
    )
}

/// [`connect_router_with_auth`] for an all-unary product service.
///
/// The dispatcher applies the owner-approved 60-second default and maximum.
/// This entry point is intentionally separate from the ordinary mount so an
/// established streaming or bidi response can never inherit the unary
/// lifetime policy accidentally.
pub fn connect_unary_router_with_auth(
    connect: connectrpc::Router,
    auth: ConnectAuthLayer,
) -> axum::Router {
    let deadline_policy = connectrpc::DeadlinePolicy::new()
        .with_default_timeout(CONNECT_UNARY_SERVER_TIMEOUT)
        .with_max(CONNECT_UNARY_SERVER_TIMEOUT);
    build_connect_router(
        connect,
        Some(auth),
        None,
        ProtocolPolicy::ConnectOnly,
        Some(deadline_policy),
        None,
    )
}

/// A self-authenticating all-unary mount with explicit message limits.
///
/// Like [`connect_router`] it carries no user-auth layer: the handler
/// validates its own credential. It adds the unary 60-second deadline policy
/// and the caller's [`connectrpc::Limits`], for a small closed surface such as
/// a tenant-reachable cluster listener.
pub fn connect_unary_router_with_limits(
    connect: connectrpc::Router,
    limits: connectrpc::Limits,
) -> axum::Router {
    let deadline_policy = connectrpc::DeadlinePolicy::new()
        .with_default_timeout(CONNECT_UNARY_SERVER_TIMEOUT)
        .with_max(CONNECT_UNARY_SERVER_TIMEOUT);
    build_connect_router(
        connect,
        None,
        None,
        ProtocolPolicy::ConnectOnly,
        Some(deadline_policy),
        Some(limits),
    )
}

/// Builds an all-unary private Connect mount whose outer authentication layer
/// validates the scoped HMAC service hop and removes forwarded credential
/// metadata before generated-service dispatch. Handlers can observe only a
/// typed [`MeshAuthorizationPrincipal`].
pub fn connect_unary_router_with_mesh_authorization(
    connect: connectrpc::Router,
    authorization: MeshAuthorizationLayer,
) -> axum::Router {
    let deadline_policy = connectrpc::DeadlinePolicy::new()
        .with_default_timeout(CONNECT_UNARY_SERVER_TIMEOUT)
        .with_max(CONNECT_UNARY_SERVER_TIMEOUT);
    build_connect_router(
        connect,
        None,
        Some(PrivateHopLayer::MeshAuthorization(authorization)),
        ProtocolPolicy::ConnectOnly,
        Some(deadline_policy),
        None,
    )
}

/// Builds an all-unary private Connect mount reachable only with a scoped
/// service-only HMAC credential ([`InternalServiceLayer`]). No user
/// credential is accepted on it, and none reaches its handlers.
pub fn connect_unary_router_with_internal_service(
    connect: connectrpc::Router,
    layer: InternalServiceLayer,
) -> axum::Router {
    let deadline_policy = connectrpc::DeadlinePolicy::new()
        .with_default_timeout(CONNECT_UNARY_SERVER_TIMEOUT)
        .with_max(CONNECT_UNARY_SERVER_TIMEOUT);
    build_connect_router(
        connect,
        None,
        Some(PrivateHopLayer::InternalService(layer)),
        ProtocolPolicy::ConnectOnly,
        Some(deadline_policy),
        None,
    )
}

/// Builds a streaming-capable private Connect mount reachable only with a scoped
/// service-only HMAC credential ([`InternalServiceLayer`]), without the unary
/// 60-second deadline cap.
pub fn connect_router_with_internal_service(
    connect: connectrpc::Router,
    layer: InternalServiceLayer,
) -> axum::Router {
    build_connect_router(
        connect,
        None,
        Some(PrivateHopLayer::InternalService(layer)),
        ProtocolPolicy::ConnectOnly,
        None,
        None,
    )
}

/// The authentication boundary of a private, cluster-local mount.
enum PrivateHopLayer {
    MeshAuthorization(MeshAuthorizationLayer),
    InternalService(InternalServiceLayer),
}

fn build_connect_router(
    connect: connectrpc::Router,
    auth: Option<ConnectAuthLayer>,
    private_hop: Option<PrivateHopLayer>,
    protocol_policy: ProtocolPolicy,
    deadline_policy: Option<connectrpc::DeadlinePolicy>,
    limits: Option<connectrpc::Limits>,
) -> axum::Router {
    let routes = mount_services(connect, deadline_policy, limits);
    wrap_mount(routes, auth, private_hop, protocol_policy)
}

/// One route per Connect service in `connect`, each to its dispatcher.
fn mount_services(
    connect: connectrpc::Router,
    deadline_policy: Option<connectrpc::DeadlinePolicy>,
    limits: Option<connectrpc::Limits>,
) -> axum::Router {
    // Distinct fully-qualified service names, e.g.
    // "codewire.testing.v1.PingService" from "codewire.testing.v1.PingService/Ping".
    let services: BTreeSet<String> = connect
        .methods()
        .filter_map(|path| path.split('/').next())
        .map(str::to_owned)
        .collect();

    let mut service = connectrpc::ConnectRpcService::new(connect);
    if let Some(limits) = limits {
        service = service.with_limits(limits);
    }
    if let Some(deadline_policy) = deadline_policy {
        service = service.with_deadline_policy(deadline_policy);
    }
    let mut router = axum::Router::new();
    for name in &services {
        router = router.route_service(&format!("/{name}/{{*method}}"), service.clone());
    }
    router
}

/// Wraps a mount's service routes in its authentication and the shared
/// protocol gate, streaming and log layers.
fn wrap_mount(
    mut router: axum::Router,
    auth: Option<ConnectAuthLayer>,
    private_hop: Option<PrivateHopLayer>,
    protocol_policy: ProtocolPolicy,
) -> axum::Router {
    if let Some(auth) = auth {
        router = auth.apply(router);
    }
    match private_hop {
        Some(PrivateHopLayer::MeshAuthorization(authorization)) => {
            router = authorization.apply(router);
        }
        Some(PrivateHopLayer::InternalService(layer)) => {
            router = layer.apply(router);
        }
        None => {}
    }

    // `.layer` wraps outside-in as written bottom-to-top, so the log event
    // (added last) is outermost and also observes content-type rejections;
    // the auth layer (applied above) is innermost — a request must be a
    // well-formed Connect POST/GET before any credential is examined.
    router
        .layer(axum::middleware::from_fn_with_state(
            protocol_policy,
            unbuffer_streaming_responses,
        ))
        .layer(axum::middleware::from_fn_with_state(
            protocol_policy,
            enforce_connect_content_type,
        ))
        .layer(axum::middleware::from_fn(log_rpc))
}

/// Marks streaming-protocol responses with `X-Accel-Buffering: no` so
/// nginx-family proxies deliver frames as the server paces them instead of
/// buffering the response (doc 03 D5 — the whole program's
/// `Stream*`/`Watch*` surface dies if the edge buffers). Shared mounts mark
/// exact `application/connect+json` / `application/connect+proto` responses;
/// a first-party bidi opt-in also marks exact native gRPC response types.
/// gRPC-Web is never included.
/// Mirrors the SSE precedent in `codewire-orchestration::api::proxy`. The
/// Connect edge Ingress additionally sets `proxy-buffering: off`; the
/// header makes the posture per-response and independent of edge
/// annotation drift. Handlers that set the header themselves win.
async fn unbuffer_streaming_responses(
    State(protocol_policy): State<ProtocolPolicy>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = next.run(req).await;
    let is_streaming = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(content_type_essence)
        .is_some_and(|essence| {
            is_connect_streaming_essence(&essence)
                || (protocol_policy == ProtocolPolicy::ConnectAndGrpc
                    && is_native_grpc_essence(&essence))
        });
    if is_streaming && !resp.headers().contains_key("x-accel-buffering") {
        resp.headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
    }
    resp
}

// --- auth layer (D3, WI-2) ---------------------------------------------------

/// Tower/axum auth layer for Connect mounts (doc 03 D3).
///
/// Wraps the shared credential stack —
/// the same cookie / `cw_` API key / OIDC-bearer resolution and
/// product-authorization policy REST's `require_auth` uses —
/// in front of a Connect router. On success the validated [`AuthUser`] and
/// [`CredentialContext`] are inserted into request extensions (readable in
/// handlers via [`auth_user`] and [`auth_context`]) and the credential kind is
/// reported to the D7 per-RPC log event through the [`RpcCredentialKind`]
/// response extension.
///
/// Mount modes, mirroring today's REST router topology:
///
/// - [`ConnectAuthLayer::authenticated`] — reject with Connect
///   `unauthenticated` unless a product credential validates (`require_auth`
///   twin).
/// - [`ConnectAuthLayer::admin`] — additionally reject non-admin users with
///   `permission_denied` for every method of the mount (`require_admin`
///   twin). Admin gating is per-Service: `codewire.admin.v1` services use
///   this whole-mount mode (D3).
/// - [`ConnectAuthLayer::oauth_bearer_only`] — isolated services accept only
///   an opaque OAuth bearer with product scope. Cookies never supply identity;
///   API keys never enter their lookup or bookkeeping paths.
/// - [`ConnectAuthLayer::credential_mutation`] — the isolated credential
///   mutation service accepts exact-Origin browser sessions or OAuth bearers;
///   API keys remain denied before lookup.
/// - self-authenticating internal services mount without this product-user
///   auth layer ([`connect_router`]); their handlers must validate their
///   dedicated machine identity before any domain lookup.
///
/// Two explicit per-method sets refine a mount, both defaulting to empty
/// (secure by default) and both reviewed like a route registration:
///
/// - [`allow_public`](ConnectAuthLayer::allow_public) — full
///   `/{package}.{Service}/{Method}` paths that bypass authentication
///   entirely (D3's public-method allowlist; e.g. the invitation token
///   lookup). No `AuthUser` is inserted for them.
/// - [`allow_anonymous`](ConnectAuthLayer::allow_anonymous) — full paths
///   that need no credential but use one when it is presented: a request
///   with neither a session cookie nor an `Authorization` header continues
///   without an `AuthUser`, and any presented credential is validated
///   exactly as on the mount, so an invalid one is refused, never silently
///   treated as anonymous (e.g. `cw feedback`).
/// - [`admin_only`](ConnectAuthLayer::admin_only) — full paths elevated to
///   the admin check inside an `authenticated` mount. Product admin gating
///   stays per-Service per D3; this elevation exists for the D8 probe
///   service, which deliberately spans all three modes in one Service so
///   the infrastructure can be conformance-tested end to end.
///
/// Rejections are rendered through 01's Connect renderer (D4): the same
/// `AppError` source REST renders its envelope from, mapped to a canonical
/// Connect code with a `google.rpc.ErrorInfo` detail (reason/hint/request
/// id) — never the REST JSON envelope. Org-membership checks stay in
/// handlers, unchanged.
#[derive(Clone)]
pub struct ConnectAuthLayer {
    state: AuthState,
    credential_policy: ConnectCredentialPolicy,
    session_origin: Option<HeaderValue>,
    admin_mount: bool,
    public_methods: BTreeSet<String>,
    anonymous_methods: BTreeSet<String>,
    admin_methods: BTreeSet<String>,
    synthetic_user_ids: BTreeSet<String>,
    sandbox_api_secret: Option<Arc<str>>,
    #[cfg(feature = "kubernetes-identity")]
    service_account_auth: Option<ServiceAccountMethodAuth>,
    audit_write_timeout: Duration,
}

#[cfg(feature = "kubernetes-identity")]
#[derive(Clone)]
struct ServiceAccountMethodAuth {
    methods: BTreeSet<String>,
    verifier: Arc<crate::pod_identity::KubernetesServiceAccountVerifier>,
}

#[derive(Clone, Copy)]
enum ConnectCredentialPolicy {
    Product,
    OAuthBearerOnly,
    CredentialMutation,
}

impl ConnectAuthLayer {
    /// D3 `authenticated` mount: any valid user credential passes.
    pub fn authenticated(state: AuthState) -> Self {
        Self {
            state,
            credential_policy: ConnectCredentialPolicy::Product,
            session_origin: None,
            admin_mount: false,
            public_methods: BTreeSet::new(),
            anonymous_methods: BTreeSet::new(),
            admin_methods: BTreeSet::new(),
            synthetic_user_ids: BTreeSet::new(),
            sandbox_api_secret: None,
            #[cfg(feature = "kubernetes-identity")]
            service_account_auth: None,
            audit_write_timeout: admission::DEFAULT_AUDIT_WRITE_TIMEOUT,
        }
    }

    /// Accept only the existing opaque Codewire OAuth bearer, with a live
    /// subject/client, fixed token expiry and exact `codewire.api` scope.
    ///
    /// Unlike `authenticated`, this mount ignores cookies entirely and rejects
    /// API keys before database access. Its pool needs only identity SELECTs:
    /// `oidc_access_tokens(token_hash,user_id,client_id,scopes,expires_at)`,
    /// `users(id,is_admin,enabled)` and `oidc_clients(id,disabled)`. No session, API-key,
    /// refresh-token or signing-key authority is needed. Handlers must still
    /// authorize the authenticated owner and resource; payload IDs confer none.
    pub fn oauth_bearer_only(state: AuthState) -> Self {
        Self {
            credential_policy: ConnectCredentialPolicy::OAuthBearerOnly,
            ..Self::authenticated(state)
        }
    }

    /// Credential-mutation mount: accept either an exact original OAuth bearer
    /// or a live browser session arriving from the configured public origin.
    /// API keys are rejected before lookup. This mode is intentionally not
    /// reusable by delegation or general product mounts.
    pub fn credential_mutation(state: AuthState, session_origin: HeaderValue) -> Self {
        Self {
            credential_policy: ConnectCredentialPolicy::CredentialMutation,
            session_origin: Some(session_origin),
            ..Self::authenticated(state)
        }
    }

    /// Finite account-owned GitHub metadata operations inside the isolated
    /// authority. Keep the same exact-Origin session/original-OAuth policy and
    /// opaque retained authority as credential mutations; this does not admit
    /// browser sessions to delegation or ordinary runtime grants.
    pub fn github_repository(state: AuthState, session_origin: HeaderValue) -> Self {
        Self::credential_mutation(state, session_origin)
    }

    /// D3 `admin` mount: every method additionally requires `is_admin`
    /// (non-admin users get `permission_denied`).
    pub fn admin(state: AuthState) -> Self {
        Self {
            admin_mount: true,
            ..Self::authenticated(state)
        }
    }

    /// Allowlist full `/{package}.{Service}/{Method}` paths that bypass
    /// authentication (D3). Handlers behind these paths see no
    /// [`AuthUser`]; the D7 event logs `credential=none` for them.
    #[must_use]
    pub fn allow_public<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.public_methods
            .extend(methods.into_iter().map(|m| normalize_method_path(m.into())));
        self
    }

    /// Allowlist full `/{package}.{Service}/{Method}` paths that accept a
    /// request without a credential. A request that presents a session
    /// cookie or an `Authorization` header is authenticated and authorized
    /// exactly like the rest of the mount, and its handler sees the
    /// [`AuthUser`]; one that presents neither reaches the handler with no
    /// `AuthUser`, and the D7 event logs `credential=none`.
    #[must_use]
    pub fn allow_anonymous<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.anonymous_methods
            .extend(methods.into_iter().map(|m| normalize_method_path(m.into())));
        self
    }

    /// Elevate full `/{package}.{Service}/{Method}` paths to the admin check
    /// inside an `authenticated` mount. See the type-level docs for why this
    /// exists (D8 probe); product `codewire.admin.v1` services mount with
    /// [`ConnectAuthLayer::admin`] instead.
    #[must_use]
    pub fn admin_only<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.admin_methods
            .extend(methods.into_iter().map(|m| normalize_method_path(m.into())));
        self
    }

    /// Configures the exact authenticated user IDs classified as synthetic
    /// in the `connect_rpc` event (doc 05 D9).
    ///
    /// Classification is performed from the [`AuthUser`] returned by the
    /// shared authenticator. Request headers and API-key metadata are never
    /// consulted.
    #[must_use]
    pub fn synthetic_user_ids<I, S>(mut self, user_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.synthetic_user_ids
            .extend(user_ids.into_iter().map(Into::into));
        self
    }

    /// Enables `cwsb_` sandbox API token authentication on this product mount
    /// (#6978). Non-product and admin mounts keep this unset and refuse `cwsb_`.
    #[must_use]
    pub fn with_sandbox_api_secret(mut self, secret: impl Into<String>) -> Self {
        let secret = secret.into();
        if !secret.is_empty() {
            self.sandbox_api_secret = Some(Arc::from(secret));
        }
        self
    }

    /// Allowlists exact `/{package}.{Service}/{Method}` paths to accept a
    /// short-lived Kubernetes `TokenRequest` ServiceAccount JWT verified via
    /// `TokenReview` (#7927). Non-allowlisted methods ignore it, and opaque
    /// Codewire user/admin tokens never enter `TokenReview`.
    #[cfg(feature = "kubernetes-identity")]
    #[must_use]
    pub fn allow_service_account_methods<I, S>(
        mut self,
        methods: I,
        verifier: Arc<crate::pod_identity::KubernetesServiceAccountVerifier>,
    ) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.service_account_auth = Some(ServiceAccountMethodAuth {
            methods: methods
                .into_iter()
                .map(|m| normalize_method_path(m.into()))
                .collect(),
            verifier,
        });
        self
    }

    /// Overrides the timeout for recording `api_key.refused` audit rows
    /// (default: 2 seconds). Production mounts keep the default so a slow
    /// database never stalls a 403 refusal; integration tests under heavy host
    /// contention can align this with their request bound so transient pauses
    /// do not silently drop asserted audit rows.
    #[must_use]
    pub fn with_audit_write_timeout(mut self, timeout: Duration) -> Self {
        self.audit_write_timeout = timeout;
        self
    }

    /// Applies this layer to `router` as axum middleware. Used by
    /// [`connect_router_with_auth`]; public so DB-backed integration tests
    /// (and, later, self-contained harnesses) can wrap a minimal router in
    /// exactly the middleware the real mounts use.
    pub fn apply(self, router: axum::Router) -> axum::Router {
        let layer = Arc::new(self);
        router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let layer = Arc::clone(&layer);
                async move { enforce_connect_auth(layer, req, next).await }
            },
        ))
    }
}

/// Paths are matched against `Request::uri().path()`, which always starts
/// with `/`; accept registrations with or without the leading slash.
fn normalize_method_path(path: String) -> String {
    if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    }
}

mod admission;
mod private_hop;
mod sandbox;

pub use admission::{
    AdmissionRecheck, admit_environment_stream, admit_stream, require_key_permission,
    require_third_party_oauth_method,
};
#[cfg(test)]
use private_hop::{ForwardedCredential, RedactedCredential};
pub use private_hop::{
    InternalServiceLayer, MESH_FORWARDED_AUTHORIZATION_METADATA, MESH_FORWARDED_SESSION_METADATA,
    MeshAuthorizationLayer, MeshAuthorizationPrincipal, mesh_authorization_principal,
};
pub use sandbox::{
    AuthenticatedCaller, auth_caller, require_sandbox_capability, sandbox_permission_denied,
    sandbox_principal,
};

async fn enforce_connect_auth(layer: Arc<ConnectAuthLayer>, req: Request, next: Next) -> Response {
    crate::connect_cache_policy::forbid_storage(authorize_and_dispatch(layer, req, next).await)
}

async fn authorize_and_dispatch(
    layer: Arc<ConnectAuthLayer>,
    mut req: Request,
    next: Next,
) -> Response {
    if layer.public_methods.contains(req.uri().path()) {
        // D3 allowlist bypass: no authentication attempted, no AuthUser.
        return next.run(req).await;
    }
    if layer.anonymous_methods.contains(req.uri().path()) && !presents_credential(req.headers()) {
        // No credential presented: continue anonymously, no AuthUser.
        return next.run(req).await;
    }

    // Pull everything out of the request before the first await (the body is
    // !Sync; holding &Request across an await would make this future !Send).
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let request_headers = req.headers().clone();
    let path = req.uri().path().to_owned();
    let admitted = match admission::admit(&layer, &request_headers, &path).await {
        Ok(admitted) => admitted,
        Err(admission::Refusal::Unresolved { failure, timeout }) => {
            return connect_auth_failure_response(
                admission::mark_bearer_refusal(failure, &request_headers),
                timeout,
                request_id.as_deref(),
                &request_headers,
            );
        }
        Err(admission::Refusal::Unauthorized {
            error,
            auth,
            api_key_refusal,
        }) => {
            if let Some(refusal) = api_key_refusal.as_deref() {
                admission::record_api_key_refused(
                    &layer.state.pool,
                    refusal,
                    layer.audit_write_timeout,
                )
                .await;
            }
            let mut resp = rejection_response(&error, request_id.as_deref(), &request_headers);
            // Authentication succeeded even though authorization failed, so
            // the event retains the validated credential and principal
            // evidence.
            resp.extensions_mut()
                .insert(RpcCredentialKind(auth.credential.kind().as_str()));
            resp.extensions_mut()
                .insert(RpcPrincipalEvidence::authenticated(
                    &auth.user.user_id,
                    &layer.synthetic_user_ids,
                ));
            return resp;
        }
        Err(admission::Refusal::SandboxUnauthorized { error, principal }) => {
            let mut resp = rejection_response(&error, request_id.as_deref(), &request_headers);
            resp.extensions_mut()
                .insert(RpcCredentialKind(sandbox::SANDBOX_CREDENTIAL_KIND));
            resp.extensions_mut()
                .insert(RpcPrincipalEvidence::authenticated(
                    &format!("sandbox:{}", principal.environment_id),
                    &layer.synthetic_user_ids,
                ));
            return resp;
        }
    };

    let (credential, principal_evidence) = match admitted {
        admission::AdmittedCaller::User {
            auth,
            mutation_authority,
        } => {
            let credential = RpcCredentialKind(auth.credential.kind().as_str());
            let principal_evidence =
                RpcPrincipalEvidence::authenticated(&auth.user.user_id, &layer.synthetic_user_ids);
            if let Some(authority) = auth.oauth_bearer_authority {
                req.extensions_mut().insert(authority);
            }
            if let Some(authority) = mutation_authority {
                req.extensions_mut().insert(authority);
            }
            req.extensions_mut().insert(auth.credential);
            req.extensions_mut().insert(auth.user);
            req.extensions_mut()
                .insert(RpcSyntheticTraffic(principal_evidence.synthetic));
            req.extensions_mut()
                .insert(admission::AdmissionRecheck::new(
                    Arc::clone(&layer),
                    request_headers,
                    path,
                ));
            (credential, principal_evidence)
        }
        admission::AdmittedCaller::Sandbox(principal) => {
            let credential = RpcCredentialKind(sandbox::SANDBOX_CREDENTIAL_KIND);
            let principal_evidence = RpcPrincipalEvidence::authenticated(
                &format!("sandbox:{}", principal.environment_id),
                &layer.synthetic_user_ids,
            );
            req.extensions_mut().insert(principal);
            req.extensions_mut()
                .insert(RpcSyntheticTraffic(principal_evidence.synthetic));
            (credential, principal_evidence)
        }
        #[cfg(feature = "kubernetes-identity")]
        admission::AdmittedCaller::ServiceAccount(identity) => {
            let credential = RpcCredentialKind("k8s_service_account");
            let principal_evidence =
                RpcPrincipalEvidence::authenticated(identity.username(), &layer.synthetic_user_ids);
            req.extensions_mut().insert(AuthUser {
                user_id: identity.username().to_owned(),
                org_id: None,
                is_admin: true,
                via_api_key: false,
            });
            req.extensions_mut().insert(identity);
            req.extensions_mut()
                .insert(RpcSyntheticTraffic(principal_evidence.synthetic));
            (credential, principal_evidence)
        }
    };
    let mut resp = next.run(req).await;
    resp.extensions_mut().insert(credential);
    resp.extensions_mut().insert(principal_evidence);
    resp
}

/// Whether a request presents any credential the layer would resolve: a
/// session cookie or an `Authorization` header of any form. A malformed
/// header counts, so it is refused rather than treated as anonymous.
fn presents_credential(headers: &http::HeaderMap) -> bool {
    headers.contains_key(header::AUTHORIZATION) || session_cookie(headers).is_some()
}

/// Returns the authentication budget without extending a caller's asserted
/// Connect deadline. Authenticated mounts are Connect-only today, and the
/// content-type gate runs before this layer, so `connect-timeout-ms` is the
/// only protocol timeout header admitted here. Invalid headers remain the
/// dispatcher's concern and fall back to the server's 10-second auth ceiling.
fn connect_auth_resolution_timeout(headers: &http::HeaderMap) -> Duration {
    headers
        .get("connect-timeout-ms")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_connect_timeout)
        .map(|asserted| asserted.min(CONNECT_AUTH_RESOLUTION_TIMEOUT))
        .unwrap_or(CONNECT_AUTH_RESOLUTION_TIMEOUT)
}

/// Mirrors connectrpc 0.8.1's Connect timeout grammar: an unsigned
/// millisecond value of at most ten ASCII digits.
fn parse_connect_timeout(value: &str) -> Option<Duration> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok().map(Duration::from_millis)
}

#[derive(Debug)]
enum AuthResolutionFailure {
    Authentication(AppError),
    DeadlineExceeded,
}

async fn bounded_authentication<T, F>(
    future: F,
    timeout: Duration,
) -> Result<T, AuthResolutionFailure>
where
    F: Future<Output = Result<T, AppError>>,
{
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result.map_err(AuthResolutionFailure::Authentication),
        Err(_) => Err(AuthResolutionFailure::DeadlineExceeded),
    }
}

fn connect_auth_failure_response(
    failure: AuthResolutionFailure,
    timeout: Duration,
    request_id: Option<&str>,
    request_headers: &http::HeaderMap,
) -> Response {
    match failure {
        // Absent/invalid credential renders `unauthenticated`; an
        // infrastructure fault during validation (e.g. the DB lookup
        // failing) renders through the same D2 mapping (`internal`) —
        // protocol-native either way, never the REST envelope (D4).
        AuthResolutionFailure::Authentication(err) => {
            rejection_response(&err, request_id, request_headers)
        }
        AuthResolutionFailure::DeadlineExceeded => {
            tracing::warn!(
                timeout_milliseconds = timeout.as_millis() as u64,
                "Connect credential resolution deadline exceeded"
            );
            rejection_response(&authentication_timeout_error(), request_id, request_headers)
        }
    }
}

fn authentication_timeout_error() -> AppError {
    AppError::Coded {
        status: StatusCode::GATEWAY_TIMEOUT,
        code: "authentication_timeout",
        detail: "authentication deadline exceeded".into(),
    }
}

/// Whether the authenticated caller is classified as synthetic traffic under
/// this mount's configured `synthetic_user_ids`, matching the `connect_rpc`
/// event's `synthetic` field.
pub fn is_synthetic(ctx: &connectrpc::RequestContext) -> bool {
    ctx.extensions()
        .get::<RpcSyntheticTraffic>()
        .is_some_and(|flag| flag.0)
}

/// Extracts the [`AuthUser`] that [`ConnectAuthLayer`] attached to this RPC.
///
/// Connect handlers call this instead of re-implementing credential logic —
/// the tower layer's request extensions are copied verbatim into the
/// dispatcher's [`connectrpc::RequestContext`]. Returns `unauthenticated`
/// when no user is present: an unauthenticated mount, or an allowlisted
/// public method (which bypasses authentication and must not require a
/// caller identity).
pub fn auth_user(ctx: &connectrpc::RequestContext) -> Result<&AuthUser, connectrpc::ConnectError> {
    ctx.extensions().get::<AuthUser>().ok_or_else(|| {
        connectrpc::ConnectError::unauthenticated("request has no authenticated user")
    })
}

/// Extracts the validated credential authority attached by
/// [`ConnectAuthLayer`]. OAuth client/scopes live here rather than on the
/// resource principal so future service-specific checks do not conflate
/// delegated authority with user identity.
pub fn auth_context(
    ctx: &connectrpc::RequestContext,
) -> Result<&CredentialContext, connectrpc::ConnectError> {
    ctx.extensions().get::<CredentialContext>().ok_or_else(|| {
        connectrpc::ConnectError::unauthenticated("request has no authenticated credential")
    })
}

/// Extract the original OAuth authority, with no raw bearer or digest exposed.
/// Only successfully authorized OAuth requests receive this extension; cookies,
/// API keys and public methods cannot supply it. Long-running handlers should
/// clone this value and release their request context, not retain raw headers.
pub fn oauth_bearer_authority(
    ctx: &connectrpc::RequestContext,
) -> Result<&OAuthBearerAuthority, connectrpc::ConnectError> {
    ctx.extensions()
        .get::<OAuthBearerAuthority>()
        .ok_or_else(|| {
            connectrpc::ConnectError::unauthenticated("request has no original OAuth authority")
        })
}

/// Extract the exact session-or-OAuth authority installed only by the
/// credential-mutation mount.
pub fn credential_mutation_authority(
    ctx: &connectrpc::RequestContext,
) -> Result<&CredentialMutationAuthority, connectrpc::ConnectError> {
    ctx.extensions()
        .get::<CredentialMutationAuthority>()
        .ok_or_else(|| {
            connectrpc::ConnectError::unauthenticated(
                "request has no original credential-mutation authority",
            )
        })
}

mod stream_log;
mod wire_error;
pub use wire_error::{app_error_to_wire, rpc_app_error, wire_error};

/// Builds the protocol-native HTTP response for an auth-layer rejection.
///
/// The content-type gate already validated and canonicalized the request
/// headers. Delegating the final encoding to connectrpc preserves the same
/// canonical error and `google.rpc` details as a handler rejection while
/// selecting the correct wire shape: unary/streaming Connect or native gRPC.
fn rejection_response(
    err: &AppError,
    request_id: Option<&str>,
    request_headers: &http::HeaderMap,
) -> Response {
    app_error_to_wire(err, request_id)
        .into_http_response(request_headers)
        .map(Body::new)
}

/// D6b/D9 gate: reject POSTs that are not admitted by this mount's explicit
/// protocol policy before any dispatcher or handler code runs.
///
/// GET passes through (Connect GET carries no body and is validated by the
/// dispatcher's query-parameter parsing); other verbs pass through to the
/// dispatcher's uniform `405 Method Not Allowed`.
async fn enforce_connect_content_type(
    State(protocol_policy): State<ProtocolPolicy>,
    mut req: Request,
    next: Next,
) -> Response {
    let protocol =
        protocol_policy.protocol_for(req.method(), req.headers().get(header::CONTENT_TYPE));
    if req.method() == Method::POST && protocol.is_none() {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
        resp.headers_mut().insert(
            "accept-post",
            HeaderValue::from_static(protocol_policy.accept_post()),
        );
        return resp;
    }
    // Media types are case-insensitive, but connectrpc 0.8.1 detects its
    // protocol from the original header with case-sensitive prefix checks.
    // Canonicalize every admitted POST to the exact lowercase essence owned
    // by this gate so the dispatcher cannot re-reject it with the library's
    // broader (gRPC-Web-inclusive) Accept-Post advertisement. Parameters are
    // intentionally dropped: both this gate and connectrpc ignore them.
    if req.method() == Method::POST {
        let canonical_content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(content_type_essence)
            .expect("an admitted POST has a valid content type");
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(&canonical_content_type)
                .expect("an admitted content-type essence is a valid header value"),
        );
    }
    let mut resp = next.run(req).await;
    if let Some(protocol) = protocol {
        resp.extensions_mut().insert(ValidatedRpcProtocol(protocol));
    }
    resp
}

fn content_type_essence(content_type: &HeaderValue) -> Option<String> {
    let content_type = content_type.to_str().ok()?;
    // Media-type "essence": drop parameters (`; charset=utf-8`), normalize
    // case per RFC 9110.
    Some(
        content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
    )
}

fn is_connect_essence(essence: &str) -> bool {
    essence == "application/json"
        || essence == "application/proto"
        || essence == "application/connect+json"
        || essence == "application/connect+proto"
}

fn is_connect_streaming_essence(essence: &str) -> bool {
    essence == "application/connect+json" || essence == "application/connect+proto"
}

fn is_native_grpc_essence(essence: &str) -> bool {
    essence == "application/grpc" || essence == "application/grpc+proto"
}

/// D7: one INFO event per RPC request — service, method, admitted wire
/// protocol (or `unknown` for a pre-admission rejection), Connect status code,
/// non-sensitive `google.rpc.ErrorInfo.reason` when present on non-OK errors,
/// duration, credential kind, privacy-conscious principal fingerprint,
/// server-derived synthetic classification, and user agent. Target
/// `connect_rpc`.
///
/// Streaming responses carry HTTP 200 on the wire and report their outcome in
/// a Connect `EndStreamResponse` envelope or gRPC `grpc-status` trailer, so
/// their log event is emitted once the response stream finishes, errors, or is
/// dropped (including a client reset mid-upload).
async fn log_rpc(req: Request, next: Next) -> Response {
    // Mounted paths are always "/{package}.{Service}/{method...}".
    let path = req.uri().path().to_owned();
    let mut parts = path.trim_start_matches('/').splitn(2, '/');
    let service = parts.next().unwrap_or("").to_owned();
    let method = parts.next().unwrap_or("").to_owned();
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
        .to_owned();
    let mut pre_response_guard =
        stream_log::PreResponseGuard::new(stream_log::PreResponseContext {
            service,
            method,
            user_agent,
            start: Instant::now(),
        });
    let resp = next.run(req).await;
    let ctx = pre_response_guard.disarm();

    let wire_http_status = resp.status().as_u16();
    let credential = resp
        .extensions()
        .get::<RpcCredentialKind>()
        .map(|kind| kind.0)
        .unwrap_or("none");
    let principal_evidence = resp.extensions().get::<RpcPrincipalEvidence>();
    let principal_fingerprint = principal_evidence
        .map(|evidence| evidence.principal_fingerprint.clone())
        .unwrap_or_else(|| "unknown".to_owned());
    let synthetic = principal_evidence
        .map(|evidence| evidence.synthetic)
        .unwrap_or(false);
    let protocol = resp
        .extensions()
        .get::<ValidatedRpcProtocol>()
        .map(|protocol| protocol.0)
        .unwrap_or("unknown");
    let meta = stream_log::RpcLogMeta {
        service: ctx.service,
        method: ctx.method,
        protocol,
        credential,
        principal_fingerprint,
        synthetic,
        user_agent: ctx.user_agent,
        start: ctx.start,
        wire_http_status,
    };

    if let Some(sniffer) = streaming_sniffer_for_response(&resp) {
        let (parts, body) = resp.into_parts();
        let observed = stream_log::ObservedStreamingBody::new(body, sniffer, meta);
        return Response::from_parts(parts, Body::new(observed));
    }

    let (code, error_reason, resp) = connect_code_for_response(resp).await;
    meta.emit(&code, error_reason.as_deref());
    resp
}

fn streaming_sniffer_for_response(resp: &Response) -> Option<stream_log::StreamSniffer> {
    if resp.status() != StatusCode::OK {
        return None;
    }
    if grpc_code_for_response_headers(resp.headers()).is_some() {
        return None;
    }
    let essence = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(content_type_essence)?;
    if is_connect_streaming_essence(&essence) {
        Some(stream_log::StreamSniffer::connect())
    } else if is_native_grpc_essence(&essence) {
        Some(stream_log::StreamSniffer::grpc())
    } else {
        None
    }
}

/// Cap on logged `google.rpc.ErrorInfo.reason` codes so only bounded machine
/// identifiers reach `connect_rpc` logs.
const MAX_ERROR_REASON_BYTES: usize = 128;

fn is_safe_error_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= MAX_ERROR_REASON_BYTES
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn extract_error_info_reason(doc: &serde_json::Value) -> Option<String> {
    use base64::Engine as _;

    let encoded = doc
        .get("details")?
        .as_array()?
        .iter()
        .find(|detail| {
            detail
                .get("type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|type_name| {
                    type_name == "google.rpc.ErrorInfo"
                        || type_name.rsplit('/').next() == Some("google.rpc.ErrorInfo")
                })
        })?
        .get("value")?
        .as_str()?;
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(encoded))
        .ok()?;
    let info: codewire_proto::google::rpc::ErrorInfo =
        buffa::Message::decode_from_slice(&bytes).ok()?;
    is_safe_error_reason(&info.reason).then_some(info.reason)
}

/// Derives the Connect status code and optional `google.rpc.ErrorInfo.reason`
/// for a non-streaming response (or a native-gRPC trailers-only response).
///
/// A native-gRPC trailers-only response echoes `grpc-status` in its response
/// headers, and that canonical status takes precedence over HTTP 200.
/// Streaming responses (`application/connect+*` and `application/grpc*` with
/// HTTP 200 and no header `grpc-status`) are observed by
/// [`stream_log::ObservedStreamingBody`] instead of this function.
/// Unary errors are `application/json` Connect error documents, so for
/// small JSON error bodies the authoritative `code` and non-sensitive
/// `ErrorInfo.reason` are read from the body (which is then restored
/// untouched); anything else falls back to the Connect spec's HTTP-to-code
/// table.
async fn connect_code_for_response(resp: Response) -> (String, Option<String>, Response) {
    let status = resp.status();
    if let Some(code) = grpc_code_for_response_headers(resp.headers()) {
        return (code.to_owned(), None, resp);
    }
    if status == StatusCode::OK {
        return ("ok".to_owned(), None, resp);
    }

    // Connect unary errors are always small `application/json` documents;
    // anything through this mount with that shape came from the Connect
    // dispatcher (or WI-2's auth layer), so buffering under the cap is safe.
    // (The dispatcher's body does not advertise an exact `size_hint`, so the
    // cap — not the hint — is the guard.)
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        });

    if is_json {
        let (parts, body) = resp.into_parts();
        match axum::body::to_bytes(body, MAX_ERROR_SNIFF_BYTES as usize).await {
            Ok(bytes) => {
                let doc = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
                let code = doc
                    .as_ref()
                    .and_then(|v| v.get("code")?.as_str().map(str::to_owned))
                    .unwrap_or_else(|| connect_code_for_http_status(status).to_owned());
                let error_reason = doc.as_ref().and_then(extract_error_info_reason);
                return (
                    code,
                    error_reason,
                    Response::from_parts(parts, Body::from(bytes)),
                );
            }
            Err(err) => {
                // The original body is unrecoverable; surface an explicit
                // internal error rather than a truncated response.
                tracing::error!(error = %err, "failed to buffer Connect error body");
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                return ("internal".to_owned(), None, resp);
            }
        }
    }

    (connect_code_for_http_status(status).to_owned(), None, resp)
}

fn grpc_code_for_response_headers(headers: &http::HeaderMap) -> Option<&'static str> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(content_type_essence)?;
    if !is_native_grpc_essence(&content_type) {
        return None;
    }

    grpc_code_from_status_header(headers)
}

fn grpc_code_from_status_header(headers: &http::HeaderMap) -> Option<&'static str> {
    let raw = headers.get("grpc-status")?.to_str().ok()?;
    let Ok(status) = raw.parse::<u32>() else {
        return Some("unknown");
    };
    if status == 0 {
        return Some("ok");
    }
    Some(
        connectrpc::ErrorCode::from_grpc_code(status)
            .map(|code| code.as_str())
            .unwrap_or("unknown"),
    )
}

fn http_status_for_connect_code(code: &str) -> u16 {
    let error_code = match code {
        "canceled" => connectrpc::ErrorCode::Canceled,
        "unknown" => connectrpc::ErrorCode::Unknown,
        "invalid_argument" => connectrpc::ErrorCode::InvalidArgument,
        "deadline_exceeded" => connectrpc::ErrorCode::DeadlineExceeded,
        "not_found" => connectrpc::ErrorCode::NotFound,
        "already_exists" => connectrpc::ErrorCode::AlreadyExists,
        "permission_denied" => connectrpc::ErrorCode::PermissionDenied,
        "resource_exhausted" => connectrpc::ErrorCode::ResourceExhausted,
        "failed_precondition" => connectrpc::ErrorCode::FailedPrecondition,
        "aborted" => connectrpc::ErrorCode::Aborted,
        "out_of_range" => connectrpc::ErrorCode::OutOfRange,
        "unimplemented" => connectrpc::ErrorCode::Unimplemented,
        "internal" => connectrpc::ErrorCode::Internal,
        "unavailable" => connectrpc::ErrorCode::Unavailable,
        "data_loss" => connectrpc::ErrorCode::DataLoss,
        "unauthenticated" => connectrpc::ErrorCode::Unauthenticated,
        _ => connectrpc::ErrorCode::Unknown,
    };
    error_code.http_status().as_u16()
}

/// The Connect protocol's HTTP-to-error-code table (used when a response
/// carries no readable Connect error document).
fn connect_code_for_http_status(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "internal",
        401 => "unauthenticated",
        403 => "permission_denied",
        404 => "unimplemented",
        408 | 504 => "deadline_exceeded",
        429 | 502 | 503 => "unavailable",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mount's inner transform runs inside the auth layer: a request
    /// without a credential is refused `unauthenticated` and never reaches
    /// it, while an allowlisted public method does.
    #[tokio::test]
    async fn an_inner_transform_sees_only_requests_the_auth_layer_admitted() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt as _;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://codewire:codewire@localhost/codewire")
            .expect("lazy PostgreSQL pool");
        let (connect, auth) = crate::connect_testing::router(AuthState { pool });
        let reached = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&reached);
        let router = connect_router_with_auth_and_inner(connect, auth, move |routes| {
            routes.layer(axum::middleware::from_fn(
                move |req: Request, next: Next| {
                    seen.fetch_add(1, Ordering::SeqCst);
                    next.run(req)
                },
            ))
        });
        let call = |method: &str| {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("/codewire.testing.v1.PingService/{method}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("request");
            tokio::time::timeout(Duration::from_secs(10), router.clone().oneshot(request))
        };

        let refused = call("Ping").await.expect("answered").expect("infallible");
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(refused.into_body(), 64 * 1024)
            .await
            .expect("body");
        let doc: serde_json::Value = serde_json::from_slice(&body).expect("JSON error");
        assert_eq!(doc["code"], "unauthenticated");
        assert_eq!(reached.load(Ordering::SeqCst), 0);

        let public = call("PublicPing")
            .await
            .expect("answered")
            .expect("infallible");
        assert_ne!(public.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(reached.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn internal_service_layer_admits_only_its_scoped_service_credential() {
        use tower::ServiceExt as _;

        const METHOD: &str = "codewire.internal.v1.ExampleService/Admit";
        const OTHER: &str = "codewire.internal.v1.ExampleService/Other";
        let secret = "test-internal-service-secret";
        let layer = InternalServiceLayer::new(secret, "codewire-mesh", [METHOD]);
        assert!(!format!("{layer:?}").contains(secret));
        let router = layer.apply(
            axum::Router::new()
                .route(
                    &format!("/{METHOD}"),
                    axum::routing::post(|headers: http::HeaderMap| async move {
                        // The hop credential never reaches the handler.
                        assert!(!headers.contains_key(header::AUTHORIZATION));
                        StatusCode::OK
                    }),
                )
                .route(
                    &format!("/{OTHER}"),
                    axum::routing::post(|| async { StatusCode::OK }),
                ),
        );
        let now = time::OffsetDateTime::now_utc();
        let token = |service: &str, method: &str, key: &str| {
            crate::internal_hmac::issue_internal_hmac_token(key, service, method, now)
                .expect("issue")
        };
        let send = |path: &str, headers: Vec<(&'static str, String)>| {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json");
            for (name, value) in headers {
                request = request.header(name, value);
            }
            router
                .clone()
                .oneshot(request.body(Body::empty()).expect("request"))
        };
        let bearer = |token: String| ("authorization", format!("Bearer {token}"));

        let admitted = send(
            &format!("/{METHOD}"),
            vec![bearer(token("codewire-mesh", METHOD, secret))],
        )
        .await
        .expect("response");
        assert_eq!(admitted.status(), StatusCode::OK);

        for (path, headers) in [
            // No credential, another key, another caller, another method's
            // credential, a method outside the mount, and a forwarded caller.
            (format!("/{METHOD}"), vec![]),
            (
                format!("/{METHOD}"),
                vec![bearer(token("codewire-mesh", METHOD, "other-secret"))],
            ),
            (
                format!("/{METHOD}"),
                vec![bearer(token("codewire-other", METHOD, secret))],
            ),
            (
                format!("/{METHOD}"),
                vec![bearer(token("codewire-mesh", OTHER, secret))],
            ),
            (
                format!("/{OTHER}"),
                vec![bearer(token("codewire-mesh", OTHER, secret))],
            ),
            (
                format!("/{METHOD}"),
                vec![
                    bearer(token("codewire-mesh", METHOD, secret)),
                    ("cookie", "codewire_session=synthetic".to_owned()),
                ],
            ),
            (
                format!("/{METHOD}"),
                vec![
                    bearer(token("codewire-mesh", METHOD, secret)),
                    (
                        MESH_FORWARDED_AUTHORIZATION_METADATA,
                        "c3ludGhldGlj".to_owned(),
                    ),
                ],
            ),
        ] {
            let response = send(&path, headers).await.expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[tokio::test]
    async fn mesh_authorization_debug_values_redact_hop_and_forwarded_credentials() {
        let hop_secret = "test-mesh-hop-secret";
        let forwarded_secret = "test-forwarded-credential";
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://codewire:codewire@localhost/codewire")
            .expect("lazy PostgreSQL pool");
        let layer = MeshAuthorizationLayer::new(
            AuthState { pool },
            hop_secret,
            "codewire-mesh",
            "codewire.internal.v1.MeshAuthorizationService/ResolveMeshAuthorization",
        );
        let forwarded =
            ForwardedCredential::Authorization(RedactedCredential(forwarded_secret.to_owned()));

        let layer_debug = format!("{layer:?}");
        let forwarded_debug = format!("{forwarded:?}");
        assert!(!layer_debug.contains(hop_secret));
        assert!(!forwarded_debug.contains(forwarded_secret));
        assert!(layer_debug.contains("[redacted]"));
        assert!(forwarded_debug.contains("[redacted]"));
    }

    #[tokio::test]
    async fn stalled_authentication_is_bounded_and_renders_deadline_exceeded() {
        let result = bounded_authentication(
            std::future::pending::<Result<crate::auth::Authentication, AppError>>(),
            Duration::from_millis(5),
        )
        .await;
        assert!(matches!(
            result,
            Err(AuthResolutionFailure::DeadlineExceeded)
        ));

        let wire = app_error_to_wire(&authentication_timeout_error(), Some("req_auth_timeout"));
        assert_eq!(wire.http_status(), StatusCode::GATEWAY_TIMEOUT);
        let doc: serde_json::Value = serde_json::from_slice(&wire.to_json()).unwrap();
        assert_eq!(doc["code"], "deadline_exceeded");
        assert_eq!(doc["message"], "authentication deadline exceeded");

        let details = doc["details"].as_array().expect("details array");
        assert_eq!(details.len(), 1);
        let info = decode_error_info(details[0]["value"].as_str().expect("base64 value"));
        assert_eq!(info.reason, "AUTHENTICATION_TIMEOUT");
        assert_eq!(
            info.metadata.get("request_id").map(String::as_str),
            Some("req_auth_timeout")
        );
        assert_eq!(CONNECT_AUTH_RESOLUTION_TIMEOUT, Duration::from_secs(10));
    }

    #[tokio::test]
    async fn auth_rejection_renderer_follows_the_admitted_request_protocol() {
        let mut connect_headers = http::HeaderMap::new();
        connect_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let connect = rejection_response(
            &AppError::Unauthorized,
            Some("req_connect_auth"),
            &connect_headers,
        );
        assert_eq!(connect.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            connect.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let connect_body =
            axum::body::to_bytes(connect.into_body(), MAX_ERROR_SNIFF_BYTES as usize)
                .await
                .expect("Connect auth body");
        let connect_doc: serde_json::Value =
            serde_json::from_slice(&connect_body).expect("Connect auth JSON");
        assert_eq!(connect_doc["code"], "unauthenticated");
        assert_eq!(connect_doc["message"], "unauthorized");

        let mut grpc_headers = http::HeaderMap::new();
        grpc_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc+proto"),
        );
        let grpc = rejection_response(
            &AppError::Unauthorized,
            Some("req_grpc_auth"),
            &grpc_headers,
        );
        assert_eq!(grpc.status(), StatusCode::OK);
        assert_eq!(
            grpc.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/grpc+proto"
        );
        assert_eq!(grpc.headers().get("grpc-status").unwrap(), "16");
        let (code, _, _) = connect_code_for_response(grpc).await;
        assert_eq!(code, "unauthenticated");
    }

    #[tokio::test]
    async fn grpc_status_header_precedes_http_success_for_rpc_telemetry() {
        for (raw, expected) in [
            ("0", "ok"),
            ("3", "invalid_argument"),
            ("7", "permission_denied"),
            ("16", "unauthenticated"),
            ("99", "unknown"),
            ("garbage", "unknown"),
        ] {
            let mut response = Response::new(Body::empty());
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc+proto"),
            );
            response
                .headers_mut()
                .insert("grpc-status", HeaderValue::from_str(raw).unwrap());
            let (code, _, _) = connect_code_for_response(response).await;
            assert_eq!(code, expected, "grpc-status {raw}");
        }
    }

    #[test]
    fn authentication_timeout_honors_shorter_connect_deadline_without_extending_it() {
        let headers = |value: Option<&str>| {
            let mut headers = http::HeaderMap::new();
            if let Some(value) = value {
                headers.insert("connect-timeout-ms", HeaderValue::from_str(value).unwrap());
            }
            headers
        };

        assert_eq!(
            connect_auth_resolution_timeout(&headers(None)),
            Duration::from_secs(10)
        );
        assert_eq!(
            connect_auth_resolution_timeout(&headers(Some("25"))),
            Duration::from_millis(25)
        );
        assert_eq!(
            connect_auth_resolution_timeout(&headers(Some("20000"))),
            Duration::from_secs(10)
        );
        for invalid in ["", "-1", "1.5", "00000000001"] {
            assert_eq!(
                connect_auth_resolution_timeout(&headers(Some(invalid))),
                Duration::from_secs(10),
                "invalid header {invalid:?} must not replace the auth ceiling"
            );
        }
    }

    #[test]
    fn principal_fingerprint_is_stable_domain_separated_and_distinct() {
        let alpha = principal_fingerprint("user-alpha");
        let beta = principal_fingerprint("user-beta");

        assert_eq!(alpha, "ddfa907efdb3a1715c3833a7f18f1dc0");
        assert_eq!(principal_fingerprint("user-alpha"), alpha);
        assert_eq!(beta, "5f045a8eab2a531fa2ff7b499a3bcd75");
        assert_ne!(alpha, beta);
        assert_eq!(alpha.len(), 32);
        assert!(alpha.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!alpha.contains("user-alpha"));
    }

    #[test]
    fn auth_telemetry_classification_uses_only_authenticated_user_id() {
        let synthetic_ids = BTreeSet::from(["synthetic-user".to_owned()]);
        let synthetic = RpcPrincipalEvidence::authenticated("synthetic-user", &synthetic_ids);
        let real = RpcPrincipalEvidence::authenticated("real-user", &synthetic_ids);

        assert!(synthetic.synthetic);
        assert!(!real.synthetic);
        assert_ne!(synthetic.principal_fingerprint, real.principal_fingerprint);
    }

    #[test]
    fn content_type_essence_matching() {
        let protocol = |policy: ProtocolPolicy, ct: Option<&str>| {
            let value = ct.map(|ct| HeaderValue::from_str(ct).unwrap());
            policy.protocol_for(&Method::POST, value.as_ref())
        };

        for allowed in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON",
            "application/proto",
            "application/connect+proto",
            "application/connect+json",
        ] {
            assert_eq!(
                protocol(ProtocolPolicy::ConnectOnly, Some(allowed)),
                Some("connect"),
                "{allowed}"
            );
            assert_eq!(
                protocol(ProtocolPolicy::ConnectAndGrpc, Some(allowed)),
                Some("connect"),
                "{allowed}"
            );
        }
        for allowed in ["application/grpc", "application/grpc+proto"] {
            assert_eq!(
                protocol(ProtocolPolicy::ConnectAndGrpc, Some(allowed)),
                Some("grpc"),
                "{allowed}"
            );
            assert_eq!(
                protocol(ProtocolPolicy::ConnectOnly, Some(allowed)),
                None,
                "{allowed}"
            );
        }
        for rejected in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "application/connect+thrift",
            "application/connect+garbage",
            "application/grpc+json",
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/xml",
            "",
        ] {
            assert_eq!(
                protocol(ProtocolPolicy::ConnectOnly, Some(rejected)),
                None,
                "{rejected}"
            );
            assert_eq!(
                protocol(ProtocolPolicy::ConnectAndGrpc, Some(rejected)),
                None,
                "{rejected}"
            );
        }
        assert_eq!(protocol(ProtocolPolicy::ConnectOnly, None), None);
        assert_eq!(
            ProtocolPolicy::ConnectAndGrpc.protocol_for(&Method::GET, None),
            Some("connect")
        );
    }

    /// The exact JSON wire shape of the auth layer's `unauthenticated`
    /// rejection (WI-2 acceptance): canonical code, envelope `detail` as the
    /// message, one `google.rpc.ErrorInfo` detail whose protobuf value
    /// carries D4's reason/hint/request_id.
    #[test]
    fn unauthenticated_rejection_wire_shape() {
        let wire = app_error_to_wire(&AppError::Unauthorized, Some("req_123"));
        assert_eq!(wire.http_status(), StatusCode::UNAUTHORIZED);

        let doc: serde_json::Value = serde_json::from_slice(&wire.to_json()).unwrap();
        assert_eq!(doc["code"], "unauthenticated");
        assert_eq!(doc["message"], "unauthorized");
        let details = doc["details"].as_array().expect("details array");
        assert_eq!(details.len(), 1);
        assert_eq!(details[0]["type"], "google.rpc.ErrorInfo");

        let info = decode_error_info(details[0]["value"].as_str().expect("base64 value"));
        assert_eq!(info.reason, "SESSION_EXPIRED");
        assert_eq!(info.domain, "codewire.sh");
        assert_eq!(
            info.metadata.get("hint").map(String::as_str),
            Some("Run 'cw login' to re-authenticate")
        );
        assert_eq!(
            info.metadata.get("request_id").map(String::as_str),
            Some("req_123")
        );
    }

    /// The exact JSON wire shape of the admin layer's `permission_denied`
    /// rejection (WI-2 acceptance).
    #[test]
    fn permission_denied_rejection_wire_shape() {
        let wire = app_error_to_wire(&AppError::Forbidden, Some("req_9"));
        assert_eq!(wire.http_status(), StatusCode::FORBIDDEN);

        let doc: serde_json::Value = serde_json::from_slice(&wire.to_json()).unwrap();
        assert_eq!(doc["code"], "permission_denied");
        assert_eq!(doc["message"], "forbidden");
        let details = doc["details"].as_array().expect("details array");
        assert_eq!(details.len(), 1);
        assert_eq!(details[0]["type"], "google.rpc.ErrorInfo");

        let info = decode_error_info(details[0]["value"].as_str().expect("base64 value"));
        assert_eq!(info.reason, "FORBIDDEN");
        assert_eq!(info.domain, "codewire.sh");
        assert_eq!(
            info.metadata.get("hint").map(String::as_str),
            Some("Only org owners/admins can perform this action")
        );
        assert_eq!(
            info.metadata.get("request_id").map(String::as_str),
            Some("req_9")
        );
    }

    fn decode_error_info(b64: &str) -> codewire_proto::google::rpc::ErrorInfo {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(b64)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64))
            .expect("base64 detail value");
        buffa::Message::decode_from_slice(&bytes).expect("protobuf ErrorInfo")
    }

    /// Method paths registered with or without a leading slash match the
    /// request path form.
    #[test]
    fn method_path_normalization() {
        assert_eq!(
            normalize_method_path("codewire.testing.v1.PingService/PublicPing".into()),
            "/codewire.testing.v1.PingService/PublicPing"
        );
        assert_eq!(
            normalize_method_path("/codewire.testing.v1.PingService/PublicPing".into()),
            "/codewire.testing.v1.PingService/PublicPing"
        );
    }

    #[test]
    fn http_status_fallback_table() {
        assert_eq!(
            connect_code_for_http_status(StatusCode::BAD_REQUEST),
            "internal"
        );
        assert_eq!(
            connect_code_for_http_status(StatusCode::UNAUTHORIZED),
            "unauthenticated"
        );
        assert_eq!(
            connect_code_for_http_status(StatusCode::FORBIDDEN),
            "permission_denied"
        );
        assert_eq!(
            connect_code_for_http_status(StatusCode::NOT_FOUND),
            "unimplemented"
        );
        assert_eq!(
            connect_code_for_http_status(StatusCode::UNSUPPORTED_MEDIA_TYPE),
            "unknown"
        );
        assert_eq!(
            connect_code_for_http_status(StatusCode::SERVICE_UNAVAILABLE),
            "unavailable"
        );
        assert_eq!(
            connect_code_for_http_status(StatusCode::GATEWAY_TIMEOUT),
            "deadline_exceeded"
        );
    }

    #[tokio::test]
    async fn log_rpc_logs_non_sensitive_error_info_reason_without_message_or_metadata() {
        use std::io;
        use std::sync::Mutex;
        use tower::ServiceExt as _;
        use tracing::instrument::WithSubscriber as _;

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let writer_buf = Arc::clone(&captured);
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || SharedWriter(Arc::clone(&writer_buf)))
            .finish();

        let dispatch = tracing::Dispatch::new(subscriber);

        let pii_marker = "sensitive-user@example.test";
        let secret_marker = "cw_synthetic_secret_marker";
        let router = axum::Router::new()
            .route(
                "/codewire.v1.EnvironmentService/CreateEnvironment",
                axum::routing::post(move || async move {
                    let wire = app_error_to_wire(
                        &AppError::Coded {
                            status: StatusCode::FORBIDDEN,
                            code: "plan_vm_size_exceeded",
                            detail: format!("detail for {pii_marker}").into(),
                        },
                        Some(secret_marker),
                    );
                    let mut headers = http::HeaderMap::new();
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    wire.into_http_response(&headers).map(Body::new)
                }),
            )
            .route(
                "/codewire.v1.EnvironmentService/ListEnvironments",
                axum::routing::post(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        "{}",
                    )
                }),
            )
            .layer(axum::middleware::from_fn(log_rpc));

        let refused = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.v1.EnvironmentService/CreateEnvironment")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .expect("request"),
            )
            .with_subscriber(dispatch.clone())
            .await
            .expect("infallible");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(refused.into_body(), 64 * 1024)
            .await
            .expect("body");
        let doc: serde_json::Value = serde_json::from_slice(&body).expect("JSON error");
        assert_eq!(doc["code"], "permission_denied");

        let ok = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.v1.EnvironmentService/ListEnvironments")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .expect("request"),
            )
            .with_subscriber(dispatch)
            .await
            .expect("infallible");
        assert_eq!(ok.status(), StatusCode::OK);

        let logs = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
        let error_line = logs
            .lines()
            .find(|line| line.contains("CreateEnvironment"))
            .unwrap_or_else(|| panic!("missing CreateEnvironment log line:\n{logs}"));
        assert!(
            error_line.contains("code=permission_denied"),
            "unexpected error line: {error_line}"
        );
        assert!(
            error_line.contains("error_reason=PLAN_VM_SIZE_EXCEEDED"),
            "missing error_reason in line: {error_line}"
        );
        assert!(
            !error_line.contains(pii_marker) && !error_line.contains(secret_marker),
            "log line leaked detail or metadata: {error_line}"
        );

        let ok_line = logs
            .lines()
            .find(|line| line.contains("ListEnvironments"))
            .unwrap_or_else(|| panic!("missing ListEnvironments log line:\n{logs}"));
        assert!(ok_line.contains("code=ok"), "unexpected ok line: {ok_line}");
        assert!(
            !ok_line.contains("error_reason"),
            "OK RPC should not log error_reason: {ok_line}"
        );
    }

    #[test]
    fn extract_error_info_reason_rejects_non_identifier_values() {
        let unsafe_info = codewire_proto::google::rpc::ErrorInfo {
            reason: "freeform text with spaces and email@example.test".to_owned(),
            domain: "codewire.sh".to_owned(),
            ..Default::default()
        };
        let wire = connectrpc::ConnectError::permission_denied("denied").with_detail(
            connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &unsafe_info),
        );
        let doc: serde_json::Value = serde_json::from_slice(&wire.to_json()).expect("JSON");
        assert_eq!(extract_error_info_reason(&doc), None);
    }

    #[test]
    fn is_synthetic_reads_request_extension() {
        let mut ctx = connectrpc::RequestContext::default();
        assert!(!is_synthetic(&ctx));

        ctx.extensions_mut().insert(RpcSyntheticTraffic(false));
        assert!(!is_synthetic(&ctx));

        ctx.extensions_mut().insert(RpcSyntheticTraffic(true));
        assert!(is_synthetic(&ctx));
    }

    #[cfg(feature = "kubernetes-identity")]
    #[tokio::test]
    async fn service_account_auth_is_strictly_scoped_to_allowlisted_methods() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewStatus, UserInfo};
        use tower::ServiceExt as _;

        use crate::pod_identity::{
            KubernetesServiceAccountVerifier, NODE_MAINTENANCE_TOKEN_AUDIENCE, PodIdentityError,
            TokenReviewer,
        };

        struct CountingReviewer {
            calls: AtomicUsize,
            status: TokenReviewStatus,
        }

        #[async_trait::async_trait]
        impl TokenReviewer for CountingReviewer {
            async fn review(
                &self,
                _request: &TokenReview,
            ) -> Result<TokenReview, PodIdentityError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(TokenReview {
                    status: Some(self.status.clone()),
                    ..Default::default()
                })
            }
        }

        let sa = "system:serviceaccount:prod:codewire-node-maintenance";
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 900;
        let jwt = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#)),
            URL_SAFE_NO_PAD.encode("sig")
        );

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://codewire:unused@127.0.0.1:1/codewire")
            .expect("lazy pool");
        let auth_state = AuthState { pool };

        let build_router = |layer: ConnectAuthLayer| {
            let inner = axum::Router::new()
                .route(
                    "/codewire.admin.v1.AdminService/PrepareNodeMaintenance",
                    axum::routing::post(|req: Request| async move {
                        let user = req.extensions().get::<AuthUser>().cloned();
                        match user {
                            Some(user) => (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/json")],
                                serde_json::json!({
                                    "user_id": user.user_id,
                                    "is_admin": user.is_admin,
                                    "via_api_key": user.via_api_key,
                                })
                                .to_string(),
                            ),
                            None => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                [(header::CONTENT_TYPE, "application/json")],
                                "{}".to_owned(),
                            ),
                        }
                    }),
                )
                .route(
                    "/codewire.admin.v1.AdminService/GetStats",
                    axum::routing::post(|| async {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            "{}",
                        )
                    }),
                );
            layer.apply(inner)
        };

        // 1. Valid SA JWT on allowlisted maintenance method -> 200 and AuthUser carries SA username.
        let valid_reviewer = Arc::new(CountingReviewer {
            calls: AtomicUsize::new(0),
            status: TokenReviewStatus {
                authenticated: Some(true),
                audiences: Some(vec![NODE_MAINTENANCE_TOKEN_AUDIENCE.into()]),
                user: Some(UserInfo {
                    username: Some(sa.into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        });
        let verifier = Arc::new(KubernetesServiceAccountVerifier::for_test(
            valid_reviewer.clone(),
            sa,
            NODE_MAINTENANCE_TOKEN_AUDIENCE,
        ));
        let router = build_router(
            ConnectAuthLayer::admin(auth_state.clone()).allow_service_account_methods(
                ["/codewire.admin.v1.AdminService/PrepareNodeMaintenance"],
                verifier,
            ),
        );

        let ok = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.admin.v1.AdminService/PrepareNodeMaintenance")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.extensions().get::<RpcCredentialKind>().map(|k| k.0),
            Some("k8s_service_account")
        );
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ok.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["user_id"], sa);
        assert_eq!(body["is_admin"], true);
        assert_eq!(body["via_api_key"], false);
        assert_eq!(valid_reviewer.calls.load(Ordering::SeqCst), 1);

        // 2. Non-allowlisted AdminService method (GetStats) NEVER calls TokenReview.
        let non_maint = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.admin.v1.AdminService/GetStats")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(non_maint.status(), StatusCode::OK);
        assert_eq!(
            valid_reviewer.calls.load(Ordering::SeqCst),
            1,
            "non-maintenance RPC must not invoke TokenReview"
        );

        // 3. Opaque Codewire bearer (no dots) on maintenance method NEVER calls TokenReview.
        let opaque = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.admin.v1.AdminService/PrepareNodeMaintenance")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer cw_ut_opaque_no_dots")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(opaque.status(), StatusCode::OK);
        assert_eq!(
            valid_reviewer.calls.load(Ordering::SeqCst),
            1,
            "opaque Codewire bearer must not invoke TokenReview"
        );

        // 4. Wrong SA -> 403 Forbidden (never falls through to human auth).
        let wrong_sa_reviewer = Arc::new(CountingReviewer {
            calls: AtomicUsize::new(0),
            status: TokenReviewStatus {
                authenticated: Some(true),
                audiences: Some(vec![NODE_MAINTENANCE_TOKEN_AUDIENCE.into()]),
                user: Some(UserInfo {
                    username: Some("system:serviceaccount:prod:other".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        });
        let wrong_sa_router = build_router(
            ConnectAuthLayer::admin(auth_state.clone()).allow_service_account_methods(
                ["/codewire.admin.v1.AdminService/PrepareNodeMaintenance"],
                Arc::new(KubernetesServiceAccountVerifier::for_test(
                    wrong_sa_reviewer,
                    sa,
                    NODE_MAINTENANCE_TOKEN_AUDIENCE,
                )),
            ),
        );
        let denied = wrong_sa_router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.admin.v1.AdminService/PrepareNodeMaintenance")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        // 5. Wrong audience -> 401 Unauthorized.
        let wrong_aud_reviewer = Arc::new(CountingReviewer {
            calls: AtomicUsize::new(0),
            status: TokenReviewStatus {
                authenticated: Some(true),
                audiences: Some(vec!["https://kubernetes.default.svc".into()]),
                user: Some(UserInfo {
                    username: Some(sa.into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        });
        let wrong_aud_router = build_router(
            ConnectAuthLayer::admin(auth_state.clone()).allow_service_account_methods(
                ["/codewire.admin.v1.AdminService/PrepareNodeMaintenance"],
                Arc::new(KubernetesServiceAccountVerifier::for_test(
                    wrong_aud_reviewer,
                    sa,
                    NODE_MAINTENANCE_TOKEN_AUDIENCE,
                )),
            ),
        );
        let unauth = wrong_aud_router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.admin.v1.AdminService/PrepareNodeMaintenance")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 6. Disabled by default (no allow_service_account_methods configured) -> rejected.
        let default_router = build_router(ConnectAuthLayer::admin(auth_state));
        let disabled = default_router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/codewire.admin.v1.AdminService/PrepareNodeMaintenance")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(disabled.status(), StatusCode::OK);
    }
}
