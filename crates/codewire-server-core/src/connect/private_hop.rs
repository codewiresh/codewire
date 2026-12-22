//! Private cluster-local Connect-RPC boundaries: forwarded Mesh authorization
//! ([`MeshAuthorizationLayer`]) and service-only internal hops
//! ([`InternalServiceLayer`]).

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine as _;
use http::header;

use crate::auth::{
    AuthState, AuthUser, CredentialContext, OAuthBearerAuthority, authenticate_product_credential,
};
use crate::error::AppError;
use crate::internal_hmac::verify_internal_hmac_token;
use crate::revocation::Fence;

use super::{
    RpcCredentialKind, RpcPrincipalEvidence, bounded_authentication, connect_auth_failure_response,
    connect_auth_resolution_timeout, rejection_response,
};

/// Typed original-caller identity attached by [`MeshAuthorizationLayer`].
///
/// It contains no raw credential material. The private Mesh authorization
/// service consumes this value plus the request's organization ID; it never
/// reads an HTTP credential header after middleware dispatch.
#[derive(Clone, Debug)]
pub enum MeshAuthorizationPrincipal {
    User {
        user: AuthUser,
        credential: CredentialContext,
        oauth_bearer_authority: Option<OAuthBearerAuthority>,
        /// Revocation log position orchestration's fence had already read
        /// before authenticating this forwarded credential (#3586). Any
        /// revocation committed at or below this position was already visible
        /// to the authentication query.
        revocation_through: Option<i64>,
    },
}

/// Extracts the original caller identity established by
/// [`MeshAuthorizationLayer`].
pub fn mesh_authorization_principal(
    ctx: &connectrpc::RequestContext,
) -> Result<&MeshAuthorizationPrincipal, connectrpc::ConnectError> {
    ctx.extensions()
        .get::<MeshAuthorizationPrincipal>()
        .ok_or_else(|| connectrpc::ConnectError::unauthenticated("request has no Mesh principal"))
}

/// Reserved binary metadata carrying the canonical browser session token.
///
/// Its value is standard base64 without padding. It exists only on the
/// private Mesh-to-control-plane hop and is removed before Connect dispatch.
pub const MESH_FORWARDED_SESSION_METADATA: &str = "codewire-forwarded-session-bin";

/// Reserved binary metadata carrying the full canonical Authorization value.
///
/// Its value is standard base64 without padding. It is mutually exclusive
/// with [`MESH_FORWARDED_SESSION_METADATA`] and is removed before dispatch.
pub const MESH_FORWARDED_AUTHORIZATION_METADATA: &str = "codewire-forwarded-authorization-bin";

/// HMAC-authenticated metadata boundary for the private Mesh authorization
/// service.
///
/// The ordinary `Authorization` header is the short-lived HMAC service
/// credential. Exactly one original caller credential must arrive in one of
/// the reserved binary metadata lanes. The middleware validates the exact
/// service/method scope, removes all raw credentials, resolves the original
/// credential through canonical stores, and inserts only a typed principal.
#[derive(Clone)]
pub struct MeshAuthorizationLayer {
    state: AuthState,
    hmac_secret: String,
    expected_service: String,
    expected_method: String,
    revocation_fence: Option<Fence>,
}

impl std::fmt::Debug for MeshAuthorizationLayer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshAuthorizationLayer")
            .field("expected_service", &self.expected_service)
            .field("expected_method", &self.expected_method)
            .field("hmac_secret", &"[redacted]")
            .finish()
    }
}

impl MeshAuthorizationLayer {
    /// Constructs the boundary for one private calling service and one exact
    /// generated RPC method.
    pub fn new(
        state: AuthState,
        hmac_secret: impl Into<String>,
        expected_service: impl Into<String>,
        expected_method: impl Into<String>,
    ) -> Self {
        Self {
            state,
            hmac_secret: hmac_secret.into(),
            expected_service: expected_service.into(),
            expected_method: expected_method.into(),
            revocation_fence: None,
        }
    }

    /// Attaches the process's revocation fence so each resolved principal
    /// carries the log position read before authentication (#3586).
    #[must_use]
    pub fn with_revocation_fence(mut self, fence: Fence) -> Self {
        self.revocation_fence = Some(fence);
        self
    }

    /// Applies the boundary inside the normal Connect content-type and
    /// per-RPC observability layers.
    pub fn apply(self, router: axum::Router) -> axum::Router {
        let layer = Arc::new(self);
        router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let layer = Arc::clone(&layer);
                async move { enforce_mesh_authorization(layer, req, next).await }
            },
        ))
    }
}

async fn enforce_mesh_authorization(
    layer: Arc<MeshAuthorizationLayer>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    // Never pass a credential-bearing header set to error rendering, tracing,
    // or the generated dispatcher. This sanitized copy is the only header
    // view used by a rejection below.
    let mut safe_headers = req.headers().clone();
    safe_headers.remove(header::AUTHORIZATION);
    safe_headers.remove(header::COOKIE);
    safe_headers.remove(MESH_FORWARDED_SESSION_METADATA);
    safe_headers.remove(MESH_FORWARDED_AUTHORIZATION_METADATA);

    if req.uri().path() != format!("/{}", layer.expected_method) {
        return rejection_response(
            &AppError::Unauthorized,
            request_id.as_deref(),
            &safe_headers,
        );
    }

    let hmac_bearer = match exactly_one_header(req.headers(), header::AUTHORIZATION.as_str()) {
        Ok(value) => value,
        Err(error) => return rejection_response(&error, request_id.as_deref(), &safe_headers),
    };
    let hmac_bearer = match hmac_bearer
        .strip_prefix("Bearer ")
        .or_else(|| hmac_bearer.strip_prefix("bearer "))
    {
        Some(token) if !token.is_empty() => token,
        None | Some(_) => {
            return rejection_response(
                &AppError::Unauthorized,
                request_id.as_deref(),
                &safe_headers,
            );
        }
    };
    if verify_internal_hmac_token(
        &layer.hmac_secret,
        hmac_bearer,
        &layer.expected_service,
        &layer.expected_method,
        time::OffsetDateTime::now_utc(),
    )
    .is_err()
    {
        return rejection_response(
            &AppError::Unauthorized,
            request_id.as_deref(),
            &safe_headers,
        );
    }

    // A browser cookie belongs only in the dedicated binary metadata lane.
    // Rejecting a raw Cookie prevents it surviving beside a typed principal.
    if req.headers().contains_key(header::COOKIE) {
        return rejection_response(
            &AppError::Unauthorized,
            request_id.as_deref(),
            &safe_headers,
        );
    }

    let forwarded = match forwarded_credential(req.headers()) {
        Ok(credential) => credential,
        Err(error) => return rejection_response(&error, request_id.as_deref(), &safe_headers),
    };

    // Remove both the hop and original credential before the request reaches
    // Connect dispatch, error serialization, or handler code.
    req.headers_mut().remove(header::AUTHORIZATION);
    req.headers_mut().remove(header::COOKIE);
    req.headers_mut().remove(MESH_FORWARDED_SESSION_METADATA);
    req.headers_mut()
        .remove(MESH_FORWARDED_AUTHORIZATION_METADATA);

    let auth_timeout = connect_auth_resolution_timeout(req.headers());
    let principal = match resolve_forwarded_principal(
        &layer,
        forwarded,
        auth_timeout,
        request_id.as_deref(),
        &safe_headers,
    )
    .await
    {
        Ok(principal) => principal,
        Err(response) => return *response,
    };

    let MeshAuthorizationPrincipal::User {
        user, credential, ..
    } = &principal;
    let credential = RpcCredentialKind(credential.kind().as_str());
    let principal_evidence = RpcPrincipalEvidence::authenticated(&user.user_id, &BTreeSet::new());
    req.extensions_mut().insert(principal);
    let mut response = next.run(req).await;
    response.extensions_mut().insert(credential);
    response.extensions_mut().insert(principal_evidence);
    response
}

async fn resolve_forwarded_principal(
    layer: &MeshAuthorizationLayer,
    forwarded: ForwardedCredential,
    auth_timeout: std::time::Duration,
    request_id: Option<&str>,
    safe_headers: &http::HeaderMap,
) -> Result<MeshAuthorizationPrincipal, Box<Response>> {
    // Captured before authentication runs: every revocation with seq <= through
    // had already committed before the auth query's READ COMMITTED snapshot, so
    // an admitted credential can only be revoked by a row with seq > through.
    let revocation_through = layer
        .revocation_fence
        .as_ref()
        .and_then(Fence::current_through);
    let result = match forwarded {
        ForwardedCredential::Session(session) => {
            bounded_authentication(
                authenticate_product_credential(&layer.state, Some(session.as_str()), None),
                auth_timeout,
            )
            .await
        }
        ForwardedCredential::Authorization(authorization) => {
            let Some(bearer) = authorization
                .as_str()
                .strip_prefix("Bearer ")
                .or_else(|| authorization.as_str().strip_prefix("bearer "))
                .filter(|token| !token.is_empty())
            else {
                return Err(Box::new(rejection_response(
                    &AppError::Unauthorized,
                    request_id,
                    safe_headers,
                )));
            };
            bounded_authentication(
                authenticate_product_credential(&layer.state, None, Some(bearer)),
                auth_timeout,
            )
            .await
        }
    };
    match result {
        Ok(authentication) => Ok(MeshAuthorizationPrincipal::User {
            oauth_bearer_authority: authentication.oauth_bearer_authority().cloned(),
            user: authentication.user,
            credential: authentication.credential,
            revocation_through,
        }),
        Err(failure) => Err(Box::new(connect_auth_failure_response(
            failure,
            auth_timeout,
            request_id,
            safe_headers,
        ))),
    }
}

/// Service-only HMAC boundary for a private generated service.
///
/// The one `Authorization` header is a short-lived internal credential
/// ([`crate::internal_hmac`]) for exactly the calling service and the exact
/// requested method, which must be one of the mount's methods. Cookies and
/// forwarded caller credentials are refused: this hop carries no user. The
/// credential is removed before Connect dispatch.
#[derive(Clone)]
pub struct InternalServiceLayer {
    hmac_secret: String,
    expected_service: String,
    methods: BTreeSet<String>,
}

impl std::fmt::Debug for InternalServiceLayer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InternalServiceLayer")
            .field("expected_service", &self.expected_service)
            .field("methods", &self.methods)
            .field("hmac_secret", &"[redacted]")
            .finish()
    }
}

impl InternalServiceLayer {
    /// One calling service and its exact generated methods
    /// (`package.Service/Method`), verified with `hmac_secret`.
    pub fn new<I, M>(
        hmac_secret: impl Into<String>,
        expected_service: impl Into<String>,
        methods: I,
    ) -> Self
    where
        I: IntoIterator<Item = M>,
        M: Into<String>,
    {
        Self {
            hmac_secret: hmac_secret.into(),
            expected_service: expected_service.into(),
            methods: methods.into_iter().map(Into::into).collect(),
        }
    }

    /// Applies the boundary inside the normal Connect content-type and
    /// per-RPC observability layers.
    pub fn apply(self, router: axum::Router) -> axum::Router {
        let layer = Arc::new(self);
        router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let layer = Arc::clone(&layer);
                async move { enforce_internal_service(layer, req, next).await }
            },
        ))
    }
}

async fn enforce_internal_service(
    layer: Arc<InternalServiceLayer>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut safe_headers = req.headers().clone();
    safe_headers.remove(header::AUTHORIZATION);
    safe_headers.remove(header::COOKIE);
    safe_headers.remove(MESH_FORWARDED_SESSION_METADATA);
    safe_headers.remove(MESH_FORWARDED_AUTHORIZATION_METADATA);
    let reject = |headers: &http::HeaderMap| {
        rejection_response(&AppError::Unauthorized, request_id.as_deref(), headers)
    };

    let Some(method) = req
        .uri()
        .path()
        .strip_prefix('/')
        .filter(|method| layer.methods.contains(*method))
        .map(str::to_owned)
    else {
        return reject(&safe_headers);
    };
    // This hop never carries a caller: any cookie or forwarded credential is
    // a misrouted request, refused before it can reach a handler.
    if req.headers().contains_key(header::COOKIE)
        || req.headers().contains_key(MESH_FORWARDED_SESSION_METADATA)
        || req
            .headers()
            .contains_key(MESH_FORWARDED_AUTHORIZATION_METADATA)
    {
        return reject(&safe_headers);
    }
    let Ok(bearer) = exactly_one_header(req.headers(), header::AUTHORIZATION.as_str()) else {
        return reject(&safe_headers);
    };
    let Some(token) = bearer
        .strip_prefix("Bearer ")
        .or_else(|| bearer.strip_prefix("bearer "))
        .filter(|token| !token.is_empty())
    else {
        return reject(&safe_headers);
    };
    if verify_internal_hmac_token(
        &layer.hmac_secret,
        token,
        &layer.expected_service,
        &method,
        time::OffsetDateTime::now_utc(),
    )
    .is_err()
    {
        return reject(&safe_headers);
    }
    req.headers_mut().remove(header::AUTHORIZATION);
    next.run(req).await
}

fn exactly_one_header<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<&'a str, AppError> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(AppError::Unauthorized)?;
    if values.next().is_some() {
        return Err(AppError::Unauthorized);
    }
    value.to_str().map_err(|_| AppError::Unauthorized)
}

fn forwarded_credential(headers: &http::HeaderMap) -> Result<ForwardedCredential, AppError> {
    let session = binary_metadata(headers, MESH_FORWARDED_SESSION_METADATA)?;
    let authorization = binary_metadata(headers, MESH_FORWARDED_AUTHORIZATION_METADATA)?;
    match (session, authorization) {
        (Some(session), None) => Ok(ForwardedCredential::Session(RedactedCredential(session))),
        (None, Some(authorization)) => Ok(ForwardedCredential::Authorization(RedactedCredential(
            authorization,
        ))),
        _ => Err(AppError::Unauthorized),
    }
}

fn binary_metadata(headers: &http::HeaderMap, name: &str) -> Result<Option<String>, AppError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AppError::Unauthorized);
    }
    let encoded = value.to_str().map_err(|_| AppError::Unauthorized)?;
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(encoded)
        .map_err(|_| AppError::Unauthorized)?;
    String::from_utf8(decoded)
        .map(Some)
        .map_err(|_| AppError::Unauthorized)
}

pub(super) struct RedactedCredential(pub(super) String);

impl RedactedCredential {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RedactedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[redacted]")
    }
}

pub(super) enum ForwardedCredential {
    Session(RedactedCredential),
    Authorization(RedactedCredential),
}

impl std::fmt::Debug for ForwardedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(_) => formatter.write_str("ForwardedCredential::Session([redacted])"),
            Self::Authorization(_) => {
                formatter.write_str("ForwardedCredential::Authorization([redacted])")
            }
        }
    }
}
