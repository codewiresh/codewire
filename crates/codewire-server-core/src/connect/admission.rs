//! The Connect auth layer's admission check: the mount's credential policy,
//! then product access, the admin gate and an API key's permissions.

use super::sandbox::{require_sandbox_capability, sandbox_permission_denied};
use super::*;
use crate::auth::{ApiKeyPermissions, Authentication};
use crate::error::BEARER_REFUSED_CODE;
use crate::revocation::{Admitted, Fence, Refused, Watch};
use crate::sandbox_api_token::{
    SandboxPrincipal, authenticate_sandbox_api_token, is_sandbox_api_token,
};

mod key_audit;
mod method_classes;
pub(super) use key_audit::{
    ApiKeyRefusal, DEFAULT_AUDIT_WRITE_TIMEOUT, KeyRefusalReason, record_api_key_refused,
};
use method_classes::{MethodClass, ThirdPartyOAuthClass, method_class, third_party_oauth_class};

/// Caller admitted by [`admit`].
pub(super) enum AdmittedCaller {
    User {
        auth: Box<Authentication>,
        mutation_authority: Option<CredentialMutationAuthority>,
    },
    Sandbox(SandboxPrincipal),
    #[cfg(feature = "kubernetes-identity")]
    ServiceAccount(crate::pod_identity::VerifiedServiceAccount),
}

/// Why the layer refused a request.
pub(super) enum Refusal {
    /// No credential was resolved, or resolving one failed or timed out.
    Unresolved {
        failure: AuthResolutionFailure,
        timeout: Duration,
    },
    /// A credential was resolved, but it may not use this mount or method.
    Unauthorized {
        error: AppError,
        auth: Box<Authentication>,
        /// Set when an API key was refused by permission, method class, or
        /// admin-only boundary, so `authorize_and_dispatch` records
        /// `api_key.refused` (stream rechecks do not).
        api_key_refusal: Option<Box<ApiKeyRefusal>>,
    },
    /// A sandbox token was resolved, but it may not use this mount or method.
    SandboxUnauthorized {
        error: AppError,
        principal: Box<SandboxPrincipal>,
    },
}

/// Admits a request to `layer`'s mount at `path` with `headers`.
pub(super) async fn admit(
    layer: &ConnectAuthLayer,
    headers: &http::HeaderMap,
    path: &str,
) -> Result<AdmittedCaller, Refusal> {
    let timeout = connect_auth_resolution_timeout(headers);

    // Sandbox API tokens (`cwsb_`) never fall through to human credentials and
    // are resolved only on product mounts that explicitly configured a secret.
    if matches!(layer.credential_policy, ConnectCredentialPolicy::Product)
        && session_cookie(headers).is_none()
        && let Some(token) = bearer_token(headers)
        && is_sandbox_api_token(token)
    {
        return admit_sandbox(layer, token, path, timeout).await;
    }

    // Audience-bound Kubernetes ServiceAccount JWTs (#7927) are admitted
    // strictly on explicitly allowlisted operator methods (e.g. node
    // maintenance) and never fall through to human credentials. Opaque
    // Codewire user/admin tokens carry no dots and never enter TokenReview.
    #[cfg(feature = "kubernetes-identity")]
    if let Some(sa_auth) = layer.service_account_auth.as_ref()
        && sa_auth.methods.contains(path)
        && session_cookie(headers).is_none()
        && let Some(token) = bearer_token(headers)
        && crate::pod_identity::looks_like_compact_jws(token)
    {
        return admit_service_account(sa_auth, headers, timeout).await;
    }

    let (auth, mutation_authority) = bounded_authentication(
        async {
            match layer.credential_policy {
                ConnectCredentialPolicy::Product => resolve_authentication(
                    &layer.state,
                    session_cookie(headers),
                    bearer_token(headers),
                )
                .await
                .map(|auth| (auth, None)),
                ConnectCredentialPolicy::OAuthBearerOnly => {
                    resolve_oauth_bearer_authentication(&layer.state, headers)
                        .await
                        .map(|auth| (auth, None))
                }
                ConnectCredentialPolicy::CredentialMutation => {
                    let origin = layer
                        .session_origin
                        .as_ref()
                        .expect("credential mutation policy has a session origin");
                    resolve_credential_mutation_authentication(&layer.state, headers, origin)
                        .await
                        .map(|(auth, authority)| (auth, Some(authority)))
                }
            }
        },
        timeout,
    )
    .await
    .map_err(|failure| Refusal::Unresolved { failure, timeout })?;

    let refused: Option<(AppError, Option<Box<ApiKeyRefusal>>)> =
        if let Err(error) = require_product_access(&auth) {
            Some((error, None))
        } else if layer.admin_mount || layer.admin_methods.contains(path) {
            auth.user.require_global_admin().err().map(|error| {
                let refusal = match &auth.credential {
                    CredentialContext::ApiKey { key_id, .. } => Some(Box::new(ApiKeyRefusal {
                        key_id: key_id.clone(),
                        org_id: auth.user.org_id.clone(),
                        user_id: auth.user.user_id.clone(),
                        method: path.to_owned(),
                        known_method: layer.admin_methods.contains(path),
                        reason: KeyRefusalReason::AdminOnly,
                    })),
                    _ => None,
                };
                (error, refusal)
            })
        } else if let CredentialContext::ApiKey {
            key_id,
            permissions,
            ..
        } = &auth.credential
        {
            check_key_permission(permissions, path)
                .err()
                .map(|(reason, error)| {
                    let known_method = !matches!(reason, KeyRefusalReason::Unclassified);
                    let refusal = Box::new(ApiKeyRefusal {
                        key_id: key_id.clone(),
                        org_id: auth.user.org_id.clone(),
                        user_id: auth.user.user_id.clone(),
                        method: path.to_owned(),
                        known_method,
                        reason,
                    });
                    (error, Some(refusal))
                })
        } else if crate::auth::is_third_party_oauth(&auth.credential) {
            require_third_party_oauth_method(path)
                .err()
                .map(|error| (error, None))
        } else {
            None
        };
    match refused {
        Some((error, api_key_refusal)) => Err(Refusal::Unauthorized {
            error,
            auth: Box::new(auth),
            api_key_refusal,
        }),
        None => Ok(AdmittedCaller::User {
            auth: Box::new(auth),
            mutation_authority,
        }),
    }
}

async fn admit_sandbox(
    layer: &ConnectAuthLayer,
    token: &str,
    path: &str,
    timeout: Duration,
) -> Result<AdmittedCaller, Refusal> {
    let Some(secret) = layer.sandbox_api_secret.as_deref() else {
        return Err(Refusal::Unresolved {
            failure: AuthResolutionFailure::Authentication(AppError::Unauthorized),
            timeout,
        });
    };
    let principal = bounded_authentication(
        authenticate_sandbox_api_token(&layer.state.pool, secret, token),
        timeout,
    )
    .await
    .map_err(|failure| Refusal::Unresolved { failure, timeout })?;

    if layer.admin_mount || layer.admin_methods.contains(path) {
        return Err(Refusal::SandboxUnauthorized {
            error: sandbox_permission_denied(format!("a sandbox cannot call admin method {path}")),
            principal: Box::new(principal),
        });
    }
    if let Err(error) = require_sandbox_capability(principal.capabilities, path) {
        return Err(Refusal::SandboxUnauthorized {
            error,
            principal: Box::new(principal),
        });
    }
    Ok(AdmittedCaller::Sandbox(principal))
}

#[cfg(feature = "kubernetes-identity")]
async fn admit_service_account(
    sa_auth: &ServiceAccountMethodAuth,
    headers: &http::HeaderMap,
    timeout: Duration,
) -> Result<AdmittedCaller, Refusal> {
    let identity = bounded_authentication(
        async {
            sa_auth
                .verifier
                .authenticate(headers)
                .await
                .map_err(|err| match err {
                    crate::pod_identity::PodIdentityError::Unauthenticated => {
                        AppError::Unauthorized
                    }
                    crate::pod_identity::PodIdentityError::PermissionDenied => AppError::Forbidden,
                    crate::pod_identity::PodIdentityError::Unavailable => {
                        AppError::ServiceUnavailable(std::borrow::Cow::Borrowed(
                            "Kubernetes service account identity verification is unavailable",
                        ))
                    }
                })
        },
        timeout,
    )
    .await
    .map_err(|failure| Refusal::Unresolved { failure, timeout })?;
    Ok(AdmittedCaller::ServiceAccount(identity))
}

/// Refuses an API key a method it may not call (`method_classes`): one no
/// key may call, one the table lacks, or one needing a permission the key
/// does not hold. The message names the missing permission or the method.
/// Mesh runs it too, for the Mesh methods it serves behind its own auth.
pub fn require_key_permission(permissions: &ApiKeyPermissions, path: &str) -> Result<(), AppError> {
    check_key_permission(permissions, path).map_err(|(_, error)| error)
}

/// Refuses a third-party OAuth client (`OidcAccessToken` whose `client_id` is
/// not in [`crate::auth::NATIVE_CLIENTS`]) any method outside the consented
/// sandbox-management scope (`method_classes`). Fails closed for unclassified
/// methods. Mesh runs it too for the Mesh methods it serves behind its own
/// auth.
pub fn require_third_party_oauth_method(path: &str) -> Result<(), AppError> {
    match third_party_oauth_class(path) {
        ThirdPartyOAuthClass::Allowed => Ok(()),
        ThirdPartyOAuthClass::FirstPartyOnly => Err(AppError::Coded {
            status: http::StatusCode::FORBIDDEN,
            code: "third_party_oauth_not_allowed",
            detail: format!(
                "a third-party OAuth client cannot call {path}; use a first-party sign-in instead"
            )
            .into(),
        }),
    }
}

fn check_key_permission(
    permissions: &ApiKeyPermissions,
    path: &str,
) -> Result<(), (KeyRefusalReason, AppError)> {
    let (reason, detail) = match method_class(path) {
        Some(MethodClass::EveryKey) => return Ok(()),
        Some(MethodClass::Needs(permission)) if permissions.allows(permission) => return Ok(()),
        Some(MethodClass::Needs(permission)) => (
            KeyRefusalReason::MissingPermission(permission),
            format!("this API key lacks the {permission} permission"),
        ),
        Some(MethodClass::NeverKey) => (
            KeyRefusalReason::NeverKey,
            format!("an API key cannot call {path}; use a sign-in instead"),
        ),
        None => (
            KeyRefusalReason::Unclassified,
            format!("an API key cannot call {path}: it has no API key classification"),
        ),
    };
    Err((
        reason,
        AppError::Coded {
            status: http::StatusCode::FORBIDDEN,
            code: "api_key_permission_denied",
            detail: detail.into(),
        },
    ))
}

/// Gives the layer's own refusal of a presented bearer its own code,
/// [`BEARER_REFUSED_CODE`], which is also its `ErrorInfo` reason. It comes
/// before any handler runs, so a native client refreshes once and sends the
/// call again (`docs/dev/AUTH-POLICY.md`, "Native sign-in lifetimes"). A
/// refused cookie, and every other failure, keeps its own answer.
pub(super) fn mark_bearer_refusal(
    failure: AuthResolutionFailure,
    headers: &http::HeaderMap,
) -> AuthResolutionFailure {
    match failure {
        AuthResolutionFailure::Authentication(AppError::Unauthorized)
            if bearer_token(headers).is_some() =>
        {
            AuthResolutionFailure::Authentication(AppError::Coded {
                status: StatusCode::UNAUTHORIZED,
                code: BEARER_REFUSED_CODE,
                detail: "unauthorized".into(),
            })
        }
        failure => failure,
    }
}

/// A request's own admission, kept so a stream it opens can run it again
/// ([`crate::revocation`], #3586).
#[derive(Clone)]
pub struct AdmissionRecheck {
    layer: Arc<ConnectAuthLayer>,
    headers: http::HeaderMap,
    path: String,
}

impl AdmissionRecheck {
    pub(super) fn new(
        layer: Arc<ConnectAuthLayer>,
        headers: http::HeaderMap,
        path: String,
    ) -> Self {
        Self {
            layer,
            headers,
            path,
        }
    }

    /// Runs the admission again, and refuses unless it admits the same user
    /// with the same credential. A credential no longer accepted refuses as
    /// revoked; a check that failed or timed out refuses as unavailable.
    async fn recheck(&self, admitted: &Admitted) -> Result<(), Refused> {
        match admit(&self.layer, &self.headers, &self.path).await {
            Ok(AdmittedCaller::User { auth, .. }) => {
                let again = Admitted::from_request(
                    &auth.user,
                    &auth.credential,
                    auth.oauth_bearer_authority.as_ref(),
                );
                if again.is_some_and(|again| again.same_credential(admitted)) {
                    Ok(())
                } else {
                    Err(Refused::Revoked)
                }
            }
            Ok(AdmittedCaller::Sandbox(_)) => Err(Refused::Revoked),
            #[cfg(feature = "kubernetes-identity")]
            Ok(AdmittedCaller::ServiceAccount(_)) => Err(Refused::Revoked),
            Err(
                Refusal::Unauthorized { .. }
                | Refusal::SandboxUnauthorized { .. }
                | Refusal::Unresolved {
                    failure:
                        AuthResolutionFailure::Authentication(
                            AppError::Unauthorized | AppError::Forbidden,
                        ),
                    ..
                },
            ) => Err(Refused::Revoked),
            Err(Refusal::Unresolved { .. }) => Err(Refused::Unavailable),
        }
    }
}

/// Admits a stream this request opens to `fence`: registers it under the
/// request's user and credential, and under `org_id` when the stream goes
/// into one of its environments, then runs the request's admission again,
/// so a revocation either refuses it here or ends it later. Refused as
/// `unauthenticated` when the credential no longer admits it, and as
/// `unavailable` when that couldn't be checked; never admitted unchecked.
pub async fn admit_stream(
    ctx: &connectrpc::RequestContext,
    fence: &Fence,
    org_id: Option<&str>,
) -> Result<(Admitted, Watch), connectrpc::ConnectError> {
    admit_stream_inner(ctx, fence, org_id, None).await
}

pub async fn admit_environment_stream(
    ctx: &connectrpc::RequestContext,
    fence: &Fence,
    org_id: &str,
    environment_id: &str,
) -> Result<(Admitted, Watch), connectrpc::ConnectError> {
    admit_stream_inner(ctx, fence, Some(org_id), Some(environment_id)).await
}

async fn admit_stream_inner(
    ctx: &connectrpc::RequestContext,
    fence: &Fence,
    org_id: Option<&str>,
    environment_id: Option<&str>,
) -> Result<(Admitted, Watch), connectrpc::ConnectError> {
    let recheck = ctx
        .extensions()
        .get::<AdmissionRecheck>()
        .ok_or_else(|| connectrpc::ConnectError::internal("stream opened without its admission"))?;
    let admitted = Admitted::from_request(
        auth_user(ctx)?,
        auth_context(ctx)?,
        ctx.extensions().get::<OAuthBearerAuthority>(),
    )
    .ok_or_else(|| connectrpc::ConnectError::unauthenticated("access revoked"))?;
    let admitted = match org_id {
        Some(org_id) => admitted.in_organization(org_id),
        None => admitted,
    };
    let admitted = match environment_id {
        Some(environment_id) => admitted.in_environment(environment_id),
        None => admitted,
    };
    let watch = fence
        .admit(
            &recheck.layer.state.pool,
            &admitted,
            recheck.recheck(&admitted),
        )
        .await
        .map_err(|refused| match refused {
            Refused::Revoked => connectrpc::ConnectError::unauthenticated("access revoked"),
            // As the request's own access check answers, which a stream's
            // admission runs before (#3586).
            Refused::NotMember => connectrpc::ConnectError::not_found("organization not found"),
            Refused::OrganizationDeleting => {
                crate::revocation::ended_error(crate::revocation::Revocation::Organization)
            }
            Refused::Unavailable => {
                connectrpc::ConnectError::unavailable("stream admission is unavailable; try again")
            }
        })?;
    Ok((admitted, watch))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_static(value));
        }
        headers
    }

    fn code(failure: &AuthResolutionFailure) -> Option<String> {
        match failure {
            AuthResolutionFailure::Authentication(error) => error.code().map(String::from),
            AuthResolutionFailure::DeadlineExceeded => None,
        }
    }

    #[test]
    fn only_a_refused_bearer_is_marked() {
        let bearer = headers(&[("authorization", "Bearer refused")]);
        let marked = mark_bearer_refusal(
            AuthResolutionFailure::Authentication(AppError::Unauthorized),
            &bearer,
        );
        assert_eq!(code(&marked).as_deref(), Some(BEARER_REFUSED_CODE));
        let AuthResolutionFailure::Authentication(error) = &marked else {
            panic!("a marked refusal stays an authentication failure");
        };
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);

        let cookie = headers(&[("cookie", "codewire.session_token=refused")]);
        let kept = mark_bearer_refusal(
            AuthResolutionFailure::Authentication(AppError::Unauthorized),
            &cookie,
        );
        assert_eq!(code(&kept).as_deref(), Some("session_expired"));

        let forbidden = mark_bearer_refusal(
            AuthResolutionFailure::Authentication(AppError::Forbidden),
            &bearer,
        );
        assert_eq!(code(&forbidden).as_deref(), Some("forbidden"));

        let timed_out = mark_bearer_refusal(AuthResolutionFailure::DeadlineExceeded, &bearer);
        assert!(matches!(timed_out, AuthResolutionFailure::DeadlineExceeded));
    }
}
