//! Fail-closed Connect admission and extractors for [`SandboxPrincipal`] (#6978,
//! `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! A `cwsb_` sandbox API token never inserts an [`AuthUser`] into request
//! extensions. Only the explicitly allowlisted product RPCs below may admit a
//! sandbox token, and handlers must opt in through [`auth_caller`] or
//! [`sandbox_principal`].

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::sandbox_api_token::{SandboxCapabilities, SandboxCapability, SandboxPrincipal};

/// Stable `connect_rpc` telemetry spelling for a sandbox API token.
pub const SANDBOX_CREDENTIAL_KIND: &str = "sandbox_token";

/// Closed allowlist of product Connect methods a [`SandboxPrincipal`] may call
/// and the capability each method requires.
const SANDBOX_METHOD_CAPABILITIES: &[(&str, SandboxCapability)] = &[
    (
        "/codewire.v1.EnvironmentService/GetEnvironment",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.PortService/ListPorts",
        SandboxCapability::SelfRead,
    ),
];

/// Returns the capability required for a sandbox token to call `path`, or
/// `None` when no sandbox token may call it.
pub fn sandbox_method_capability(path: &str) -> Option<SandboxCapability> {
    SANDBOX_METHOD_CAPABILITIES
        .iter()
        .find_map(|(method, capability)| (*method == path).then_some(*capability))
}

/// Refuses a sandbox token on any method outside the closed allowlist or
/// missing the required capability.
pub fn require_sandbox_capability(
    capabilities: SandboxCapabilities,
    path: &str,
) -> Result<(), AppError> {
    match sandbox_method_capability(path) {
        Some(required) if capabilities.allows(required) => Ok(()),
        Some(required) => Err(sandbox_permission_denied(format!(
            "this sandbox lacks the {} capability for {path}",
            required.as_str()
        ))),
        None => Err(sandbox_permission_denied(format!(
            "a sandbox cannot call {path}; in-sandbox authentication is limited to self-read operations"
        ))),
    }
}

/// Standard `403 sandbox_permission_denied` refusal returned when a sandbox
/// token attempts a disallowed RPC or targets a non-self resource.
pub fn sandbox_permission_denied(detail: impl Into<String>) -> AppError {
    AppError::Coded {
        status: http::StatusCode::FORBIDDEN,
        code: "sandbox_permission_denied",
        detail: detail.into().into(),
    }
}

/// Caller authenticated on a product Connect endpoint that explicitly opts into
/// sandbox principals.
#[derive(Clone, Copy, Debug)]
pub enum AuthenticatedCaller<'a> {
    User(&'a AuthUser),
    Sandbox(&'a SandboxPrincipal),
}

/// Extracts the [`SandboxPrincipal`] attached by [`super::ConnectAuthLayer`],
/// if the request authenticated with a `cwsb_` sandbox API token.
pub fn sandbox_principal(ctx: &connectrpc::RequestContext) -> Option<&SandboxPrincipal> {
    ctx.extensions().get::<SandboxPrincipal>()
}

/// Extracts either the authenticated [`AuthUser`] or the authenticated
/// [`SandboxPrincipal`] on an RPC that explicitly supports sandbox callers.
pub fn auth_caller(
    ctx: &connectrpc::RequestContext,
) -> Result<AuthenticatedCaller<'_>, connectrpc::ConnectError> {
    if let Some(user) = ctx.extensions().get::<AuthUser>() {
        return Ok(AuthenticatedCaller::User(user));
    }
    if let Some(sandbox) = ctx.extensions().get::<SandboxPrincipal>() {
        return Ok(AuthenticatedCaller::Sandbox(sandbox));
    }
    Err(connectrpc::ConnectError::unauthenticated(
        "request has no authenticated caller",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_permits_only_phase1_self_read_methods() {
        let caps = SandboxCapabilities::self_read();
        assert!(
            require_sandbox_capability(caps, "/codewire.v1.EnvironmentService/GetEnvironment")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(
                caps,
                "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus"
            )
            .is_ok()
        );
        assert!(require_sandbox_capability(caps, "/codewire.v1.PortService/ListPorts").is_ok());

        for denied in [
            "/codewire.v1.EnvironmentService/ListEnvironments",
            "/codewire.v1.EnvironmentService/CreateEnvironment",
            "/codewire.v1.EnvironmentService/DeleteEnvironment",
            "/codewire.v1.ApiKeyService/CreateApiKey",
            "/codewire.v1.OrganizationService/ListOrganizations",
            "/codewire.v1.PortService/CreatePort",
            "/codewire.v1.SecretService/ListSecrets",
            "/codewire.admin.v1.AdminService/GetOverview",
        ] {
            let err = require_sandbox_capability(caps, denied)
                .expect_err("non-self-read method must be refused for sandbox tokens");
            assert!(
                matches!(
                    err,
                    AppError::Coded {
                        status: http::StatusCode::FORBIDDEN,
                        code: "sandbox_permission_denied",
                        ..
                    }
                ),
                "unexpected error for {denied}: {err:?}"
            );
        }
    }
}
