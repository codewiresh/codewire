//! Self-scoped and Phase 2 descendant-scoped caller resolution for
//! `SandboxPrincipal` Connect handlers (#6978, #7192,
//! `docs/dev/SANDBOX-API-AUTH.md`).

use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, auth_caller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::{SandboxCapability, SandboxPrincipal};
use connectrpc::RequestContext;
use sqlx::PgPool;

/// Builds the synthetic non-admin `AuthUser` representing the sandbox's
/// creator within its own organization for downstream core functions once
/// sandbox scope checks have passed.
pub(crate) fn sandbox_acting_user(sandbox: &SandboxPrincipal) -> AuthUser {
    AuthUser {
        user_id: sandbox.creator_user_id.clone(),
        org_id: Some(sandbox.org_id.clone()),
        is_admin: false,
        via_api_key: true,
    }
}

/// Resolves the caller and target `(org_id, environment_id)` for a self-read
/// RPC (Phase 1 `SelfRead` only). Human callers pass through unchanged;
/// sandbox tokens are confined to their own `(org_id, environment_id)`.
pub(crate) fn resolve_self_read_caller(
    ctx: &RequestContext,
    requested_org_id: &str,
    requested_environment_id: &str,
) -> Result<(AuthUser, String, String), AppError> {
    let caller = auth_caller(ctx).map_err(|_| AppError::Unauthorized)?;
    match caller {
        AuthenticatedCaller::User(user) => Ok((
            user.clone(),
            requested_org_id.to_owned(),
            requested_environment_id.to_owned(),
        )),
        AuthenticatedCaller::Sandbox(sandbox) => {
            if !sandbox.targets_self(requested_org_id, requested_environment_id) {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only inspect its own sandbox",
                ));
            }
            Ok((
                sandbox_acting_user(sandbox),
                sandbox.org_id.clone(),
                sandbox.environment_id.clone(),
            ))
        }
    }
}

/// Resolves the caller and target `(org_id, environment_id)` for read RPCs
/// that allow `self` (under `SelfRead`) or any strict descendant (under
/// `SandboxCapability::Spawn`).
pub(crate) async fn resolve_self_or_descendant_caller(
    pool: &PgPool,
    ctx: &RequestContext,
    requested_org_id: &str,
    requested_environment_id: &str,
) -> Result<(AuthUser, String, String), AppError> {
    let caller = auth_caller(ctx).map_err(|_| AppError::Unauthorized)?;
    match caller {
        AuthenticatedCaller::User(user) => Ok((
            user.clone(),
            requested_org_id.to_owned(),
            requested_environment_id.to_owned(),
        )),
        AuthenticatedCaller::Sandbox(sandbox) => {
            if sandbox.targets_self(requested_org_id, requested_environment_id) {
                return Ok((
                    sandbox_acting_user(sandbox),
                    sandbox.org_id.clone(),
                    sandbox.environment_id.clone(),
                ));
            }
            if !requested_org_id.is_empty() && requested_org_id != sandbox.org_id {
                return Err(sandbox_permission_denied(
                    "a sandbox token cannot access another organization",
                ));
            }
            if !sandbox.capabilities.allows(SandboxCapability::Spawn) {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only inspect its own sandbox",
                ));
            }
            let Some(descendant_id) = crate::api::spawn::resolve_strict_descendant_id(
                pool,
                &sandbox.org_id,
                &sandbox.environment_id,
                requested_environment_id,
            )
            .await?
            else {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only inspect itself or its own descendants",
                ));
            };
            Ok((
                sandbox_acting_user(sandbox),
                sandbox.org_id.clone(),
                descendant_id,
            ))
        }
    }
}

/// Resolves the caller and target `(org_id, environment_id)` for mutating or
/// execution RPCs (`StopEnvironment`, `DeleteEnvironment`, `ExecService`,
/// `FileService`) that are confined strictly to descendants of a
/// `SandboxCapability::Spawn` caller.
pub(crate) async fn resolve_descendant_caller(
    pool: &PgPool,
    ctx: &RequestContext,
    requested_org_id: &str,
    requested_environment_id: &str,
) -> Result<(AuthUser, String, String), AppError> {
    let caller = auth_caller(ctx).map_err(|_| AppError::Unauthorized)?;
    match caller {
        AuthenticatedCaller::User(user) => Ok((
            user.clone(),
            requested_org_id.to_owned(),
            requested_environment_id.to_owned(),
        )),
        AuthenticatedCaller::Sandbox(sandbox) => {
            if !sandbox.capabilities.allows(SandboxCapability::Spawn) {
                return Err(sandbox_permission_denied(
                    "this sandbox does not have the sandbox:spawn capability",
                ));
            }
            if !requested_org_id.is_empty() && requested_org_id != sandbox.org_id {
                return Err(sandbox_permission_denied(
                    "a sandbox token cannot access another organization",
                ));
            }
            let Some(descendant_id) = crate::api::spawn::resolve_strict_descendant_id(
                pool,
                &sandbox.org_id,
                &sandbox.environment_id,
                requested_environment_id,
            )
            .await?
            else {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only act on its own descendants",
                ));
            };
            Ok((
                sandbox_acting_user(sandbox),
                sandbox.org_id.clone(),
                descendant_id,
            ))
        }
    }
}
