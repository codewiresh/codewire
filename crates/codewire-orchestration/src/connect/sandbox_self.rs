//! Self-scoped caller resolution for Phase 1 `SandboxCapability::SelfRead`
//! Connect handlers (#6978, `docs/dev/SANDBOX-API-AUTH.md`).

use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, auth_caller, sandbox_permission_denied};
use connectrpc::RequestContext;

/// Resolves the caller and target `(org_id, environment_id)` for a self-read
/// RPC. Human callers pass through unchanged; sandbox tokens are confined to
/// their own `(org_id, environment_id)` and refused with `403
/// sandbox_permission_denied` for any other target.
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
                AuthUser {
                    user_id: sandbox.creator_user_id.clone(),
                    org_id: Some(sandbox.org_id.clone()),
                    is_admin: false,
                    via_api_key: true,
                },
                sandbox.org_id.clone(),
                sandbox.environment_id.clone(),
            ))
        }
    }
}
