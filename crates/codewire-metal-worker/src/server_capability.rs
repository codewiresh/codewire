//! HTTP header extraction and fail-closed authorization for data-plane tunnel
//! capability tokens on `cw-metal-worker` (#9266).

use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use codewire_metal_types::capability::{
    CAPABILITY_TOKEN_HEADER, CapabilityClaims, CapabilityVerifier, constant_time_str_eq,
    is_capability_token,
};
use codewire_metal_types::migration::EpochVerifier;
use codewire_tls::TlsPeer;

use crate::credentials::constant_time_token_eq;
use crate::error::WorkerError;
use crate::mtls::{AuthorizedMtlsPeer, MtlsAuthorizer, MtlsCallerRole};
use crate::server::ServerState;

pub(crate) fn resolve_mtls_role(
    authorizer: &MtlsAuthorizer,
    req: &Request,
) -> Result<MtlsCallerRole, WorkerError> {
    if let Some(ConnectInfo(cached)) = req.extensions().get::<ConnectInfo<AuthorizedMtlsPeer>>() {
        return cached
            .role
            .clone()
            .map_err(crate::mtls::AuthorizedMtlsError::into_worker_error);
    }
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<TlsPeer>>() else {
        return Err(WorkerError::Unauthorized);
    };
    authorizer.authorize_peer(peer)
}

pub(crate) async fn require_control_plane_mtls(
    State(authorizer): State<Arc<MtlsAuthorizer>>,
    req: Request,
    next: Next,
) -> Response {
    match resolve_mtls_role(&authorizer, &req) {
        Ok(MtlsCallerRole::ControlPlane) => next.run(req).await,
        Ok(MtlsCallerRole::PeerWorker | MtlsCallerRole::EdgeGateway) => WorkerError::Forbidden(
            "caller mTLS identity is not permitted on control-plane routes".to_owned(),
        )
        .into_response(),
        Err(err) => err.into_response(),
    }
}

pub(crate) async fn require_peer_or_control_mtls(
    State(authorizer): State<Arc<MtlsAuthorizer>>,
    req: Request,
    next: Next,
) -> Response {
    match resolve_mtls_role(&authorizer, &req) {
        Ok(MtlsCallerRole::ControlPlane | MtlsCallerRole::PeerWorker) => next.run(req).await,
        Ok(MtlsCallerRole::EdgeGateway) => WorkerError::Forbidden(
            "edge gateway mTLS identity is not permitted on peer snapshot routes".to_owned(),
        )
        .into_response(),
        Err(err) => err.into_response(),
    }
}

/// mTLS middleware guarding guest vsock tunnel routes
/// (`/v1/vms/{vm_id}/tunnel/{target}` and `/v1/vms/{vm_id}/connect/{target}`).
///
/// Permits `ControlPlane` and `EdgeGateway` mTLS identities, attaches the
/// resolved [`MtlsCallerRole`] to request extensions for downstream capability
/// enforcement, and rejects `PeerWorker` and unauthenticated callers.
pub(crate) async fn require_data_plane_mtls(
    State(authorizer): State<Arc<MtlsAuthorizer>>,
    mut req: Request,
    next: Next,
) -> Response {
    match resolve_mtls_role(&authorizer, &req) {
        Ok(role @ (MtlsCallerRole::ControlPlane | MtlsCallerRole::EdgeGateway)) => {
            req.extensions_mut().insert(role);
            next.run(req).await
        }
        Ok(MtlsCallerRole::PeerWorker) => WorkerError::Forbidden(
            "peer worker mTLS identity is not permitted on data-plane tunnel routes".to_owned(),
        )
        .into_response(),
        Err(err) => err.into_response(),
    }
}

/// Environment variable configuring comma-separated hex Ed25519 public keys
/// trusted for verifying short-lived data-plane capability tokens.
pub const CW_METAL_CAPABILITY_VERIFIER_PUBKEYS_ENV: &str = "CW_METAL_CAPABILITY_VERIFIER_PUBKEYS";

/// Parse the worker's [`CapabilityVerifier`] from explicit
/// `CW_METAL_CAPABILITY_VERIFIER_PUBKEYS` (supporting comma-separated rotation
/// keys), falling back to `epoch_verifier` with strict domain separation when
/// unset.
pub fn parse_capability_verifier_from_config(
    pubkeys_csv: Option<&str>,
    fallback_epoch_verifier: Option<&EpochVerifier>,
) -> Result<Option<CapabilityVerifier>, WorkerError> {
    if let Some(csv) = pubkeys_csv.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(CapabilityVerifier::from_public_keys_csv(csv)?));
    }
    Ok(fallback_epoch_verifier.map(EpochVerifier::to_capability_verifier))
}

/// Authorize a guest vsock tunnel request (`POST /v1/vms/{vm_id}/tunnel/{target}`
/// or `GET /v1/vms/{vm_id}/connect/{target}`).
///
/// Security invariants:
/// - Duplicate `Authorization` or `X-Codewire-Capability-Token` headers fail
///   closed (`401`) to prevent header-smuggling ambiguity.
/// - `MtlsCallerRole::EdgeGateway` MUST authenticate with a valid short-lived
///   Ed25519 capability token; static `CW_METAL_AUTH_TOKEN` is strictly
///   rejected (`401`).
/// - `MtlsCallerRole::PeerWorker` is always rejected (`403`).
/// - `MtlsCallerRole::ControlPlane` (and dev/test plaintext router) accepts:
///   1. Capability-only auth (`Authorization: Bearer cwcap.v1....`), verified
///      locally with zero network RTT; OR
///   2. Static `CW_METAL_AUTH_TOKEN`, plus mandatory local verification of any
///      presented `X-Codewire-Capability-Token` header (never ignored if
///      present).
pub(crate) fn authorize_tunnel_request(
    state: &ServerState,
    caller_role: Option<MtlsCallerRole>,
    headers: &HeaderMap,
    vm_id: &str,
    target: &str,
) -> Result<Option<CapabilityClaims>, WorkerError> {
    let bearer = extract_single_bearer(headers)?;
    let cap_header = extract_single_capability_header(headers)?;

    match caller_role {
        Some(MtlsCallerRole::PeerWorker) => Err(WorkerError::Forbidden(
            "peer worker mTLS identity is not permitted on data-plane tunnel routes".to_owned(),
        )),
        Some(MtlsCallerRole::EdgeGateway) => {
            let token = resolve_edge_capability_token(bearer, cap_header)?;
            let claims = state
                .manager
                .authorize_capability_tunnel(token, vm_id, target)?;
            Ok(Some(claims))
        }
        Some(MtlsCallerRole::ControlPlane) | None => {
            if let Some(bearer_token) = bearer
                && is_capability_token(bearer_token)
            {
                if let Some(hdr_token) = cap_header
                    && !constant_time_str_eq(bearer_token, hdr_token)
                {
                    return Err(WorkerError::Unauthorized);
                }
                let claims =
                    state
                        .manager
                        .authorize_capability_tunnel(bearer_token, vm_id, target)?;
                return Ok(Some(claims));
            }

            let Some(presented) = bearer else {
                return Err(WorkerError::Unauthorized);
            };
            if !constant_time_token_eq(&state.auth_token, presented) {
                return Err(WorkerError::Unauthorized);
            }
            if let Some(hdr_token) = cap_header {
                let claims = state
                    .manager
                    .authorize_capability_tunnel(hdr_token, vm_id, target)?;
                return Ok(Some(claims));
            }
            Ok(None)
        }
    }
}

fn extract_single_bearer(headers: &HeaderMap) -> Result<Option<&str>, WorkerError> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(WorkerError::Unauthorized);
    }
    let raw = first.to_str().map_err(|_| WorkerError::Unauthorized)?;
    let token = raw
        .strip_prefix("Bearer ")
        .ok_or(WorkerError::Unauthorized)?;
    if token.is_empty() {
        return Err(WorkerError::Unauthorized);
    }
    Ok(Some(token))
}

fn extract_single_capability_header(headers: &HeaderMap) -> Result<Option<&str>, WorkerError> {
    let mut values = headers.get_all(CAPABILITY_TOKEN_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(WorkerError::Unauthorized);
    }
    let raw = first
        .to_str()
        .map_err(|_| WorkerError::Unauthorized)?
        .trim();
    // Presence of an empty capability header must fail closed, never degrade.
    if raw.is_empty() {
        return Err(WorkerError::Unauthorized);
    }
    Ok(Some(raw))
}

fn resolve_edge_capability_token<'a>(
    bearer: Option<&'a str>,
    cap_header: Option<&'a str>,
) -> Result<&'a str, WorkerError> {
    let bearer_cap = match bearer {
        Some(tok) if is_capability_token(tok) => Some(tok),
        Some(_) => {
            // Edge gateways are never permitted to present static control-plane
            // bearer credentials or non-capability bearer tokens.
            return Err(WorkerError::Unauthorized);
        }
        None => None,
    };
    match (bearer_cap, cap_header) {
        (Some(a), Some(b)) => {
            if !constant_time_str_eq(a, b) {
                return Err(WorkerError::Unauthorized);
            }
            Ok(a)
        }
        (Some(tok), None) | (None, Some(tok)) => Ok(tok),
        (None, None) => Err(WorkerError::Unauthorized),
    }
}
