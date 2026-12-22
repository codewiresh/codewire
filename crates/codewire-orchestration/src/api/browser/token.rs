//! Minting authenticated `cwb_` CDP WebSocket connect URLs for a running
//! Sandbox (`docs/dev/SANDBOX-BROWSER.md`, #7566).

use codewire_server_core::auth::{AuthUser, CredentialContext, OAuthBearerAuthority};
use codewire_server_core::browser_cdp_token::{
    BrowserCdpTokenClaims, clamped_expiry, credential_ref_from_context, mint_browser_cdp_token,
    unix_now_secs,
};
use codewire_server_core::{AppError, AppResult};
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::api::ApiState;

/// A freshly minted CDP WebSocket URL and its handshake expiry timestamp.
#[derive(Clone, Debug)]
pub(crate) struct MintedConnectUrl {
    pub(crate) url: String,
    pub(crate) expires_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct LiveBrowserTargetRow {
    pod_uid: String,
    namespace: String,
    environment_operation_generation: i64,
    shutdown_at: Option<PrimitiveDateTime>,
}

/// Converts the configured `FRONTEND_URL` (e.g. `https://codewire.sh` or
/// `http://127.0.0.1:8080`) into its WebSocket origin (`wss://...` or
/// `ws://...`).
pub(crate) fn websocket_origin(frontend_url: &str) -> AppResult<String> {
    let parsed = url::Url::parse(frontend_url)
        .map_err(|_| AppError::InternalMsg("invalid FRONTEND_URL configuration".into()))?;
    let ws_scheme = match parsed.scheme() {
        "https" => "wss",
        "http" => "ws",
        _ => {
            return Err(AppError::InternalMsg(
                "invalid FRONTEND_URL scheme for browser connect URL".into(),
            ));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::InternalMsg("FRONTEND_URL has no host".into()))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AppError::InternalMsg(
            "FRONTEND_URL must be an origin without credentials or query".into(),
        ));
    }
    match parsed.port() {
        Some(port) => Ok(format!("{ws_scheme}://{host}:{port}")),
        None => Ok(format!("{ws_scheme}://{host}")),
    }
}

/// Formats the canonical CDP WebSocket connect URL carrying a signed `cwb_`
/// ticket.
pub(crate) fn build_cdp_connect_url(
    ws_origin: &str,
    org_id: &str,
    env_id: &str,
    token: &str,
) -> String {
    format!("{ws_origin}/api/v1/organizations/{org_id}/environments/{env_id}/cdp?token={token}")
}

/// Reads the live Pod binding and operation generation for `environment_id`
/// and mints a short-lived `cwb_` CDP connect URL bound to the caller's
/// current credential.
pub(crate) async fn mint_browser_connect_url_for_environment(
    state: &ApiState,
    user: &AuthUser,
    credential: &CredentialContext,
    oauth_authority: Option<&OAuthBearerAuthority>,
    org_id: &str,
    environment_id: &str,
) -> AppResult<MintedConnectUrl> {
    let (ck, cid, cl) =
        credential_ref_from_context(credential, oauth_authority).ok_or(AppError::Unauthorized)?;
    let row: Option<LiveBrowserTargetRow> = sqlx::query_as(
        r#"
        SELECT b.pod_uid,
               b.namespace,
               e.environment_operation_generation,
               e.shutdown_at
          FROM environments e
          JOIN sandbox_workspace_bindings b
            ON b.environment_id = e.id
           AND b.released_at IS NULL
         WHERE e.id = $1
           AND e.org_id = $2
           AND e.state = 'running'
           AND e.desired_state = 'started'
           AND b.pod_uid IS NOT NULL
           AND b.pod_uid <> ''
        "#,
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let row = row.ok_or_else(|| {
        AppError::Precondition("environment is not running with an active sandbox binding".into())
    })?;

    let iat = unix_now_secs();
    let exp = clamped_expiry(
        iat,
        row.shutdown_at.map(|ts| ts.assume_utc().unix_timestamp()),
    );
    let claims = BrowserCdpTokenClaims {
        v: 1,
        org: org_id.to_owned(),
        env: environment_id.to_owned(),
        pod: row.pod_uid,
        generation: row.environment_operation_generation,
        usr: user.user_id.clone(),
        ck,
        cid,
        cl,
        iat,
        exp,
    };
    let token = mint_browser_cdp_token(&state.session_secret, &claims)
        .map_err(|_| AppError::InternalMsg("failed to mint browser connect token".into()))?;
    let ws_origin = websocket_origin(&state.frontend_url)?;
    let expires_at = codewire_orchestration_core::time_util::from_unix_timestamp_parts(exp, 0)
        .ok_or_else(|| AppError::InternalMsg("browser connect token expiry out of range".into()))?;

    super::cdp_stream::spawn_ws_path_warm_seed(
        state.clone(),
        row.namespace,
        environment_id.to_owned(),
        claims.pod,
    );

    Ok(MintedConnectUrl {
        url: build_cdp_connect_url(&ws_origin, org_id, environment_id, &token),
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_origin_maps_http_and_https() {
        assert_eq!(
            websocket_origin("https://codewire.sh").unwrap(),
            "wss://codewire.sh"
        );
        assert_eq!(
            websocket_origin("https://dev.codewire.sh:8443/").unwrap(),
            "wss://dev.codewire.sh:8443"
        );
        assert_eq!(
            websocket_origin("http://127.0.0.1:8080").unwrap(),
            "ws://127.0.0.1:8080"
        );
        assert!(websocket_origin("ftp://example.com").is_err());
        assert!(websocket_origin("https://user:pass@example.com").is_err());
        assert!(websocket_origin("https://example.com?x=1").is_err());
    }
}
