//! The dashboard's terminal and the SSH proxy's WebSocket on the revocation
//! fence (#3586; `docs/dev/AUTH-POLICY.md`, "Account access revocation"): a
//! socket is admitted by the credential its handshake carried, and closes
//! with 1008, "access revoked", when that credential is lost, with 1008,
//! "membership ended", when its user leaves the environment's organization or
//! is removed from it, or with 1008, "organization is being deleted", when
//! that organization's deletion starts.

use std::future::Future;
use std::pin::Pin;

use axum::extract::ws::{CloseFrame, Message};
use axum::http::{HeaderMap, StatusCode};
use codewire_server_core::AppError;
use codewire_server_core::auth::{
    ApiKeyPermission, ApiKeyPermissions, AuthState, AuthUser, CredentialContext, PRODUCT_API_SCOPE,
    authenticate_headers_with_context,
};
use codewire_server_core::browser_cdp_token::{BrowserCdpCredentialKind, BrowserCdpTokenClaims};
use codewire_server_core::revocation::{
    Admitted, Fence, Refused, Revocation, StreamSite, record_revoked,
};
use sqlx::PgPool;

/// Why a socket that ended on `revocation` closed, so the page can say what
/// to do: signing in again restores a lost credential, but not a membership
/// (#6407); a deletion gives the reason a new socket's refusal gives, so the
/// page shows its organization line.
pub(crate) fn revoked_reason(revocation: Revocation) -> &'static str {
    match revocation {
        Revocation::Membership => "membership ended",
        Revocation::Organization => codewire_server_core::org::ORGANIZATION_DELETING,
        _ => "access revoked",
    }
}

/// The close for a socket that ended on `revocation`.
pub(crate) fn revoked_close(revocation: Revocation) -> Message {
    Message::Close(Some(CloseFrame {
        code: 1008,
        reason: revoked_reason(revocation).into(),
    }))
}

/// The user a socket's handshake admitted, the credential that admitted it,
/// and the check it re-reads once when it registers.
pub(crate) struct SocketAdmission {
    pub(crate) user: AuthUser,
    /// The credential the socket was admitted with, as the audit log names
    /// its actor.
    pub(crate) credential: codewire_server_core::auth::CredentialContext,
    admitted: Admitted,
    recheck: Recheck,
}

enum Recheck {
    /// The handshake's headers, held only until the socket registers.
    Headers(HeaderMap),
    /// A ticket can be redeemed once; its session and user are read again.
    Ticket { session_id: String },
    /// A `cwb_` CDP connect ticket; its parent credential is read again live.
    BrowserTicket {
        org_id: String,
        kind: BrowserCdpCredentialKind,
        credential_id: String,
        client_id: Option<String>,
    },
}

impl SocketAdmission {
    /// A socket admitted by a terminal ticket, which names the browser
    /// session that minted it.
    pub(crate) fn ticket(user: AuthUser, session_id: String) -> Self {
        Self {
            admitted: Admitted::session(&user.user_id, &session_id),
            user,
            credential: codewire_server_core::auth::CredentialContext::SessionCookie {
                session_id: session_id.clone(),
            },
            recheck: Recheck::Ticket { session_id },
        }
    }

    /// A socket admitted by a verified `cwb_` browser CDP connect ticket,
    /// bound to the live parent credential (API key, session, OIDC access
    /// token, or user token) that minted it (#7566).
    pub(crate) fn browser_ticket(
        user: AuthUser,
        credential: CredentialContext,
        claims: &BrowserCdpTokenClaims,
    ) -> Self {
        let admitted = match claims.ck {
            BrowserCdpCredentialKind::ApiKey => Admitted::api_key(&claims.usr, &claims.cid),
            BrowserCdpCredentialKind::Session => Admitted::session(&claims.usr, &claims.cid),
            BrowserCdpCredentialKind::Oidc => Admitted::oauth_token(
                &claims.usr,
                &claims.cid,
                claims.cl.as_deref().unwrap_or_default(),
            ),
            BrowserCdpCredentialKind::UserToken => Admitted::user_token(
                &claims.usr,
                &claims.cid,
                claims.cl.as_deref().unwrap_or_default(),
            ),
        };
        Self {
            user,
            credential,
            admitted,
            recheck: Recheck::BrowserTicket {
                org_id: claims.org.clone(),
                kind: claims.ck,
                credential_id: claims.cid.clone(),
                client_id: claims.cl.clone(),
            },
        }
    }

    /// A socket admitted by its handshake's session cookie, API key or OAuth
    /// bearer.
    pub(crate) async fn headers(auth: &AuthState, headers: &HeaderMap) -> Result<Self, AppError> {
        let authentication = authenticate_headers_with_context(auth, headers).await?;
        let admitted = Admitted::from_request(
            &authentication.user,
            &authentication.credential,
            authentication.oauth_bearer_authority(),
        )
        .ok_or(AppError::Unauthorized)?;
        Ok(Self {
            user: authentication.user,
            credential: authentication.credential,
            admitted,
            recheck: Recheck::Headers(headers.clone()),
        })
    }

    /// Registers the socket on the fence before it is upgraded, under its
    /// credential and `org_id`, the organization of the environment it goes
    /// into, then re-reads its admission and membership. After this only the
    /// credential's id or hash is held.
    pub(crate) async fn fence(
        self,
        auth: &AuthState,
        pool: &PgPool,
        fence: &Fence,
        org_id: &str,
        site: StreamSite,
    ) -> Result<(AuthUser, SocketRevoked), StatusCode> {
        let Self {
            user,
            admitted,
            recheck,
            ..
        } = self;
        let recheck = async {
            match recheck {
                Recheck::Headers(headers) => {
                    match authenticate_headers_with_context(auth, &headers).await {
                        Ok(again)
                            if Admitted::from_request(
                                &again.user,
                                &again.credential,
                                again.oauth_bearer_authority(),
                            )
                            .as_ref()
                                == Some(&admitted) =>
                        {
                            Ok(())
                        }
                        Ok(_) | Err(AppError::Unauthorized | AppError::Forbidden) => {
                            Err(Refused::Revoked)
                        }
                        Err(_) => Err(Refused::Unavailable),
                    }
                }
                Recheck::Ticket { session_id } => {
                    ticket_session_live(pool, &session_id, admitted.user_id()).await
                }
                Recheck::BrowserTicket {
                    org_id,
                    kind,
                    credential_id,
                    client_id,
                } => browser_ticket_credential_live(
                    pool,
                    &org_id,
                    admitted.user_id(),
                    kind,
                    &credential_id,
                    client_id.as_deref(),
                )
                .await
                .map(|_| ()),
            }
        };
        // The re-read compares the credential alone, so the organization and
        // environment join only the registration.
        let fenced = admitted.clone().in_organization(org_id);
        let fenced = match site.environment_id.as_deref() {
            Some(environment_id) => fenced.in_environment(environment_id),
            None => fenced,
        };
        let watch = fence
            .admit(pool, &fenced, recheck)
            .await
            .map_err(|refused| match refused {
                Refused::Revoked | Refused::NotMember | Refused::OrganizationDeleting => {
                    StatusCode::UNAUTHORIZED
                }
                Refused::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        let pool = pool.clone();
        let revoked = Box::pin(async move {
            let mut watch = watch;
            let revocation = watch.revoked().await;
            record_revoked(&pool, &fenced, revocation, &site).await;
            revocation
        });
        Ok((user, SocketRevoked(revoked)))
    }
}

/// Completes when the socket's admission is lost, after recording it, with
/// what was lost. The registration ends when this is dropped with the socket.
pub(crate) struct SocketRevoked(Pin<Box<dyn Future<Output = Revocation> + Send>>);

impl SocketRevoked {
    pub(crate) fn into_future(self) -> Pin<Box<dyn Future<Output = Revocation> + Send>> {
        self.0
    }
}

/// What redeeming the ticket required, read again after registering: its
/// session still live and its user still enabled.
async fn ticket_session_live(
    pool: &PgPool,
    session_id: &str,
    user_id: &str,
) -> Result<(), Refused> {
    let live: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM sessions AS session \
         JOIN users AS user_account ON user_account.id = session.user_id \
         WHERE session.id = $1 AND session.user_id = $2 \
           AND session.expires_at > NOW() AND user_account.enabled",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "terminal ticket session re-read failed");
        Refused::Unavailable
    })?;
    live.map(|_| ()).ok_or(Refused::Revoked)
}

/// Resolves and validates the live parent credential referenced by a verified
/// `cwb_` browser CDP connect ticket. Returns the caller's [`AuthUser`] and
/// [`CredentialContext`] (for authorization and audit attribution) or a
/// [`Refused`] reason matching the revocation fence.
pub(crate) async fn resolve_browser_ticket_credential(
    pool: &PgPool,
    claims: &BrowserCdpTokenClaims,
) -> Result<(AuthUser, CredentialContext), Refused> {
    browser_ticket_credential_live(
        pool,
        &claims.org,
        &claims.usr,
        claims.ck,
        &claims.cid,
        claims.cl.as_deref(),
    )
    .await
}

#[derive(sqlx::FromRow)]
struct BrowserApiKeyRow {
    id: String,
    name: String,
    user_id: String,
    org_id: String,
    scopes: Vec<String>,
    permissions: Option<Vec<String>>,
}

#[derive(sqlx::FromRow)]
struct BrowserSessionRow {
    id: String,
    user_id: String,
    is_admin: bool,
    two_factor_eligible: bool,
}

#[derive(sqlx::FromRow)]
struct BrowserOidcTokenRow {
    user_id: String,
    is_admin: bool,
    client_id: String,
    scopes: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct BrowserUserTokenRow {
    id: String,
    user_id: String,
    client_id: String,
    scopes: Vec<String>,
}

async fn browser_ticket_credential_live(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    kind: BrowserCdpCredentialKind,
    credential_id: &str,
    client_id: Option<&str>,
) -> Result<(AuthUser, CredentialContext), Refused> {
    match kind {
        BrowserCdpCredentialKind::ApiKey => {
            api_key_live(pool, org_id, user_id, credential_id).await
        }
        BrowserCdpCredentialKind::Session => session_live(pool, user_id, credential_id).await,
        BrowserCdpCredentialKind::Oidc => {
            oidc_token_live(pool, user_id, credential_id, client_id).await
        }
        BrowserCdpCredentialKind::UserToken => {
            user_token_live(pool, user_id, credential_id, client_id).await
        }
    }
}

async fn api_key_live(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    credential_id: &str,
) -> Result<(AuthUser, CredentialContext), Refused> {
    let row: Option<BrowserApiKeyRow> = sqlx::query_as(
        r#"
        SELECT a.id, a.name, a.user_id, a.org_id, a.scopes, a.permissions
          FROM api_keys a
          JOIN users u ON u.id = a.user_id
          JOIN org_members m ON m.org_id = a.org_id AND m.user_id = a.user_id
         WHERE a.id = $1
           AND a.user_id = $2
           AND a.org_id = $3
           AND (a.expires_at IS NULL OR a.expires_at > NOW())
           AND a.disabled_at IS NULL
           AND u.enabled
           AND u.suspended_at IS NULL
        "#,
    )
    .bind(credential_id)
    .bind(user_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "browser ticket api key re-read failed");
        Refused::Unavailable
    })?;
    let row = row.ok_or(Refused::Revoked)?;
    let permissions =
        ApiKeyPermissions::from_stored(row.permissions).map_err(|_| Refused::Revoked)?;
    if !permissions.allows(ApiKeyPermission::WriteEnvironments) {
        return Err(Refused::Revoked);
    }
    Ok((
        AuthUser {
            user_id: row.user_id,
            org_id: Some(row.org_id),
            is_admin: false,
            via_api_key: true,
        },
        CredentialContext::ApiKey {
            key_id: row.id,
            key_name: Some(row.name),
            scopes: row.scopes,
            permissions,
        },
    ))
}

async fn session_live(
    pool: &PgPool,
    user_id: &str,
    credential_id: &str,
) -> Result<(AuthUser, CredentialContext), Refused> {
    let row: Option<BrowserSessionRow> = sqlx::query_as(
        r#"
        SELECT s.id,
               s.user_id,
               u.is_admin,
               (COALESCE(u.two_factor_enabled, false)
                OR s.two_factor_setup_skipped_at IS NOT NULL) AS two_factor_eligible
          FROM sessions s
          JOIN users u ON u.id = s.user_id
         WHERE s.id = $1
           AND s.user_id = $2
           AND s.expires_at > NOW()
           AND u.enabled
           AND u.suspended_at IS NULL
        "#,
    )
    .bind(credential_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "browser ticket session re-read failed");
        Refused::Unavailable
    })?;
    let row = row.ok_or(Refused::Revoked)?;
    if !row.two_factor_eligible {
        return Err(Refused::Revoked);
    }
    Ok((
        AuthUser {
            user_id: row.user_id,
            org_id: None,
            is_admin: row.is_admin,
            via_api_key: false,
        },
        CredentialContext::SessionCookie { session_id: row.id },
    ))
}

async fn oidc_token_live(
    pool: &PgPool,
    user_id: &str,
    credential_id: &str,
    client_id: Option<&str>,
) -> Result<(AuthUser, CredentialContext), Refused> {
    let expected_client = client_id.ok_or(Refused::Revoked)?;
    let row: Option<BrowserOidcTokenRow> = sqlx::query_as(
        r#"
        SELECT t.user_id, u.is_admin, t.client_id, t.scopes
          FROM oidc_access_tokens t
          JOIN users u ON u.id = t.user_id
          JOIN oidc_clients c ON c.id = t.client_id
         WHERE t.token_hash = $1
           AND t.user_id = $2
           AND t.client_id = $3
           AND t.expires_at > NOW()
           AND NOT c.disabled
           AND u.enabled
           AND u.suspended_at IS NULL
        "#,
    )
    .bind(credential_id)
    .bind(user_id)
    .bind(expected_client)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "browser ticket oidc token re-read failed");
        Refused::Unavailable
    })?;
    let row = row.ok_or(Refused::Revoked)?;
    if !row.scopes.iter().any(|scope| scope == PRODUCT_API_SCOPE) {
        return Err(Refused::Revoked);
    }
    Ok((
        AuthUser {
            user_id: row.user_id,
            org_id: None,
            is_admin: row.is_admin,
            via_api_key: false,
        },
        CredentialContext::OidcAccessToken {
            client_id: row.client_id,
            scopes: row.scopes,
        },
    ))
}

async fn user_token_live(
    pool: &PgPool,
    user_id: &str,
    credential_id: &str,
    client_id: Option<&str>,
) -> Result<(AuthUser, CredentialContext), Refused> {
    let expected_client = client_id.ok_or(Refused::Revoked)?;
    let row: Option<BrowserUserTokenRow> = sqlx::query_as(
        r#"
        SELECT t.id, t.user_id, t.client_id, t.scopes
          FROM oidc_user_tokens t
          JOIN users u ON u.id = t.user_id
          JOIN oidc_clients c ON c.id = t.client_id
         WHERE t.id = $1
           AND t.user_id = $2
           AND t.client_id = $3
           AND (t.expires_at IS NULL OR t.expires_at > NOW())
           AND NOT c.disabled
           AND u.enabled
           AND u.suspended_at IS NULL
        "#,
    )
    .bind(credential_id)
    .bind(user_id)
    .bind(expected_client)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "browser ticket user token re-read failed");
        Refused::Unavailable
    })?;
    let row = row.ok_or(Refused::Revoked)?;
    if !row.scopes.iter().any(|scope| scope == PRODUCT_API_SCOPE) {
        return Err(Refused::Revoked);
    }
    Ok((
        AuthUser {
            user_id: row.user_id,
            org_id: None,
            is_admin: false,
            via_api_key: false,
        },
        CredentialContext::UserToken {
            token_id: row.id,
            client_id: row.client_id,
            scopes: row.scopes,
        },
    ))
}

/// Where a socket on `surface` into `environment_id` ran.
pub(crate) fn site(surface: &'static str, environment_id: &str) -> StreamSite {
    StreamSite {
        surface,
        environment_id: Some(environment_id.to_owned()),
    }
}

#[cfg(test)]
mod database_tests;
