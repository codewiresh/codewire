//! The authorization-code grant — the provider's core flow.
//!
//! [`Provider::authorize`] validates an `/authorize` request, resolves the
//! end-user through the host's [`crate::store::UserAuthenticator`], and (on success)
//! issues a single-use authorization code bound to the client, redirect
//! URI, subject, scopes, nonce, and PKCE challenge.
//! [`Provider::exchange_authorization_code`] authenticates the client at the
//! token endpoint, atomically consumes the code, verifies PKCE, and mints an
//! opaque access token, an EdDSA-signed `id_token`, and (when the client
//! allows it) a refresh token.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Provider;
use crate::error::OAuthError;
use crate::pkce::{self, CodeChallengeMethod};
use crate::token::{self, IdTokenClaims};
use crate::types::{
    AccessGrant, AuthCodeGrant, AuthOutcome, AuthorizationRequest, Client, GrantType, RefreshGrant,
    RequestContext, ResponseType, Scopes, StoredAuthRequest, Subject,
};

/// Raw `/authorize` query parameters, as received off the wire (the HTTP
/// layer URL-decodes and hands them in; the library does all validation).
#[derive(Debug, Clone, Default)]
pub struct RawAuthorizeParams {
    /// `client_id`.
    pub client_id: Option<String>,
    /// `redirect_uri`.
    pub redirect_uri: Option<String>,
    /// `response_type`.
    pub response_type: Option<String>,
    /// `scope` (space-delimited).
    pub scope: Option<String>,
    /// `state`.
    pub state: Option<String>,
    /// `nonce`.
    pub nonce: Option<String>,
    /// `code_challenge`.
    pub code_challenge: Option<String>,
    /// `code_challenge_method`.
    pub code_challenge_method: Option<String>,
    /// `prompt`.
    pub prompt: Option<String>,
    /// `max_age`.
    pub max_age: Option<u64>,
    /// RFC 8707 `resource` indicator.
    pub resource: Option<String>,
}

/// The outcome of [`Provider::authorize`].
#[derive(Clone, PartialEq, Eq)]
pub enum AuthorizeOutcome {
    /// Redirect the user agent here (success: `?code=…&state=…`, or an OAuth
    /// error redirect: `?error=…&error_description=…&state=…`). The redirect
    /// target is always a validated, client-registered URI.
    Redirect(String),
    /// No live session — send the user agent to the host's login URL.
    RedirectToLogin(String),
    /// The request could not be safely redirected (untrusted/missing
    /// `client_id` or `redirect_uri`); render this error directly instead.
    Fail(OAuthError),
}

impl fmt::Debug for AuthorizeOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redirect(_) => formatter
                .debug_tuple("Redirect")
                .field(&"[REDACTED: contains authorization response]")
                .finish(),
            Self::RedirectToLogin(_) => formatter
                .debug_tuple("RedirectToLogin")
                .field(&"[REDACTED: contains auth request]")
                .finish(),
            Self::Fail(error) => formatter.debug_tuple("Fail").field(error).finish(),
        }
    }
}

/// A successful token-endpoint response (RFC 6749 §5.1 + OIDC `id_token`).
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    /// The opaque access token.
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// Access-token lifetime in seconds.
    pub expires_in: u64,
    /// The signed `id_token` (present for `openid` requests).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// The refresh token, when the client is allowed one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Granted scopes (space-delimited).
    pub scope: String,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .finish()
    }
}

impl Provider {
    /// Validate an authorization request, resolve the end-user, and (on
    /// success) issue an authorization code.
    ///
    /// Validation is staged so errors are only redirected once the
    /// `client_id` and `redirect_uri` are proven trustworthy; before that, a
    /// failure is returned as [`AuthorizeOutcome::Fail`] (threat T1) rather
    /// than reflected to an attacker-supplied URI.
    pub async fn authorize(
        &self,
        ctx: &RequestContext,
        params: RawAuthorizeParams,
    ) -> Result<AuthorizeOutcome, OAuthError> {
        // 1. Client must exist and be enabled.
        let client_id = match &params.client_id {
            Some(c) if !c.is_empty() => c.clone(),
            _ => {
                return Ok(AuthorizeOutcome::Fail(OAuthError::invalid_request(
                    "missing client_id",
                )));
            }
        };
        let client = match self.clients().get(&client_id).await? {
            Some(c) if !c.disabled => c,
            Some(_) => {
                return Ok(AuthorizeOutcome::Fail(OAuthError::invalid_client(
                    "client disabled",
                )));
            }
            None => {
                return Ok(AuthorizeOutcome::Fail(OAuthError::invalid_client(
                    "unknown client",
                )));
            }
        };

        // 2. redirect_uri must be present and exact-match registered.
        let redirect_uri = match &params.redirect_uri {
            Some(u) if client.allows_redirect_uri(u) => u.clone(),
            _ => {
                return Ok(AuthorizeOutcome::Fail(OAuthError::invalid_request(
                    "redirect_uri not registered",
                )));
            }
        };

        // From here, errors are safe to redirect to the validated URI.
        let state = params.state.clone();
        let err_redirect = |e: OAuthError| {
            AuthorizeOutcome::Redirect(error_redirect(&redirect_uri, &e, state.as_deref()))
        };

        // 3. response_type — code only.
        if params.response_type.as_deref() != Some("code") {
            return Ok(err_redirect(OAuthError::new(
                crate::ErrorCode::UnsupportedResponseType,
                "only response_type=code is supported",
            )));
        }

        // 3b. RFC 8707 resource indicator — when provided, must match an
        // allowed resource URI configured on the provider.
        let resource = params
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_owned);
        if let Some(ref res) = resource
            && let Err(err) = self.validate_resource(res)
        {
            return Ok(err_redirect(err));
        }

        // 4. scopes — standard OIDC requires `openid`; OAuth 2.1 resource
        // requests (RFC 8707 `resource` present, explicit `codewire.api`
        // requested, or empty scope on a `skip_consent = false` client allowed
        // `codewire.api`) may request `codewire.api` without `openid`.
        let mut scopes = Scopes::parse(params.scope.as_deref().unwrap_or(""));
        if (resource.is_some() || !client.skip_consent)
            && scopes.0.is_empty()
            && client.scopes.contains("codewire.api")
        {
            scopes = Scopes(vec!["codewire.api".into()]);
        }
        let is_resource_request = resource.is_some() || scopes.contains("codewire.api");
        if !is_resource_request && !scopes.contains("openid") {
            return Ok(err_redirect(OAuthError::new(
                crate::ErrorCode::InvalidScope,
                "the openid scope is required",
            )));
        }
        if scopes.0.is_empty() {
            return Ok(err_redirect(OAuthError::new(
                crate::ErrorCode::InvalidScope,
                "at least one scope is required",
            )));
        }
        if let Some(bad) = scopes.0.iter().find(|s| !client.scopes.contains(s)) {
            return Ok(err_redirect(OAuthError::new(
                crate::ErrorCode::InvalidScope,
                format!("scope not allowed for client: {bad}"),
            )));
        }

        // 5. PKCE — required for every client, S256 only (threat T2).
        let code_challenge = match &params.code_challenge {
            Some(c) if !c.is_empty() => c.clone(),
            _ => {
                return Ok(err_redirect(OAuthError::invalid_request(
                    "code_challenge is required",
                )));
            }
        };
        if CodeChallengeMethod::parse(params.code_challenge_method.as_deref()).is_none() {
            return Ok(err_redirect(OAuthError::invalid_request(
                "code_challenge_method must be S256",
            )));
        }

        // Resolve the end-user before persisting an authorization request so
        // unauthenticated `prompt=none` probes, `Denied` outcomes, and
        // already-authenticated `skip_consent` flows perform zero
        // `AuthorizationStore` writes.
        let request = AuthorizationRequest {
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            response_type: ResponseType::Code,
            scopes: scopes.clone(),
            state: state.clone(),
            nonce: params.nonce.clone(),
            code_challenge: Some(code_challenge.clone()),
            code_challenge_method: Some("S256".into()),
            prompt: params.prompt.clone(),
            max_age: params.max_age,
            resource,
        };
        let provisional_id = crate::AuthRequestId(token::mint_auth_request_id());

        // OIDC `prompt=none` means "never show UI": if the user isn't already
        // authenticated we must fail with `login_required` rather than bounce
        // them to a login page (OIDC Core §3.1.2.1).
        let prompt_none = params
            .prompt
            .as_deref()
            .map(|p| p.split_whitespace().any(|v| v == "none"))
            .unwrap_or(false);

        match self
            .authenticator()
            .authenticate(
                ctx,
                &StoredAuthRequest {
                    id: provisional_id.clone(),
                    request: request.clone(),
                    subject: None,
                },
            )
            .await?
        {
            AuthOutcome::Authenticated { subject, auth_time } => {
                let code = token::mint_opaque_token();
                self.tokens()
                    .store_code(
                        &code,
                        AuthCodeGrant {
                            client_id: client_id.clone(),
                            redirect_uri: redirect_uri.clone(),
                            subject,
                            scopes,
                            code_challenge: Some(code_challenge),
                            nonce: params.nonce,
                            auth_time,
                        },
                        AUTH_CODE_TTL_SECS,
                    )
                    .await?;
                Ok(AuthorizeOutcome::Redirect(success_redirect(
                    &redirect_uri,
                    &code,
                    state.as_deref(),
                )))
            }
            AuthOutcome::NeedsLogin(_) if prompt_none => Ok(err_redirect(OAuthError::new(
                crate::ErrorCode::LoginRequired,
                "prompt=none but the end-user is not authenticated",
            ))),
            AuthOutcome::NeedsLogin(mut url) => {
                let stored_id = self
                    .auth_requests()
                    .create(StoredAuthRequest {
                        id: provisional_id.clone(),
                        request,
                        subject: None,
                    })
                    .await?;
                if stored_id != provisional_id {
                    url = url.replace(&provisional_id.0, &stored_id.0);
                }
                Ok(AuthorizeOutcome::RedirectToLogin(url))
            }
            AuthOutcome::Denied(reason) => Ok(err_redirect(OAuthError::access_denied(reason))),
        }
    }

    /// Validate an RFC 8707 `resource` indicator against the provider's
    /// configured `allowed_resources`.
    pub fn validate_resource(&self, resource: &str) -> Result<(), OAuthError> {
        let normalized = resource.trim_end_matches('/');
        let allowed = self
            .allowed_resources()
            .iter()
            .any(|r| r.trim_end_matches('/') == normalized);
        if allowed {
            Ok(())
        } else {
            Err(OAuthError::new(
                crate::ErrorCode::InvalidTarget,
                "unknown or disallowed resource indicator",
            ))
        }
    }

    /// Dynamically register a public PKCE OAuth 2.1 client (RFC 7591).
    pub async fn register_client(
        &self,
        request: &crate::registration::DynamicClientRegistrationRequest,
    ) -> Result<crate::registration::DynamicClientRegistrationResponse, OAuthError> {
        let Some(registrar) = self.client_registrar() else {
            return Err(OAuthError::invalid_request(
                "dynamic client registration is not enabled",
            ));
        };
        let validated = crate::registration::validate_public_registration(request)?;
        let registered = registrar.register_public_client(validated).await?;
        Ok(registered.into())
    }

    /// Exchange an authorization code for tokens at the token endpoint.
    pub async fn exchange_authorization_code(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        self.exchange_authorization_code_with_resource(
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            None,
        )
        .await
    }

    /// Exchange an authorization code for tokens, validating an optional
    /// RFC 8707 `resource` indicator.
    pub async fn exchange_authorization_code_with_resource(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        resource: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        if let Some(res) = resource.map(str::trim).filter(|r| !r.is_empty()) {
            self.validate_resource(res)?;
        }
        // Authenticate the client.
        let client = match self.clients().get(client_id).await? {
            Some(c) if !c.disabled => c,
            _ => return Err(OAuthError::invalid_client("unknown or disabled client")),
        };
        self.authenticate_client(&client, client_secret).await?;
        if !client.grant_types.contains(&GrantType::AuthorizationCode) {
            return Err(OAuthError::new(
                crate::ErrorCode::UnauthorizedClient,
                "client may not use the authorization_code grant",
            ));
        }

        // Atomically consume the code (single-use; replay → invalid_grant).
        let grant = self
            .tokens()
            .consume_code(code)
            .await?
            .ok_or_else(|| OAuthError::invalid_grant("invalid or expired code"))?;

        if grant.client_id != client_id {
            return Err(OAuthError::invalid_grant(
                "code was issued to another client",
            ));
        }
        if grant.redirect_uri != redirect_uri {
            return Err(OAuthError::invalid_grant("redirect_uri mismatch"));
        }

        // PKCE — the challenge is always set at issuance; require + verify.
        match (&grant.code_challenge, code_verifier) {
            (Some(challenge), Some(verifier)) if pkce::verify_s256(verifier, challenge) => {}
            _ => return Err(OAuthError::invalid_grant("PKCE verification failed")),
        }

        self.issue_tokens(
            &client,
            grant.subject,
            grant.scopes,
            grant.nonce,
            grant.auth_time,
            token::mint_sign_in_id(),
        )
        .await
    }

    /// Exchange a refresh token for a fresh token set (RFC 6749 §6 +
    /// OIDC §12).
    ///
    /// The presented refresh token is **rotated**: it is atomically consumed
    /// and a new one is issued, so a replayed refresh token fails with
    /// `invalid_grant` (threat T4). An optional `scope` may only *narrow* the
    /// originally granted scopes (RFC 6749 §6); a request for any scope the
    /// original grant lacked is `invalid_scope`.
    pub async fn exchange_refresh_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
        requested_scope: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        let client = match self.clients().get(client_id).await? {
            Some(c) if !c.disabled => c,
            _ => return Err(OAuthError::invalid_client("unknown or disabled client")),
        };
        self.authenticate_client(&client, client_secret).await?;
        if !client.grant_types.contains(&GrantType::RefreshToken) {
            return Err(OAuthError::new(
                crate::ErrorCode::UnauthorizedClient,
                "client may not use the refresh_token grant",
            ));
        }

        // Non-destructively inspect the grant first so client_id mismatches,
        // invalid scope narrowing, and token-preparation failures never
        // consume a live refresh token.
        if let Some(grant) = self.tokens().get_refresh(refresh_token).await? {
            if grant.client_id != client_id {
                return Err(OAuthError::invalid_grant(
                    "refresh token was issued to another client",
                ));
            }
            let scopes = narrow_refresh_scopes(grant.scopes, requested_scope)?;
            // No nonce on a refresh-issued id_token (OIDC §12.2); auth_time is
            // not re-asserted on refresh. The sign-in carries over; a token
            // from before sign-ins were kept starts one here.
            let sign_in = grant.sign_in.unwrap_or_else(token::mint_sign_in_id);
            let prepared = self
                .prepare_tokens(&client, grant.subject, scopes, None, None, sign_in)
                .await?;
            let rotated = self
                .tokens()
                .rotate_refresh(refresh_token, client_id, prepared.rotation)
                .await?;
            if !rotated {
                return Err(OAuthError::invalid_grant(
                    "invalid or expired refresh token",
                ));
            }
            return Ok(prepared.response);
        }

        // Either the token is unknown/expired/already-consumed (which the
        // store's consume_refresh handles for replay detection / grace window
        // / reuse revocation), or the store relies on the default get_refresh.
        let grant = self
            .tokens()
            .consume_refresh(refresh_token, client_id)
            .await?
            .ok_or_else(|| OAuthError::invalid_grant("invalid or expired refresh token"))?;
        if grant.client_id != client_id {
            return Err(OAuthError::invalid_grant(
                "refresh token was issued to another client",
            ));
        }
        let scopes = narrow_refresh_scopes(grant.scopes, requested_scope)?;
        let sign_in = grant.sign_in.unwrap_or_else(token::mint_sign_in_id);
        self.issue_tokens(&client, grant.subject, scopes, None, None, sign_in)
            .await
    }

    /// Authenticate a client at the token endpoint per its registered
    /// method: confidential clients present a secret (verified in constant
    /// time by the store); public clients must present none. Shared with the
    /// introspection/revocation endpoints.
    pub(crate) async fn authenticate_client(
        &self,
        client: &Client,
        secret: Option<&str>,
    ) -> Result<(), OAuthError> {
        if client.is_public() {
            // Public client: identity is asserted via PKCE, not a secret.
            if secret.is_some() {
                return Err(OAuthError::invalid_client(
                    "public client must not present a secret",
                ));
            }
            return Ok(());
        }
        let secret = secret.ok_or_else(|| OAuthError::invalid_client("client secret required"))?;
        if self.clients().verify_secret(&client.id, secret).await? {
            Ok(())
        } else {
            Err(OAuthError::invalid_client("invalid client credentials"))
        }
    }

    /// Mint the access token, sign the id_token, and (when allowed) prepare a
    /// refresh token in memory without persisting them yet.
    async fn prepare_tokens(
        &self,
        client: &Client,
        subject: Subject,
        scopes: Scopes,
        nonce: Option<String>,
        auth_time: Option<i64>,
        sign_in: String,
    ) -> Result<PreparedTokens, OAuthError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        // Per-client clock-skew tolerance, applied to the id_token's validity
        // window so RPs with a slightly-off clock still accept a fresh token
        // (matches the reference provider: iat = now − skew, exp = now + skew
        // + lifetime). Defaults to 0.
        let skew = client.clock_skew_secs as i64;

        // Opaque access token.
        let access_token = token::mint_opaque_token();
        let access_grant = AccessGrant {
            subject: subject.clone(),
            client_id: client.id.clone(),
            scopes: scopes.clone(),
            sign_in: Some(sign_in.clone()),
        };

        // id_token (only for openid requests).
        let id_token = if scopes.contains("openid") {
            let extra = self
                .customizer()
                .extra_claims(&subject, &scopes, client)
                .await?;
            let claims = IdTokenClaims {
                iss: self.config().issuer.as_str().to_string(),
                sub: subject.0.clone(),
                aud: vec![client.id.clone()],
                azp: Some(client.id.clone()),
                exp: now + skew + client.id_token_lifetime_secs as i64,
                iat: now - skew,
                nonce,
                auth_time,
                at_hash: Some(token::at_hash(&access_token)),
                extra,
            };
            let signer = self.keys().active_signer().await?;
            Some(token::sign_id_token(&signer, &claims)?)
        } else {
            None
        };

        // Refresh token — only when the `offline_access` scope was granted
        // (RFC 6749 §1.5 / OIDC §11), the client is allowed the refresh
        // grant, and a lifetime is configured. Gating on the scope (not just
        // client capability) matches the reference provider's
        // `needsRefreshToken`: a client may *support* refresh yet not receive
        // one unless the request asked for offline access.
        let wants_refresh = scopes.contains("offline_access")
            && client.grant_types.contains(&GrantType::RefreshToken);
        let refresh = match (wants_refresh, client.refresh_token_lifetime_secs) {
            (true, Some(ttl)) => Some(crate::store::IssuedRefreshToken {
                token: token::mint_opaque_token(),
                grant: RefreshGrant {
                    subject,
                    client_id: client.id.clone(),
                    scopes: scopes.clone(),
                    sign_in: Some(sign_in),
                },
                expires_in_secs: ttl,
            }),
            _ => None,
        };

        let response = TokenResponse {
            access_token: access_token.clone(),
            token_type: "Bearer".into(),
            expires_in: client.access_token_lifetime_secs,
            id_token,
            refresh_token: refresh.as_ref().map(|r| r.token.clone()),
            scope: scopes.to_space_delimited(),
        };
        let rotation = crate::store::RefreshRotation {
            access_token,
            access_grant,
            access_expires_in_secs: client.access_token_lifetime_secs,
            refresh,
        };
        Ok(PreparedTokens { rotation, response })
    }

    /// Mint the access token, sign the id_token, and (when allowed) issue a
    /// refresh token, all belonging to `sign_in`. Shared by the code,
    /// refresh, and device grants.
    pub(crate) async fn issue_tokens(
        &self,
        client: &Client,
        subject: Subject,
        scopes: Scopes,
        nonce: Option<String>,
        auth_time: Option<i64>,
        sign_in: String,
    ) -> Result<TokenResponse, OAuthError> {
        let prepared = self
            .prepare_tokens(client, subject, scopes, nonce, auth_time, sign_in)
            .await?;
        self.tokens()
            .store_access(
                &prepared.rotation.access_token,
                prepared.rotation.access_grant,
                prepared.rotation.access_expires_in_secs,
            )
            .await?;
        if let Some(refresh) = prepared.rotation.refresh {
            self.tokens()
                .store_refresh(&refresh.token, refresh.grant, refresh.expires_in_secs)
                .await?;
        }
        Ok(prepared.response)
    }
}

struct PreparedTokens {
    rotation: crate::store::RefreshRotation,
    response: TokenResponse,
}

fn narrow_refresh_scopes(
    granted: Scopes,
    requested_scope: Option<&str>,
) -> Result<Scopes, OAuthError> {
    match requested_scope {
        Some(s) if !s.trim().is_empty() => {
            let requested = Scopes::parse(s);
            if let Some(bad) = requested.0.iter().find(|sc| !granted.contains(sc)) {
                return Err(OAuthError::new(
                    crate::ErrorCode::InvalidScope,
                    format!("scope exceeds the original grant: {bad}"),
                ));
            }
            Ok(requested)
        }
        _ => Ok(granted),
    }
}

/// Authorization-code lifetime — short, single-use (OAuth 2.1 recommends
/// ≤ 60s; we use 60).
const AUTH_CODE_TTL_SECS: u64 = 60;

/// Build a success redirect: `redirect_uri?code=…[&state=…]`.
fn success_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> String {
    let mut url = format!("{redirect_uri}{}code={}", sep(redirect_uri), enc(code));
    if let Some(s) = state {
        url.push_str(&format!("&state={}", enc(s)));
    }
    url
}

/// Build an OAuth error redirect:
/// `redirect_uri?error=…&error_description=…[&state=…]`.
fn error_redirect(redirect_uri: &str, err: &OAuthError, state: Option<&str>) -> String {
    let mut url = format!(
        "{}{}error={}&error_description={}",
        redirect_uri,
        sep(redirect_uri),
        enc(err.code.as_str()),
        enc(&err.description),
    );
    if let Some(s) = state {
        url.push_str(&format!("&state={}", enc(s)));
    }
    url
}

/// `?` if the URI has no query yet, otherwise `&`.
pub(crate) fn sep(uri: &str) -> char {
    if uri.contains('?') { '&' } else { '?' }
}

/// Percent-encode a query-parameter value (application/x-www-form-urlencoded
/// component rules — encode everything outside the RFC 3986 unreserved set).
pub(crate) fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod secret_debug_tests {
    use super::*;

    #[test]
    fn authorize_outcome_debug_redacts_redirect_material() {
        let authorization_code = "authorization-code-marker";
        let request_id = "auth-request-marker";
        let success = AuthorizeOutcome::Redirect(format!(
            "https://client.example/callback?code={authorization_code}&state=opaque-state"
        ));
        let login =
            AuthorizeOutcome::RedirectToLogin(format!("https://idp.example/login?id={request_id}"));

        let success_diagnostic = format!("{success:?}");
        let login_diagnostic = format!("{login:?}");
        assert!(!success_diagnostic.contains(authorization_code));
        assert!(!success_diagnostic.contains("opaque-state"));
        assert!(!login_diagnostic.contains(request_id));
        assert!(success_diagnostic.contains("[REDACTED"));
        assert!(login_diagnostic.contains("[REDACTED"));
    }

    #[test]
    fn token_response_debug_redacts_all_tokens() {
        let response = TokenResponse {
            access_token: "access-token-marker".into(),
            token_type: "Bearer".into(),
            expires_in: 3600,
            id_token: Some("id-token-marker".into()),
            refresh_token: Some("refresh-token-marker".into()),
            scope: "openid profile".into(),
        };

        let diagnostic = format!("{response:?}");
        assert!(!diagnostic.contains("access-token-marker"));
        assert!(!diagnostic.contains("id-token-marker"));
        assert!(!diagnostic.contains("refresh-token-marker"));
        assert!(diagnostic.contains("Bearer"));
        assert!(diagnostic.contains("openid profile"));
        assert!(diagnostic.contains("[REDACTED]"));
    }
}
