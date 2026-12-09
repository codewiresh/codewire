//! Service assembly: build the [`Provider`] from the Postgres stores and the
//! Codewire glue, and serve it through the library's axum router plus the
//! Codewire resume-after-login callback.
//!
//! The public CLI uses the provider's RFC 8628 device grant. Its authenticated
//! browser approval route is assembled beside this standards-based router.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use codewire_oidc::{
    AuthRequestId, AuthorizeOutcome, EndpointPaths, Issuer, KeyStore, Provider, ProviderConfig,
    RawAuthorizeParams, RequestContext,
};
use sqlx::PgPool;

use crate::{
    McpClientStore, PgAuthorizationStore, PgDeviceAuthorizationStore, PgKeyStore,
    PgTokenCustomizer, PgTokenStore, PgUserAuthenticator, SigningKekKeyring,
    auth_session::{SignupInvitePolicy, SignupMode},
};

/// Static configuration for the idp service.
#[derive(Clone)]
pub struct IdpConfig {
    /// The OIDC issuer URL (also the base for endpoint URLs).
    pub issuer: String,
    /// Base URL of the login UI (`{frontend}/login`).
    pub frontend_url: String,
    /// Cloudflare Turnstile secret for server-side access-request validation.
    /// An absent value leaves production signup fail-closed until it is
    /// delivered through the approved secret path.
    pub turnstile_secret_key: String,
    /// Exact development test-account email that may skip only the Turnstile
    /// check. An absent value leaves every signup on normal verification.
    pub turnstile_bypass_email: String,
    /// Signup invite policy. An absent/blank hash list routes signup through
    /// access review; configured hashes permit immediate access.
    pub signup_invite_policy: SignupInvitePolicy,
    /// Scopes advertised in discovery.
    pub scopes_supported: Vec<String>,
    /// Whether a rotated refresh token presented again revokes the user's
    /// tokens for its client. Off by default: such a replay is always refused
    /// and logged, and revocation is turned on once clients coordinate
    /// refreshes across processes (`IDP_REFRESH_REUSE_REVOKES=true`).
    pub revoke_reused_refresh_tokens: bool,
    /// `CODEWIRE_OPERATOR_EMAIL`: where the operator's sign-up notice goes
    /// (#5358). `None` sends none.
    pub operator_email: Option<String>,
}

impl fmt::Debug for IdpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdpConfig")
            .field("issuer", &self.issuer)
            .field("frontend_url", &self.frontend_url)
            .field(
                "turnstile_secret_key_configured",
                &!self.turnstile_secret_key.is_empty(),
            )
            .field(
                "turnstile_bypass_email_configured",
                &!self.turnstile_bypass_email.is_empty(),
            )
            .field("signup_invite_policy", &self.signup_invite_policy)
            .field("scopes_supported", &self.scopes_supported)
            .field(
                "revoke_reused_refresh_tokens",
                &self.revoke_reused_refresh_tokens,
            )
            .field("operator_email", &self.operator_email)
            .finish()
    }
}

impl IdpConfig {
    /// Read from the environment, mirroring the Go issuer resolution:
    /// `PUBLIC_OIDC_ISSUER_URL` → `OIDC_ISSUER_URL` → `CODEWIRE_API_URL` →
    /// `FRONTEND_URL`.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_values(|k| std::env::var(k).ok())
    }

    fn from_values(mut value: impl FnMut(&str) -> Option<String>) -> anyhow::Result<Self> {
        fn pick(keys: &[&str], value: &mut impl FnMut(&str) -> Option<String>) -> Option<String> {
            keys.iter().find_map(|k| {
                value(k)
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            })
        }

        let issuer = pick(
            &[
                "PUBLIC_OIDC_ISSUER_URL",
                "OIDC_ISSUER_URL",
                "CODEWIRE_API_URL",
                "FRONTEND_URL",
            ],
            &mut value,
        )
        .ok_or_else(|| {
            anyhow::anyhow!(
                "one of PUBLIC_OIDC_ISSUER_URL / OIDC_ISSUER_URL / CODEWIRE_API_URL / FRONTEND_URL is required"
            )
        })?;
        require_secure_issuer(&issuer)?;
        let frontend_url = pick(&["FRONTEND_URL", "CODEWIRE_API_URL"], &mut value)
            .unwrap_or_else(|| issuer.clone());
        let turnstile_secret_key = pick(&["TURNSTILE_SECRET_KEY"], &mut value).unwrap_or_default();
        let turnstile_bypass_email =
            pick(&["IDP_TURNSTILE_BYPASS_EMAIL"], &mut value).unwrap_or_default();
        let signup_invite_policy = SignupInvitePolicy::from_sha256_hashes(
            value("IDP_SIGNUP_INVITE_CODE_HASHES").as_deref(),
        )?
        .with_mode(SignupMode::from_env_value(value("IDP_SIGNUP").as_deref())?)
        .with_reason_setting(value("IDP_SIGNUP_REASON").as_deref())?;
        let revoke_reused_refresh_tokens =
            match pick(&["IDP_REFRESH_REUSE_REVOKES"], &mut value).as_deref() {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => anyhow::bail!("IDP_REFRESH_REUSE_REVOKES must be true or false"),
            };
        let operator_email = crate::operator_notice::parse_operator_email(
            value(crate::operator_notice::OPERATOR_EMAIL_ENV).as_deref(),
        )?;
        Ok(Self {
            issuer,
            frontend_url,
            turnstile_secret_key,
            turnstile_bypass_email,
            signup_invite_policy,
            revoke_reused_refresh_tokens,
            operator_email,
            scopes_supported: vec![
                "openid".into(),
                "profile".into(),
                "email".into(),
                "offline_access".into(),
                "groups".into(),
                "codewire.api".into(),
            ],
        })
    }
}

/// Assemble the [`Provider`] from a pool, config, and idp-only signing
/// keyring. `capability_hmac_secret` is the service's existing session secret;
/// it keys the purpose-bound lookup digest for low-entropy human device codes
/// and is never persisted. Every signing-capable envelope is authenticated and
/// the active signer is created or adopted before the replica can serve
/// readiness.
pub async fn build_provider(
    pool: PgPool,
    cfg: &IdpConfig,
    keyring: SigningKekKeyring,
    capability_hmac_secret: impl Into<String>,
) -> anyhow::Result<Provider> {
    let keys = PgKeyStore::new(pool.clone(), keyring);
    let validated = keys
        .validate_envelopes()
        .await
        .map_err(|error| anyhow::anyhow!(error.0))?;
    let signer = keys
        .active_signer()
        .await
        .map_err(|error| anyhow::anyhow!(error.0))?;
    tracing::info!(validated, kid = %signer.kid, "oidc signing-key envelopes ready");

    let device_store = PgDeviceAuthorizationStore::new(pool.clone(), capability_hmac_secret)?;
    let client_store = Arc::new(McpClientStore::new(pool.clone()));
    let mcp_resource = format!("{}/mcp", cfg.issuer.trim_end_matches('/'));

    Ok(Provider::builder(ProviderConfig {
        issuer: Issuer(cfg.issuer.clone()),
        paths: EndpointPaths::default(),
        scopes_supported: cfg.scopes_supported.clone(),
    })
    .auth_requests(Arc::new(PgAuthorizationStore::new(pool.clone())))
    .tokens(Arc::new(
        PgTokenStore::new(pool.clone()).with_reuse_revocation(cfg.revoke_reused_refresh_tokens),
    ))
    .clients(client_store.clone())
    .client_registrar(client_store)
    .cimd_supported(true)
    .allowed_resources(vec![mcp_resource])
    .keys(Arc::new(keys))
    .device_store(Arc::new(device_store))
    .device_verification_uri(format!("{}/device", cfg.frontend_url.trim_end_matches('/')))
    .user_tokens(Arc::new(crate::user_tokens::PgUserTokenStore::new(
        pool.clone(),
    )))
    .authenticator(Arc::new(PgUserAuthenticator::new(
        pool.clone(),
        cfg.frontend_url.clone(),
    )))
    .customizer(Arc::new(PgTokenCustomizer::new(pool)))
    .build()
    .expect("all required stores are provided"))
}

/// The full OIDC router: the library's endpoints plus the Codewire
/// resume-after-login callback (`/api/oidc/callback`).
pub fn router(provider: Provider) -> Router {
    let callback = Router::new()
        .route("/api/oidc/callback", get(callback).post(callback))
        .with_state(provider.clone());
    codewire_oidc::transport::router(provider).merge(callback)
}

/// Resume an authorization after the user has logged in.
///
/// The login UI redirects here with `?id=<authRequestID>`; the user now has a
/// session cookie. We reload the stored request, reconstruct the original
/// `/authorize` parameters, and re-drive [`Provider::authorize`] — which now
/// resolves the session and issues the code (redirecting back to the RP).
async fn callback(
    State(p): State<Provider>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(id) = q.get("id") else {
        return (StatusCode::BAD_REQUEST, "missing id parameter").into_response();
    };
    let stored = match p.auth_requests().get(&AuthRequestId(id.clone())).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return (StatusCode::BAD_REQUEST, "invalid or expired auth request").into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let req = &stored.request;
    let params = RawAuthorizeParams {
        client_id: Some(req.client_id.clone()),
        redirect_uri: Some(req.redirect_uri.clone()),
        response_type: Some("code".into()),
        scope: Some(req.scopes.to_space_delimited()),
        state: req.state.clone(),
        nonce: req.nonce.clone(),
        code_challenge: req.code_challenge.clone(),
        code_challenge_method: req.code_challenge_method.clone(),
        // `get` returns `prompt=login` and `max_age` as one bound on the
        // sign-in, counted from now (`auth_requests`). Re-driving with it
        // sends a session older than the original request to sign in again.
        prompt: req.prompt.clone(),
        max_age: req.max_age,
        resource: req.resource.clone(),
    };
    // The resumed authorize() creates its own request row; drop the original.
    let _ = p.auth_requests().delete(&stored.id).await;

    let ctx = RequestContext {
        cookie: headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    };
    match p.authorize(&ctx, params).await {
        Ok(AuthorizeOutcome::Redirect(url)) | Ok(AuthorizeOutcome::RedirectToLogin(url)) => {
            found(&url)
        }
        Ok(AuthorizeOutcome::Fail(e)) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn found(location: &str) -> Response {
    match header::HeaderValue::from_str(location) {
        Ok(v) => (StatusCode::FOUND, [(header::LOCATION, v)]).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The issuer is in every token and in discovery, so it must be `https`.
/// Plain `http` is accepted only for a loopback host, which is how local
/// development and the integration stacks run the provider.
fn require_secure_issuer(issuer: &str) -> anyhow::Result<()> {
    let url = url::Url::parse(issuer)
        .map_err(|error| anyhow::anyhow!("the OIDC issuer {issuer:?} is not a URL: {error}"))?;
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" if url.host().is_some() => Ok(()),
        "http" if loopback => Ok(()),
        _ => anyhow::bail!(
            "the OIDC issuer {issuer:?} must be an https URL; http is allowed only for a loopback \
             host (set PUBLIC_OIDC_ISSUER_URL)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{IdpConfig, SignupInvitePolicy, SignupMode, require_secure_issuer};

    #[test]
    fn config_debug_redacts_turnstile_secret() {
        let cfg = IdpConfig {
            issuer: "https://issuer.example".into(),
            frontend_url: "https://app.example".into(),
            turnstile_secret_key: "turnstile-secret-marker".into(),
            turnstile_bypass_email: "e2e@example.test".into(),
            signup_invite_policy: SignupInvitePolicy::open(),
            scopes_supported: vec!["openid".into()],
            revoke_reused_refresh_tokens: false,
            operator_email: None,
        };

        let diagnostic = format!("{cfg:?}");
        assert!(!diagnostic.contains("turnstile-secret-marker"));
        assert!(!diagnostic.contains("e2e@example.test"));
        assert!(diagnostic.contains("turnstile_secret_key_configured: true"));
        assert!(diagnostic.contains("turnstile_bypass_email_configured: true"));
    }

    #[test]
    fn issuer_prefers_public_oidc_issuer_url() {
        let values = [
            ("PUBLIC_OIDC_ISSUER_URL", " http://127.0.0.1:8080 "),
            ("OIDC_ISSUER_URL", "https://oidc.example"),
            ("CODEWIRE_API_URL", "http://codewire-server:8080"),
            ("FRONTEND_URL", "http://frontend.example"),
        ];

        let cfg = IdpConfig::from_values(|key| {
            values
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, value)| (*value).to_string())
        })
        .expect("config resolves");

        assert_eq!(cfg.issuer, "http://127.0.0.1:8080");
        assert_eq!(cfg.frontend_url, "http://frontend.example");
        assert_eq!(cfg.turnstile_secret_key, "");
        assert_eq!(cfg.turnstile_bypass_email, "");
        assert!(!cfg.signup_invite_policy.is_configured());
        assert!(
            cfg.scopes_supported
                .iter()
                .any(|scope| scope == "codewire.api")
        );
    }

    #[test]
    fn issuer_falls_back_to_codewire_api_url() {
        let values = [
            ("PUBLIC_OIDC_ISSUER_URL", " "),
            ("CODEWIRE_API_URL", " https://api.example "),
        ];

        let cfg = IdpConfig::from_values(|key| {
            values
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, value)| (*value).to_string())
        })
        .expect("config resolves");

        assert_eq!(cfg.issuer, "https://api.example");
        assert_eq!(cfg.frontend_url, "https://api.example");
        assert_eq!(cfg.turnstile_secret_key, "");
        assert_eq!(cfg.turnstile_bypass_email, "");
        assert!(!cfg.signup_invite_policy.is_configured());
    }

    #[test]
    fn issuer_must_be_https_except_on_loopback() {
        for issuer in [
            "https://codewire.sh",
            "https://idp.example:8443",
            "http://127.0.0.1:8090",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            assert!(require_secure_issuer(issuer).is_ok(), "{issuer} is refused");
        }
        for issuer in [
            "http://codewire-server:8080",
            "http://codewire.sh",
            "http://10.0.0.1:8080",
            "http://127.0.0.1.evil.example",
            "http://localhost.attacker",
            "http://127.0.0.1@evil.example",
            "ftp://codewire.sh",
            "codewire.sh",
            "",
        ] {
            assert!(
                require_secure_issuer(issuer).is_err(),
                "{issuer} is accepted"
            );
        }
    }

    #[test]
    fn config_refuses_an_internal_http_issuer() {
        let error = IdpConfig::from_values(|key| {
            (key == "CODEWIRE_API_URL").then(|| "http://codewire-server:8080".to_string())
        })
        .expect_err("an internal http issuer is refused");
        assert!(
            error.to_string().contains("must be an https URL"),
            "{error}"
        );
    }

    #[test]
    fn refresh_reuse_revocation_is_off_unless_set_true() {
        let config = |setting: Option<&str>| {
            IdpConfig::from_values(|key| match key {
                "PUBLIC_OIDC_ISSUER_URL" => Some("https://idp.example".into()),
                "IDP_REFRESH_REUSE_REVOKES" => setting.map(str::to_string),
                _ => None,
            })
        };
        assert!(!config(None).unwrap().revoke_reused_refresh_tokens);
        assert!(!config(Some("false")).unwrap().revoke_reused_refresh_tokens);
        assert!(config(Some("true")).unwrap().revoke_reused_refresh_tokens);
        assert!(config(Some("yes")).is_err());
    }

    #[test]
    fn turnstile_bypass_email_is_explicit_and_trimmed() {
        let values = [
            ("PUBLIC_OIDC_ISSUER_URL", "https://idp.example"),
            ("IDP_TURNSTILE_BYPASS_EMAIL", " e2e@example.test "),
        ];

        let cfg = IdpConfig::from_values(|key| {
            values
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, value)| (*value).to_string())
        })
        .expect("configured bypass email resolves");

        assert_eq!(cfg.turnstile_bypass_email, "e2e@example.test");
    }

    #[test]
    fn signup_invite_hashes_are_owned_by_idp_configuration() {
        let values = [
            ("PUBLIC_OIDC_ISSUER_URL", "https://idp.example"),
            (
                "IDP_SIGNUP_INVITE_CODE_HASHES",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ];

        let cfg = IdpConfig::from_values(|key| {
            values
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, value)| (*value).to_string())
        })
        .expect("configured invite policy resolves");

        assert!(cfg.signup_invite_policy.is_configured());
    }

    #[test]
    fn malformed_signup_invite_hashes_fail_configuration() {
        let values = [
            ("PUBLIC_OIDC_ISSUER_URL", "https://idp.example"),
            ("IDP_SIGNUP_INVITE_CODE_HASHES", "plaintext-is-not-valid"),
        ];

        let error = IdpConfig::from_values(|key| {
            values
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, value)| (*value).to_string())
        })
        .unwrap_err();

        assert!(error.to_string().contains("IDP_SIGNUP_INVITE_CODE_HASHES"));
        assert!(!error.to_string().contains("plaintext-is-not-valid"));
    }

    #[test]
    fn signup_mode_is_owned_by_idp_configuration() {
        let config = |mode: Option<&str>| {
            IdpConfig::from_values(|key| match key {
                "PUBLIC_OIDC_ISSUER_URL" => Some("https://idp.example".to_owned()),
                "IDP_SIGNUP" => mode.map(str::to_owned),
                _ => None,
            })
        };
        for (value, mode) in [
            (None, SignupMode::CapacityGated),
            (Some("capacity-gated"), SignupMode::CapacityGated),
            (Some("review"), SignupMode::Review),
            (Some("invite-only"), SignupMode::InviteOnly),
            (Some("open"), SignupMode::Open),
        ] {
            let cfg = config(value).expect("a known mode resolves");
            assert_eq!(cfg.signup_invite_policy.mode(), mode, "{value:?}");
        }
        let unknown = config(Some("closed")).unwrap_err();
        assert!(unknown.to_string().contains("IDP_SIGNUP"));
    }
}
