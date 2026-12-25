//! Service assembly: build the [`Provider`] from the Postgres stores and the
//! Codewire glue, and serve it through the library's axum router plus the
//! Codewire resume-after-login callback.
//!
//! The public CLI uses the provider's RFC 8628 device grant. Its authenticated
//! browser approval route is assembled beside this standards-based router.

use std::fmt;
use std::sync::Arc;

use axum::{Router, middleware, routing::get};
use codewire_oidc::{EndpointPaths, Issuer, KeyStore, Provider, ProviderConfig};
use sqlx::PgPool;

use crate::{
    McpClientStore, PgAuthorizationStore, PgDeviceAuthorizationStore, PgKeyStore,
    PgTokenCustomizer, PgTokenStore, PgUserAuthenticator, SigningKeyEnvelopeProvider,
    auth_session::{SignupEmailDomainPolicy, SignupInvitePolicy, SignupMode},
    mcp_clients::{DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS, DEFAULT_DCR_UNUSED_GRACE_SECS},
    oauth_rate_limit::{OAuthInitiationRateLimiter, OAuthInitiationRateLimits},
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
    /// Grace window in seconds before unused `mcp_dcr_*` clients are eligible
    /// for garbage collection (`IDP_DCR_UNUSED_GRACE_SECS`).
    pub dcr_unused_grace_secs: i64,
    /// Maximum total active unclaimed `mcp_dcr_*` rows in `oidc_clients`
    /// (`IDP_DCR_MAX_UNCLAIMED_CLIENTS`).
    pub dcr_max_unclaimed_clients: i64,
    /// Defense-in-depth per-IP and global rate limits for OAuth initiation and
    /// dynamic client registration endpoints.
    pub oauth_rate_limits: OAuthInitiationRateLimits,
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
            .field("dcr_unused_grace_secs", &self.dcr_unused_grace_secs)
            .field("dcr_max_unclaimed_clients", &self.dcr_max_unclaimed_clients)
            .field("oauth_rate_limits", &self.oauth_rate_limits)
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
        let signup_email_domain_policy = SignupEmailDomainPolicy::from_values(&mut value)?;
        let signup_invite_policy = SignupInvitePolicy::from_sha256_hashes(
            value("IDP_SIGNUP_INVITE_CODE_HASHES").as_deref(),
        )?
        .with_mode(SignupMode::from_env_value(value("IDP_SIGNUP").as_deref())?)
        .with_reason_setting(value("IDP_SIGNUP_REASON").as_deref())?
        .with_email_domain_policy(signup_email_domain_policy);
        let revoke_reused_refresh_tokens =
            match pick(&["IDP_REFRESH_REUSE_REVOKES"], &mut value).as_deref() {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => anyhow::bail!("IDP_REFRESH_REUSE_REVOKES must be true or false"),
            };
        let operator_email = crate::operator_notice::parse_operator_email(
            value(crate::operator_notice::OPERATOR_EMAIL_ENV).as_deref(),
        )?;
        let dcr_unused_grace_secs = match pick(&["IDP_DCR_UNUSED_GRACE_SECS"], &mut value) {
            None => DEFAULT_DCR_UNUSED_GRACE_SECS,
            Some(raw) => raw.parse::<i64>().ok().filter(|&v| v >= 0).ok_or_else(|| {
                anyhow::anyhow!("IDP_DCR_UNUSED_GRACE_SECS must be a non-negative integer")
            })?,
        };
        let dcr_max_unclaimed_clients = match pick(&["IDP_DCR_MAX_UNCLAIMED_CLIENTS"], &mut value) {
            None => DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS,
            Some(raw) => raw.parse::<i64>().ok().filter(|&v| v >= 1).ok_or_else(|| {
                anyhow::anyhow!("IDP_DCR_MAX_UNCLAIMED_CLIENTS must be a positive integer")
            })?,
        };
        let oauth_rate_limits = OAuthInitiationRateLimits::from_values(&mut value)?;
        Ok(Self {
            issuer,
            frontend_url,
            turnstile_secret_key,
            turnstile_bypass_email,
            signup_invite_policy,
            revoke_reused_refresh_tokens,
            operator_email,
            dcr_unused_grace_secs,
            dcr_max_unclaimed_clients,
            oauth_rate_limits,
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
    keyring: impl Into<SigningKeyEnvelopeProvider>,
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
    let client_store = Arc::new(
        McpClientStore::new(pool.clone())
            .with_dcr_limits(cfg.dcr_unused_grace_secs, cfg.dcr_max_unclaimed_clients),
    );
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

/// The full OIDC router: the library's endpoints, the Codewire
/// resume-after-login and interactive OAuth consent callback
/// (`/api/oidc/callback`), and the host-aware RP-initiated logout handler
/// backed by Postgres browser sessions (`/api/oauth/end_session`), protected
/// by the default OAuth initiation rate limits.
pub fn router(provider: Provider, pool: PgPool, secure: bool) -> Router {
    router_with_rate_limits(provider, pool, secure, OAuthInitiationRateLimits::default())
}

/// The full OIDC router with explicit OAuth initiation rate limits.
pub fn router_with_rate_limits(
    provider: Provider,
    pool: PgPool,
    secure: bool,
    limits: OAuthInitiationRateLimits,
) -> Router {
    router_with_end_session_store_and_rate_limits(
        provider,
        Arc::new(crate::end_session::PgBrowserSessionStore::new(pool)),
        secure,
        limits,
    )
}

/// Assemble the OIDC router with a caller-supplied [`crate::end_session::BrowserSessionStore`]
/// and default OAuth initiation rate limits (used by in-memory integration tests).
pub fn router_with_end_session_store(
    provider: Provider,
    sessions: Arc<dyn crate::end_session::BrowserSessionStore>,
    secure: bool,
) -> Router {
    router_with_end_session_store_and_rate_limits(
        provider,
        sessions,
        secure,
        OAuthInitiationRateLimits::default(),
    )
}

/// Assemble the OIDC router with a caller-supplied [`crate::end_session::BrowserSessionStore`]
/// and explicit OAuth initiation rate limits.
pub fn router_with_end_session_store_and_rate_limits(
    provider: Provider,
    sessions: Arc<dyn crate::end_session::BrowserSessionStore>,
    secure: bool,
    limits: OAuthInitiationRateLimits,
) -> Router {
    let limiter = OAuthInitiationRateLimiter::new(limits);
    let callback = Router::new()
        .route(
            "/api/oidc/callback",
            get(crate::consent::callback_get).post(crate::consent::callback_post),
        )
        .with_state(provider.clone());
    let end_session = Router::new()
        .route(
            "/api/oauth/end_session",
            get(crate::end_session::end_session_get).post(crate::end_session::end_session_post),
        )
        .with_state(crate::end_session::EndSessionState {
            provider: provider.clone(),
            sessions,
            secure,
        });
    codewire_oidc::transport::router_without_end_session(provider)
        .layer(middleware::from_fn_with_state(
            limiter,
            crate::oauth_rate_limit::middleware,
        ))
        .merge(callback)
        .merge(end_session)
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
    use super::{
        DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS, DEFAULT_DCR_UNUSED_GRACE_SECS, IdpConfig,
        OAuthInitiationRateLimits, SignupInvitePolicy, SignupMode, require_secure_issuer,
    };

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
            dcr_unused_grace_secs: DEFAULT_DCR_UNUSED_GRACE_SECS,
            dcr_max_unclaimed_clients: DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS,
            oauth_rate_limits: OAuthInitiationRateLimits::default(),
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

    #[test]
    fn signup_email_domain_policy_is_owned_by_idp_configuration() {
        let cfg = IdpConfig::from_values(|key| match key {
            "PUBLIC_OIDC_ISSUER_URL" => Some("https://idp.example".to_owned()),
            "IDP_SIGNUP_EMAIL_DOMAIN_ALLOWLIST" => Some("deadsimpleemail.com".to_owned()),
            "IDP_SIGNUP_EMAIL_DOMAIN_BLOCKLIST" => Some("burner.example".to_owned()),
            _ => None,
        })
        .expect("configured email domain policy resolves");

        let domain_policy = cfg.signup_invite_policy.email_domain_policy();
        assert!(domain_policy.is_email_allowed("user@deadsimpleemail.com"));
        assert!(!domain_policy.is_email_allowed("user@burner.example"));
        assert!(domain_policy.is_email_allowed("agent@agentmail.to"));

        let invalid = IdpConfig::from_values(|key| match key {
            "PUBLIC_OIDC_ISSUER_URL" => Some("https://idp.example".to_owned()),
            "IDP_SIGNUP_DISPOSABLE_EMAIL_POLICY" => Some("invalid".to_owned()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            invalid
                .to_string()
                .contains("IDP_SIGNUP_DISPOSABLE_EMAIL_POLICY")
        );

        let restricted = IdpConfig::from_values(|key| match key {
            "PUBLIC_OIDC_ISSUER_URL" => Some("https://idp.example".to_owned()),
            "IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS" => Some("corp.example, team.example".to_owned()),
            _ => None,
        })
        .expect("restricted email domain allowlist resolves");
        let restricted_policy = restricted.signup_invite_policy.email_domain_policy();
        assert!(restricted_policy.is_email_allowed("alice@corp.example"));
        assert!(restricted_policy.is_email_allowed("bob@team.example"));
        assert!(!restricted_policy.is_email_allowed("carol@gmail.com"));
        assert!(!restricted_policy.is_email_allowed("dave@sub.corp.example"));
    }
}
