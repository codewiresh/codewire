//! Regression tests for OAuth initiation DB write amplification, DCR
//! unused-client garbage collection and caps, and in-app OAuth initiation rate
//! limiting.
//!
//! HTTP rate-limiter tests run without a database. Database-backed tests run
//! when `DATABASE_URL` is set (matching `db_flow.rs`).

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use codewire_idp::mcp_clients::{McpClientStore, sweep_unused_dcr_clients};
use codewire_idp::oauth_rate_limit::{EndpointQuota, OAuthInitiationRateLimits};
use codewire_idp::{IdpConfig, SigningKekKeyring, build_provider};
use codewire_oidc::registration::DynamicClientRegistrationRequest;
use codewire_oidc::{
    AuthMethod, AuthOutcome, AuthRequestId, AuthorizationStore, AuthorizeOutcome, Client,
    ClientStore, DeviceAuthorization, DeviceAuthorizationStore, ErrorCode, GrantType, Issuer,
    KeyStore, Provider, ProviderConfig, PublicJwk, RawAuthorizeParams, RequestContext,
    ResponseType, Scopes, SigningKey, StoreResult, StoredAuthRequest, Subject, TokenStore,
    UserAuthenticator,
};
use codewire_server_core::auth::hash_session_token;
use sqlx::PgPool;
use tower::ServiceExt as _;

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT: &str = "http://localhost:9876/callback";
const TEST_CAPABILITY_HMAC_SECRET: &str = "synthetic-oauth-write-amp-hmac-secret";

// --- In-memory provider for HTTP middleware rate-limit tests -----------------

#[derive(Default)]
struct NoopStore;

#[async_trait::async_trait]
impl AuthorizationStore for NoopStore {
    async fn create(&self, request: StoredAuthRequest) -> StoreResult<AuthRequestId> {
        Ok(request.id)
    }
    async fn get(&self, _: &AuthRequestId) -> StoreResult<Option<StoredAuthRequest>> {
        Ok(None)
    }
    async fn update(&self, _: &StoredAuthRequest) -> StoreResult<()> {
        Ok(())
    }
    async fn delete(&self, _: &AuthRequestId) -> StoreResult<()> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl TokenStore for NoopStore {
    async fn store_code(
        &self,
        _: &str,
        _: codewire_oidc::AuthCodeGrant,
        _: u64,
    ) -> StoreResult<()> {
        Ok(())
    }
    async fn consume_code(&self, _: &str) -> StoreResult<Option<codewire_oidc::AuthCodeGrant>> {
        Ok(None)
    }
    async fn store_access(
        &self,
        _: &str,
        _: codewire_oidc::AccessGrant,
        _: u64,
    ) -> StoreResult<()> {
        Ok(())
    }
    async fn get_access(&self, _: &str) -> StoreResult<Option<codewire_oidc::AccessGrant>> {
        Ok(None)
    }
    async fn store_refresh(
        &self,
        _: &str,
        _: codewire_oidc::RefreshGrant,
        _: u64,
    ) -> StoreResult<()> {
        Ok(())
    }
    async fn consume_refresh(
        &self,
        _: &str,
        _: &str,
    ) -> StoreResult<Option<codewire_oidc::RefreshGrant>> {
        Ok(None)
    }
    async fn revoke(&self, _: &str) -> StoreResult<()> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl ClientStore for NoopStore {
    async fn get(&self, _: &str) -> StoreResult<Option<Client>> {
        Ok(None)
    }
    async fn verify_secret(&self, _: &str, _: &str) -> StoreResult<bool> {
        Ok(false)
    }
}

#[async_trait::async_trait]
impl KeyStore for NoopStore {
    async fn active_signer(&self) -> StoreResult<SigningKey> {
        Ok(SigningKey {
            kid: "k1".into(),
            secret_key: vec![7u8; 32],
            public_key: vec![8u8; 32],
        })
    }
    async fn public_jwks(&self) -> StoreResult<Vec<PublicJwk>> {
        Ok(vec![])
    }
}

#[async_trait::async_trait]
impl UserAuthenticator for NoopStore {
    async fn authenticate(
        &self,
        _: &RequestContext,
        _: &StoredAuthRequest,
    ) -> StoreResult<AuthOutcome> {
        Ok(AuthOutcome::NeedsLogin("https://app.example/login".into()))
    }
}

#[async_trait::async_trait]
impl DeviceAuthorizationStore for NoopStore {
    async fn store_device(&self, _: DeviceAuthorization, _: u64) -> StoreResult<()> {
        Ok(())
    }
    async fn get_by_user_code(&self, _: &str) -> StoreResult<Option<DeviceAuthorization>> {
        Ok(None)
    }
    async fn get_by_device_code(&self, _: &str) -> StoreResult<Option<DeviceAuthorization>> {
        Ok(None)
    }
    async fn consume_approved(&self, _: &str) -> StoreResult<Option<DeviceAuthorization>> {
        Ok(None)
    }
    async fn update(&self, _: &DeviceAuthorization) -> StoreResult<()> {
        Ok(())
    }
    async fn delete(&self, _: &str) -> StoreResult<()> {
        Ok(())
    }
}

fn minimal_provider() -> Provider {
    let store = Arc::new(NoopStore);
    Provider::builder(ProviderConfig {
        issuer: Issuer("https://idp.example".into()),
        paths: Default::default(),
        scopes_supported: vec!["openid".into()],
    })
    .auth_requests(store.clone())
    .tokens(store.clone())
    .clients(store.clone())
    .keys(store.clone())
    .authenticator(store.clone())
    .device_store(store)
    .build()
    .unwrap()
}

#[tokio::test]
async fn http_oauth_initiation_endpoints_enforce_per_ip_and_global_limits() {
    let limits = OAuthInitiationRateLimits {
        authorize: EndpointQuota {
            per_ip_per_minute: 2,
            global_per_minute: 3,
        },
        device_authorization: EndpointQuota {
            per_ip_per_minute: 1,
            global_per_minute: 5,
        },
        register: EndpointQuota {
            per_ip_per_minute: 1,
            global_per_minute: 5,
        },
        ..Default::default()
    };
    struct NoopSessions;
    #[async_trait::async_trait]
    impl codewire_idp::end_session::BrowserSessionStore for NoopSessions {
        async fn active_session_user(
            &self,
            _: &str,
        ) -> Result<Option<String>, codewire_idp::end_session::BrowserSessionError> {
            Ok(None)
        }
        async fn delete_session(
            &self,
            _: &str,
        ) -> Result<(), codewire_idp::end_session::BrowserSessionError> {
            Ok(())
        }
        async fn record_signout_audit(&self, _: &str, _: &str, _: &str) {}
    }
    let app = codewire_idp::service::router_with_end_session_store_and_rate_limits(
        minimal_provider(),
        Arc::new(NoopSessions),
        false,
        limits,
    );

    // 1. /api/oauth/authorize: 2 allowed for 203.0.113.1, 3rd returns 429.
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/oauth/authorize?client_id=unknown")
                    .header("x-forwarded-for", "198.51.100.99, 203.0.113.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/oauth/authorize?client_id=unknown")
                .header("x-forwarded-for", "198.51.100.99, 203.0.113.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key("retry-after"));
    assert_eq!(blocked.headers().get("cache-control").unwrap(), "no-store");

    // Different IP gets 1 more (hitting global=3), then a third IP is blocked by global.
    let other_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/oauth/authorize?client_id=unknown")
                .header("x-forwarded-for", "203.0.113.2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(other_ok.status(), StatusCode::TOO_MANY_REQUESTS);

    let global_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/oauth/authorize?client_id=unknown")
                .header("x-forwarded-for", "203.0.113.3")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(global_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. /api/oauth/device_authorization: 1 allowed, 2nd returns 429.
    let dev_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/device_authorization")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-forwarded-for", "203.0.113.5")
                .body(Body::from("client_id=unknown"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(dev_ok.status(), StatusCode::TOO_MANY_REQUESTS);
    let dev_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/device_authorization")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-forwarded-for", "203.0.113.5")
                .body(Body::from("client_id=unknown"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dev_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3. /api/oauth/register: 1 allowed, 2nd returns 429.
    let reg_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/register")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.6")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(reg_ok.status(), StatusCode::TOO_MANY_REQUESTS);
    let reg_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/register")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.6")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. Discovery is not limited by OAuth initiation rate limits.
    for _ in 0..5 {
        let disc = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .header("x-forwarded-for", "203.0.113.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc.status(), StatusCode::OK);
    }
}

// --- Database-backed tests (when DATABASE_URL is set) ------------------------

struct TestDb {
    admin: PgPool,
    name: String,
    pool: PgPool,
}

impl TestDb {
    async fn create(label: &str) -> Option<Self> {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset — skipping oauth_write_amp DB proof");
            return None;
        };
        let admin = PgPool::connect(&url).await.unwrap();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("cw_idp_owa_{label}_{}_{nanos}", std::process::id());
        sqlx::query(sqlx::AssertSqlSafe(format!(r#"CREATE DATABASE "{name}""#)))
            .execute(&admin)
            .await
            .unwrap();
        let mut test_url = url::Url::parse(&url).unwrap();
        test_url.set_path(&format!("/{name}"));
        codewire_server_core::migrate::ensure_schema_logged(test_url.as_str())
            .await
            .unwrap();
        let pool = PgPool::connect(test_url.as_str()).await.unwrap();
        Some(Self { admin, name, pool })
    }

    async fn cleanup(self) {
        self.pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
            self.name
        )))
        .execute(&self.admin)
        .await;
        self.admin.close().await;
    }
}

fn test_signing_keyring() -> SigningKekKeyring {
    let dir = std::env::temp_dir().join(format!("codewire-idp-owa-kek-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("v1"),
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )
    .unwrap();
    SigningKekKeyring::load(&dir, "v1").unwrap()
}

fn test_idp_config() -> IdpConfig {
    IdpConfig {
        issuer: "https://idp.codewire.test".into(),
        frontend_url: "https://app.codewire.test".into(),
        turnstile_secret_key: String::new(),
        turnstile_bypass_email: String::new(),
        signup_invite_policy: codewire_idp::auth_session::SignupInvitePolicy::open(),
        revoke_reused_refresh_tokens: false,
        operator_email: None,
        dcr_unused_grace_secs: codewire_idp::mcp_clients::DEFAULT_DCR_UNUSED_GRACE_SECS,
        dcr_max_unclaimed_clients: codewire_idp::mcp_clients::DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS,
        oauth_rate_limits: OAuthInitiationRateLimits::default(),
        scopes_supported: vec![
            "openid".into(),
            "profile".into(),
            "email".into(),
            "offline_access".into(),
            "codewire.api".into(),
        ],
    }
}

#[tokio::test]
async fn db_prompt_none_retains_zero_auth_requests_and_interactive_persists_once() {
    let Some(db) = TestDb::create("auth_req").await else {
        return;
    };
    codewire_idp::provisioning::ensure_desktop_client(&db.pool)
        .await
        .unwrap();
    let cfg = test_idp_config();
    let provider = build_provider(
        db.pool.clone(),
        &cfg,
        test_signing_keyring(),
        TEST_CAPABILITY_HMAC_SECRET,
    )
    .await
    .unwrap();

    // 1. Unauthenticated prompt=none retains zero rows in oidc_auth_requests.
    let prompt_none_params = RawAuthorizeParams {
        client_id: Some("codewire-desktop".into()),
        redirect_uri: Some(REDIRECT.into()),
        response_type: Some("code".into()),
        scope: Some("openid".into()),
        state: Some("s1".into()),
        code_challenge: Some(CHALLENGE.into()),
        code_challenge_method: Some("S256".into()),
        prompt: Some("none".into()),
        ..Default::default()
    };
    match provider
        .authorize(&RequestContext::default(), prompt_none_params)
        .await
        .unwrap()
    {
        AuthorizeOutcome::Redirect(u) => assert!(u.contains("error=login_required"), "got {u}"),
        other => panic!("expected login_required redirect, got {other:?}"),
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oidc_auth_requests")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        count, 0,
        "prompt=none must leave zero oidc_auth_requests rows"
    );

    // 2. Authenticated skip_consent flow issues code without inserting a pending auth request row.
    sqlx::query(
        "INSERT INTO users (id, email, name, enabled) VALUES ('u_fast', 'fast@example.test', 'Fast', true)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let raw_session = "fast-session-token-value";
    let session_hash = hash_session_token(raw_session);
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ('s_fast', 'u_fast', $1, NOW() + INTERVAL '1 hour')",
    )
    .bind(&session_hash)
    .execute(&db.pool)
    .await
    .unwrap();
    let auth_params = RawAuthorizeParams {
        client_id: Some("codewire-desktop".into()),
        redirect_uri: Some(REDIRECT.into()),
        response_type: Some("code".into()),
        scope: Some("openid".into()),
        state: Some("s2".into()),
        code_challenge: Some(CHALLENGE.into()),
        code_challenge_method: Some("S256".into()),
        ..Default::default()
    };
    let ctx = RequestContext {
        cookie: Some(format!("codewire.session_token={raw_session}")),
        consent_approved: false,
    };
    match provider.authorize(&ctx, auth_params).await.unwrap() {
        AuthorizeOutcome::Redirect(u) => assert!(u.contains("code="), "got {u}"),
        other => panic!("expected code redirect, got {other:?}"),
    }
    let pending_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oidc_auth_requests WHERE code_hash IS NULL")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(pending_count, 0);

    // 3. Interactive unauthenticated authorize persists one pending row whose ID matches login URL.
    let interactive_params = RawAuthorizeParams {
        client_id: Some("codewire-desktop".into()),
        redirect_uri: Some(REDIRECT.into()),
        response_type: Some("code".into()),
        scope: Some("openid".into()),
        state: Some("s3".into()),
        code_challenge: Some(CHALLENGE.into()),
        code_challenge_method: Some("S256".into()),
        ..Default::default()
    };
    let login_url = match provider
        .authorize(&RequestContext::default(), interactive_params)
        .await
        .unwrap()
    {
        AuthorizeOutcome::RedirectToLogin(u) => u,
        other => panic!("expected RedirectToLogin, got {other:?}"),
    };
    let req_id = login_url
        .split("authRequestID=")
        .nth(1)
        .expect("login URL contains authRequestID");
    let stored = provider
        .auth_requests()
        .get(&AuthRequestId(req_id.to_string()))
        .await
        .unwrap();
    assert!(
        stored.is_some(),
        "interactive login must persist request matching URL id"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn db_dcr_unused_client_gc_and_unclaimed_cap() {
    let Some(db) = TestDb::create("dcr_gc").await else {
        return;
    };
    codewire_idp::provisioning::ensure_desktop_client(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (id, email, name, enabled) VALUES ('u_dcr', 'dcr@example.test', 'DCR', true)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    // Seed DCR rows covering every retention/eviction condition.
    let insert_dcr = |id: &str, age_hours: i32, disabled: bool| {
        let pool = db.pool.clone();
        let id = id.to_string();
        async move {
            sqlx::query(
                r#"
                INSERT INTO oidc_clients (
                    id, name, application_type, auth_method, redirect_uris,
                    grant_types, response_types, scopes, skip_consent, disabled, created_at
                )
                VALUES (
                    $1, 'Test MCP', 'native', 'none', ARRAY['http://127.0.0.1:43210/cb'],
                    ARRAY['authorization_code'], ARRAY['code'], ARRAY['openid'], false, $2,
                    NOW() - make_interval(hours => $3)
                )
                "#,
            )
            .bind(id)
            .bind(disabled)
            .bind(age_hours)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    insert_dcr("mcp_dcr_stale_unused", 48, false).await;
    insert_dcr("mcp_dcr_recent_unused", 1, false).await;
    insert_dcr("mcp_dcr_with_access", 48, false).await;
    insert_dcr("mcp_dcr_with_refresh", 48, false).await;
    insert_dcr("mcp_dcr_with_user_token", 48, false).await;
    insert_dcr("mcp_dcr_with_auth_req", 48, false).await;
    insert_dcr("mcp_dcr_disabled_old", 48, true).await;

    sqlx::query(
        "INSERT INTO oidc_access_tokens (token_hash, client_id, user_id, scopes, expires_at) \
         VALUES (repeat('a', 64), 'mcp_dcr_with_access', 'u_dcr', ARRAY['openid'], NOW() + INTERVAL '1 hour')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_refresh_tokens (id, token_hash, client_id, user_id, scopes, auth_time, expires_at) \
         VALUES ('rt1', repeat('b', 64), 'mcp_dcr_with_refresh', 'u_dcr', ARRAY['openid'], NOW(), NOW() + INTERVAL '1 hour')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_user_tokens (id, token_hash, client_id, user_id, sign_in_id, scopes, expires_at) \
         VALUES ('ut1', repeat('c', 64), 'mcp_dcr_with_user_token', 'u_dcr', 'si1', ARRAY['codewire.api'], NOW() + INTERVAL '1 hour')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_auth_requests (id, client_id, scopes, redirect_uri, expires_at) \
         VALUES ('ar1', 'mcp_dcr_with_auth_req', ARRAY['openid'], 'http://127.0.0.1:43210/cb', NOW() + INTERVAL '10 minutes')",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let removed = sweep_unused_dcr_clients(&db.pool, 24 * 3600).await.unwrap();
    assert_eq!(
        removed, 1,
        "only stale unused mcp_dcr_ row should be purged"
    );

    let remaining: Vec<String> = sqlx::query_scalar("SELECT id FROM oidc_clients ORDER BY id")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert!(!remaining.contains(&"mcp_dcr_stale_unused".to_string()));
    for kept in [
        "codewire-desktop",
        "mcp_dcr_recent_unused",
        "mcp_dcr_with_access",
        "mcp_dcr_with_refresh",
        "mcp_dcr_with_user_token",
        "mcp_dcr_with_auth_req",
        "mcp_dcr_disabled_old",
    ] {
        assert!(
            remaining.contains(&kept.to_string()),
            "expected {kept} to be retained; remaining={remaining:?}"
        );
    }

    // Cap enforcement: allow at most 3 unclaimed mcp_dcr_* rows total
    // (2 already exist: mcp_dcr_recent_unused and mcp_dcr_with_auth_req).
    let store = McpClientStore::new(db.pool.clone()).with_dcr_limits(24 * 3600, 3);
    let dcr_req = DynamicClientRegistrationRequest {
        client_name: Some("CLI MCP".into()),
        redirect_uris: vec!["http://127.0.0.1:43210/cb".into()],
        grant_types: Some(vec!["authorization_code".into()]),
        response_types: Some(vec!["code".into()]),
        token_endpoint_auth_method: Some("none".into()),
        scope: None,
    };
    let validated = codewire_oidc::registration::validate_public_registration(&dcr_req).unwrap();
    use codewire_oidc::ClientRegistrar as _;
    let third = store.register_public_client(validated.clone()).await;
    assert!(third.is_ok(), "3rd unclaimed client should be admitted");
    let fourth = store.register_public_client(validated).await.unwrap_err();
    assert_eq!(fourth.code, ErrorCode::TemporarilyUnavailable);

    // Silence unused imports warning if any types are referenced only in trait impls.
    let _ = (
        AuthMethod::None,
        GrantType::AuthorizationCode,
        ResponseType::Code,
        Scopes::default(),
        Subject("x".into()),
    );

    db.cleanup().await;
}
