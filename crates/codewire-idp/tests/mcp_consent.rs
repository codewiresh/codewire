//! Integration tests for interactive OAuth 2.1 consent enforcement on DCR and
//! CIMD MCP clients (`SPEC.md` §11, `docs/journeys/mcp.md`).
//!
//! Verifies without requiring an external database that:
//! 1. `GET /api/oauth/authorize` with a live browser session cookie never
//!    silently issues an authorization code to a DCR (`mcp_dcr_*`) or CIMD
//!    (`https://...`) client, redirecting instead to `/api/oidc/callback?id=...`.
//! 2. `GET /api/oidc/callback?id=...` renders the consent confirmation with
//!    `Cache-Control: no-store, private`, `X-Frame-Options: DENY`, and a
//!    narrow `form-action` CSP permitting only `'self'` and the exact
//!    validated `redirect_uri` origin.
//! 3. `POST /api/oidc/callback` refuses `Sec-Fetch-Site: cross-site` and
//!    missing/mismatched/cross-session CSRF tokens with `403 Forbidden` without
//!    consuming the pending request.
//! 4. Denial redirects `error=access_denied`, while authenticated approval
//!    issues a single-use PKCE authorization code that exchanges cleanly at
//!    `POST /api/oauth/token`.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use codewire_idp::consent::requires_interactive_consent;
use codewire_idp::end_session::{BrowserSessionError, BrowserSessionStore};
use codewire_idp::service::router_with_end_session_store;
use codewire_oidc::jwks::{PublicJwk, SigningKey};
use codewire_oidc::{
    AccessGrant, ApplicationType, AuthCodeGrant, AuthMethod, AuthOutcome, AuthRequestId,
    AuthorizationStore, Client, ClientRegistrar, ClientStore, EndpointPaths, Issuer, KeyStore,
    OAuthError, Provider, ProviderConfig, RefreshGrant, RequestContext, Scopes, StoreResult,
    StoredAuthRequest, Subject, TokenStore, UserAuthenticator,
    registration::{RegisteredClient, ValidatedClientRegistration},
};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use serde_json::{Value, json};
use tower::ServiceExt;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SESSION_ALICE: &str = "alice_secret_session_token_0123456789abcdef";
const SESSION_BOB: &str = "bob_secret_session_token_fedcba9876543210";

struct NoopBrowserSessionStore;

#[async_trait]
impl BrowserSessionStore for NoopBrowserSessionStore {
    async fn active_session_user(&self, _: &str) -> Result<Option<String>, BrowserSessionError> {
        Ok(None)
    }

    async fn delete_session(&self, _: &str) -> Result<(), BrowserSessionError> {
        Ok(())
    }

    async fn record_signout_audit(&self, _: &str, _: &str, _: &str) {}
}

#[derive(Default, Clone)]
struct InMemoryIdpStore {
    clients: Arc<Mutex<HashMap<String, Client>>>,
    requests: Arc<Mutex<HashMap<String, StoredAuthRequest>>>,
    codes: Arc<Mutex<HashMap<String, AuthCodeGrant>>>,
    access: Arc<Mutex<HashMap<String, AccessGrant>>>,
    refresh: Arc<Mutex<HashMap<String, RefreshGrant>>>,
    seq: Arc<Mutex<u64>>,
}

impl InMemoryIdpStore {
    fn next_id(&self, prefix: &str) -> String {
        let mut g = self.seq.lock().unwrap();
        *g += 1;
        format!("{prefix}_{}", *g)
    }
}

#[async_trait]
impl ClientStore for InMemoryIdpStore {
    async fn get(&self, client_id: &str) -> StoreResult<Option<Client>> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }
    async fn verify_secret(&self, _: &str, _: &str) -> StoreResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl ClientRegistrar for InMemoryIdpStore {
    async fn register_public_client(
        &self,
        reg: ValidatedClientRegistration,
    ) -> Result<RegisteredClient, OAuthError> {
        let client_id = self.next_id("mcp_dcr");
        let client = Client {
            id: client_id.clone(),
            name: reg.client_name.clone(),
            application_type: ApplicationType::Native,
            auth_method: AuthMethod::None,
            redirect_uris: reg.redirect_uris.clone(),
            post_logout_redirect_uris: Vec::new(),
            grant_types: reg.grant_types.clone(),
            response_types: reg.response_types.clone(),
            scopes: Scopes::parse("openid profile email offline_access codewire.api"),
            skip_consent: false,
            access_token_lifetime_secs: 3600,
            id_token_lifetime_secs: 3600,
            refresh_token_lifetime_secs: Some(86_400),
            clock_skew_secs: 0,
            disabled: false,
        };
        self.clients
            .lock()
            .unwrap()
            .insert(client_id.clone(), client);
        Ok(RegisteredClient {
            client_id,
            client_name: reg.client_name,
            redirect_uris: reg.redirect_uris,
            grant_types: reg.grant_types,
            response_types: reg.response_types,
            client_id_issued_at: 1_700_000_000,
        })
    }
}

#[async_trait]
impl AuthorizationStore for InMemoryIdpStore {
    async fn create(&self, mut req: StoredAuthRequest) -> StoreResult<AuthRequestId> {
        let id = AuthRequestId(self.next_id("authreq"));
        req.id = id.clone();
        self.requests.lock().unwrap().insert(id.0.clone(), req);
        Ok(id)
    }
    async fn get(&self, id: &AuthRequestId) -> StoreResult<Option<StoredAuthRequest>> {
        Ok(self.requests.lock().unwrap().get(&id.0).cloned())
    }
    async fn update(&self, req: &StoredAuthRequest) -> StoreResult<()> {
        self.requests
            .lock()
            .unwrap()
            .insert(req.id.0.clone(), req.clone());
        Ok(())
    }
    async fn delete(&self, id: &AuthRequestId) -> StoreResult<()> {
        self.requests.lock().unwrap().remove(&id.0);
        Ok(())
    }
}

#[async_trait]
impl TokenStore for InMemoryIdpStore {
    async fn store_code(&self, code: &str, grant: AuthCodeGrant, _ttl: u64) -> StoreResult<()> {
        self.codes.lock().unwrap().insert(code.into(), grant);
        Ok(())
    }
    async fn consume_code(&self, code: &str) -> StoreResult<Option<AuthCodeGrant>> {
        Ok(self.codes.lock().unwrap().remove(code))
    }
    async fn store_access(&self, tok: &str, grant: AccessGrant, _ttl: u64) -> StoreResult<()> {
        self.access.lock().unwrap().insert(tok.into(), grant);
        Ok(())
    }
    async fn get_access(&self, tok: &str) -> StoreResult<Option<AccessGrant>> {
        Ok(self.access.lock().unwrap().get(tok).cloned())
    }
    async fn store_refresh(&self, tok: &str, grant: RefreshGrant, _ttl: u64) -> StoreResult<()> {
        self.refresh.lock().unwrap().insert(tok.into(), grant);
        Ok(())
    }
    async fn get_refresh(&self, tok: &str) -> StoreResult<Option<RefreshGrant>> {
        Ok(self.refresh.lock().unwrap().get(tok).cloned())
    }
    async fn consume_refresh(
        &self,
        tok: &str,
        client_id: &str,
    ) -> StoreResult<Option<RefreshGrant>> {
        let mut refresh = self.refresh.lock().unwrap();
        if refresh.get(tok).is_some_and(|g| g.client_id == client_id) {
            Ok(refresh.remove(tok))
        } else {
            Ok(None)
        }
    }
    async fn revoke(&self, tok: &str) -> StoreResult<()> {
        self.access.lock().unwrap().remove(tok);
        self.refresh.lock().unwrap().remove(tok);
        Ok(())
    }
}

struct TestKeys(SigningKey);

#[async_trait]
impl KeyStore for TestKeys {
    async fn active_signer(&self) -> StoreResult<SigningKey> {
        Ok(self.0.clone())
    }
    async fn public_jwks(&self) -> StoreResult<Vec<PublicJwk>> {
        Ok(vec![PublicJwk {
            kid: self.0.kid.clone(),
            public_key: self.0.public_key.clone(),
        }])
    }
}

/// Mirrors `PgUserAuthenticator`'s session + consent boundary without Postgres.
struct SessionAndConsentAuthenticator {
    store: InMemoryIdpStore,
}

#[async_trait]
impl UserAuthenticator for SessionAndConsentAuthenticator {
    async fn authenticate(
        &self,
        ctx: &RequestContext,
        request: &StoredAuthRequest,
    ) -> StoreResult<AuthOutcome> {
        let user = ctx.cookie.as_deref().and_then(|c| {
            if c.contains(SESSION_ALICE) {
                Some("user_alice")
            } else if c.contains(SESSION_BOB) {
                Some("user_bob")
            } else {
                None
            }
        });
        let Some(user_id) = user else {
            return Ok(AuthOutcome::NeedsLogin(format!(
                "https://codewire.example/login?authRequestID={}",
                request.id.0
            )));
        };

        if !ctx.consent_approved {
            let skip = self
                .store
                .clients
                .lock()
                .unwrap()
                .get(&request.request.client_id)
                .map(|c| c.skip_consent)
                .unwrap_or(false);
            if requires_interactive_consent(
                &request.request.client_id,
                skip,
                &request.request.scopes,
                request.request.prompt.as_deref(),
            ) {
                return Ok(AuthOutcome::NeedsLogin(format!(
                    "/api/oidc/callback?id={}",
                    request.id.0
                )));
            }
        }

        Ok(AuthOutcome::Authenticated {
            subject: Subject(user_id.into()),
            auth_time: Some(1_700_000_000),
        })
    }
}

fn extract_csrf_token(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let rest = html.split(marker).nth(1).expect("csrf_token input in html");
    rest.split('"').next().expect("csrf_token end quote").into()
}

#[tokio::test]
async fn dcr_and_cimd_clients_enforce_interactive_consent_and_csrf_protection() {
    let store = InMemoryIdpStore::default();
    // Seed a CIMD client as well to prove CIMD URLs require consent identically.
    store.clients.lock().unwrap().insert(
        "https://agent.example.com/oauth/client.json".into(),
        Client {
            id: "https://agent.example.com/oauth/client.json".into(),
            name: "Agent <script>XSS</script>".into(),
            application_type: ApplicationType::Native,
            auth_method: AuthMethod::None,
            redirect_uris: vec!["https://agent.example.com/oauth/cb".into()],
            post_logout_redirect_uris: Vec::new(),
            grant_types: vec![codewire_oidc::GrantType::AuthorizationCode],
            response_types: vec![codewire_oidc::ResponseType::Code],
            scopes: Scopes::parse("openid codewire.api"),
            skip_consent: false,
            access_token_lifetime_secs: 3600,
            id_token_lifetime_secs: 3600,
            refresh_token_lifetime_secs: None,
            clock_skew_secs: 0,
            disabled: false,
        },
    );

    let signer = Ed25519SigningKey::from_bytes(&[9u8; 32]);
    let test_key = SigningKey {
        kid: "k1".into(),
        secret_key: signer.to_bytes().to_vec(),
        public_key: signer.verifying_key().to_bytes().to_vec(),
    };
    let provider = Provider::builder(ProviderConfig {
        issuer: Issuer("https://codewire.example".into()),
        paths: EndpointPaths::default(),
        scopes_supported: vec![
            "openid".into(),
            "offline_access".into(),
            "codewire.api".into(),
        ],
    })
    .auth_requests(Arc::new(store.clone()))
    .tokens(Arc::new(store.clone()))
    .clients(Arc::new(store.clone()))
    .client_registrar(Arc::new(store.clone()))
    .cimd_supported(true)
    .allowed_resources(vec!["https://codewire.example/mcp".into()])
    .keys(Arc::new(TestKeys(test_key)))
    .authenticator(Arc::new(SessionAndConsentAuthenticator { store }))
    .build()
    .unwrap();

    let app = router_with_end_session_store(provider, Arc::new(NoopBrowserSessionStore), false);
    let alice_cookie = format!("codewire.session_token={SESSION_ALICE}");
    let bob_cookie = format!("codewire.session_token={SESSION_BOB}");

    // 1. Register a DCR client
    let reg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "Cursor MCP",
                        "redirect_uris": ["http://127.0.0.1:49152/callback"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 16_384)
        .await
        .unwrap();
    let reg: Value = serde_json::from_slice(&reg_bytes).unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();

    // 2. Signed-in GET /api/oauth/authorize MUST NOT silently redirect to 127.0.0.1 with a code!
    let authorize_uri = format!(
        "/api/oauth/authorize?client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A49152%2Fcallback&response_type=code&resource=https%3A%2F%2Fcodewire.example%2Fmcp&scope=openid%20codewire.api&state=st1&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&authorize_uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let consent_loc = auth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        consent_loc.starts_with("/api/oidc/callback?id="),
        "must redirect to interactive consent callback, got: {consent_loc}"
    );
    assert!(!consent_loc.contains("code="));
    let req_id = consent_loc.split("id=").nth(1).unwrap().to_string();

    // 3. GET /api/oidc/callback?id=... renders the consent page with anti-framing & narrow form-action CSP
    let page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&consent_loc)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    assert_eq!(
        page_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store, private"
    );
    assert_eq!(
        page_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    let csp = page_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("form-action 'self' http://127.0.0.1:49152;"),
        "unexpected CSP: {csp}"
    );
    assert!(csp.contains("frame-ancestors 'none'"));

    let html = String::from_utf8(
        axum::body::to_bytes(page_resp.into_body(), 65_536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Authorize Cursor MCP?"));
    let csrf = extract_csrf_token(&html);

    // 4. Cross-site POST (Sec-Fetch-Site: cross-site) is refused with 403 and keeps request intact
    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oidc/callback")
                .header(header::COOKIE, &alice_cookie)
                .header("sec-fetch-site", "cross-site")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "id={req_id}&decision=approve&csrf_token={csrf}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // 5. Missing/forged CSRF token or another user's session cookie is refused with 403
    for (cookie, bad_csrf) in [
        (
            &alice_cookie,
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (&bob_cookie, csrf.as_str()),
    ] {
        let forged = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/oidc/callback")
                    .header(header::COOKIE, cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "id={req_id}&decision=approve&csrf_token={bad_csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    }

    // 6. Legitimate approval issues 303 redirect with authorization code, exchangeable via PKCE!
    let approved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oidc/callback")
                .header(header::COOKIE, &alice_cookie)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "id={req_id}&decision=approve&csrf_token={csrf}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    let final_loc = approved
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(final_loc.starts_with("http://127.0.0.1:49152/callback?code="));
    let code = final_loc
        .split('?')
        .nth(1)
        .unwrap()
        .split('&')
        .find_map(|kv| kv.strip_prefix("code="))
        .unwrap();

    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&client_id={client_id}&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A49152%2Fcallback&code_verifier={VERIFIER}&resource=https%3A%2F%2Fcodewire.example%2Fmcp"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_bytes = axum::body::to_bytes(tok_resp.into_body(), 16_384)
        .await
        .unwrap();
    let tok: Value = serde_json::from_slice(&tok_bytes).unwrap();
    assert_eq!(tok["token_type"], "Bearer");
    assert_eq!(tok["scope"], "openid codewire.api");

    // 7. CIMD client also requires interactive consent, escapes HTML in client_name, and honors Deny
    let cimd_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/oauth/authorize?client_id=https%3A%2F%2Fagent.example.com%2Foauth%2Fclient.json&redirect_uri=https%3A%2F%2Fagent.example.com%2Foauth%2Fcb&response_type=code&scope=codewire.api&state=s_cimd&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cimd_auth.status(), StatusCode::FOUND);
    let cimd_cb = cimd_auth
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(cimd_cb.starts_with("/api/oidc/callback?id="));
    let cimd_id = cimd_cb.split("id=").nth(1).unwrap().to_string();

    let cimd_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&cimd_cb)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cimd_html = String::from_utf8(
        axum::body::to_bytes(cimd_page.into_body(), 65_536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!cimd_html.contains("<script>XSS</script>"));
    assert!(cimd_html.contains("&lt;script&gt;XSS&lt;/script&gt;"));
    let cimd_csrf = extract_csrf_token(&cimd_html);

    let denied = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oidc/callback")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "id={cimd_id}&decision=deny&csrf_token={cimd_csrf}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::SEE_OTHER);
    let deny_loc = denied
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        deny_loc.starts_with("https://agent.example.com/oauth/cb?error=access_denied"),
        "got {deny_loc}"
    );
    assert!(deny_loc.contains("state=s_cimd"));
}
