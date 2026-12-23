//! Integration tests for host-aware RP-initiated OIDC logout
//! (`/api/oauth/end_session`, codewire/codewire#8605).
//!
//! Verifies without requiring an external database that:
//! 1. Matching `id_token_hint` + live browser session deletes only that
//!    session row, writes a `user.signout` audit event, emits
//!    `clear_cookie_string(secure)`, and returns `302 Found` (when
//!    `post_logout_redirect_uri` is validated) or `200 OK` signed-out page,
//!    while preserving unrelated users' and devices' sessions.
//! 2. Missing `codewire.session_token` cookie completes the validated redirect
//!    or signed-out response cleanly with no `Set-Cookie` and no audit event.
//! 3. Live browser session with omitted or mismatched `id_token_hint` refuses
//!    to silently tear down the session or falsely report "You are now signed
//!    out.", rendering a frame-denied, CSRF-bound `POST` confirmation page
//!    instead.
//! 4. Confirmation `POST` rejects `Sec-Fetch-Site: cross-site`, missing,
//!    forged, cross-session, and parameter-tampered CSRF tokens with
//!    `403 Forbidden` while keeping the session alive; `decision=cancel`
//!    preserves the session; valid `decision=sign_out` deletes the session,
//!    logs `user.signout`, clears the cookie, and redirects (`303`) or
//!    renders the signed-out page.
//! 5. Unregistered `post_logout_redirect_uri`, invalid `id_token_hint`, and
//!    session-store errors never falsely report "You are now signed out.".

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use codewire_idp::end_session::{BrowserSessionError, BrowserSessionStore};
use codewire_idp::service::router_with_end_session_store;
use codewire_oidc::jwks::{PublicJwk, SigningKey};
use codewire_oidc::{
    AccessGrant, ApplicationType, AuthCodeGrant, AuthMethod, AuthOutcome, AuthRequestId,
    AuthorizationStore, Client, ClientStore, EndpointPaths, Issuer, KeyStore, Provider,
    ProviderConfig, RefreshGrant, RequestContext, Scopes, StoreResult, StoredAuthRequest, Subject,
    TokenStore, UserAuthenticator,
};
use codewire_server_core::auth::hash_session_token;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use tower::ServiceExt;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLIENT_ID: &str = "rp-logout-client";
const REDIRECT_URI: &str = "https://rp.example/callback";
const POST_LOGOUT_URI: &str = "https://rp.example/logged-out";

const SESSION_ALICE: &str = "alice_browser_session_token_0123456789";
const SESSION_ALICE_OTHER_DEVICE: &str = "alice_second_device_token_9876543210";
const SESSION_BOB: &str = "bob_browser_session_token_abcdef012345";

#[derive(Default, Clone)]
struct InMemoryOidcStore {
    clients: Arc<Mutex<HashMap<String, Client>>>,
    requests: Arc<Mutex<HashMap<String, StoredAuthRequest>>>,
    codes: Arc<Mutex<HashMap<String, AuthCodeGrant>>>,
    access: Arc<Mutex<HashMap<String, AccessGrant>>>,
    refresh: Arc<Mutex<HashMap<String, RefreshGrant>>>,
    seq: Arc<Mutex<u64>>,
}

impl InMemoryOidcStore {
    fn with_rp_client() -> Self {
        let store = Self::default();
        store.clients.lock().unwrap().insert(
            CLIENT_ID.into(),
            Client {
                id: CLIENT_ID.into(),
                name: "RP Logout Client".into(),
                application_type: ApplicationType::Native,
                auth_method: AuthMethod::None,
                redirect_uris: vec![REDIRECT_URI.into()],
                post_logout_redirect_uris: vec![POST_LOGOUT_URI.into()],
                grant_types: vec![codewire_oidc::GrantType::AuthorizationCode],
                response_types: vec![codewire_oidc::ResponseType::Code],
                scopes: Scopes::parse("openid profile email"),
                skip_consent: true,
                access_token_lifetime_secs: 3600,
                id_token_lifetime_secs: 3600,
                refresh_token_lifetime_secs: None,
                clock_skew_secs: 0,
                disabled: false,
            },
        );
        store
    }

    fn next_id(&self, prefix: &str) -> String {
        let mut g = self.seq.lock().unwrap();
        *g += 1;
        format!("{prefix}_{}", *g)
    }
}

#[async_trait]
impl ClientStore for InMemoryOidcStore {
    async fn get(&self, client_id: &str) -> StoreResult<Option<Client>> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }
    async fn verify_secret(&self, _: &str, _: &str) -> StoreResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl AuthorizationStore for InMemoryOidcStore {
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
impl TokenStore for InMemoryOidcStore {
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

struct StaticCookieAuthenticator;

#[async_trait]
impl UserAuthenticator for StaticCookieAuthenticator {
    async fn authenticate(
        &self,
        ctx: &RequestContext,
        _req: &StoredAuthRequest,
    ) -> StoreResult<AuthOutcome> {
        let cookie = ctx.cookie.as_deref().unwrap_or("");
        if cookie.contains(SESSION_ALICE) {
            Ok(AuthOutcome::Authenticated {
                subject: Subject("user_alice".into()),
                auth_time: Some(1_700_000_000),
            })
        } else if cookie.contains(SESSION_BOB) {
            Ok(AuthOutcome::Authenticated {
                subject: Subject("user_bob".into()),
                auth_time: Some(1_700_000_000),
            })
        } else {
            Ok(AuthOutcome::NeedsLogin(
                "https://codewire.example/login".into(),
            ))
        }
    }
}

#[derive(Default)]
struct InMemoryBrowserSessions {
    /// `token_hash -> user_id`
    sessions: Mutex<HashMap<String, String>>,
    /// `(user_id, ip, user_agent)`
    audits: Mutex<Vec<(String, String, String)>>,
    fail_lookup: AtomicBool,
    fail_delete: AtomicBool,
}

impl InMemoryBrowserSessions {
    fn seed(&self, raw_token: &str, user_id: &str) {
        self.sessions
            .lock()
            .unwrap()
            .insert(hash_session_token(raw_token), user_id.into());
    }

    fn has_session(&self, raw_token: &str) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .contains_key(&hash_session_token(raw_token))
    }

    fn audit_users(&self) -> Vec<String> {
        self.audits
            .lock()
            .unwrap()
            .iter()
            .map(|(uid, _, _)| uid.clone())
            .collect()
    }
}

#[async_trait]
impl BrowserSessionStore for InMemoryBrowserSessions {
    async fn active_session_user(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, BrowserSessionError> {
        if self.fail_lookup.load(Ordering::SeqCst) {
            return Err(BrowserSessionError::Store("simulated lookup error".into()));
        }
        Ok(self.sessions.lock().unwrap().get(token_hash).cloned())
    }

    async fn delete_session(&self, token_hash: &str) -> Result<(), BrowserSessionError> {
        if self.fail_delete.load(Ordering::SeqCst) {
            return Err(BrowserSessionError::Store("simulated delete error".into()));
        }
        self.sessions.lock().unwrap().remove(token_hash);
        Ok(())
    }

    async fn record_signout_audit(&self, user_id: &str, ip: &str, user_agent: &str) {
        self.audits
            .lock()
            .unwrap()
            .push((user_id.into(), ip.into(), user_agent.into()));
    }
}

fn build_harness(secure: bool) -> (axum::Router, Provider, Arc<InMemoryBrowserSessions>) {
    let store = InMemoryOidcStore::with_rp_client();
    let signer = Ed25519SigningKey::from_bytes(&[17u8; 32]);
    let key = SigningKey {
        kid: "test-ed25519-logout".into(),
        secret_key: signer.to_bytes().to_vec(),
        public_key: signer.verifying_key().to_bytes().to_vec(),
    };
    let provider = Provider::builder(ProviderConfig {
        issuer: Issuer("https://codewire.example".into()),
        paths: EndpointPaths::default(),
        scopes_supported: vec!["openid".into(), "profile".into(), "email".into()],
    })
    .auth_requests(Arc::new(store.clone()))
    .tokens(Arc::new(store.clone()))
    .clients(Arc::new(store))
    .keys(Arc::new(TestKeys(key)))
    .authenticator(Arc::new(StaticCookieAuthenticator))
    .build()
    .unwrap();

    let sessions = Arc::new(InMemoryBrowserSessions::default());
    let app = router_with_end_session_store(provider.clone(), sessions.clone(), secure);
    (app, provider, sessions)
}

async fn mint_id_token(app: &axum::Router, session_cookie: &str) -> String {
    let auth_uri = format!(
        "/api/oauth/authorize?client_id={CLIENT_ID}&redirect_uri={}&response_type=code&scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256",
        urlencoding::encode(REDIRECT_URI)
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(auth_uri)
                .header(header::COOKIE, session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = url::Url::parse(location).unwrap();
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let form = format!(
        "grant_type=authorization_code&client_id={CLIENT_ID}&code={}&redirect_uri={}&code_verifier={VERIFIER}",
        urlencoding::encode(&code),
        urlencoding::encode(REDIRECT_URI),
    );
    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(tok_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    json["id_token"].as_str().unwrap().to_string()
}

fn extract_hidden_input(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle)? + needle.len();
    let rest = &html[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

#[tokio::test]
async fn matching_id_token_hint_deletes_session_clears_cookie_audits_and_redirects() {
    let (app, _provider, sessions) = build_harness(true);
    sessions.seed(SESSION_ALICE, "user_alice");
    sessions.seed(SESSION_ALICE_OTHER_DEVICE, "user_alice");
    sessions.seed(SESSION_BOB, "user_bob");

    let alice_cookie = format!("codewire.session_token={SESSION_ALICE}");
    let alice_id_token = mint_id_token(&app, &alice_cookie).await;

    let uri = format!(
        "/api/oauth/end_session?id_token_hint={}&post_logout_redirect_uri={}&state=bye123",
        urlencoding::encode(&alice_id_token),
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::COOKIE, &alice_cookie)
                .header(header::USER_AGENT, "CodewireTest/1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://rp.example/logged-out?state=bye123"
    );
    assert_eq!(
        resp.headers().get(header::SET_COOKIE).unwrap(),
        "codewire.session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store, private"
    );

    assert!(!sessions.has_session(SESSION_ALICE));
    assert!(
        sessions.has_session(SESSION_ALICE_OTHER_DEVICE),
        "other devices' sessions must remain intact"
    );
    assert!(
        sessions.has_session(SESSION_BOB),
        "unrelated users' sessions must remain intact"
    );
    assert_eq!(sessions.audit_users(), vec!["user_alice"]);
}

#[tokio::test]
async fn matching_id_token_hint_without_redirect_uri_returns_200_and_clears_cookie() {
    let (app, _provider, sessions) = build_harness(false);
    sessions.seed(SESSION_ALICE, "user_alice");
    sessions.seed(SESSION_BOB, "user_bob");

    let alice_cookie = format!("codewire.session_token={SESSION_ALICE}");
    let alice_id_token = mint_id_token(&app, &alice_cookie).await;

    let uri = format!(
        "/api/oauth/end_session?id_token_hint={}",
        urlencoding::encode(&alice_id_token),
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::SET_COOKIE).unwrap(),
        "codewire.session_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
    );
    let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        "You are now signed out."
    );
    assert!(!sessions.has_session(SESSION_ALICE));
    assert!(sessions.has_session(SESSION_BOB));
    assert_eq!(sessions.audit_users(), vec!["user_alice"]);
}

#[tokio::test]
async fn absent_session_cookie_completes_cleanly_without_revoking_or_auditing() {
    let (app, _provider, sessions) = build_harness(true);
    sessions.seed(SESSION_BOB, "user_bob");

    let uri = format!(
        "/api/oauth/end_session?client_id={CLIENT_ID}&post_logout_redirect_uri={}&state=no_cookie",
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://rp.example/logged-out?state=no_cookie"
    );
    assert!(resp.headers().get(header::SET_COOKIE).is_none());
    assert!(sessions.has_session(SESSION_BOB));
    assert!(sessions.audit_users().is_empty());
}

#[tokio::test]
async fn live_session_without_matching_id_token_hint_requires_csrf_bound_post_confirmation() {
    let (app, _provider, sessions) = build_harness(true);
    sessions.seed(SESSION_ALICE, "user_alice");
    sessions.seed(SESSION_BOB, "user_bob");

    let alice_cookie = format!("codewire.session_token={SESSION_ALICE}");
    let bob_cookie = format!("codewire.session_token={SESSION_BOB}");
    let bob_id_token = mint_id_token(&app, &bob_cookie).await;

    // 1. Cross-site GET without id_token_hint (e.g. <img src="/api/oauth/end_session">)
    //    must NOT tear down Alice's session and must NOT claim "You are now signed out."
    let get_uri = format!(
        "/api/oauth/end_session?client_id={CLIENT_ID}&post_logout_redirect_uri={}&state=st1",
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&get_uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(get_resp.status(), StatusCode::OK);
    assert!(get_resp.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        get_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    let csp = get_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("form-action 'self' https://rp.example;"));
    let html = String::from_utf8(
        axum::body::to_bytes(get_resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("You are now signed out."));
    assert!(html.contains("Sign out of Codewire?"));
    let csrf = extract_hidden_input(&html, "csrf_token").expect("csrf_token hidden input");
    assert_eq!(csrf.len(), 64);
    assert!(sessions.has_session(SESSION_ALICE));
    assert!(sessions.audit_users().is_empty());

    // 2. Mismatched id_token_hint (Bob's token with Alice's cookie) must ALSO
    //    refuse silent teardown and render the confirmation page.
    let mismatch_uri = format!(
        "/api/oauth/end_session?id_token_hint={}&post_logout_redirect_uri={}",
        urlencoding::encode(&bob_id_token),
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let mismatch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(mismatch_uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::OK);
    assert!(mismatch_resp.headers().get(header::SET_COOKIE).is_none());
    assert!(sessions.has_session(SESSION_ALICE));
    assert!(sessions.has_session(SESSION_BOB));
    assert!(sessions.audit_users().is_empty());

    // 3. Confirmation POST with Sec-Fetch-Site: cross-site is refused (403).
    let valid_form = format!(
        "csrf_token={csrf}&decision=sign_out&client_id={CLIENT_ID}&post_logout_redirect_uri={}&state=st1",
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &alice_cookie)
                .header("sec-fetch-site", "cross-site")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(valid_form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    assert!(sessions.has_session(SESSION_ALICE));

    // 4. Confirmation POST with wrong CSRF token or tampered state is refused (403).
    let tampered_form = format!(
        "csrf_token={csrf}&decision=sign_out&client_id={CLIENT_ID}&post_logout_redirect_uri={}&state=tampered",
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let tampered = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &alice_cookie)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tampered_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered.status(), StatusCode::FORBIDDEN);
    assert!(sessions.has_session(SESSION_ALICE));

    // 5. Bob cannot replay Alice's CSRF token against Bob's session (403).
    let cross_session = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &bob_cookie)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(valid_form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_session.status(), StatusCode::FORBIDDEN);
    assert!(sessions.has_session(SESSION_BOB));

    // 6. decision=cancel preserves the session and emits no Set-Cookie.
    let cancel_form = format!(
        "csrf_token={csrf}&decision=cancel&client_id={CLIENT_ID}&post_logout_redirect_uri={}&state=st1",
        urlencoding::encode(POST_LOGOUT_URI),
    );
    let cancel_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &alice_cookie)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(cancel_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    assert!(cancel_resp.headers().get(header::SET_COOKIE).is_none());
    assert!(sessions.has_session(SESSION_ALICE));

    // 7. Valid same-origin confirmation POST tears down Alice's session,
    //    preserves Bob's, writes user.signout, clears cookie, and redirects.
    let confirmed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/end_session")
                .header(header::COOKIE, &alice_cookie)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(valid_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirmed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        confirmed.headers().get(header::LOCATION).unwrap(),
        "https://rp.example/logged-out?state=st1"
    );
    assert_eq!(
        confirmed.headers().get(header::SET_COOKIE).unwrap(),
        "codewire.session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
    );
    assert!(!sessions.has_session(SESSION_ALICE));
    assert!(sessions.has_session(SESSION_BOB));
    assert_eq!(sessions.audit_users(), vec!["user_alice"]);
}

#[tokio::test]
async fn unregistered_redirect_uri_and_store_errors_fail_closed() {
    let (app, _provider, sessions) = build_harness(true);
    sessions.seed(SESSION_ALICE, "user_alice");
    let alice_cookie = format!("codewire.session_token={SESSION_ALICE}");
    let alice_id_token = mint_id_token(&app, &alice_cookie).await;

    // Unregistered post_logout_redirect_uri -> 400, session untouched.
    let bad_redirect = format!(
        "/api/oauth/end_session?id_token_hint={}&post_logout_redirect_uri={}",
        urlencoding::encode(&alice_id_token),
        urlencoding::encode("https://evil.example/steal"),
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(bad_redirect)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(resp.headers().get(header::SET_COOKIE).is_none());
    assert!(sessions.has_session(SESSION_ALICE));

    // Store delete failure -> 500, never claims signed out.
    sessions.fail_delete.store(true, Ordering::SeqCst);
    let ok_uri = format!(
        "/api/oauth/end_session?id_token_hint={}",
        urlencoding::encode(&alice_id_token),
    );
    let fail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(ok_uri)
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(fail_resp.headers().get(header::SET_COOKIE).is_none());
    assert!(sessions.has_session(SESSION_ALICE));
}
