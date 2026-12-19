//! OAuth 2.1 MCP client tests: RFC 7591 Dynamic Client Registration, RFC 8707
//! `resource` indicator validation, and `codewire.api` resource-scoped
//! authorization with or without `openid` (`SPEC.md` §11, `docs/journeys/mcp.md`).
#![cfg(feature = "axum")]
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use codewire_oidc::jwks::{PublicJwk, SigningKey};
use codewire_oidc::{
    AccessGrant, ApplicationType, AuthCodeGrant, AuthMethod, AuthOutcome, AuthRequestId,
    AuthorizationStore, Client, ClientRegistrar, ClientStore, EndpointPaths, Issuer, KeyStore,
    OAuthError, Provider, ProviderConfig, RefreshGrant, RequestContext, Scopes, StoreResult,
    StoredAuthRequest, Subject, TokenStore, UserAuthenticator,
    registration::{RegisteredClient, ValidatedClientRegistration},
    transport,
};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[derive(Default, Clone)]
struct MemStore {
    clients: Arc<Mutex<HashMap<String, Client>>>,
    requests: Arc<Mutex<HashMap<String, StoredAuthRequest>>>,
    codes: Arc<Mutex<HashMap<String, AuthCodeGrant>>>,
    access: Arc<Mutex<HashMap<String, AccessGrant>>>,
    refresh: Arc<Mutex<HashMap<String, RefreshGrant>>>,
    seq: Arc<Mutex<u64>>,
}

impl MemStore {
    fn next_id(&self, prefix: &str) -> String {
        let mut g = self.seq.lock().unwrap();
        *g += 1;
        format!("{prefix}_{}", *g)
    }
}

#[async_trait]
impl ClientStore for MemStore {
    async fn get(&self, client_id: &str) -> StoreResult<Option<Client>> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }
    async fn verify_secret(&self, _: &str, _: &str) -> StoreResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl ClientRegistrar for MemStore {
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
impl AuthorizationStore for MemStore {
    async fn create(&self, mut req: StoredAuthRequest) -> StoreResult<AuthRequestId> {
        let id = AuthRequestId(self.next_id("req"));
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
impl TokenStore for MemStore {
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

struct StaticKeys(SigningKey);

#[async_trait]
impl KeyStore for StaticKeys {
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

struct AlwaysAuthenticated;

#[async_trait]
impl UserAuthenticator for AlwaysAuthenticated {
    async fn authenticate(
        &self,
        _ctx: &RequestContext,
        _req: &StoredAuthRequest,
    ) -> StoreResult<AuthOutcome> {
        Ok(AuthOutcome::Authenticated {
            subject: Subject("user_mcp".into()),
            auth_time: Some(1_700_000_000),
        })
    }
}

fn build_mcp_provider() -> Provider {
    let store = MemStore::default();
    let signer = Ed25519SigningKey::from_bytes(&[7u8; 32]);
    let key = SigningKey {
        kid: "k1".into(),
        secret_key: signer.to_bytes().to_vec(),
        public_key: signer.verifying_key().to_bytes().to_vec(),
    };
    Provider::builder(ProviderConfig {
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
    .client_registrar(Arc::new(store))
    .cimd_supported(true)
    .allowed_resources(vec!["https://codewire.example/mcp".into()])
    .keys(Arc::new(StaticKeys(key)))
    .authenticator(Arc::new(AlwaysAuthenticated))
    .build()
    .unwrap()
}

#[tokio::test]
async fn dcr_discovery_resource_indicator_and_non_openid_mcp_scopes() {
    let provider = build_mcp_provider();
    let app = transport::router(provider);

    // 1. Discovery advertises registration_endpoint and client_id_metadata_document_supported
    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc: Value =
        serde_json::from_slice(&disc_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        disc["registration_endpoint"],
        "https://codewire.example/api/oauth/register"
    );
    assert_eq!(disc["client_id_metadata_document_supported"], true);

    // 2. Dynamic Client Registration creates public PKCE client
    let reg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "Claude Code",
                        "redirect_uris": ["http://127.0.0.1:43210/callback"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg: Value =
        serde_json::from_slice(&reg_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(reg["token_endpoint_auth_method"], "none");

    // 3. Unknown RFC 8707 `resource` parameter is refused with `invalid_target`
    let bad_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/oauth/authorize?client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback&response_type=code&resource=https%3A%2F%2Fother.example%2Fmcp&scope=codewire.api&code_challenge={CHALLENGE}&code_challenge_method=S256"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_res.status(), StatusCode::FOUND);
    let bad_loc = bad_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(bad_loc.contains("error=invalid_target"), "got {bad_loc}");

    // 4. MCP 2025-03-26 client requesting `scope=codewire.api` WITHOUT `openid` and WITHOUT `resource` succeeds!
    let auth_no_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/oauth/authorize?client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback&response_type=code&scope=codewire.api&state=s1&code_challenge={CHALLENGE}&code_challenge_method=S256"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_no_res.status(), StatusCode::FOUND);
    let loc = auth_no_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let code = loc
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
                    "grant_type=authorization_code&client_id={client_id}&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback&code_verifier={VERIFIER}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok: Value =
        serde_json::from_slice(&tok_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(tok["scope"], "codewire.api");
    assert!(tok.get("id_token").is_none());

    // 5. MCP client omitting `scope` entirely on a DCR client defaults to `codewire.api`
    let auth_default_scope = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/oauth/authorize?client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback&response_type=code&code_challenge={CHALLENGE}&code_challenge_method=S256"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_default_scope.status(), StatusCode::FOUND);
    let default_loc = auth_default_scope
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(default_loc.contains("code="), "got {default_loc}");
}
