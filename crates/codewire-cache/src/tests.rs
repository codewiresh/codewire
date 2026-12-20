use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::config::{DEFAULT_MAX_INFLIGHT_BODY_BYTES, DEFAULT_MAX_OBJECT_BYTES};
use crate::jwks::{JwkKey, JwksError, JwksProvider};
use crate::metrics::CacheMetrics;
use crate::policy::{CachedPolicyStore, OidcRule, OrgCacheState, PolicyError, PolicyStore};
use crate::routes::{CacheAppState, build_router, inflight_body_budget};
use crate::scope::sha256_hex;
use crate::storage::MemoryObjectStore;
use crate::token::SigningKeyRing;

const CACHE_ORIGIN: &str = "https://cache.codewire-dev.sh";
const IDENTITY_BASE: &str = "https://identity.codewire-dev.sh";
const ORG_A: &str = "0e3c5b7a-1f2d-4c3b-9a8e-7d6c5b4a3f2e";
const ORG_B: &str = "11111111-2222-3333-4444-555555555555";
const FORGEJO_ISSUER: &str = "https://git.example.test/api/actions";
const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

struct FakePolicyStore {
    orgs: RwLock<HashMap<String, OrgCacheState>>,
    rules: RwLock<Vec<OidcRule>>,
    unhealthy: std::sync::atomic::AtomicBool,
}

impl FakePolicyStore {
    fn new() -> Self {
        let mut orgs = HashMap::new();
        orgs.insert(
            ORG_A.to_owned(),
            OrgCacheState {
                enabled: true,
                policy_version: 1,
            },
        );
        orgs.insert(
            ORG_B.to_owned(),
            OrgCacheState {
                enabled: true,
                policy_version: 1,
            },
        );
        let rules = vec![
            OidcRule {
                id: "rule-forgejo-main".to_owned(),
                org_id: ORG_A.to_owned(),
                priority: 10,
                name: "forgejo-main".to_owned(),
                issuer: FORGEJO_ISSUER.to_owned(),
                match_claims: BTreeMap::from([
                    ("repository".to_owned(), "codewire/codewire".to_owned()),
                    ("ref".to_owned(), "refs/heads/main".to_owned()),
                    ("ref_type".to_owned(), "branch".to_owned()),
                    ("event_name".to_owned(), "push".to_owned()),
                ]),
                read_scopes: vec!["main".to_owned()],
                write_scope_template: Some("main".to_owned()),
                allowed_protocols: vec!["webdav".to_owned(), "cas".to_owned()],
                max_ttl_secs: 1800,
            },
            OidcRule {
                id: "rule-forgejo-pr".to_owned(),
                org_id: ORG_A.to_owned(),
                priority: 20,
                name: "forgejo-pr".to_owned(),
                issuer: FORGEJO_ISSUER.to_owned(),
                match_claims: BTreeMap::from([
                    ("repository".to_owned(), "codewire/codewire".to_owned()),
                    ("event_name".to_owned(), "pull_request".to_owned()),
                ]),
                read_scopes: vec!["main".to_owned()],
                write_scope_template: Some("pr/${pr}".to_owned()),
                allowed_protocols: vec!["webdav".to_owned(), "cas".to_owned()],
                max_ttl_secs: 1800,
            },
            OidcRule {
                id: "rule-github-main".to_owned(),
                org_id: ORG_A.to_owned(),
                priority: 10,
                name: "github-main".to_owned(),
                issuer: GITHUB_ISSUER.to_owned(),
                match_claims: BTreeMap::from([
                    ("repository_id".to_owned(), "123456".to_owned()),
                    ("ref".to_owned(), "refs/heads/main".to_owned()),
                    ("ref_type".to_owned(), "branch".to_owned()),
                    ("event_name".to_owned(), "push".to_owned()),
                ]),
                read_scopes: vec!["main".to_owned()],
                write_scope_template: Some("main".to_owned()),
                allowed_protocols: vec!["webdav".to_owned(), "cas".to_owned()],
                max_ttl_secs: 1800,
            },
        ];
        Self {
            orgs: RwLock::new(orgs),
            rules: RwLock::new(rules),
            unhealthy: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn bump_policy_version(&self, org_id: &str) {
        let mut guard = self.orgs.write().expect("orgs lock");
        if let Some(state) = guard.get_mut(org_id) {
            state.policy_version += 1;
        }
    }
}

#[async_trait]
impl PolicyStore for FakePolicyStore {
    async fn org_state(&self, org_id: &str) -> Result<Option<OrgCacheState>, PolicyError> {
        Ok(self.orgs.read().expect("orgs lock").get(org_id).cloned())
    }

    async fn oidc_rules(&self, org_id: &str, issuer: &str) -> Result<Vec<OidcRule>, PolicyError> {
        let mut matched: Vec<OidcRule> = self
            .rules
            .read()
            .expect("rules lock")
            .iter()
            .filter(|r| r.org_id == org_id && r.issuer == issuer)
            .cloned()
            .collect();
        matched.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        Ok(matched)
    }

    async fn health_check(&self) -> Result<(), PolicyError> {
        if self.unhealthy.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(PolicyError::Unavailable("simulated db outage".to_owned()));
        }
        Ok(())
    }
}

struct FakeJwksProvider {
    keys: HashMap<String, JwkKey>,
    fetches: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl JwksProvider for FakeJwksProvider {
    async fn resolve_key(&self, issuer: &str, _kid: Option<&str>) -> Result<JwkKey, JwksError> {
        self.fetches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.keys.get(issuer).cloned().ok_or(JwksError::KeyNotFound)
    }
}

fn ed25519_jwk(kid: &str, signing_key: &SigningKey) -> JwkKey {
    let x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());
    JwkKey {
        kty: "OKP".to_owned(),
        kid: Some(kid.to_owned()),
        crv: Some("Ed25519".to_owned()),
        x: Some(x),
        y: None,
        n: None,
        e: None,
    }
}

fn sign_eddsa_jwt(kid: &str, signing_key: &SigningKey, claims: &Value) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("encode header"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("encode claims"));
    let input = format!("{h}.{p}");
    let sig = signing_key.sign(input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{input}.{s}")
}

struct TestHarness {
    app: axum::Router,
    policy_store: Arc<FakePolicyStore>,
    cached_policy: Arc<CachedPolicyStore>,
    jwks_provider: Arc<FakeJwksProvider>,
    storage: Arc<MemoryObjectStore>,
    budget: Arc<tokio::sync::Semaphore>,
    ci_key: SigningKey,
    sandbox_key: SigningKey,
}

fn harness_with_limits(max_object_bytes: u64, max_inflight_body_bytes: u64) -> TestHarness {
    let ci_key = SigningKey::from_bytes(&[7u8; 32]);
    let sandbox_key = SigningKey::from_bytes(&[9u8; 32]);
    let mut jwks = HashMap::new();
    jwks.insert(FORGEJO_ISSUER.to_owned(), ed25519_jwk("ci-1", &ci_key));
    jwks.insert(GITHUB_ISSUER.to_owned(), ed25519_jwk("ci-1", &ci_key));
    jwks.insert(
        format!("{IDENTITY_BASE}/orgs/{ORG_A}"),
        ed25519_jwk("sb-1", &sandbox_key),
    );

    let policy_store = Arc::new(FakePolicyStore::new());
    let cached_policy = Arc::new(CachedPolicyStore::new(
        policy_store.clone(),
        Duration::from_secs(5),
    ));
    let storage = Arc::new(MemoryObjectStore::new());
    let signer = SigningKeyRing::single("k1".to_owned(), b"super-secret-cache-signing-key-32")
        .expect("init test keyring");

    let jwks_provider = Arc::new(FakeJwksProvider {
        keys: jwks,
        fetches: std::sync::atomic::AtomicUsize::new(0),
    });
    let budget = inflight_body_budget(max_inflight_body_bytes);
    let state = Arc::new(CacheAppState {
        cache_origin: CACHE_ORIGIN.to_owned(),
        identity_issuer_base: Some(IDENTITY_BASE.to_owned()),
        max_object_bytes,
        inflight_body_budget: budget.clone(),
        policy: cached_policy.clone(),
        jwks: jwks_provider.clone(),
        signer,
        storage: storage.clone(),
        metrics: Arc::new(CacheMetrics::new()),
    });

    TestHarness {
        app: build_router(state),
        policy_store,
        cached_policy,
        jwks_provider,
        storage,
        budget,
        ci_key,
        sandbox_key,
    }
}

fn harness() -> TestHarness {
    harness_with_limits(1024 * 1024, 2 * 1024 * 1024)
}

async fn exchange(app: &axum::Router, body: Value) -> anyhow::Result<(StatusCode, Value)> {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/oidc/exchange")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body)?))?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, json))
}

#[tokio::test]
async fn forgejo_main_and_pr_layered_webdav_and_scope_isolation() -> anyhow::Result<()> {
    let h = harness();
    let exp = Utc::now().timestamp() + 300;
    let aud = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");

    // 1. Forgejo main push writes to main.
    let main_jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": aud,
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (status, main_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": main_jwt })).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(main_tok["write_scope"], json!("main"));
    let main_bearer = format!("Bearer {}", main_tok["token"].as_str().expect("main token"));

    // MKCOL returns 201 for sccache compatibility.
    let mkcol = Request::builder()
        .method("MKCOL")
        .uri("/v1/webdav/a/b")
        .header(header::AUTHORIZATION, &main_bearer)
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(mkcol).await?.status(),
        StatusCode::CREATED
    );

    // PUT object to main.
    let put = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/a/b/obj1")
        .header(header::AUTHORIZATION, &main_bearer)
        .body(Body::from("compiled-main-object"))?;
    assert_eq!(
        h.app.clone().oneshot(put).await?.status(),
        StatusCode::CREATED
    );

    // 2. PR #42 gets RO main + RW pr/42, and is refused writing main.
    let pr_jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": aud,
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/pull/42/merge",
            "event_name": "pull_request"
        }),
    );
    let (bad_status, _) = exchange(
        &h.app,
        json!({ "org_id": ORG_A, "jwt": pr_jwt, "write_scope": "main" }),
    )
    .await?;
    assert_eq!(bad_status, StatusCode::FORBIDDEN);

    let (pr_status, pr_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": pr_jwt })).await?;
    assert_eq!(pr_status, StatusCode::OK);
    assert_eq!(pr_tok["write_scope"], json!("pr/42"));
    assert_eq!(pr_tok["read_scopes"], json!(["pr/42", "main"]));
    let pr_bearer = format!("Bearer {}", pr_tok["token"].as_str().expect("pr token"));

    // PR reads main hit!
    let get = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/a/b/obj1")
        .header(header::AUTHORIZATION, &pr_bearer)
        .body(Body::empty())?;
    let resp = h.app.clone().oneshot(get).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(&body[..], b"compiled-main-object");

    // PR writes an override to pr/42 without mutating main.
    let put_pr = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/a/b/obj1")
        .header(header::AUTHORIZATION, &pr_bearer)
        .body(Body::from("compiled-pr42-object"))?;
    assert_eq!(
        h.app.clone().oneshot(put_pr).await?.status(),
        StatusCode::CREATED
    );

    // Main still sees its own original object.
    let get_main = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/a/b/obj1")
        .header(header::AUTHORIZATION, &main_bearer)
        .body(Body::empty())?;
    let main_body = h
        .app
        .clone()
        .oneshot(get_main)
        .await?
        .into_body()
        .collect()
        .await?
        .to_bytes();
    assert_eq!(&main_body[..], b"compiled-main-object");
    assert_eq!(h.storage.keys().len(), 2);
    Ok(())
}

#[tokio::test]
async fn github_oidc_and_sandbox_cloud_and_local_tokens_work() -> anyhow::Result<()> {
    let h = harness();
    let exp = Utc::now().timestamp() + 300;
    let aud = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");

    // GitHub Actions main rule matches by immutable repository_id.
    let gh_jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": GITHUB_ISSUER,
            "aud": aud,
            "exp": exp,
            "repository_id": "123456",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (status, gh_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": gh_jwt })).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gh_tok["write_scope"], json!("main"));

    // Cloud Sandbox defaults to RO main, RW sandbox/<id>.
    let sb_jwt = sign_eddsa_jwt(
        "sb-1",
        &h.sandbox_key,
        &json!({
            "iss": format!("{IDENTITY_BASE}/orgs/{ORG_A}"),
            "aud": aud,
            "exp": exp,
            "groups": [format!("{ORG_A}:all")],
            "codewire.sh": {
                "org_id": ORG_A,
                "sandbox_id": "env-123",
                "placement": "cloud"
            }
        }),
    );
    let (sb_status, sb_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": sb_jwt })).await?;
    assert_eq!(sb_status, StatusCode::OK);
    assert_eq!(sb_tok["write_scope"], json!("sandbox/env-123"));
    assert_eq!(sb_tok["read_scopes"], json!(["sandbox/env-123", "main"]));

    // sccache 0.17.0 (opendal webdav) issues MKCOL on the bare root `/v1/webdav/`
    // during its startup write check before writing `.sccache_check`.
    let sb_bearer = sb_tok["token"].as_str().unwrap();
    for root_uri in ["/v1/webdav", "/v1/webdav/"] {
        let mkcol_req = Request::builder()
            .method("MKCOL")
            .uri(root_uri)
            .header("authorization", format!("Bearer {sb_bearer}"))
            .body(Body::empty())?;
        let mkcol_resp = h.app.clone().oneshot(mkcol_req).await?;
        assert_eq!(mkcol_resp.status(), StatusCode::CREATED, "uri={root_uri}");
    }

    // Local VM gets RO main, RW user/<uid>.
    let local_jwt = sign_eddsa_jwt(
        "sb-1",
        &h.sandbox_key,
        &json!({
            "iss": format!("{IDENTITY_BASE}/orgs/{ORG_A}"),
            "aud": aud,
            "exp": exp,
            "groups": [format!("{ORG_A}:all")],
            "codewire.sh": {
                "org_id": ORG_A,
                "sandbox_id": "local:7b1f2e3d-4c5b-4a69-8877-665544332211",
                "owner_user_id": "user-42",
                "placement": "local"
            }
        }),
    );
    let (loc_status, loc_tok) =
        exchange(&h.app, json!({ "org_id": ORG_A, "jwt": local_jwt })).await?;
    assert_eq!(loc_status, StatusCode::OK);
    assert_eq!(loc_tok["write_scope"], json!("user/user-42"));
    assert_eq!(loc_tok["read_scopes"], json!(["user/user-42", "main"]));
    Ok(())
}

#[tokio::test]
async fn security_boundaries_cross_org_alg_none_cas_mismatch_and_policy_revocation()
-> anyhow::Result<()> {
    let h = harness();
    let exp = Utc::now().timestamp() + 300;
    let aud_a = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");

    // 1. Cross-org aud replay is refused with 403.
    let jwt_a = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": aud_a,
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (status, _) = exchange(&h.app, json!({ "org_id": ORG_B, "jwt": jwt_a })).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 2. alg: none and jku header injection are refused with 401.
    let alg_none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(br#"{"iss":"https://evil.example"}"#);
    let (none_status, _) = exchange(
        &h.app,
        json!({ "org_id": ORG_A, "jwt": format!("{alg_none_hdr}.{payload}.") }),
    )
    .await?;
    assert_eq!(none_status, StatusCode::UNAUTHORIZED);

    let jku_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","jku":"https://evil.example/jwks"}"#);
    let (jku_status, _) = exchange(
        &h.app,
        json!({ "org_id": ORG_A, "jwt": format!("{jku_hdr}.{payload}.sig") }),
    )
    .await?;
    assert_eq!(jku_status, StatusCode::UNAUTHORIZED);

    // 3. CAS digest verification rejects mismatch with 400 and is idempotent (200) on repeat.
    let (_, tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt_a })).await?;
    let bearer = format!("Bearer {}", tok["token"].as_str().expect("token"));
    let data = b"hello-cas-blob";
    let digest = sha256_hex(data);
    let wrong_digest = sha256_hex(b"other");

    let bad_cas = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/cas/{wrong_digest}"))
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from(&data[..]))?;
    assert_eq!(
        h.app.clone().oneshot(bad_cas).await?.status(),
        StatusCode::BAD_REQUEST
    );

    let good_cas = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/cas/{digest}"))
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from(&data[..]))?;
    assert_eq!(
        h.app.clone().oneshot(good_cas).await?.status(),
        StatusCode::CREATED
    );

    let repeat_cas = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/cas/{digest}"))
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from(&data[..]))?;
    assert_eq!(
        h.app.clone().oneshot(repeat_cas).await?.status(),
        StatusCode::OK
    );

    // 4. Policy version bump immediately revokes active token after invalidation.
    h.policy_store.bump_policy_version(ORG_A);
    h.cached_policy.invalidate(ORG_A);
    let revoked_get = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/cas/{digest}"))
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(revoked_get).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Unconfigured issuer is rejected with 403 BEFORE any JWKS fetch (SSRF guard).
    let fetches_before = h
        .jwks_provider
        .fetches
        .load(std::sync::atomic::Ordering::SeqCst);
    let rogue_jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": "https://attacker.example/oidc",
            "aud": aud_a,
            "exp": exp,
            "repository": "codewire/codewire"
        }),
    );
    let (rogue_status, _) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": rogue_jwt })).await?;
    assert_eq!(rogue_status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.jwks_provider
            .fetches
            .load(std::sync::atomic::Ordering::SeqCst),
        fetches_before,
        "unconfigured issuer must never trigger an outbound JWKS fetch"
    );
    Ok(())
}

#[tokio::test]
async fn webdav_propfind_returns_207_collection_for_sccache() -> anyhow::Result<()> {
    let h = harness();
    let exp = Utc::now().timestamp() + 300;
    let aud = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");
    let jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": aud,
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (status, tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt })).await?;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", tok["token"].as_str().expect("token"));

    // Root PROPFIND returns 207 Multi-Status with collection + getlastmodified.
    let root_req = Request::builder()
        .method("PROPFIND")
        .uri("/v1/webdav/")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())?;
    let root_resp = h.app.clone().oneshot(root_req).await?;
    assert_eq!(root_resp.status(), StatusCode::MULTI_STATUS);
    let root_xml = String::from_utf8(root_resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(root_xml.contains("<D:href>/v1/webdav/</D:href>"));
    assert!(root_xml.contains("<D:collection/>"));
    assert!(root_xml.contains("<D:getlastmodified>"));

    // Nested directory PROPFIND returns 207 Multi-Status with normalized href.
    let dir_req = Request::builder()
        .method("PROPFIND")
        .uri("/v1/webdav/a/b/c/")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())?;
    let dir_resp = h.app.clone().oneshot(dir_req).await?;
    assert_eq!(dir_resp.status(), StatusCode::MULTI_STATUS);
    let dir_xml = String::from_utf8(dir_resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(dir_xml.contains("<D:href>/v1/webdav/a/b/c/</D:href>"));

    // Traversal on PROPFIND is rejected with 400.
    let bad_req = Request::builder()
        .method("PROPFIND")
        .uri("/v1/webdav/a/../../escape")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(bad_req).await?.status(),
        StatusCode::BAD_REQUEST
    );

    // Unauthenticated PROPFIND is rejected with 401.
    let unauth_req = Request::builder()
        .method("PROPFIND")
        .uri("/v1/webdav/")
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(unauth_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[test]
fn default_body_limits_fit_within_512mib_pod() {
    assert_eq!(DEFAULT_MAX_OBJECT_BYTES, 64 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_INFLIGHT_BODY_BYTES, 128 * 1024 * 1024);
    const {
        assert!(DEFAULT_MAX_OBJECT_BYTES <= DEFAULT_MAX_INFLIGHT_BODY_BYTES);
    }
}

#[tokio::test]
async fn put_enforces_max_object_bytes_and_global_inflight_budget() -> anyhow::Result<()> {
    let h = harness_with_limits(64, 96);
    let exp = Utc::now().timestamp() + 300;
    let aud = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");
    let jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": aud,
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (status, tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt })).await?;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", tok["token"].as_str().expect("token"));

    // Declared Content-Length above max_object_bytes is rejected immediately with 413.
    let oversized_header_req = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/oversized-hdr")
        .header(header::AUTHORIZATION, &bearer)
        .header(header::CONTENT_LENGTH, "65")
        .body(Body::from(vec![b'x'; 10]))?;
    assert_eq!(
        h.app.clone().oneshot(oversized_header_req).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // Streamed body exceeding max_object_bytes without Content-Length returns 413.
    let oversized_stream_req = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/oversized-stream")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from(vec![b'y'; 65]))?;
    assert_eq!(
        h.app.clone().oneshot(oversized_stream_req).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(h.budget.available_permits(), 96);

    // Exhaust 64 of 96 global inflight bytes; a 48-byte PUT must shed load with 503.
    let held = h
        .budget
        .clone()
        .try_acquire_many_owned(64)
        .expect("acquire 64 byte permits");
    let shed_req = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/shed")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from(vec![b'z'; 48]))?;
    assert_eq!(
        h.app.clone().oneshot(shed_req).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Shed request must release any partial permits it took.
    assert_eq!(h.budget.available_permits(), 32);

    // Once in-flight bytes are released, the 48-byte PUT succeeds and returns all permits.
    drop(held);
    let ok_req = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/ok")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from(vec![b'z'; 48]))?;
    assert_eq!(
        h.app.clone().oneshot(ok_req).await?.status(),
        StatusCode::CREATED
    );
    assert_eq!(h.budget.available_permits(), 96);

    // GET streams the object back with Content-Length preserved.
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/ok")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())?;
    let get_resp = h.app.clone().oneshot(get_req).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("48")
    );
    let body = get_resp.into_body().collect().await?.to_bytes();
    assert_eq!(body.as_ref(), vec![b'z'; 48].as_slice());
    Ok(())
}

#[tokio::test]
async fn v1_endpoints_set_no_store_and_json_rejection_on_malformed_oidc() -> anyhow::Result<()> {
    let h = harness();

    // Missing required `jwt` field returns JSON 422 with Cache-Control: no-store.
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/oidc/exchange")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"org_id":"00000000-0000-0000-0000-000000000000"}"#,
        ))?;
    let bad_resp = h.app.clone().oneshot(bad_req).await?;
    assert_eq!(bad_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        bad_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        bad_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let body: Value = serde_json::from_slice(&bad_resp.into_body().collect().await?.to_bytes())?;
    assert!(body.get("error").and_then(Value::as_str).is_some());

    // Unauthenticated WebDAV and CAS responses also carry Cache-Control: no-store.
    for uri in [
        "/v1/webdav/test",
        "/v1/cas/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())?;
        let resp = h.app.clone().oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    Ok(())
}

#[tokio::test]
async fn readyz_checks_policy_store_health() -> anyhow::Result<()> {
    let h = harness();

    let ok_resp = h
        .app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);

    h.policy_store
        .unhealthy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let err_resp = h
        .app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(err_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn metrics_endpoint_tracks_oidc_webdav_cas_and_bytes() -> anyhow::Result<()> {
    let h = harness();

    let jwt = sign_eddsa_jwt(
        "ci-k1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "sub": "repo:codewire/codewire:ref:refs/heads/main",
            "aud": format!("{CACHE_ORIGIN}/orgs/{ORG_A}"),
            "exp": Utc::now().timestamp() + 300,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push",
        }),
    );
    let (status, body) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt })).await?;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", body["token"].as_str().expect("token"));

    // WebDAV miss -> put (5 bytes) -> hit (5 bytes)
    let _ = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/webdav/m/k1")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())?,
        )
        .await?;
    let _ = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/webdav/m/k1")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::from("hello"))?,
        )
        .await?;
    let _ = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/webdav/m/k1")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())?,
        )
        .await?;

    let metrics_resp = h
        .app
        .clone()
        .oneshot(Request::builder().uri("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(text.contains(r#"codewire_cache_oidc_exchanges_total{outcome="ok"} 1"#));
    assert!(
        text.contains(r#"codewire_cache_operations_total{protocol="webdav",outcome="miss"} 1"#)
    );
    assert!(text.contains(r#"codewire_cache_operations_total{protocol="webdav",outcome="put"} 1"#));
    assert!(text.contains(r#"codewire_cache_operations_total{protocol="webdav",outcome="hit"} 1"#));
    assert!(text.contains(r#"codewire_cache_bytes_total{direction="upload"} 5"#));
    assert!(text.contains(r#"codewire_cache_bytes_total{direction="download"} 5"#));
    Ok(())
}
