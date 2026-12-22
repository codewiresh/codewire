use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt as _;

use crate::config::{DEFAULT_MAX_INFLIGHT_BODY_BYTES, DEFAULT_MAX_OBJECT_BYTES};
use crate::index::{
    CacheIndexStore, DEFAULT_DELETION_BATCH_SIZE, MemoryCacheIndexStore, PutObjectInput,
    run_blob_deletion_batch,
};
use crate::jwks::{JwkKey, JwksError, JwksProvider};
use crate::metrics::CacheMetrics;
use crate::policy::{CachedPolicyStore, OidcRule, OrgCacheState, PolicyError, PolicyStore};
use crate::routes::{CacheAppState, build_router, inflight_body_budget};
use crate::scope::sha256_hex;
use crate::storage::{MemoryObjectStore, ObjectStore};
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
                allowed_protocols: vec![
                    "webdav".to_owned(),
                    "cas".to_owned(),
                    "turbo".to_owned(),
                    "gha".to_owned(),
                ],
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
                allowed_protocols: vec![
                    "webdav".to_owned(),
                    "cas".to_owned(),
                    "turbo".to_owned(),
                    "gha".to_owned(),
                ],
                max_ttl_secs: 1800,
            },
            OidcRule {
                id: "rule-forgejo-org-b-main".to_owned(),
                org_id: ORG_B.to_owned(),
                priority: 10,
                name: "forgejo-org-b-main".to_owned(),
                issuer: FORGEJO_ISSUER.to_owned(),
                match_claims: BTreeMap::from([
                    ("repository".to_owned(), "other/repo".to_owned()),
                    ("ref".to_owned(), "refs/heads/main".to_owned()),
                    ("ref_type".to_owned(), "branch".to_owned()),
                    ("event_name".to_owned(), "push".to_owned()),
                ]),
                read_scopes: vec!["main".to_owned()],
                write_scope_template: Some("main".to_owned()),
                allowed_protocols: vec![
                    "webdav".to_owned(),
                    "cas".to_owned(),
                    "turbo".to_owned(),
                    "gha".to_owned(),
                ],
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
                allowed_protocols: vec![
                    "webdav".to_owned(),
                    "cas".to_owned(),
                    "turbo".to_owned(),
                    "gha".to_owned(),
                ],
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
    index: Arc<MemoryCacheIndexStore>,
    jwks_provider: Arc<FakeJwksProvider>,
    storage: Arc<MemoryObjectStore>,
    metrics: Arc<CacheMetrics>,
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
    jwks.insert(
        format!("{IDENTITY_BASE}/orgs/{ORG_B}"),
        ed25519_jwk("sb-1", &sandbox_key),
    );

    let policy_store = Arc::new(FakePolicyStore::new());
    let cached_policy = Arc::new(CachedPolicyStore::new(
        policy_store.clone(),
        Duration::from_secs(5),
    ));
    let storage = Arc::new(MemoryObjectStore::new());
    let index = Arc::new(MemoryCacheIndexStore::new());
    let metrics = Arc::new(CacheMetrics::new());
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
        index: Some(index.clone()),
        jwks: jwks_provider.clone(),
        signer,
        storage: storage.clone(),
        metrics: metrics.clone(),
    });

    TestHarness {
        app: build_router(state),
        policy_store,
        cached_policy,
        index,
        jwks_provider,
        storage,
        metrics,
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
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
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
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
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
async fn cloud_sandbox_opt_in_cache_scope_sharing_and_security_boundaries() -> anyhow::Result<()> {
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
    let aud_a = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");
    let aud_b = format!("{CACHE_ORIGIN}/orgs/{ORG_B}");

    let mint_cloud = |org: &str,
                      aud: &str,
                      sandbox_id: &str,
                      created_by: Option<&str>,
                      cache_scope: Option<serde_json::Value>| {
        let mut cw = serde_json::Map::new();
        cw.insert("org_id".to_owned(), json!(org));
        cw.insert("sandbox_id".to_owned(), json!(sandbox_id));
        cw.insert("placement".to_owned(), json!("cloud"));
        if let Some(uid) = created_by {
            cw.insert("created_by".to_owned(), json!(uid));
        }
        if let Some(scope) = cache_scope {
            cw.insert("cache_scope".to_owned(), scope);
        }
        sign_eddsa_jwt(
            "sb-1",
            &h.sandbox_key,
            &json!({
                "iss": format!("{IDENTITY_BASE}/orgs/{org}"),
                "aud": aud,
                "exp": exp,
                "groups": [format!("{org}:all")],
                "codewire.sh": Value::Object(cw),
            }),
        )
    };

    // 1. Default unset cache_scope stays strictly isolated per sandbox.
    let iso_1 = mint_cloud(ORG_A, &aud_a, "env-iso-1", Some("user-1"), None);
    let iso_2 = mint_cloud(ORG_A, &aud_a, "env-iso-2", Some("user-1"), None);
    let (s1, t1) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": iso_1 })).await?;
    let (s2, t2) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": iso_2 })).await?;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(t1["write_scope"], json!("sandbox/env-iso-1"));
    assert_eq!(t1["read_scopes"], json!(["sandbox/env-iso-1", "main"]));
    assert_eq!(t2["write_scope"], json!("sandbox/env-iso-2"));
    assert_eq!(t2["read_scopes"], json!(["sandbox/env-iso-2", "main"]));

    let b1 = format!("Bearer {}", t1["token"].as_str().unwrap());
    let b2 = format!("Bearer {}", t2["token"].as_str().unwrap());
    let put_iso = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/sccache/iso-artifact.o")
        .header(header::AUTHORIZATION, &b1)
        .body(Body::from("isolated-obj"))?;
    assert_eq!(
        h.app.clone().oneshot(put_iso).await?.status(),
        StatusCode::CREATED
    );
    let get_iso_sibling = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/sccache/iso-artifact.o")
        .header(header::AUTHORIZATION, &b2)
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(get_iso_sibling).await?.status(),
        StatusCode::NOT_FOUND
    );

    // 2. Opt-in `shared/<slug>` allows sibling cloud sandboxes in the same org to share sccache.
    let sh_1 = mint_cloud(
        ORG_A,
        &aud_a,
        "env-sh-1",
        Some("user-1"),
        Some(json!("shared/rust-sccache")),
    );
    let sh_2 = mint_cloud(
        ORG_A,
        &aud_a,
        "env-sh-2",
        Some("user-2"),
        Some(json!("shared/rust-sccache")),
    );
    let (ss1, st1) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": sh_1 })).await?;
    let (ss2, st2) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": sh_2 })).await?;
    assert_eq!(ss1, StatusCode::OK);
    assert_eq!(ss2, StatusCode::OK);
    assert_eq!(st1["write_scope"], json!("shared/rust-sccache"));
    assert_eq!(st1["read_scopes"], json!(["shared/rust-sccache", "main"]));
    assert_eq!(st2["write_scope"], json!("shared/rust-sccache"));
    assert_eq!(st2["read_scopes"], json!(["shared/rust-sccache", "main"]));

    let sb_sh_1 = format!("Bearer {}", st1["token"].as_str().unwrap());
    let sb_sh_2 = format!("Bearer {}", st2["token"].as_str().unwrap());
    let put_shared = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/sccache/shared-crate.rmeta")
        .header(header::AUTHORIZATION, &sb_sh_1)
        .body(Body::from("compiled-rust-artifact"))?;
    assert_eq!(
        h.app.clone().oneshot(put_shared).await?.status(),
        StatusCode::CREATED
    );

    let get_shared = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/sccache/shared-crate.rmeta")
        .header(header::AUTHORIZATION, &sb_sh_2)
        .body(Body::empty())?;
    let get_shared_resp = h.app.clone().oneshot(get_shared).await?;
    assert_eq!(get_shared_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(get_shared_resp.into_body(), 1024).await?;
    assert_eq!(&body[..], b"compiled-rust-artifact");

    // Cross-org isolation: ORG_B with the same `shared/rust-sccache` cannot read ORG_A's object.
    let sh_org_b = mint_cloud(
        ORG_B,
        &aud_b,
        "env-sh-b",
        Some("user-9"),
        Some(json!("shared/rust-sccache")),
    );
    let (sb_status, sb_tok) = exchange(&h.app, json!({ "org_id": ORG_B, "jwt": sh_org_b })).await?;
    assert_eq!(sb_status, StatusCode::OK);
    let sb_b_bearer = format!("Bearer {}", sb_tok["token"].as_str().unwrap());
    let get_cross_org = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/sccache/shared-crate.rmeta")
        .header(header::AUTHORIZATION, &sb_b_bearer)
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(get_cross_org).await?.status(),
        StatusCode::NOT_FOUND
    );

    // 3. Opt-in `shared` (bare) and `user` (resolving to `user/<owner_user_id>`).
    let bare_shared = mint_cloud(
        ORG_A,
        &aud_a,
        "env-sh-bare",
        Some("user-1"),
        Some(json!("shared")),
    );
    let (bs_status, bs_tok) =
        exchange(&h.app, json!({ "org_id": ORG_A, "jwt": bare_shared })).await?;
    assert_eq!(bs_status, StatusCode::OK);
    assert_eq!(bs_tok["write_scope"], json!("shared"));
    assert_eq!(bs_tok["read_scopes"], json!(["shared", "main"]));

    let u1_a = mint_cloud(
        ORG_A,
        &aud_a,
        "env-u1-a",
        Some("User-42"),
        Some(json!("user")),
    );
    let u1_b = mint_cloud(
        ORG_A,
        &aud_a,
        "env-u1-b",
        Some("User-42"),
        Some(json!("user")),
    );
    let u2 = mint_cloud(
        ORG_A,
        &aud_a,
        "env-u2",
        Some("user-99"),
        Some(json!("user")),
    );
    let (us1, ut1) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": u1_a })).await?;
    let (us2, ut2) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": u1_b })).await?;
    let (us3, ut3) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": u2 })).await?;
    assert_eq!(us1, StatusCode::OK);
    assert_eq!(us2, StatusCode::OK);
    assert_eq!(us3, StatusCode::OK);
    assert_eq!(ut1["write_scope"], json!("user/user-42"));
    assert_eq!(ut1["read_scopes"], json!(["user/user-42", "main"]));
    assert_eq!(ut2["write_scope"], json!("user/user-42"));
    assert_eq!(ut3["write_scope"], json!("user/user-99"));

    // Sibling sandboxes of the same user share cache; another user cannot read it.
    let put_user = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/sccache/user-crate.o")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", ut1["token"].as_str().unwrap()),
        )
        .body(Body::from("user-42-obj"))?;
    assert_eq!(
        h.app.clone().oneshot(put_user).await?.status(),
        StatusCode::CREATED
    );
    let get_same_user = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/sccache/user-crate.o")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", ut2["token"].as_str().unwrap()),
        )
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(get_same_user).await?.status(),
        StatusCode::OK
    );
    let get_other_user = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/sccache/user-crate.o")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", ut3["token"].as_str().unwrap()),
        )
        .body(Body::empty())?;
    assert_eq!(
        h.app.clone().oneshot(get_other_user).await?.status(),
        StatusCode::NOT_FOUND
    );

    // `user` scope without created_by/owner_user_id must fail closed.
    let missing_uid = mint_cloud(ORG_A, &aud_a, "env-no-uid", None, Some(json!("user")));
    let (no_uid_status, _) =
        exchange(&h.app, json!({ "org_id": ORG_A, "jwt": missing_uid })).await?;
    assert_eq!(no_uid_status, StatusCode::FORBIDDEN);

    // 4. Security boundaries: protected scopes, cross-user, cross-sandbox, traversal, bad slugs all rejected.
    let long_slug = format!("shared/{}", "a".repeat(58));
    let forbidden_scopes = [
        json!("main"),
        json!("release"),
        json!("user/other-user"),
        json!("user/user-42"),
        json!("user/"),
        json!("sandbox/env-iso-1"),
        json!("pr/42"),
        json!("shared/"),
        json!("shared/../main"),
        json!("shared/a/b"),
        json!("../main"),
        json!("/shared"),
        json!("shared/.."),
        json!("shared/Upper"),
        json!("shared/-leading"),
        json!("shared/bad_underscore"),
        json!("shared/bad.dot"),
        json!("shared/has space"),
        json!(long_slug),
        json!(123),
        json!(["shared"]),
    ];
    for bad in forbidden_scopes {
        let jwt = mint_cloud(ORG_A, &aud_a, "env-bad", Some("user-1"), Some(bad.clone()));
        let (status, _) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt })).await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "cache_scope {bad:?} must be refused with 403"
        );
    }

    Ok(())
}

#[tokio::test]
async fn security_boundaries_cross_org_alg_none_cas_mismatch_and_policy_revocation()
-> anyhow::Result<()> {
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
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
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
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
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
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
            "exp": OffsetDateTime::now_utc().unix_timestamp() + 300,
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

#[tokio::test]
async fn cache_index_immutable_blobs_overwrite_gc_expiry_and_org_accounting() -> anyhow::Result<()>
{
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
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
    let (_, tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt })).await?;
    let bearer = format!("Bearer {}", tok["token"].as_str().expect("token"));

    // First PUT writes to an immutable orgs/<org_id>/blobs/<ulid> key.
    let put1 = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/build/item1")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from("version-one"))?;
    assert_eq!(
        h.app.clone().oneshot(put1).await?.status(),
        StatusCode::CREATED
    );
    let keys_after_put1 = h.storage.keys();
    assert_eq!(keys_after_put1.len(), 1);
    assert!(keys_after_put1[0].starts_with(&format!("orgs/{ORG_A}/blobs/")));
    assert_eq!(
        h.index
            .org_usage_bytes(ORG_A, OffsetDateTime::now_utc())
            .await?,
        11
    );
    assert!(h.index.pending_deletions().is_empty());

    // Overwriting the same key writes a NEW immutable blob and enqueues the old
    // blob in cache_blob_deletions.
    let put2 = Request::builder()
        .method(Method::PUT)
        .uri("/v1/webdav/build/item1")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::from("version-two-longer"))?;
    assert_eq!(
        h.app.clone().oneshot(put2).await?.status(),
        StatusCode::CREATED
    );
    assert_eq!(h.storage.keys().len(), 2);
    assert_eq!(
        h.index
            .org_usage_bytes(ORG_A, OffsetDateTime::now_utc())
            .await?,
        18
    );
    let pending = h.index.pending_deletions();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].blob_key, keys_after_put1[0]);
    assert_eq!(pending[0].reason, "overwritten");

    // Async batch GC deletes the overwritten blob from object storage and clears
    // the queue while preserving the current live object.
    let summary = run_blob_deletion_batch(
        h.index.as_ref(),
        h.storage.as_ref(),
        h.metrics.as_ref(),
        OffsetDateTime::now_utc(),
        DEFAULT_DELETION_BATCH_SIZE,
    )
    .await?;
    assert_eq!(summary.deleted, 1);
    assert_eq!(summary.failed, 0);
    assert!(h.index.pending_deletions().is_empty());
    assert_eq!(h.storage.keys().len(), 1);

    let get = Request::builder()
        .method(Method::GET)
        .uri("/v1/webdav/build/item1")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())?;
    let body = h
        .app
        .clone()
        .oneshot(get)
        .await?
        .into_body()
        .collect()
        .await?
        .to_bytes();
    assert_eq!(&body[..], b"version-two-longer");

    // Seed an already-expired object and verify TTL sweep evicts it and deletes its blob.
    let expired_blob = format!("orgs/{ORG_A}/blobs/01expired00000000000000000");
    h.storage
        .put(&expired_blob, bytes::Bytes::from_static(b"stale"))
        .await?;
    let past = OffsetDateTime::now_utc() - time::Duration::seconds(60);
    h.index
        .put_object(PutObjectInput {
            org_id: ORG_A.to_owned(),
            scope: "main".to_owned(),
            protocol: "webdav".to_owned(),
            cache_key: "build/expired".to_owned(),
            blob_key: expired_blob.clone(),
            size_bytes: 5,
            artifact_tag: None,
            artifact_duration_ms: None,
            now: past,
            expires_at: Some(past),
        })
        .await?;
    let sweep = run_blob_deletion_batch(
        h.index.as_ref(),
        h.storage.as_ref(),
        h.metrics.as_ref(),
        OffsetDateTime::now_utc(),
        DEFAULT_DELETION_BATCH_SIZE,
    )
    .await?;
    assert_eq!(sweep.expired_evicted, 1);
    assert_eq!(sweep.deleted, 1);
    assert!(!h.storage.keys().contains(&expired_blob));
    Ok(())
}

#[tokio::test]
async fn turbo_v8_status_events_and_artifacts_preserve_headers_and_scopes() -> anyhow::Result<()> {
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
    let aud = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");

    // Main RW token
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
    let (_, main_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": main_jwt })).await?;
    let main_bearer = format!("Bearer {}", main_tok["token"].as_str().expect("main token"));

    // RO token via narrowing write_scope to ""
    let (_, ro_tok) = exchange(
        &h.app,
        json!({ "org_id": ORG_A, "jwt": main_jwt, "write_scope": "" }),
    )
    .await?;
    let ro_bearer = format!("Bearer {}", ro_tok["token"].as_str().expect("ro token"));

    // 1. GET /v1/turbo/v8/artifacts/status reports readOnly accurately.
    let rw_status_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/turbo/v8/artifacts/status?teamId={ORG_A}"))
                .header(header::AUTHORIZATION, &main_bearer)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(rw_status_resp.status(), StatusCode::OK);
    let rw_json: Value =
        serde_json::from_slice(&rw_status_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(rw_json, json!({ "status": "enabled", "readOnly": false }));

    let ro_status_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/turbo/v8/artifacts/status?slug={ORG_A}"))
                .header(header::AUTHORIZATION, &ro_bearer)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ro_status_resp.status(), StatusCode::OK);
    let ro_json: Value =
        serde_json::from_slice(&ro_status_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(ro_json, json!({ "status": "enabled", "readOnly": true }));

    // 2. POST /v1/turbo/v8/artifacts/events returns 204 No Content.
    let events_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/turbo/v8/artifacts/events?teamId={ORG_A}"))
                .header(header::AUTHORIZATION, &main_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"[{"sessionId":"s1","source":"LOCAL","event":"HIT","hash":"a1b2c3d4"}]"#,
                ))?,
        )
        .await?;
    assert_eq!(events_resp.status(), StatusCode::NO_CONTENT);

    // 3. RO token cannot PUT artifact.
    let ro_put = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/turbo/v8/artifacts/a1b2c3d4e5f60708?teamId={ORG_A}"
                ))
                .header(header::AUTHORIZATION, &ro_bearer)
                .body(Body::from("tarball-bytes"))?,
        )
        .await?;
    assert_eq!(ro_put.status(), StatusCode::FORBIDDEN);

    // 4. RW PUT stores artifact with x-artifact-tag and x-artifact-duration.
    let put_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/turbo/v8/artifacts/a1b2c3d4e5f60708?teamId={ORG_A}"
                ))
                .header(header::AUTHORIZATION, &main_bearer)
                .header("x-artifact-tag", "sig-v1-deadbeef")
                .header("x-artifact-duration", "4250")
                .body(Body::from("turbo-tar-gz-payload"))?,
        )
        .await?;
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_json: Value =
        serde_json::from_slice(&put_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(put_json, json!({ "urls": [] }));

    // 5. HEAD and GET preserve x-artifact-tag and x-artifact-duration.
    let head_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!(
                    "/v1/turbo/v8/artifacts/a1b2c3d4e5f60708?slug={ORG_A}"
                ))
                .header(header::AUTHORIZATION, &ro_bearer)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("20")
    );
    assert_eq!(
        head_resp
            .headers()
            .get("x-artifact-tag")
            .and_then(|v| v.to_str().ok()),
        Some("sig-v1-deadbeef")
    );
    assert_eq!(
        head_resp
            .headers()
            .get("x-artifact-duration")
            .and_then(|v| v.to_str().ok()),
        Some("4250")
    );

    let get_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/turbo/v8/artifacts/a1b2c3d4e5f60708?teamId={ORG_A}"
                ))
                .header(header::AUTHORIZATION, &ro_bearer)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get("x-artifact-tag")
            .and_then(|v| v.to_str().ok()),
        Some("sig-v1-deadbeef")
    );
    assert_eq!(
        get_resp
            .headers()
            .get("x-artifact-duration")
            .and_then(|v| v.to_str().ok()),
        Some("4250")
    );
    let payload = get_resp.into_body().collect().await?.to_bytes();
    assert_eq!(&payload[..], b"turbo-tar-gz-payload");

    // 6. PR scope reads main hit and overrides without mutating main.
    let pr_jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": aud,
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/pull/99/head",
            "event_name": "pull_request"
        }),
    );
    let (_, pr_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": pr_jwt })).await?;
    let pr_bearer = format!("Bearer {}", pr_tok["token"].as_str().expect("pr token"));

    let pr_put = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/turbo/v8/artifacts/a1b2c3d4e5f60708")
                .header(header::AUTHORIZATION, &pr_bearer)
                .header("x-artifact-tag", "pr-99-tag")
                .header("x-artifact-duration", "999")
                .body(Body::from("pr-99-payload"))?,
        )
        .await?;
    assert_eq!(pr_put.status(), StatusCode::OK);

    let pr_get = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/turbo/v8/artifacts/a1b2c3d4e5f60708")
                .header(header::AUTHORIZATION, &pr_bearer)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(
        pr_get
            .headers()
            .get("x-artifact-tag")
            .and_then(|v| v.to_str().ok()),
        Some("pr-99-tag")
    );
    assert_eq!(
        &pr_get.into_body().collect().await?.to_bytes()[..],
        b"pr-99-payload"
    );

    // Main still returns its original artifact and tag.
    let main_get = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/turbo/v8/artifacts/a1b2c3d4e5f60708")
                .header(header::AUTHORIZATION, &main_bearer)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(
        main_get
            .headers()
            .get("x-artifact-tag")
            .and_then(|v| v.to_str().ok()),
        Some("sig-v1-deadbeef")
    );
    assert_eq!(
        &main_get.into_body().collect().await?.to_bytes()[..],
        b"turbo-tar-gz-payload"
    );
    Ok(())
}

#[tokio::test]
async fn turbo_v8_enforces_team_id_slug_org_isolation_and_strict_validation() -> anyhow::Result<()>
{
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
    let jwt_a = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": format!("{CACHE_ORIGIN}/orgs/{ORG_A}"),
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (_, tok_a) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt_a })).await?;
    let bearer_a = format!("Bearer {}", tok_a["token"].as_str().expect("tok_a"));

    let jwt_b = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": format!("{CACHE_ORIGIN}/orgs/{ORG_B}"),
            "exp": exp,
            "repository": "other/repo",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (_, tok_b) = exchange(&h.app, json!({ "org_id": ORG_B, "jwt": jwt_b })).await?;
    let bearer_b = format!("Bearer {}", tok_b["token"].as_str().expect("tok_b"));

    // Mismatched teamId or slug is refused with 403.
    for uri in [
        format!("/v1/turbo/v8/artifacts/status?teamId={ORG_B}"),
        format!("/v1/turbo/v8/artifacts/status?slug={ORG_B}"),
        format!("/v1/turbo/v8/artifacts/events?teamId={ORG_B}"),
        format!("/v1/turbo/v8/artifacts/deadbeef01?teamId={ORG_B}"),
    ] {
        let method = if uri.contains("/events") {
            Method::POST
        } else {
            Method::GET
        };
        let resp = h
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&uri)
                    .header(header::AUTHORIZATION, &bearer_a)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={uri}");
    }

    // Empty teamId/slug is refused with 400.
    let empty_team = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/turbo/v8/artifacts/status?teamId=")
                .header(header::AUTHORIZATION, &bearer_a)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(empty_team.status(), StatusCode::BAD_REQUEST);

    // Invalid hash (dots / oversized) is refused with 400.
    for bad_hash in ["bad.hash", &"a".repeat(129)] {
        let resp = h
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/turbo/v8/artifacts/{bad_hash}"))
                    .header(header::AUTHORIZATION, &bearer_a)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "hash={bad_hash}");
    }

    // Invalid x-artifact-duration / x-artifact-tag are refused with 400.
    let bad_dur = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/turbo/v8/artifacts/deadbeef01")
                .header(header::AUTHORIZATION, &bearer_a)
                .header("x-artifact-duration", "-5")
                .body(Body::from("x"))?,
        )
        .await?;
    assert_eq!(bad_dur.status(), StatusCode::BAD_REQUEST);

    let bad_tag = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/turbo/v8/artifacts/deadbeef01")
                .header(header::AUTHORIZATION, &bearer_a)
                .header("x-artifact-tag", "")
                .body(Body::from("x"))?,
        )
        .await?;
    assert_eq!(bad_tag.status(), StatusCode::BAD_REQUEST);

    // Cross-org isolation: ORG_A stores hash; ORG_B cannot see it.
    let put_a = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/v1/turbo/v8/artifacts/sharedhash01?teamId={ORG_A}"
                ))
                .header(header::AUTHORIZATION, &bearer_a)
                .body(Body::from("org-a-secret-artifact"))?,
        )
        .await?;
    assert_eq!(put_a.status(), StatusCode::OK);

    let get_b = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/turbo/v8/artifacts/sharedhash01?teamId={ORG_B}"
                ))
                .header(header::AUTHORIZATION, &bearer_b)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(get_b.status(), StatusCode::NOT_FOUND);

    // Unhealthy index store fails /readyz with 503.
    h.index.set_unhealthy(true);
    let ready_resp = h
        .app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(ready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn gha_v2_multipart_blockblob_roundtrip_prefix_restore_and_scope_isolation()
-> anyhow::Result<()> {
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
    let aud = format!("{CACHE_ORIGIN}/orgs/{ORG_A}");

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
    let (_, main_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": main_jwt })).await?;
    let main_bearer = format!("Bearer {}", main_tok["token"].as_str().expect("main token"));

    // 1. CreateCacheEntry returns a server-signed upload URL.
    let create_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry")
                .header(header::AUTHORIZATION, &main_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&json!({
                    "key": "Linux-cargo-abc123",
                    "version": "9f86d081884c7d65"
                }))?))?,
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::OK);
    let create_json: Value =
        serde_json::from_slice(&create_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(create_json["ok"], json!(true));
    let signed_upload_url = create_json["signed_upload_url"]
        .as_str()
        .expect("signed_upload_url");
    let upload_path = signed_upload_url
        .strip_prefix(CACHE_ORIGIN)
        .expect("upload url prefixed with cache_origin");

    // 2. Upload two Azure BlockBlob chunks (including a retry of chunk 1).
    let b1 = URL_SAFE_NO_PAD.encode("block-0001");
    let b2 = URL_SAFE_NO_PAD.encode("block-0002");

    let chunk1_first = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=block&blockid={b1}"))
                .body(Body::from("stale-first-"))?,
        )
        .await?;
    assert_eq!(chunk1_first.status(), StatusCode::CREATED);

    let chunk1_retry = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=block&blockid={b1}"))
                .body(Body::from("hello-gha-"))?,
        )
        .await?;
    assert_eq!(chunk1_retry.status(), StatusCode::CREATED);

    let chunk2 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=block&blockid={b2}"))
                .body(Body::from("multipart-world"))?,
        )
        .await?;
    assert_eq!(chunk2.status(), StatusCode::CREATED);

    // 3. Commit block list via comp=blocklist.
    let blocklist_xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <BlockList><Latest>{b1}</Latest><Latest>{b2}</Latest></BlockList>"
    );
    let commit_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=blocklist"))
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(blocklist_xml))?,
        )
        .await?;
    assert_eq!(commit_resp.status(), StatusCode::CREATED);

    // 4. FinalizeCacheEntryUpload (Twirp int64 string encoding for size_bytes).
    let fin_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload")
                .header(header::AUTHORIZATION, &main_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "key": "Linux-cargo-abc123",
                        "version": "9f86d081884c7d65",
                        "size_bytes": "25"
                    }))?,
                ))?,
        )
        .await?;
    assert_eq!(fin_resp.status(), StatusCode::OK);
    let fin_json: Value =
        serde_json::from_slice(&fin_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(fin_json["ok"], json!(true));
    assert!(fin_json["entry_id"].as_str().is_some());

    // 5. PR token misses exact key but hits main via restore_keys prefix!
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
    let (_, pr_tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": pr_jwt })).await?;
    let pr_bearer = format!("Bearer {}", pr_tok["token"].as_str().expect("pr token"));

    let dl_lookup = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                .header(header::AUTHORIZATION, &pr_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "key": "Linux-cargo-new-pr-key",
                        "restore_keys": ["Linux-cargo-", "Linux-"],
                        "version": "9f86d081884c7d65"
                    }))?,
                ))?,
        )
        .await?;
    assert_eq!(dl_lookup.status(), StatusCode::OK);
    let dl_json: Value =
        serde_json::from_slice(&dl_lookup.into_body().collect().await?.to_bytes())?;
    assert_eq!(dl_json["ok"], json!(true));
    assert_eq!(dl_json["matched_key"], json!("Linux-cargo-abc123"));
    let dl_path = dl_json["signed_download_url"]
        .as_str()
        .expect("signed_download_url")
        .strip_prefix(CACHE_ORIGIN)
        .expect("download url prefixed with cache_origin");

    let dl_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(dl_path)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let bytes = dl_resp.into_body().collect().await?.to_bytes();
    assert_eq!(&bytes[..], b"hello-gha-multipart-world");

    // 6. Single-shot PUT (small blob without comp) on PR scope works independently of main.
    let pr_create = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry")
                .header(header::AUTHORIZATION, &pr_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&json!({
                    "key": "Linux-cargo-abc123",
                    "version": "9f86d081884c7d65"
                }))?))?,
        )
        .await?;
    let pr_create_json: Value =
        serde_json::from_slice(&pr_create.into_body().collect().await?.to_bytes())?;
    let pr_upload_path = pr_create_json["signed_upload_url"]
        .as_str()
        .expect("pr upload url")
        .strip_prefix(CACHE_ORIGIN)
        .expect("origin prefix");
    let single_put = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(pr_upload_path)
                .body(Body::from("pr-small-blob"))?,
        )
        .await?;
    assert_eq!(single_put.status(), StatusCode::CREATED);

    let pr_fin = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload")
                .header(header::AUTHORIZATION, &pr_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "key": "Linux-cargo-abc123",
                        "version": "9f86d081884c7d65",
                        "size_bytes": 13
                    }))?,
                ))?,
        )
        .await?;
    assert_eq!(pr_fin.status(), StatusCode::OK);

    // Main still downloads its own untouched multipart blob.
    let main_lookup = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                .header(header::AUTHORIZATION, &main_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "key": "Linux-cargo-abc123",
                        "version": "9f86d081884c7d65"
                    }))?,
                ))?,
        )
        .await?;
    let main_dl_json: Value =
        serde_json::from_slice(&main_lookup.into_body().collect().await?.to_bytes())?;
    let main_dl_path = main_dl_json["signed_download_url"]
        .as_str()
        .expect("main dl url")
        .strip_prefix(CACHE_ORIGIN)
        .expect("origin prefix");
    let main_bytes = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(main_dl_path)
                .body(Body::empty())?,
        )
        .await?
        .into_body()
        .collect()
        .await?
        .to_bytes();
    assert_eq!(&main_bytes[..], b"hello-gha-multipart-world");
    Ok(())
}

#[tokio::test]
async fn gha_v2_enforces_ro_scope_org_isolation_signed_url_purpose_and_validation()
-> anyhow::Result<()> {
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;

    let jwt_a = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": format!("{CACHE_ORIGIN}/orgs/{ORG_A}"),
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (_, tok_a) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt_a })).await?;
    let bearer_a = format!("Bearer {}", tok_a["token"].as_str().expect("tok_a"));

    let (_, ro_tok) = exchange(
        &h.app,
        json!({ "org_id": ORG_A, "jwt": jwt_a, "write_scope": "" }),
    )
    .await?;
    let ro_bearer = format!("Bearer {}", ro_tok["token"].as_str().expect("ro_tok"));

    let jwt_b = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": format!("{CACHE_ORIGIN}/orgs/{ORG_B}"),
            "exp": exp,
            "repository": "other/repo",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (_, tok_b) = exchange(&h.app, json!({ "org_id": ORG_B, "jwt": jwt_b })).await?;
    let bearer_b = format!("Bearer {}", tok_b["token"].as_str().expect("tok_b"));

    // 1. RO token cannot create cache entries.
    let ro_create = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry")
                .header(header::AUTHORIZATION, &ro_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(
                    &json!({ "key": "k1", "version": "v1" }),
                )?))?,
        )
        .await?;
    assert_eq!(ro_create.status(), StatusCode::FORBIDDEN);

    // 2. Invalid key (comma) and invalid version (slash) are refused with 400.
    for payload in [
        json!({ "key": "bad,comma", "version": "v1" }),
        json!({ "key": "good-key", "version": "bad/slash" }),
    ] {
        let resp = h
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(
                        "/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
                    )
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&payload)?))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 3. Create entry for ORG_A, verify signed upload token cannot be replayed on
    //    another session_id or on /v1/gha/blobs/download.
    let create_a = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry")
                .header(header::AUTHORIZATION, &bearer_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(
                    &json!({ "key": "org-a-key", "version": "v1" }),
                )?))?,
        )
        .await?;
    let create_a_json: Value =
        serde_json::from_slice(&create_a.into_body().collect().await?.to_bytes())?;
    let upload_url = create_a_json["signed_upload_url"]
        .as_str()
        .expect("upload url");
    let sig = upload_url.split("sig=").nth(1).expect("sig query");

    let wrong_session = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/v1/gha/blobs/upload/other-session?sig={sig}"))
                .body(Body::from("x"))?,
        )
        .await?;
    assert_eq!(wrong_session.status(), StatusCode::FORBIDDEN);

    let wrong_purpose = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/gha/blobs/download?sig={sig}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(wrong_purpose.status(), StatusCode::FORBIDDEN);

    // Complete upload and finalize for ORG_A.
    let upload_path = upload_url.strip_prefix(CACHE_ORIGIN).expect("origin");
    assert_eq!(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(upload_path)
                    .body(Body::from("org-a-data"))?,
            )
            .await?
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload")
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "key": "org-a-key",
                            "version": "v1",
                            "size_bytes": 10
                        }))?,
                    ))?,
            )
            .await?
            .status(),
        StatusCode::OK
    );

    // 4. ORG_B cannot discover ORG_A's entry.
    let lookup_b = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                .header(header::AUTHORIZATION, &bearer_b)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "key": "org-a-key",
                        "restore_keys": ["org-a-"],
                        "version": "v1"
                    }))?,
                ))?,
        )
        .await?;
    assert_eq!(lookup_b.status(), StatusCode::OK);
    let lookup_b_json: Value =
        serde_json::from_slice(&lookup_b.into_body().collect().await?.to_bytes())?;
    assert_eq!(lookup_b_json["ok"], json!(false));
    Ok(())
}

#[tokio::test]
async fn gha_v2_out_of_order_concurrent_blocks_assemble_in_blocklist_order_and_reject_duplicates()
-> anyhow::Result<()> {
    let h = harness();
    let exp = OffsetDateTime::now_utc().unix_timestamp() + 300;
    let jwt = sign_eddsa_jwt(
        "ci-1",
        &h.ci_key,
        &json!({
            "iss": FORGEJO_ISSUER,
            "aud": format!("{CACHE_ORIGIN}/orgs/{ORG_A}"),
            "exp": exp,
            "repository": "codewire/codewire",
            "ref": "refs/heads/main",
            "ref_type": "branch",
            "event_name": "push"
        }),
    );
    let (_, tok) = exchange(&h.app, json!({ "org_id": ORG_A, "jwt": jwt })).await?;
    let bearer = format!("Bearer {}", tok["token"].as_str().expect("token"));

    let create_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&json!({
                    "key": "Linux-concurrent-key",
                    "version": "v2abc"
                }))?))?,
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::OK);
    let create_json: Value =
        serde_json::from_slice(&create_resp.into_body().collect().await?.to_bytes())?;
    let upload_path = create_json["signed_upload_url"]
        .as_str()
        .expect("signed_upload_url")
        .strip_prefix(CACHE_ORIGIN)
        .expect("origin prefix");

    // Simulate @actions/cache concurrent upload where block 2 arrives BEFORE block 1.
    let block_1 = URL_SAFE_NO_PAD.encode("a1b2c3-00000");
    let block_2 = URL_SAFE_NO_PAD.encode("a1b2c3-00001");

    let put_b2 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=block&blockid={block_2}"))
                .body(Body::from("|part-two"))?,
        )
        .await?;
    assert_eq!(put_b2.status(), StatusCode::CREATED);

    let put_b1 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=block&blockid={block_1}"))
                .body(Body::from("part-one"))?,
        )
        .await?;
    assert_eq!(put_b1.status(), StatusCode::CREATED);

    // Duplicate blockid in <BlockList> is rejected with 400 Bad Request.
    let dup_xml =
        format!("<BlockList><Latest>{block_1}</Latest><Latest>{block_1}</Latest></BlockList>");
    let dup_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=blocklist"))
                .body(Body::from(dup_xml))?,
        )
        .await?;
    assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

    // Committing [block_1, block_2] succeeds with strictly ascending S3 part numbers
    // and assembles exact logical byte order "part-one|part-two".
    let commit_xml =
        format!("<BlockList><Latest>{block_1}</Latest><Latest>{block_2}</Latest></BlockList>");
    let commit_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{upload_path}&comp=blocklist"))
                .body(Body::from(commit_xml))?,
        )
        .await?;
    assert_eq!(commit_resp.status(), StatusCode::CREATED);

    let fin_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&json!({
                    "key": "Linux-concurrent-key",
                    "version": "v2abc",
                    "size_bytes": 17
                }))?))?,
        )
        .await?;
    assert_eq!(fin_resp.status(), StatusCode::OK);

    let dl_lookup = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/gha/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&json!({
                    "key": "Linux-concurrent-key",
                    "version": "v2abc"
                }))?))?,
        )
        .await?;
    let dl_json: Value =
        serde_json::from_slice(&dl_lookup.into_body().collect().await?.to_bytes())?;
    let dl_path = dl_json["signed_download_url"]
        .as_str()
        .expect("signed_download_url")
        .strip_prefix(CACHE_ORIGIN)
        .expect("origin prefix");

    let payload = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(dl_path)
                .body(Body::empty())?,
        )
        .await?
        .into_body()
        .collect()
        .await?
        .to_bytes();
    assert_eq!(&payload[..], b"part-one|part-two");
    Ok(())
}
