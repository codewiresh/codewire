//! Real handlers and standard SQLx schema, using only disposable synthetic identities.
use super::*;
use anyhow::{Context, Result};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::time::Duration;

const FRONTEND: &str = "https://dashboard.example.test";
const HOST: &str = "app-abcde-preview-org.preview.test";
const ACCOUNT_TOKEN: &str = "synthetic-preview-account-cookie-never-send-to-preview";
const SECRET: &str = "synthetic-preview-signing-secret-no-external-authority";

struct Fixture {
    admin: PgPool,
    name: String,
    pool: PgPool,
}

impl Fixture {
    async fn create(connections: u32) -> Result<Self> {
        let admin_url =
            std::env::var("TEST_DATABASE_URL").context("disposable TEST_DATABASE_URL required")?;
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await?;
        let name = format!("cw_preview_auth_{}", uuid::Uuid::new_v4().simple());
        let template = std::env::var("CODEWIRE_TEST_DB_TEMPLATE")
            .ok()
            .filter(|value| !value.is_empty());
        let from_template = if let Some(template) = template {
            anyhow::ensure!(
                template
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "CODEWIRE_TEST_DB_TEMPLATE must be lowercase ASCII alphanumeric or underscore"
            );
            const TEMPLATE_LOCK_KEY: i64 = 0x0063_775f_7465_7374;
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(TEMPLATE_LOCK_KEY)
                .execute(&admin)
                .await?;
            let created = sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE {name} TEMPLATE \"{template}\""
            )))
            .execute(&admin)
            .await;
            let unlocked = sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(TEMPLATE_LOCK_KEY)
                .execute(&admin)
                .await;
            created?;
            unlocked?;
            true
        } else {
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
                .execute(&admin)
                .await?;
            false
        };
        let mut url = url::Url::parse(&admin_url)?;
        url.set_path(&name);
        if !from_template {
            codewire_server_core::migrate::ensure_schema(url.as_str()).await?;
        }
        // The acquire timeout is a hang guard, not a bound under test: a
        // handler that waited on itself for its last connection still fails
        // when it ends, but opening a connection on a loaded database host
        // may take longer than a few seconds. With 3 s, the ten database
        // lanes at once failed a fixture query here ("pool timed out").
        let pool = PgPoolOptions::new()
            .max_connections(connections)
            .acquire_timeout(Duration::from_secs(60))
            .connect(url.as_str())
            .await?;
        let fixture = Self { admin, name, pool };
        let seeded = fixture.seed().await;
        if let Err(error) = seeded {
            fixture.cleanup().await?;
            return Err(error);
        }
        Ok(fixture)
    }

    async fn seed(&self) -> Result<()> {
        sqlx::raw_sql("INSERT INTO users(id,email,enabled) VALUES('preview-user','preview@example.test',true),('other-user','other@example.test',true); \
            INSERT INTO organizations(id,name,slug,created_by) VALUES('preview-org','Preview','preview-org','preview-user'); \
            INSERT INTO org_members(id,org_id,user_id,role) VALUES('preview-member','preview-org','preview-user','owner'),('other-member','preview-org','other-user','viewer'); \
            INSERT INTO environment_presets(id,org_id,name,slug,project_spec) VALUES('preview-preset','preview-org','Preview','preview','{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
            INSERT INTO environments(id,org_id,created_by,type,name,preset_id,state,desired_state,project_spec) VALUES('abcde-preview-env','preview-org','preview-user','sandbox','Preview sandbox','preview-preset','running','started','{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
            INSERT INTO sandbox_environment_backend(environment_id,namespace,pod_ip,setup_complete) VALUES('abcde-preview-env','synthetic-preview','127.0.0.1',true); \
            INSERT INTO environment_ports(id,environment_id,port,label,access) VALUES('preview-port','abcde-preview-env',3000,'app','creator'),('other-port','abcde-preview-env',3001,'other','creator');")
            .execute(&self.pool).await?;
        sqlx::query("INSERT INTO sessions(id,user_id,token_hash,expires_at) VALUES('preview-session','preview-user',$1,clock_timestamp()+interval '1 hour'),('other-session','other-user',$2,clock_timestamp()+interval '1 hour')")
            .bind(hash_session_token(ACCOUNT_TOKEN)).bind(hash_session_token("other-synthetic-cookie")).execute(&self.pool).await?;
        Ok(())
    }

    fn context(&self) -> PreviewContext<'_> {
        PreviewContext {
            pool: &self.pool,
            preview_base_domain: "preview.test",
            frontend_url: FRONTEND,
            session_secret: SECRET,
            confidential_storage_flags: crate::confidential_storage::FeatureFlags {
                enabled: false,
            },
            // Tests must observe database writes immediately, so the
            // context carries a zero-TTL cache: every lookup is one query,
            // the pre-L5 behavior.
            org_slugs: zero_ttl_org_slugs(),
        }
    }

    async fn cleanup(self) -> Result<()> {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {} WITH (FORCE)",
            self.name
        )))
        .execute(&self.admin)
        .await?;
        self.admin.close().await;
        Ok(())
    }

    async fn target(&self) -> Result<(PreviewHostMatch, PreviewTarget)> {
        let matched = super::super::resolve_preview_host(&self.pool, "preview.test", HOST)
            .await
            .map_err(|_| anyhow::anyhow!("synthetic preview host not resolved"))?
            .context("preview match missing")?;
        let target = accepted(
            super::super::resolve_preview_target(&self.pool, &matched)
                .await
                .map_err(Response::from),
        )?;
        Ok((matched, target))
    }

    async fn counts(&self) -> Result<(i64, i64)> {
        Ok(sqlx::query_as("SELECT (SELECT count(*) FROM preview_auth_challenges),(SELECT count(*) FROM preview_browser_grants)").fetch_one(&self.pool).await?)
    }

    /// Returns the continuation and this sign-in's nonce cookie pair.
    async fn begin(&self) -> Result<(String, String)> {
        let (matched, target) = self.target().await?;
        let response = accepted(
            start(
                &self.context(),
                &matched,
                &target,
                HOST,
                "/nested?filter=synthetic",
            )
            .await,
        )?;
        anyhow::ensure!(response.status() == StatusCode::SEE_OTHER);
        assert_private(&response);
        let nonce = nonce_pair(&response)?;
        let destination = url::Url::parse(response.headers()[header::LOCATION].to_str()?)?;
        anyhow::ensure!(
            destination.origin().ascii_serialization() == FRONTEND
                && destination.path() == AUTHORIZE_PATH
        );
        let continuation = destination
            .query_pairs()
            .find(|(k, _)| k == "challenge")
            .context("missing continuation")?
            .1
            .into_owned();
        Ok((continuation, nonce))
    }

    async fn approve(&self, continuation: &str) -> Result<String> {
        let confirmation = html(accepted(
            authorize_page_inner(&self.context(), &account_headers(), continuation).await,
        )?)
        .await?;
        let csrf = field(&confirmation, "csrf")?;
        let response = accepted(
            authorize_inner(
                &self.context(),
                &account_headers(),
                Approval {
                    challenge: continuation.into(),
                    csrf,
                },
            )
            .await,
        )?;
        anyhow::ensure!(
            response.status() == StatusCode::OK
                && !response.headers().contains_key(header::LOCATION)
        );
        assert_private(&response);
        let html = html(response).await?;
        anyhow::ensure!(html.contains(&format!("https://{HOST}{CALLBACK_PATH}")));
        field(&html, "code")
    }

    async fn finish(&self, code: &str, nonce: &str) -> Result<String> {
        let response =
            accepted(callback(&self.context(), callback_request(code, nonce), HOST).await)?;
        anyhow::ensure!(
            response.status() == StatusCode::SEE_OTHER
                && response.headers()[header::LOCATION] == "/nested?filter=synthetic"
        );
        assert_private(&response);
        response_cookie(&response, GRANT_COOKIE)
    }

    /// The proxy's own steps for a GET that carries the grant cookie `token`:
    /// its grant lookup, then its access decision.
    async fn proxied_with_grant(&self, token: &str) -> Result<StatusCode> {
        let (matched, target) = self.target().await?;
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, format!("{GRANT_COOKIE}={token}").parse()?);
        let user = accepted(grant_user(&self.context(), &headers, HOST, &matched, &target).await)?;
        let Some(user) = user else {
            return Ok(StatusCode::UNAUTHORIZED);
        };
        self.proxied_as(&user, &headers).await
    }

    /// The proxy's access decision for a request authenticated as `user`.
    async fn proxied_as(&self, user: &AuthUser, headers: &HeaderMap) -> Result<StatusCode> {
        let (matched, target) = self.target().await?;
        let decision = authorize_proxy_user(
            &self.context(),
            &Method::GET,
            headers,
            user,
            &matched,
            &target,
        )
        .await;
        Ok(decision.map_or_else(|response| response.status(), |()| StatusCode::OK))
    }

    /// The proxy's refusal text for a non-navigation request, or `None` when
    /// it lets the request through.
    async fn proxied_message(&self, user: &AuthUser) -> Result<Option<String>> {
        self.proxied_body(user, &HeaderMap::new()).await
    }

    /// The proxy's refusal body for a request with `headers`, or `None` when
    /// it lets the request through.
    async fn proxied_body(&self, user: &AuthUser, headers: &HeaderMap) -> Result<Option<String>> {
        let (matched, target) = self.target().await?;
        let decision = authorize_proxy_user(
            &self.context(),
            &Method::GET,
            headers,
            user,
            &matched,
            &target,
        )
        .await;
        match decision {
            Ok(()) => Ok(None),
            Err(response) => {
                let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
                Ok(Some(String::from_utf8(body.to_vec())?.trim().to_string()))
            }
        }
    }

    async fn granted(&self, token: &str) -> Result<bool> {
        let (matched, target) = self.target().await?;
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, format!("{GRANT_COOKIE}={token}").parse()?);
        let user = accepted(grant_user(&self.context(), &headers, HOST, &matched, &target).await)?;
        Ok(match user {
            Some(user) => check_access(&self.context(), &user, &matched, &target)
                .await
                .is_ok(),
            None => false,
        })
    }
}

/// A handler's success, or an error naming the step that was refused (#2315).
#[track_caller]
fn accepted<T>(result: std::result::Result<T, Response>) -> Result<T> {
    let step = std::panic::Location::caller();
    result.map_err(|response| {
        anyhow::anyhow!(
            "handler rejected synthetic request at {step}: {}",
            response.status()
        )
    })
}

fn rejected<T>(result: std::result::Result<T, Response>, expected: StatusCode) -> Result<()> {
    match result {
        Err(response) => anyhow::ensure!(
            response.status() == expected,
            "expected {expected}, got {}",
            response.status()
        ),
        Ok(_) => anyhow::bail!("invalid synthetic request accepted"),
    }
    Ok(())
}

fn assert_private(response: &Response) {
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    // Auto-submitting pages disclose only their origin so the next POST's
    // exact Origin check passes; nothing private ever discloses a path.
    let policy = response.headers()[header::REFERRER_POLICY]
        .to_str()
        .unwrap();
    assert!(
        ["no-referrer", "strict-origin"].contains(&policy),
        "{policy}"
    );
}

async fn html(response: Response) -> Result<String> {
    Ok(String::from_utf8(
        to_bytes(response.into_body(), 32 * 1024).await?.to_vec(),
    )?)
}

fn field(html: &str, name: &str) -> Result<String> {
    Ok(html
        .split_once(&format!("name=\"{name}\" value=\""))
        .context("expected native hidden input")?
        .1
        .split_once('"')
        .context("unterminated input")?
        .0
        .into())
}

/// The fresh nonce cookie a start response sets, as a `name=value` pair.
fn nonce_pair(response: &Response) -> Result<String> {
    let header = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{NONCE_COOKIE}-")))
        .context("missing nonce cookie")?;
    anyhow::ensure!(
        header.contains("Path=/")
            && header.contains("Secure; HttpOnly")
            && !header.contains("Domain=")
    );
    Ok(header.split(';').next().unwrap().into())
}

fn response_cookie(response: &Response, name: &str) -> Result<String> {
    let header = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .context("missing scoped cookie")?;
    anyhow::ensure!(
        header.contains("Path=/")
            && header.contains("Secure; HttpOnly")
            && !header.contains("Domain=")
    );
    Ok(header
        .split_once('=')
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .into())
}

fn account_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "dashboard.example.test".parse().unwrap());
    headers.insert(header::ORIGIN, FRONTEND.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("{SESSION_COOKIE_NAME}={ACCOUNT_TOKEN}")
            .parse()
            .unwrap(),
    );
    headers
}

/// The challenge a nonce cookie pair belongs to, and its value.
fn nonce_parts(nonce: &str) -> (&str, &str) {
    let (name, value) = nonce.split_once('=').unwrap();
    (
        name.strip_prefix(&format!("{NONCE_COOKIE}-")).unwrap(),
        value,
    )
}

fn callback_request(code: &str, nonce: &str) -> Request<Body> {
    let (challenge, _) = nonce_parts(nonce);
    Request::builder()
        .method(Method::POST)
        .uri(CALLBACK_PATH)
        .header(header::HOST, HOST)
        .header(header::ORIGIN, FRONTEND)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, nonce)
        .body(Body::from(format!("code={code}&challenge={challenge}")))
        .unwrap()
}

/// The real answer of a callback that ran beside another for the same
/// account, taken once both have finished. The two take turns on the
/// account's lock, and one that waits longer than its transaction's lock
/// timeout, or for a database connection, is refused with 503 and consumes
/// nothing. Under load that is a correct outcome (#2315). Once the other
/// callback has finished nothing contends for the lock, so one retry, as a
/// browser would make, answers. A second refusal fails the test.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn after_contention(
    answer: std::result::Result<Response, Response>,
    context: &PreviewContext<'_>,
    code: &str,
    nonce: &str,
) -> std::result::Result<Response, Response> {
    match answer {
        Err(refused) if refused.status() == StatusCode::SERVICE_UNAVAILABLE => {
            callback(context, callback_request(code, nonce), HOST).await
        }
        answer => answer,
    }
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn single_connection_roundtrip_is_stateless_until_confirmation_and_replay_fenced()
-> Result<()> {
    let f = Fixture::create(1).await?;
    // No wall-clock budget (#2315): under load these steps can outlast any
    // fixed one. A handler that waited on itself for the one connection
    // would be refused when the pool's acquire timeout ends, which fails
    // the test.
    let result = async {
        for _ in 0..12 { f.begin().await?; }
        let (continuation, nonce) = f.begin().await?;
        anyhow::ensure!(f.counts().await? == (0, 0));
        let mut anonymous = account_headers(); anonymous.remove(header::COOKIE);
        let login = accepted(authorize_page_inner(&f.context(), &anonymous, &continuation).await)?;
        anyhow::ensure!(login.status() == StatusCode::SEE_OTHER && login.headers()[header::LOCATION].to_str()?.starts_with(&format!("{FRONTEND}/login?return_to=")));
        anyhow::ensure!(f.counts().await? == (0, 0));
        let expiry: time::PrimitiveDateTime = sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id='preview-session'").fetch_one(&f.pool).await?;
        let code = f.approve(&continuation).await?;
        anyhow::ensure!(f.counts().await? == (1, 0));
        let token = f.finish(&code, &nonce).await?;
        anyhow::ensure!(f.granted(&token).await? && f.counts().await? == (1, 1));
        let stored: (String, String, bool) = sqlx::query_as("SELECT c.nonce_hash,c.code_hash,c.consumed_at IS NOT NULL FROM preview_auth_challenges c").fetch_one(&f.pool).await?;
        anyhow::ensure!(stored == (token_hash(nonce_parts(&nonce).1), token_hash(&code), true));
        anyhow::ensure!(sqlx::query_scalar::<_, String>("SELECT token_hash FROM preview_browser_grants").fetch_one(&f.pool).await? == token_hash(&token));
        let serialized: String = sqlx::query_scalar("SELECT jsonb_build_array((SELECT jsonb_agg(c) FROM preview_auth_challenges c),(SELECT jsonb_agg(g) FROM preview_browser_grants g))::text").fetch_one(&f.pool).await?;
        for raw in [nonce_parts(&nonce).1, code.as_str(), token.as_str(), ACCOUNT_TOKEN] { anyhow::ensure!(!serialized.contains(raw)); }
        anyhow::ensure!(sqlx::query_scalar::<_, time::PrimitiveDateTime>("SELECT expires_at FROM sessions WHERE id='preview-session'").fetch_one(&f.pool).await? == expiry);
        rejected(callback(&f.context(), callback_request(&code, &nonce), HOST).await, StatusCode::BAD_REQUEST)?;
        let decoded = decode_start(&f.context(), &continuation).map_err(|_| anyhow::anyhow!("continuation decode"))?;
        rejected(authorize_inner(&f.context(), &account_headers(), Approval { challenge: continuation, csrf: confirmation_token(SECRET, "preview-session", &decoded.challenge.id) }).await, StatusCode::BAD_REQUEST)?;
        anyhow::ensure!(f.counts().await? == (1, 1));
        Ok(())
    }.await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn confirmation_rejects_tamper_expiry_wrong_host_origin_csrf_and_session_confusion()
-> Result<()> {
    let f = Fixture::create(2).await?;
    let result = async {
        let (continuation, _) = f.begin().await?;
        let decoded =
            decode_start(&f.context(), &continuation).map_err(|_| anyhow::anyhow!("decode"))?;
        let csrf = confirmation_token(SECRET, "preview-session", &decoded.challenge.id);
        let mut expired =
            decode_start(&f.context(), &continuation).map_err(|_| anyhow::anyhow!("decode"))?;
        expired.expires_at = time::OffsetDateTime::now_utc().unix_timestamp() - 1;
        let expired = seal_start(SECRET, &expired).map_err(|_| anyhow::anyhow!("seal"))?;
        for token in [format!("x{continuation}"), expired] {
            rejected(
                authorize_page_inner(&f.context(), &account_headers(), &token).await,
                StatusCode::BAD_REQUEST,
            )?;
        }
        for (header_name, value) in [
            (header::HOST, "wrong.example.test"),
            (header::ORIGIN, "https://wrong.example.test"),
        ] {
            let mut headers = account_headers();
            headers.insert(header_name, value.parse()?);
            rejected(
                authorize_inner(
                    &f.context(),
                    &headers,
                    Approval {
                        challenge: continuation.clone(),
                        csrf: csrf.clone(),
                    },
                )
                .await,
                StatusCode::BAD_REQUEST,
            )?;
        }
        let mut duplicate = account_headers();
        duplicate.append(header::ORIGIN, FRONTEND.parse()?);
        rejected(
            authorize_inner(
                &f.context(),
                &duplicate,
                Approval {
                    challenge: continuation.clone(),
                    csrf: csrf.clone(),
                },
            )
            .await,
            StatusCode::BAD_REQUEST,
        )?;
        rejected(
            authorize_inner(
                &f.context(),
                &account_headers(),
                Approval {
                    challenge: continuation.clone(),
                    csrf: "wrong".into(),
                },
            )
            .await,
            StatusCode::FORBIDDEN,
        )?;
        let mut duplicate = account_headers();
        duplicate.append(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}={ACCOUNT_TOKEN}").parse()?,
        );
        rejected(
            authorize_page_inner(&f.context(), &duplicate, &continuation).await,
            StatusCode::BAD_REQUEST,
        )?;
        let mut bearer = account_headers();
        bearer.insert(header::AUTHORIZATION, "Bearer synthetic".parse()?);
        rejected(
            authorize_page_inner(&f.context(), &bearer, &continuation).await,
            StatusCode::BAD_REQUEST,
        )?;
        let mut other = account_headers();
        other.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}=other-synthetic-cookie").parse()?,
        );
        rejected(
            authorize_inner(
                &f.context(),
                &other,
                Approval {
                    challenge: continuation,
                    csrf,
                },
            )
            .await,
            StatusCode::FORBIDDEN,
        )?;
        anyhow::ensure!(f.counts().await? == (0, 0));
        Ok(())
    }
    .await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn callback_rejects_wrong_transport_nonce_host_and_expiry_without_consumption() -> Result<()>
{
    let f = Fixture::create(2).await?;
    let result = async {
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        for case in 0..10 {
            let mut request = callback_request(&code, &nonce);
            match case {
                0 => *request.method_mut() = Method::GET,
                1 => { request.headers_mut().insert(header::ORIGIN, "https://attacker.example.test".parse()?); },
                2 => *request.uri_mut() = format!("{CALLBACK_PATH}?code=forbidden").parse()?,
                3 => { request.headers_mut().insert(header::CONTENT_TYPE, "text/plain".parse()?); },
                4 => { request.headers_mut().insert(header::COOKIE, format!("{NONCE_COOKIE}-{}={}", nonce_parts(&nonce).0, random_token().unwrap()).parse()?); },
                5 => { request.headers_mut().append(header::COOKIE, nonce.parse()?); },
                6 => *request.body_mut() = Body::from(format!("code={code}&code={code}")),
                7 => *request.body_mut() = Body::from(format!("code={code}&challenge={}&extra=field", nonce_parts(&nonce).0)),
                // Another sign-in's challenge cannot redeem this code.
                8 => *request.body_mut() = Body::from(format!("code={code}&challenge={}", uuid::Uuid::new_v4())),
                _ => { request.headers_mut().insert(header::COOKIE, format!("{NONCE_COOKIE}={}", nonce_parts(&nonce).1).parse()?); },
            }
            rejected(callback(&f.context(), request, HOST).await, StatusCode::BAD_REQUEST)?;
        }
        rejected(callback(&f.context(), callback_request(&code, &nonce), "other-abcde-preview-org.preview.test").await, StatusCode::BAD_REQUEST)?;
        sqlx::query("UPDATE preview_auth_challenges SET code_expires_at=clock_timestamp()-interval '1 second'").execute(&f.pool).await?;
        rejected(callback(&f.context(), callback_request(&code, &nonce), HOST).await, StatusCode::BAD_REQUEST)?;
        sqlx::query("UPDATE preview_auth_challenges SET code_expires_at=LEAST(expires_at,clock_timestamp()+interval '30 seconds')").execute(&f.pool).await?;
        anyhow::ensure!(f.counts().await? == (1, 0) && sqlx::query_scalar::<_, bool>("SELECT consumed_at IS NULL FROM preview_auth_challenges").fetch_one(&f.pool).await?);
        let token = f.finish(&code, &nonce).await?;
        anyhow::ensure!(f.granted(&token).await?);
        sqlx::query("UPDATE preview_browser_grants SET created_at=clock_timestamp()-interval '2 hours'").execute(&f.pool).await?;
        anyhow::ensure!(f.granted(&token).await?, "an old grant remains valid with its live parent session");
        Ok(())
    }.await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn concurrent_callbacks_consume_once_and_reissue_the_same_scoped_grant() -> Result<()> {
    let f = Fixture::create(4).await?;
    // No wall-clock budget: under load these steps can outlast any fixed one
    // (#2315). Every wait in the handlers is bounded by the transaction's
    // lock timeout or the pool's acquire timeout, so a callback stuck behind
    // the other is refused instead of hanging, and a refusal that a retry
    // does not clear fails the test.
    let result = async {
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        let context = f.context();
        let (a, b) = tokio::join!(
            callback(&context, callback_request(&code, &nonce), HOST),
            callback(&context, callback_request(&code, &nonce), HOST)
        );
        let a = after_contention(a, &context, &code, &nonce).await;
        let b = after_contention(b, &context, &code, &nonce).await;
        anyhow::ensure!(a.is_ok() != b.is_ok());
        rejected(if a.is_err() { a } else { b }, StatusCode::BAD_REQUEST)?;
        anyhow::ensure!(f.counts().await? == (1, 1));
        // Concurrent tabs each get a fresh nonce of their own; neither replaces
        // the other's, and both reach the same scoped grant.
        let (one, nonce_one) = f.begin().await?;
        let (two, nonce_two) = f.begin().await?;
        anyhow::ensure!(nonce_one != nonce && nonce_two != nonce && nonce_one != nonce_two);
        let first = f.approve(&one).await?;
        let second = f.approve(&two).await?;
        rejected(
            callback(&context, callback_request(&first, &nonce_two), HOST).await,
            StatusCode::BAD_REQUEST,
        )?;
        let (a, b) = tokio::join!(
            callback(&context, callback_request(&first, &nonce_one), HOST),
            callback(&context, callback_request(&second, &nonce_two), HOST)
        );
        // A refused callback consumed nothing: its retry still succeeds.
        let a = after_contention(a, &context, &first, &nonce_one).await;
        let b = after_contention(b, &context, &second, &nonce_two).await;
        let a = response_cookie(&accepted(a)?, GRANT_COOKIE)?;
        let b = response_cookie(&accepted(b)?, GRANT_COOKIE)?;
        anyhow::ensure!(
            a == b && f.granted(&b).await? && f.granted(&a).await? && f.counts().await? == (3, 1)
        );
        Ok(())
    }
    .await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn repeated_browser_reopening_reuses_one_grant_without_exhausting_scope_quota() -> Result<()>
{
    let f = Fixture::create(2).await?;
    let result = async {
        let mut first = None;
        for _ in 0..12 {
            let (continuation, nonce) = f.begin().await?;
            let code = f.approve(&continuation).await?;
            let token = f.finish(&code, &nonce).await?;
            anyhow::ensure!(f.granted(&token).await?);
            if let Some(previous) = &first {
                anyhow::ensure!(&token == previous);
            } else {
                first = Some(token);
            }
            // Move the short-lived handoff clock forward without sleeping;
            // production cleanup removes these rows after five minutes.
            sqlx::query("DELETE FROM preview_auth_challenges WHERE consumed_at IS NOT NULL")
                .execute(&f.pool)
                .await?;
        }
        anyhow::ensure!(f.counts().await? == (0, 1));
        Ok(())
    }
    .await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn logout_disable_expiry_and_cross_user_cleanup_do_not_leave_preview_authority() -> Result<()>
{
    for mutation in [
        "DELETE FROM sessions WHERE id='preview-session'",
        "UPDATE users SET enabled=false WHERE id='preview-user'",
        "UPDATE sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id='preview-session'",
    ] {
        for before_callback in [true, false] {
            let f = Fixture::create(2).await?;
            let result = async {
                let (continuation, nonce) = f.begin().await?;
                let code = f.approve(&continuation).await?;
                let token = if before_callback {
                    None
                } else {
                    Some(f.finish(&code, &nonce).await?)
                };
                sqlx::query(mutation).execute(&f.pool).await?;
                if let Some(token) = token {
                    anyhow::ensure!(!f.granted(&token).await?);
                } else {
                    anyhow::ensure!(
                        callback(&f.context(), callback_request(&code, &nonce), HOST)
                            .await
                            .is_err()
                    );
                }
                anyhow::ensure!(
                    authorize_page_inner(&f.context(), &account_headers(), &continuation)
                        .await
                        .is_ok_and(|r| r.status() == StatusCode::SEE_OTHER)
                );
                Ok(())
            }
            .await;
            result.and(f.cleanup().await)?;
        }
    }
    let f = Fixture::create(1).await?;
    let result = async {
        sqlx::raw_sql("UPDATE sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id='other-session'; \
            INSERT INTO preview_auth_challenges(id,nonce_hash,client_hash,organization_id,environment_id,port_id,host,return_path,created_at,expires_at,session_id,code_hash,code_expires_at) VALUES('expired-other',repeat('a',64),repeat('b',64),'preview-org','abcde-preview-env','preview-port','app-abcde-preview-org.preview.test','/',clock_timestamp()-interval '6 minutes',clock_timestamp()-interval '2 minutes','other-session',repeat('c',64),clock_timestamp()-interval '3 minutes'); \
            INSERT INTO preview_browser_grants(token_hash,session_id,organization_id,environment_id,port_id,host,created_at) VALUES(repeat('d',64),'other-session','preview-org','abcde-preview-env','preview-port','app-abcde-preview-org.preview.test',clock_timestamp()-interval '2 hours');")
            .execute(&f.pool).await?;
        let (continuation, _) = f.begin().await?; f.approve(&continuation).await?;
        anyhow::ensure!(f.counts().await? == (1, 0));
        Ok(())
    }.await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn exact_port_host_and_current_audience_membership_are_revalidated() -> Result<()> {
    let f = Fixture::create(2).await?;
    let result = async {
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        let token = f.finish(&code, &nonce).await?;
        let (matched, mut target) = f.target().await?;
        let mut headers = HeaderMap::new(); headers.insert(header::COOKIE, format!("{GRANT_COOKIE}={token}").parse()?);
        anyhow::ensure!(accepted(grant_user(&f.context(), &headers, "other-abcde-preview-org.preview.test", &matched, &target).await)?.is_none());
        target.port_id = "other-port".into();
        anyhow::ensure!(accepted(grant_user(&f.context(), &headers, HOST, &matched, &target).await)?.is_none());
        let (_, target) = f.target().await?;
        // An account session cookie on a preview host was planted by another
        // preview; it neither authenticates nor blocks the grant.
        headers.append(header::COOKIE, format!("{SESSION_COOKIE_NAME}={ACCOUNT_TOKEN}").parse()?);
        anyhow::ensure!(accepted(grant_user(&f.context(), &headers, HOST, &matched, &target).await)?.is_some());
        sqlx::query("UPDATE environment_ports SET access='org_members' WHERE id='preview-port'").execute(&f.pool).await?;
        // Remove the creator shortcut so this assertion actually exercises
        // current organization-role authority, not creator access.
        sqlx::query("UPDATE environments SET created_by='other-user' WHERE id='abcde-preview-env'").execute(&f.pool).await?;
        anyhow::ensure!(f.granted(&token).await?);
        sqlx::query("DELETE FROM org_members WHERE id='preview-member'").execute(&f.pool).await?;
        anyhow::ensure!(!f.granted(&token).await?);
        sqlx::raw_sql("INSERT INTO org_members(id,org_id,user_id,role) VALUES('preview-member','preview-org','preview-user','viewer'); INSERT INTO environment_access(id,environment_id,user_id,permission,granted_by) VALUES('preview-access','abcde-preview-env','preview-user','viewer','other-user');").execute(&f.pool).await?;
        anyhow::ensure!(f.granted(&token).await?);
        sqlx::query("DELETE FROM environment_access WHERE id='preview-access'").execute(&f.pool).await?;
        anyhow::ensure!(!f.granted(&token).await?);
        sqlx::query("UPDATE environment_ports SET access='creator' WHERE id='preview-port'").execute(&f.pool).await?;
        sqlx::query("UPDATE environments SET created_by='preview-user' WHERE id='abcde-preview-env'").execute(&f.pool).await?;
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        sqlx::query("UPDATE environments SET created_by='other-user' WHERE id='abcde-preview-env'").execute(&f.pool).await?;
        rejected(callback(&f.context(), callback_request(&code, &nonce), HOST).await, StatusCode::FORBIDDEN)?;
        anyhow::ensure!(!f.granted(&token).await?);
        sqlx::raw_sql("DELETE FROM environment_ports WHERE id='preview-port'; INSERT INTO environment_ports(id,environment_id,port,label,access) VALUES('replacement-port','abcde-preview-env',3000,'app','creator');").execute(&f.pool).await?;
        anyhow::ensure!(!f.granted(&token).await?);
        rejected(callback(&f.context(), callback_request(&code, &nonce), HOST).await, StatusCode::BAD_REQUEST)?;
        // The existing environment and this shadow share org, first-five ID
        // prefix and port label. No ordering may select one arbitrarily.
        // The underscore fixture separately pins literal prefix matching;
        // this is a SQL lookup test, not permission for underscore DNS names.
        for id in ["abcde-shadow", "abcd_-literal"] {
            sqlx::query("INSERT INTO environments(id,org_id,created_by,type,name,preset_id,state,desired_state,project_spec) SELECT $1,org_id,created_by,type,name,preset_id,state,desired_state,project_spec FROM environments WHERE id='abcde-preview-env'")
                .bind(id).execute(&f.pool).await?;
            sqlx::query("INSERT INTO sandbox_environment_backend(environment_id,namespace,pod_ip,setup_complete) VALUES($1,'synthetic-preview','127.0.0.1',true)")
                .bind(id).execute(&f.pool).await?;
            sqlx::query("INSERT INTO environment_ports(id,environment_id,port,label,access) VALUES($1,$1,3000,'app','creator')")
                .bind(id).execute(&f.pool).await?;
        }
        rejected(
            super::super::resolve_preview_target(&f.pool, &matched)
                .await
                .map_err(Response::from),
            StatusCode::NOT_FOUND,
        )?;
        let literal = PreviewHostMatch { org_id: matched.org_id.clone(), label: "app".into(), env_prefix: "abcd_".into() };
        let resolved = accepted(
            super::super::resolve_preview_target(&f.pool, &literal)
                .await
                .map_err(Response::from),
        )?;
        anyhow::ensure!(resolved.env_id == "abcd_-literal" && resolved.port_id == "abcd_-literal");
        Ok(())
    }.await;
    result.and(f.cleanup().await)
}

// Removing a member deletes only their membership row. Their environment's
// creator column and any environment grant stay behind, so neither may keep
// the preview open (#3254).
#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn removed_creator_loses_creator_and_member_preview_access() -> Result<()> {
    let f = Fixture::create(2).await?;
    let result = async {
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        let token = f.finish(&code, &nonce).await?;
        anyhow::ensure!(f.granted(&token).await?);
        sqlx::raw_sql("DELETE FROM org_members WHERE id='preview-member'; INSERT INTO environment_access(id,environment_id,user_id,permission,granted_by) VALUES('preview-access','abcde-preview-env','preview-user','viewer','other-user');").execute(&f.pool).await?;
        anyhow::ensure!(!f.granted(&token).await?, "creator access outlived the removal");
        sqlx::query("UPDATE environment_ports SET access='org_members' WHERE id='preview-port'").execute(&f.pool).await?;
        anyhow::ensure!(!f.granted(&token).await?, "an old grant outlived the removal");
        // A re-added viewer is a current member again: the grant and the
        // creator shortcut apply once more.
        sqlx::query("INSERT INTO org_members(id,org_id,user_id,role) VALUES('preview-member','preview-org','preview-user','viewer')").execute(&f.pool).await?;
        anyhow::ensure!(f.granted(&token).await?);
        sqlx::query("UPDATE environment_ports SET access='creator' WHERE id='preview-port'").execute(&f.pool).await?;
        anyhow::ensure!(f.granted(&token).await?);
        Ok(())
    }.await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn removed_creator_proxy_requests_are_refused_for_old_grants_and_bearers() -> Result<()> {
    // The proxy decides every request itself: a grant issued before the
    // creator's removal, and an organization-free Bearer credential such as
    // an OIDC access token, stop opening the creator port once the creator
    // is no longer a member (#3254).
    let f = Fixture::create(2).await?;
    let result = async {
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        let token = f.finish(&code, &nonce).await?;
        let bearer = |user_id: &str| AuthUser {
            user_id: user_id.to_string(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let no_cookie = HeaderMap::new();
        anyhow::ensure!(f.proxied_with_grant(&token).await? == StatusCode::OK);
        anyhow::ensure!(f.proxied_as(&bearer("preview-user"), &no_cookie).await? == StatusCode::OK);
        anyhow::ensure!(
            f.proxied_as(&bearer("other-user"), &no_cookie).await? == StatusCode::FORBIDDEN,
            "a member who did not create the environment opened its creator port"
        );

        sqlx::query("DELETE FROM org_members WHERE id = 'preview-member'")
            .execute(&f.pool)
            .await?;
        anyhow::ensure!(
            f.proxied_with_grant(&token).await? == StatusCode::FORBIDDEN,
            "a grant issued before the removal still opened the creator port"
        );
        anyhow::ensure!(
            f.proxied_as(&bearer("preview-user"), &no_cookie).await? == StatusCode::FORBIDDEN,
            "a removed creator's Bearer credential still opened the creator port"
        );

        // Re-added as a member, the creator reaches the port again.
        sqlx::query("INSERT INTO org_members(id,org_id,user_id,role) VALUES('preview-member','preview-org','preview-user','viewer')")
            .execute(&f.pool)
            .await?;
        anyhow::ensure!(f.proxied_with_grant(&token).await? == StatusCode::OK);
        anyhow::ensure!(f.proxied_as(&bearer("preview-user"), &no_cookie).await? == StatusCode::OK);
        Ok(())
    }
    .await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn an_organization_being_deleted_opens_no_preview() -> Result<()> {
    // AUTH-POLICY.md, #3586: a preview with a caller to check is refused once
    // its organization's deletion has started or failed, and the reason
    // reaches only a caller the access check admits. A public one has no
    // caller to check, so the proxy refuses every request to it.
    let f = Fixture::create(2).await?;
    let result = async {
        let user = |user_id: &str| AuthUser {
            user_id: user_id.to_string(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let no_cookie = HeaderMap::new();
        let mut navigation = HeaderMap::new();
        navigation.insert("sec-fetch-mode", "navigate".parse()?);
        navigation.insert("sec-fetch-dest", "document".parse()?);
        sqlx::query("UPDATE environment_ports SET access='org_members' WHERE id='preview-port'")
            .execute(&f.pool)
            .await?;
        anyhow::ensure!(f.proxied_as(&user("preview-user"), &no_cookie).await? == StatusCode::OK);
        anyhow::ensure!(f.target().await?.1.org_admits_streams);
        for (deletion, failure) in [("deleting", None), ("delete_failed", Some("synthetic_failure"))] {
            sqlx::query("UPDATE organizations SET deletion_state=$1, deletion_generation=1, deletion_operation_id='synthetic-operation', deletion_workflow_id='synthetic-workflow', deletion_requested_at=NOW(), deletion_phase='synthetic_phase', deletion_failure_code=$2 WHERE id='preview-org'")
                .bind(deletion)
                .bind(failure)
                .execute(&f.pool)
                .await?;
            for access in ["org_members", "creator"] {
                sqlx::query("UPDATE environment_ports SET access=$1 WHERE id='preview-port'")
                    .bind(access)
                    .execute(&f.pool)
                    .await?;
                anyhow::ensure!(
                    f.proxied_message(&user("preview-user")).await?
                        == Some(codewire_server_core::org::ORGANIZATION_DELETING.to_string()),
                    "{deletion}: the member opened a {access} preview"
                );
                let stranger = f.proxied_message(&user("stranger-user")).await?;
                anyhow::ensure!(
                    stranger.as_deref().is_some_and(|message| !message.contains("deleted")),
                    "{deletion}: a stranger's {access} answer was {stranger:?}"
                );
                // A browser opening it is shown why, in the page's words
                // (#5677); a stranger still sees only that access is denied.
                let member_page = f.proxied_body(&user("preview-user"), &navigation).await?;
                anyhow::ensure!(
                    member_page.as_deref().is_some_and(|page| page.contains("<h1 id=\"preview-denied-title\" class=\"cw-page-title\">Preview unavailable</h1>")
                        && page.contains("This organization is being deleted, so its Sandboxes' previews can't open.")),
                    "{deletion}: the member's {access} page was {member_page:?}"
                );
                let stranger_page = f.proxied_body(&user("stranger-user"), &navigation).await?;
                anyhow::ensure!(
                    stranger_page.as_deref().is_some_and(|page| page.contains(">Preview access denied</h1>") && !page.contains("deleted")),
                    "{deletion}: a stranger's {access} page was {stranger_page:?}"
                );
            }
            sqlx::query("UPDATE environment_ports SET access='public' WHERE id='preview-port'")
                .execute(&f.pool)
                .await?;
            anyhow::ensure!(
                !f.target().await?.1.org_admits_streams,
                "{deletion}: the proxy would open a public preview"
            );
            let page = organization_deleting(&f.context(), &Method::GET, &navigation);
            let page = axum::body::to_bytes(page.into_body(), 64 * 1024).await?;
            anyhow::ensure!(
                String::from_utf8(page.to_vec())?.contains(
                    "This organization is being deleted, so its Sandboxes' previews can't open."
                ),
                "{deletion}: a public preview's visitor wasn't told why"
            );
            let refused = organization_deleting(&f.context(), &Method::GET, &no_cookie);
            anyhow::ensure!(refused.status() == StatusCode::FORBIDDEN);
        }
        Ok(())
    }
    .await;
    result.and(f.cleanup().await)
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL"]
async fn preview_websocket_enforces_auth_origin_and_tears_down_on_revocation_or_policy_change()
-> Result<()> {
    use super::super::websocket::{RevalidationAuth, TeardownReason, revalidate_session};
    use crate::api::test_state;
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let f = Fixture::create(4).await?;
    let result = async {
        // Mint a real preview browser grant for preview-user on preview-port.
        let (continuation, nonce) = f.begin().await?;
        let code = f.approve(&continuation).await?;
        let grant_token = f.finish(&code, &nonce).await?;

        // Start a real WebSocket echo server on loopback and bind preview-port to it.
        let backend_listener = TcpListener::bind("127.0.0.1:0").await?;
        let backend_port = backend_listener.local_addr()?.port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = backend_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Text(text) = msg
                            && ws.send(Message::Text(format!("ok:{text}").into())).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        sqlx::query("UPDATE environment_ports SET port=$1 WHERE id='preview-port'")
            .bind(i32::from(backend_port))
            .execute(&f.pool)
            .await?;

        let mut state = test_state::offline(f.pool.clone()).await;
        state.session_secret = SECRET.to_owned();
        state.org_slugs = std::sync::Arc::new(super::super::OrgSlugCache::new(Duration::ZERO));
        let app = super::super::mount_outside(axum::Router::new(), state.clone());
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy_listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, app).await;
        });

        let ws_request = |cookie: Option<&str>, origin: Option<&str>, fetch_site: Option<&str>| {
            let mut req = format!("ws://{proxy_addr}/hmr").into_client_request().unwrap();
            req.headers_mut()
                .insert(header::HOST, HeaderValue::from_static(HOST));
            if let Some(cookie) = cookie {
                req.headers_mut()
                    .insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
            }
            if let Some(origin) = origin {
                req.headers_mut()
                    .insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
            }
            if let Some(site) = fetch_site {
                req.headers_mut()
                    .insert("sec-fetch-site", HeaderValue::from_str(site).unwrap());
            }
            req
        };

        // 1. Unauthenticated WebSocket on private preview fails closed with 401 (never 303).
        let unauth = tokio_tungstenite::connect_async(ws_request(None, None, None))
            .await
            .unwrap_err();
        match unauth {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                anyhow::ensure!(resp.status() == StatusCode::UNAUTHORIZED);
                anyhow::ensure!(
                    resp.headers().get(header::WWW_AUTHENTICATE)
                        == Some(&HeaderValue::from_static(
                            r#"Bearer realm="Codewire preview""#
                        ))
                );
            }
            other => anyhow::bail!("expected 401 for unauthenticated ws, got {other:?}"),
        }

        // 2. Cookie-authenticated WebSocket without exact Origin or from another preview is 403.
        let grant_cookie = format!("{GRANT_COOKIE}={grant_token}");
        for (origin, site) in [
            (None, None),
            (Some("https://other-abcde-preview-org.preview.test"), Some("same-site")),
            (Some("https://evil.example"), Some("cross-site")),
        ] {
            let denied = tokio_tungstenite::connect_async(ws_request(
                Some(&grant_cookie),
                origin,
                site,
            ))
            .await
            .unwrap_err();
            match denied {
                tokio_tungstenite::tungstenite::Error::Http(resp) => {
                    anyhow::ensure!(resp.status() == StatusCode::FORBIDDEN);
                }
                other => anyhow::bail!("expected 403 for CSWSH origin check, got {other:?}"),
            }
        }

        // 3. Cookie-authenticated WebSocket with exact Origin + same-origin succeeds.
        let expected_origin = format!("https://{HOST}");
        let (mut ws, resp) = tokio_tungstenite::connect_async(ws_request(
            Some(&grant_cookie),
            Some(&expected_origin),
            Some("same-origin"),
        ))
        .await?;
        anyhow::ensure!(resp.status() == StatusCode::SWITCHING_PROTOCOLS);
        anyhow::ensure!(resp.headers()[header::CACHE_CONTROL] == "private, no-store");
        ws.send(Message::Text("ping".into())).await?;
        anyhow::ensure!(ws.next().await.unwrap()? == Message::Text("ok:ping".into()));

        // 4. Revalidation passes while live, then fails on session expiry, logout,
        //    policy tightening, and port deletion.
        let (matched, target) = f.target().await?;
        let auth = RevalidationAuth::Grant {
            token_hash: token_hash(&grant_token),
        };
        anyhow::ensure!(
            revalidate_session(&state, &matched, &target, HOST, &auth)
                .await
                .is_ok()
        );

        // Public -> creator transition tears down previously public WebSocket.
        anyhow::ensure!(
            revalidate_session(&state, &matched, &target, HOST, &RevalidationAuth::Public).await
                == Err(TeardownReason::PolicyChanged)
        );

        // Session expiry tears down cookie-authenticated WebSocket.
        sqlx::query("UPDATE sessions SET expires_at = clock_timestamp() - interval '1 second' WHERE id='preview-session'")
            .execute(&f.pool)
            .await?;
        anyhow::ensure!(
            revalidate_session(&state, &matched, &target, HOST, &auth).await
                == Err(TeardownReason::SessionRevoked)
        );
        sqlx::query("UPDATE sessions SET expires_at = clock_timestamp() + interval '1 hour' WHERE id='preview-session'")
            .execute(&f.pool)
            .await?;
        anyhow::ensure!(
            revalidate_session(&state, &matched, &target, HOST, &auth)
                .await
                .is_ok()
        );

        // Deleting the port and notifying live signals tears down the open WebSocket immediately.
        sqlx::query("UPDATE environment_ports SET deletion_requested_at = NOW() WHERE id='preview-port'")
            .execute(&f.pool)
            .await?;
        state.live.notify(
            crate::api::live::PREVIEW_TARGET_CHANGES_CHANNEL,
            "preview-org:abcde-preview-env",
        );
        let closed = tokio::time::timeout(Duration::from_secs(2), ws.next()).await?;
        anyhow::ensure!(
            matches!(closed, None | Some(Err(_)) | Some(Ok(Message::Close(_)))),
            "expected open preview websocket to tear down on port deletion, got {closed:?}"
        );

        server.abort();
        Ok(())
    }
    .await;
    result.and(f.cleanup().await)
}
