//! Real restricted PostgreSQL tests for #6367:
//! 1. Ten hosted Sandboxes on one profile sending concurrent Claude and Codex
//!    requests across expiry commit exactly one `platform_credential_refresh_attempts`
//!    row per credential, never replay a rotated refresh token, and never fail
//!    with a sign-in prompt.
//! 2. Hosted interception across suspend/hibernate re-admits a fresh epoch on
//!    a new Pod UID, answers expired-placeholder managed refreshes cleanly,
//!    refreshes an expired real token on the first proxied request after resume,
//!    and refuses a credential revoked while suspended before any upstream send.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, ensure};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use codewire_access::{
    CODEX_MANAGED_REFRESH_TOKEN, CapabilitySlot, CredentialAuthKind, CredentialPlaceholder,
    CredentialStatus, EnvironmentAccessBinding, EnvironmentId, ProviderId, REFUSAL_HEADER,
    builtin_provider_catalog, managed_claude_refresh_token,
};
use codewire_daemon_proto::codewire::bridge::v1::{CredentialBridgeRequest, CredentialHttpHeader};
use codewire_platform_credentials::{CredentialRegistration, OAuthRefreshState};
use codewire_protected_store::ProtectedValue;
use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Barrier;
use uuid::Uuid;

use super::claude_sign_in::{SCOPES, sign_in_material, sign_in_registration};
use super::*;
use crate::provider_oauth::{OPENAI_AUTH_HOST, OPENAI_TOKEN_PATH};
use crate::{
    BrokerUpstreamError, BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport,
    OpenAiBroker,
};

const CLAUDE_TOKEN_ROUTE: &str = "claude-oauth-token";
const OPENAI_ROUTE: &str = "openai-api";

const CLAUDE_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
const CLAUDE_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
const CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const CODEX_RESPONSES_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
const CODEX_ACCOUNT: &str = "account-hosted-6367";
const CLAUDE_REFRESH_FIXTURE: &str = include_str!(
    "../../../../codewire-access/tests/fixtures/claude-oauth-token/refresh-request.json"
);
const CODEX_REFRESH_FIXTURE: &str = include_str!(
    "../../../../codewire-access/tests/fixtures/codex-oauth-token/refresh-request.json"
);

fn jwt(claims: &Value) -> String {
    let encode =
        |value: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
    format!(
        "{}.{}.synthetic-sig",
        encode(&json!({ "alg": "RS256" })),
        encode(claims),
    )
}

fn codex_id_token() -> String {
    jwt(&json!({
        "email": "hosted-6367@example.invalid",
        "https://api.openai.com/auth": {
            "chatgpt_account_id": CODEX_ACCOUNT,
            "chatgpt_plan_type": "plus",
            "chatgpt_user_id": "user-hosted-6367",
        }
    }))
}

fn codex_material(label: &str, expires_in: u64) -> Result<ProtectedValue> {
    let now = unix_now()?;
    let bytes = json!({
        "version": 1,
        "access_token": jwt(&json!({
            "iat": now.saturating_sub(3_600),
            "exp": now + expires_in,
            "label": label,
        })),
        "refresh_token": format!("synthetic-codex-refresh-{label}"),
        "id_token": codex_id_token(),
        "account_id": CODEX_ACCOUNT,
        "fedramp": false,
        "refreshed_at_unix": now.saturating_sub(3_600),
    })
    .to_string()
    .into_bytes();
    Ok(ProtectedValue::new(bytes)?)
}

fn codex_registration(name: &str) -> CredentialRegistration {
    CredentialRegistration {
        provider: ProviderId::parse("openai").unwrap(),
        authentication_kind: CredentialAuthKind::OAuth,
        display_name: name.into(),
        account_hint: Some("hosted-6367@example.invalid".into()),
        expires_at_unix: None,
    }
}

struct ProviderState {
    claude_valid_refresh: String,
    claude_rotated_access: String,
    claude_refreshes: usize,
    claude_duplicate_refreshes: usize,
    claude_bearers: Vec<String>,
    codex_valid_refresh: String,
    codex_rotated_access: String,
    codex_refreshes: usize,
    codex_duplicate_refreshes: usize,
    codex_bearers: Vec<String>,
}

/// Synthetic upstream enforcing single-use rotating refresh tokens for both
/// Claude and Codex. Presenting a consumed refresh token returns `invalid_grant`.
struct SingleUseRotatingProvider {
    state: Mutex<ProviderState>,
}

impl SingleUseRotatingProvider {
    fn new(claude_label: &str, codex_label: &str) -> Result<Arc<Self>> {
        let now = unix_now()?;
        Ok(Arc::new(Self {
            state: Mutex::new(ProviderState {
                claude_valid_refresh: format!("synthetic-refresh-{claude_label}"),
                claude_rotated_access: format!("synthetic-claude-access-rotated-{claude_label}"),
                claude_refreshes: 0,
                claude_duplicate_refreshes: 0,
                claude_bearers: Vec::new(),
                codex_valid_refresh: format!("synthetic-codex-refresh-{codex_label}"),
                codex_rotated_access: jwt(&json!({
                    "iat": now,
                    "exp": now + 7_200,
                    "label": format!("rotated-{codex_label}"),
                })),
                codex_refreshes: 0,
                codex_duplicate_refreshes: 0,
                codex_bearers: Vec::new(),
            }),
        }))
    }
}

fn json_response(status: StatusCode, body: Value) -> BrokerUpstreamResponse {
    BrokerUpstreamResponse::new(
        status,
        HeaderMap::from_iter([(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )]),
        Box::pin(futures::stream::once(async move {
            Ok(Bytes::from(serde_json::to_vec(&body).unwrap()))
        })),
    )
}

#[async_trait]
impl BrokerUpstreamTransport for Arc<SingleUseRotatingProvider> {
    async fn execute(
        &self,
        request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        let (method, target, headers, body) = request.into_parts();
        if method == Method::POST && target.as_str() == CLAUDE_TOKEN_URL {
            // Brief yield so concurrent Sandboxes contend on the DB refresh row.
            tokio::time::sleep(Duration::from_millis(15)).await;
            let payload: Value =
                serde_json::from_slice(&body).map_err(|_| BrokerUpstreamError::Protocol)?;
            let presented = payload["refresh_token"].as_str().unwrap_or("");
            let mut state = self.state.lock().unwrap();
            if presented != state.claude_valid_refresh {
                state.claude_duplicate_refreshes += 1;
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "refresh token rotated" }),
                ));
            }
            state.claude_refreshes += 1;
            let next_refresh = format!(
                "synthetic-claude-refresh-gen-{}",
                state.claude_refreshes + 1
            );
            state.claude_valid_refresh = next_refresh.clone();
            let access = state.claude_rotated_access.clone();
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "token_type": "Bearer",
                    "access_token": access,
                    "refresh_token": next_refresh,
                    "expires_in": 28_800,
                    "scope": SCOPES,
                }),
            ));
        }
        if method == Method::POST && target.as_str() == CODEX_TOKEN_URL {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let payload: Value =
                serde_json::from_slice(&body).map_err(|_| BrokerUpstreamError::Protocol)?;
            let presented = payload["refresh_token"].as_str().unwrap_or("");
            let mut state = self.state.lock().unwrap();
            if presented != state.codex_valid_refresh {
                state.codex_duplicate_refreshes += 1;
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "refresh token rotated" }),
                ));
            }
            state.codex_refreshes += 1;
            let next_refresh = format!("synthetic-codex-refresh-gen-{}", state.codex_refreshes + 1);
            state.codex_valid_refresh = next_refresh.clone();
            let access = state.codex_rotated_access.clone();
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "token_type": "Bearer",
                    "access_token": access,
                    "refresh_token": next_refresh,
                    "id_token": codex_id_token(),
                    "expires_in": 7_200,
                }),
            ));
        }
        if method == Method::POST && target.as_str() == CLAUDE_MESSAGES_URL {
            let bearer = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or(BrokerUpstreamError::Protocol)?;
            self.state
                .lock()
                .unwrap()
                .claude_bearers
                .push(bearer.to_owned());
            return Ok(json_response(StatusCode::OK, json!({ "type": "message" })));
        }
        if method == Method::POST && target.as_str() == CODEX_RESPONSES_URL {
            let bearer = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or(BrokerUpstreamError::Protocol)?;
            self.state
                .lock()
                .unwrap()
                .codex_bearers
                .push(bearer.to_owned());
            return Ok(json_response(StatusCode::OK, json!({ "id": "resp_ok" })));
        }
        Err(BrokerUpstreamError::DestinationDenied)
    }
}

fn header(name: &str, value: &str) -> CredentialHttpHeader {
    CredentialHttpHeader {
        name: name.to_owned(),
        value: value.as_bytes().to_vec(),
    }
}

fn claude_messages_request(placeholder: &str) -> CredentialBridgeRequest {
    CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        capability_slot: "anthropic".into(),
        route: "anthropic-api".into(),
        method: "POST".into(),
        path: "/v1/messages".into(),
        query: String::new(),
        headers: vec![
            header("content-type", "application/json"),
            header("anthropic-version", "2023-06-01"),
            header("authorization", &format!("Bearer {placeholder}")),
        ],
        body: br#"{"model":"synthetic","max_tokens":1,"messages":[]}"#.to_vec(),
        intercepted_host: "api.anthropic.com".into(),
        destination_ip: String::new(),
        streamed_body: false,
        intercept_decision: Vec::new(),
    }
}

fn claude_managed_refresh_request(nonce: [u8; 16]) -> CredentialBridgeRequest {
    let mut body: Value = serde_json::from_str(CLAUDE_REFRESH_FIXTURE).unwrap();
    body["refresh_token"] = Value::String(managed_claude_refresh_token(nonce));
    CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        capability_slot: "anthropic".into(),
        route: CLAUDE_TOKEN_ROUTE.into(),
        method: "POST".into(),
        path: "/v1/oauth/token".into(),
        query: String::new(),
        headers: vec![header("content-type", "application/json")],
        body: serde_json::to_vec(&body).unwrap(),
        intercepted_host: "platform.claude.com".into(),
        destination_ip: String::new(),
        streamed_body: false,
        intercept_decision: Vec::new(),
    }
}

fn codex_responses_request(placeholder: &str) -> CredentialBridgeRequest {
    CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        capability_slot: "codex".into(),
        route: OPENAI_ROUTE.into(),
        method: "POST".into(),
        path: "/backend-api/codex/responses".into(),
        query: String::new(),
        headers: vec![
            header("content-type", "application/json"),
            header("authorization", &format!("Bearer {placeholder}")),
        ],
        body: br#"{"model":"synthetic","input":"hi"}"#.to_vec(),
        intercepted_host: "chatgpt.com".into(),
        destination_ip: String::new(),
        streamed_body: false,
        intercept_decision: Vec::new(),
    }
}

fn codex_managed_refresh_request() -> CredentialBridgeRequest {
    let mut body: Value = serde_json::from_str(CODEX_REFRESH_FIXTURE).unwrap();
    body["refresh_token"] = Value::String(CODEX_MANAGED_REFRESH_TOKEN.to_owned());
    CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        capability_slot: "codex".into(),
        route: OPENAI_ROUTE.into(),
        method: "POST".into(),
        path: OPENAI_TOKEN_PATH.into(),
        query: String::new(),
        headers: vec![header("content-type", "application/json")],
        body: serde_json::to_vec(&body).unwrap(),
        intercepted_host: OPENAI_AUTH_HOST.into(),
        destination_ip: String::new(),
        streamed_body: false,
        intercept_decision: Vec::new(),
    }
}

async fn collect_response(response: crate::BrokerHttpResponse) -> (StatusCode, HeaderMap, Vec<u8>) {
    let (status, headers, mut body) = response.into_parts();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    (status, headers, bytes)
}

/// Admits a fresh hosted bridge epoch for `environment_id` on a new Pod UID
/// (simulating either a distinct Sandbox or a post-hibernate Pod restore).
async fn admit_sandbox_epoch(
    f: &Fixture,
    environment_id: &EnvironmentId,
    authorized_credentials: &[codewire_access::CredentialId],
    provider: Arc<SingleUseRotatingProvider>,
) -> Result<(
    PgPool,
    Arc<OpenAiBroker<Adapter, Arc<SingleUseRotatingProvider>>>,
)> {
    let (pool, _) = f.db.broker_pool().await?;
    let store = Arc::new(PlatformCredentialStore::new(
        pool.clone(),
        f.provider.clone(),
        builtin_provider_catalog(),
    ));
    let mut runtime_session = session();
    runtime_session.context = f.context.clone();
    runtime_session.context.environment_id = environment_id.clone();
    runtime_session.context.authorized_credentials.clear();
    for id in authorized_credentials {
        runtime_session
            .context
            .authorized_credentials
            .insert(id.clone());
    }
    runtime_session.workspace_mut().uid = Uuid::new_v4();
    runtime_session.relay_mut().uid = Uuid::new_v4();
    let authority = Arc::new(SyntheticAuthority::new(runtime_session));
    let adapter = Adapter {
        material: Some(EpochMaterialCache::new()),
        decision: Some(EpochDecision::new()),
        placeholders: Some(EpochPlaceholders::default()),
        ..Adapter::connect(
            authority,
            store,
            profiles(pool.clone(), builtin_provider_catalog()),
        )
        .await?
    };
    adapter.admit_authority().await?;
    let broker = Arc::new(OpenAiBroker::new(adapter, provider)?.paired_with_front_door());
    Ok((pool, broker))
}

async fn committed_refresh_attempts(
    pool: &PgPool,
    credential_id: &codewire_access::CredentialId,
) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM platform_credential_refresh_attempts \
         WHERE credential_id = $1 AND state = 'committed'",
    )
    .bind(credential_id.as_str())
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn ten_sandboxes_on_one_profile_refresh_claude_and_codex_once_across_expiry() -> Result<()> {
    const SANDBOX_COUNT: usize = 10;

    let f = Fixture::create_for_bridge().await?;
    let result = async {
        // Store one expiring Claude sign-in and one expiring Codex OAuth sign-in
        // (60s left, inside ACCESS_TOKEN_REFRESH_WINDOW_SECONDS).
        let claude = f
            .store
            .create(
                &f.owner,
                sign_in_registration("fleet-claude"),
                &sign_in_material("fleet1", 60, 3_600, None),
            )
            .await?;
        let codex = f
            .store
            .create(
                &f.owner,
                codex_registration("fleet-codex"),
                &codex_material("fleet1", 60)?,
            )
            .await?;

        let manager = profiles(f.db.pool.clone(), builtin_provider_catalog());
        let shared_profile = manager
            .update(
                &f.owner,
                &f.profile.id,
                f.profile.revision,
                BTreeMap::from([
                    (CapabilitySlot::anthropic(), claude.metadata.id.clone()),
                    (CapabilitySlot::codex(), codex.metadata.id.clone()),
                ]),
            )
            .await?;

        let org_id = f
            .context
            .organization_id
            .as_ref()
            .expect("fixture org")
            .as_str();
        let authorized = vec![claude.metadata.id.clone(), codex.metadata.id.clone()];
        let provider = SingleUseRotatingProvider::new("fleet1", "fleet1")?;

        // Bind 10 distinct Sandboxes to the one shared profile, each with its
        // own environment row, binding, placeholder key, DB pool, and front door.
        let mut pools = Vec::with_capacity(SANDBOX_COUNT);
        let mut sandboxes = Vec::with_capacity(SANDBOX_COUNT);
        for idx in 0..SANDBOX_COUNT {
            let env_id = if idx == 0 {
                f.context.environment_id.clone()
            } else {
                let id = EnvironmentId::parse(Uuid::new_v4().to_string())?;
                sqlx::query(
                    "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,\
                     desired_state,environment_operation_generation,project_spec) \
                     VALUES ($3,$1,$2,'sandbox','synthetic-preset','running','started',7,\
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
                )
                .bind(org_id)
                .bind(f.owner.id().as_str())
                .bind(id.as_str())
                .execute(&f.db.pool)
                .await?;
                let mut sb_ctx = f.context.clone();
                sb_ctx.environment_id = id.clone();
                sb_ctx
                    .authorized_credentials
                    .insert(claude.metadata.id.clone());
                sb_ctx
                    .authorized_credentials
                    .insert(codex.metadata.id.clone());
                manager
                    .create_binding(
                        &sb_ctx,
                        EnvironmentAccessBinding {
                            environment_id: id.clone(),
                            profile_id: shared_profile.id.clone(),
                            profile_revision: shared_profile.revision,
                        },
                        &codewire_platform_credentials::PersonalConfirmation::SignIn(
                            sb_ctx.user_id.clone(),
                        ),
                    )
                    .await?;
                id
            };

            let key = f.store.environment_placeholder_key(&env_id).await?;
            let claude_placeholder =
                CredentialPlaceholder::derive(&key, &env_id, &CapabilitySlot::anthropic())
                    .as_str()
                    .to_owned();
            let codex_placeholder =
                CredentialPlaceholder::derive(&key, &env_id, &CapabilitySlot::codex())
                    .as_str()
                    .to_owned();
            let (pool, broker) =
                admit_sandbox_epoch(&f, &env_id, &authorized, Arc::clone(&provider)).await?;
            pools.push(pool);
            sandboxes.push((broker, claude_placeholder, codex_placeholder));
        }

        let barrier = Arc::new(Barrier::new(SANDBOX_COUNT));
        let mut tasks = Vec::with_capacity(SANDBOX_COUNT);
        for (idx, (broker, claude_placeholder, codex_placeholder)) in
            sandboxes.into_iter().enumerate()
        {
            let barrier = Arc::clone(&barrier);
            tasks.push(spawn(async move {
                barrier.wait().await;
                for wave in 0..2u8 {
                    let (status, _, _) = collect_response(
                        broker
                            .execute_front_door(claude_messages_request(&claude_placeholder))
                            .await?,
                    )
                    .await;
                    ensure!(status == StatusCode::OK, "sandbox {idx} claude wave {wave}");

                    let (status, _, body) = collect_response(
                        broker
                            .execute_front_door(claude_managed_refresh_request([idx as u8; 16]))
                            .await?,
                    )
                    .await;
                    ensure!(
                        status == StatusCode::OK,
                        "sandbox {idx} claude refresh wave {wave}"
                    );
                    let parsed: Value = serde_json::from_slice(&body)?;
                    ensure!(
                        parsed["access_token"].as_str()
                            == Some(format!("sk-ant-oat01-{claude_placeholder}").as_str())
                    );

                    let (status, _, _) = collect_response(
                        broker
                            .execute_front_door(codex_responses_request(&codex_placeholder))
                            .await?,
                    )
                    .await;
                    ensure!(status == StatusCode::OK, "sandbox {idx} codex wave {wave}");

                    let (status, _, body) = collect_response(
                        broker
                            .execute_front_door(codex_managed_refresh_request())
                            .await?,
                    )
                    .await;
                    ensure!(
                        status == StatusCode::OK,
                        "sandbox {idx} codex refresh wave {wave}"
                    );
                    let parsed: Value = serde_json::from_slice(&body)?;
                    ensure!(parsed["access_token"].as_str() == Some(codex_placeholder.as_str()));
                }
                Ok::<_, anyhow::Error>(())
            }));
        }

        for task in tasks {
            finish_task(task).await??;
        }
        for pool in pools {
            pool.close().await;
        }

        // Exactly one upstream refresh per credential, zero duplicate refresh
        // token replays, and every Sandbox's proxied traffic used generation 2.
        {
            let state = provider.state.lock().unwrap();
            ensure!(
                state.claude_refreshes == 1,
                "expected 1 Claude refresh, got {}",
                state.claude_refreshes
            );
            ensure!(state.claude_duplicate_refreshes == 0);
            ensure!(state.claude_bearers.len() == SANDBOX_COUNT * 2);
            ensure!(
                state
                    .claude_bearers
                    .iter()
                    .all(|b| b == &state.claude_rotated_access)
            );
            ensure!(
                state.codex_refreshes == 1,
                "expected 1 Codex refresh, got {}",
                state.codex_refreshes
            );
            ensure!(state.codex_duplicate_refreshes == 0);
            ensure!(state.codex_bearers.len() == SANDBOX_COUNT * 2);
            ensure!(
                state
                    .codex_bearers
                    .iter()
                    .all(|b| b == &state.codex_rotated_access)
            );
        }

        // Exactly one committed refresh_attempts row and one generation step
        // per credential in PostgreSQL.
        for record in [&claude, &codex] {
            ensure!(committed_refresh_attempts(&f.db.pool, &record.metadata.id).await? == 1);
            let current = f.store.record(&f.owner, &record.metadata.id).await?;
            ensure!(current.metadata.status == CredentialStatus::Active);
            ensure!(current.version.material_generation == record.version.material_generation + 1);
            ensure!(
                f.store
                    .current_oauth_refresh_attempt(&f.owner, &record.metadata.id)
                    .await?
                    .is_some_and(|attempt| attempt.state == OAuthRefreshState::Committed)
            );
        }
        Ok(())
    }
    .await;
    f.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn interception_across_suspend_and_hibernate_refreshes_and_honors_revocation() -> Result<()> {
    let f = Fixture::create_for_bridge().await?;
    let result = async {
        let env_id = f.context.environment_id.clone();
        let manager = profiles(f.db.pool.clone(), builtin_provider_catalog());

        // 1. Hibernate longer than access token's life: pre-sleep placeholders
        //    exist, epoch 1 closes, epoch 2 re-admits on a new Pod UID, and
        //    Claude Code + Codex managed placeholder refreshes succeed cleanly.
        let claude1 = f
            .store
            .create(
                &f.owner,
                sign_in_registration("hib-claude-1"),
                &sign_in_material("hib1", 60, 3_600, None),
            )
            .await?;
        let codex1 = f
            .store
            .create(
                &f.owner,
                codex_registration("hib-codex-1"),
                &codex_material("hib1", 60)?,
            )
            .await?;
        let profile1 = manager
            .update(
                &f.owner,
                &f.profile.id,
                f.profile.revision,
                BTreeMap::from([
                    (CapabilitySlot::anthropic(), claude1.metadata.id.clone()),
                    (CapabilitySlot::codex(), codex1.metadata.id.clone()),
                ]),
            )
            .await?;

        let key = f.store.environment_placeholder_key(&env_id).await?;
        let claude_placeholder =
            CredentialPlaceholder::derive(&key, &env_id, &CapabilitySlot::anthropic())
                .as_str()
                .to_owned();
        let codex_placeholder =
            CredentialPlaceholder::derive(&key, &env_id, &CapabilitySlot::codex())
                .as_str()
                .to_owned();

        let provider1 = SingleUseRotatingProvider::new("hib1", "hib1")?;
        let authorized1 = vec![claude1.metadata.id.clone(), codex1.metadata.id.clone()];
        let (pool1, broker1) =
            admit_sandbox_epoch(&f, &env_id, &authorized1, Arc::clone(&provider1)).await?;
        drop(broker1);
        pool1.close().await;

        // Post-hibernate epoch 2 on a new Pod UID.
        let (pool2, broker2) =
            admit_sandbox_epoch(&f, &env_id, &authorized1, Arc::clone(&provider1)).await?;
        let (status, _, body) = collect_response(
            broker2
                .execute_front_door(claude_managed_refresh_request([0xAA; 16]))
                .await?,
        )
        .await;
        ensure!(status == StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body)?;
        ensure!(
            parsed["access_token"].as_str()
                == Some(format!("sk-ant-oat01-{claude_placeholder}").as_str())
        );

        let (status, _, body) = collect_response(
            broker2
                .execute_front_door(codex_managed_refresh_request())
                .await?,
        )
        .await;
        ensure!(status == StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body)?;
        ensure!(parsed["access_token"].as_str() == Some(codex_placeholder.as_str()));

        {
            let state = provider1.state.lock().unwrap();
            ensure!(state.claude_refreshes == 1);
            ensure!(state.codex_refreshes == 1);
        }
        ensure!(committed_refresh_attempts(&f.db.pool, &claude1.metadata.id).await? == 1);
        ensure!(committed_refresh_attempts(&f.db.pool, &codex1.metadata.id).await? == 1);
        drop(broker2);
        pool2.close().await;

        // 2. First proxied request after resume refreshes an expired real token
        //    (the proxied-request refresh path, ACCESS_TOKEN_REFRESH_WINDOW_SECONDS).
        let claude2 = f
            .store
            .create(
                &f.owner,
                sign_in_registration("hib-claude-2"),
                &sign_in_material("hib2", 60, 3_600, None),
            )
            .await?;
        let codex2 = f
            .store
            .create(
                &f.owner,
                codex_registration("hib-codex-2"),
                &codex_material("hib2", 60)?,
            )
            .await?;
        let _profile2 = manager
            .update(
                &f.owner,
                &profile1.id,
                profile1.revision,
                BTreeMap::from([
                    (CapabilitySlot::anthropic(), claude2.metadata.id.clone()),
                    (CapabilitySlot::codex(), codex2.metadata.id.clone()),
                ]),
            )
            .await?;

        let provider2 = SingleUseRotatingProvider::new("hib2", "hib2")?;
        let authorized2 = vec![claude2.metadata.id.clone(), codex2.metadata.id.clone()];
        let (pool3, broker3) =
            admit_sandbox_epoch(&f, &env_id, &authorized2, Arc::clone(&provider2)).await?;
        let (status, _, _) = collect_response(
            broker3
                .execute_front_door(claude_messages_request(&claude_placeholder))
                .await?,
        )
        .await;
        ensure!(status == StatusCode::OK);
        let (status, _, _) = collect_response(
            broker3
                .execute_front_door(codex_responses_request(&codex_placeholder))
                .await?,
        )
        .await;
        ensure!(status == StatusCode::OK);
        {
            let state = provider2.state.lock().unwrap();
            ensure!(state.claude_refreshes == 1);
            ensure!(state.codex_refreshes == 1);
            ensure!(state.claude_bearers == std::slice::from_ref(&state.claude_rotated_access));
            ensure!(state.codex_bearers == std::slice::from_ref(&state.codex_rotated_access));
        }
        ensure!(committed_refresh_attempts(&f.db.pool, &claude2.metadata.id).await? == 1);
        ensure!(committed_refresh_attempts(&f.db.pool, &codex2.metadata.id).await? == 1);
        drop(broker3);
        pool3.close().await;

        // 3. Credential revoked while suspended is refused on the very first
        //    request after resume with zero upstream requests sent.
        let latest = f.store.record(&f.owner, &claude2.metadata.id).await?;
        f.store
            .revoke(&f.owner, &claude2.metadata.id, latest.version)
            .await?;
        let provider3 = SingleUseRotatingProvider::new("unused", "unused")?;
        let (pool4, broker4) =
            admit_sandbox_epoch(&f, &env_id, &authorized2, Arc::clone(&provider3)).await?;
        let (status, headers, _) = collect_response(
            broker4
                .execute_front_door(claude_messages_request(&claude_placeholder))
                .await?,
        )
        .await;
        ensure!(status == StatusCode::FORBIDDEN);
        ensure!(
            headers.get(REFUSAL_HEADER).and_then(|v| v.to_str().ok()) == Some("credential_revoked")
        );
        let (status, _, body) = collect_response(
            broker4
                .execute_front_door(claude_managed_refresh_request([0xBB; 16]))
                .await?,
        )
        .await;
        ensure!(status == StatusCode::BAD_REQUEST);
        let err_json: Value = serde_json::from_slice(&body)?;
        ensure!(err_json["error"].as_str() == Some("invalid_grant"));
        {
            let state = provider3.state.lock().unwrap();
            ensure!(state.claude_refreshes == 0);
            ensure!(state.claude_bearers.is_empty());
        }
        drop(broker4);
        pool4.close().await;
        Ok(())
    }
    .await;
    f.finish(result).await
}
