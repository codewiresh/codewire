//! End-to-end local broker tests for #6367:
//! 1. Multiple local VMs sharing one machine-stored Claude and Codex credential
//!    across expiry refresh each credential once without losing a rotated
//!    refresh token or prompting any VM to sign in.
//! 2. Local VM interception across suspend/hibernate reconnects a fresh broker
//!    epoch, answers expired-placeholder managed refreshes cleanly, refreshes
//!    an expired real token on the first proxied request after resume, and
//!    refuses a credential revoked while suspended before any upstream send.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use codewire_access::{
    AccessProfileName, CODEX_MANAGED_REFRESH_TOKEN, CapabilitySlot, CredentialAuthKind,
    CredentialStatus, EnvironmentAccessBinding, EnvironmentId, ProviderId, REFUSAL_HEADER,
    builtin_provider_catalog, managed_claude_refresh_token,
};
use codewire_daemon_proto::codewire::bridge::v1::{CredentialBridgeRequest, CredentialHttpHeader};
use codewire_local_credentials::{
    LocalCredentialAuthority, LocalCredentialBrokerLeaseClient, NewCredential,
    serve_broker_lease_channel,
};
use codewire_protected_store::{
    EphemeralProtectedStore, ProtectedEntryId, ProtectedStore, ProtectedStoreError,
    ProtectedStorePersistence, ProtectedValue,
};
use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::Barrier;
use uuid::Uuid;

use crate::provider_oauth::{OPENAI_AUTH_HOST, OPENAI_TOKEN_PATH};
use crate::runtime::OPENAI_ROUTE;
use crate::runtime::claude_token::CLAUDE_TOKEN_ROUTE;
use crate::{
    BrokerUpstreamError, BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport,
    OpenAiBroker,
};

const CLAUDE_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
const CLAUDE_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
const CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const CODEX_RESPONSES_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
const CLAUDE_SCOPES: [&str; 3] = [
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
];
const CODEX_ACCOUNT: &str = "account-local-6367";
const CLAUDE_REFRESH_FIXTURE: &str = include_str!(
    "../../../../codewire-access/tests/fixtures/claude-oauth-token/refresh-request.json"
);
const CODEX_REFRESH_FIXTURE: &str = include_str!(
    "../../../../codewire-access/tests/fixtures/codex-oauth-token/refresh-request.json"
);

#[derive(Clone, Default)]
struct SharedStore(Arc<EphemeralProtectedStore>);

impl ProtectedStore for SharedStore {
    fn persistence(&self) -> ProtectedStorePersistence {
        self.0.persistence()
    }

    fn get(&self, id: &ProtectedEntryId) -> Result<Option<ProtectedValue>, ProtectedStoreError> {
        self.0.get(id)
    }

    fn put(
        &self,
        id: &ProtectedEntryId,
        value: &ProtectedValue,
    ) -> Result<(), ProtectedStoreError> {
        self.0.put(id, value)
    }

    fn delete(&self, id: &ProtectedEntryId) -> Result<(), ProtectedStoreError> {
        self.0.delete(id)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_secs()
}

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
        "email": "local-6367@example.invalid",
        "https://api.openai.com/auth": {
            "chatgpt_account_id": CODEX_ACCOUNT,
            "chatgpt_plan_type": "plus",
            "chatgpt_user_id": "user-local-6367",
        }
    }))
}

fn claude_material(label: &str, expires_in: u64) -> ProtectedValue {
    let now = unix_now();
    let bytes = json!({
        "version": 1,
        "access_token": format!("synthetic-claude-access-{label}"),
        "refresh_token": format!("synthetic-claude-refresh-{label}"),
        "expires_at_unix": now + expires_in,
        "scopes": CLAUDE_SCOPES,
        "refreshed_at_unix": now.saturating_sub(3_600),
    })
    .to_string()
    .into_bytes();
    ProtectedValue::new(bytes).unwrap()
}

fn codex_material(label: &str, expires_in: u64) -> ProtectedValue {
    let now = unix_now();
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
    ProtectedValue::new(bytes).unwrap()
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
    fn new(claude_label: &str, codex_label: &str) -> Arc<Self> {
        let now = unix_now();
        Arc::new(Self {
            state: Mutex::new(ProviderState {
                claude_valid_refresh: format!("synthetic-claude-refresh-{claude_label}"),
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
        })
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
            // Brief yield so concurrent VMs overlap on the authority's refresh lock.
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
                    "scope": CLAUDE_SCOPES.join(" "),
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

async fn connect_vm_broker(
    authority: &Arc<LocalCredentialAuthority<SharedStore>>,
    store: &SharedStore,
    env_id: &EnvironmentId,
    generation: u64,
    binding: &EnvironmentAccessBinding,
    provider: Arc<SingleUseRotatingProvider>,
) -> (
    LocalCredentialBrokerLeaseClient<SharedStore>,
    Arc<
        OpenAiBroker<LocalCredentialBrokerLeaseClient<SharedStore>, Arc<SingleUseRotatingProvider>>,
    >,
    tokio::task::JoinHandle<Result<(), codewire_local_credentials::BrokerLeaseChannelError>>,
) {
    let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
    let server = tokio::spawn(serve_broker_lease_channel(
        Arc::clone(authority),
        server_stream,
        env_id.clone(),
        generation,
        Some(binding.clone()),
    ));
    let client = LocalCredentialBrokerLeaseClient::connect(
        client_stream,
        store.clone(),
        env_id.clone(),
        generation,
    )
    .await
    .unwrap();
    let broker = Arc::new(
        OpenAiBroker::new(client.clone(), provider)
            .unwrap()
            .paired_with_front_door(),
    );
    (client, broker, server)
}

#[tokio::test]
async fn multiple_local_vms_sharing_one_credential_refresh_once_across_expiry() {
    const VM_COUNT: usize = 6;

    let temp = tempfile::tempdir().unwrap();
    let store = SharedStore::default();
    let authority = Arc::new(
        LocalCredentialAuthority::open(
            &temp.path().join("authority"),
            store.clone(),
            builtin_provider_catalog(),
        )
        .unwrap(),
    );

    // Both credentials are inside ACCESS_TOKEN_REFRESH_WINDOW_SECONDS (60s left).
    let claude = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("anthropic").unwrap(),
                authentication_kind: CredentialAuthKind::ClaudeSignIn,
                display_name: "shared-claude".into(),
                account_hint: Some("local-6367@example.invalid".into()),
                expires_at_unix: None,
            },
            claude_material("v1", 60),
        )
        .unwrap();
    let codex = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("openai").unwrap(),
                authentication_kind: CredentialAuthKind::OAuth,
                display_name: "shared-codex".into(),
                account_hint: Some("local-6367@example.invalid".into()),
                expires_at_unix: None,
            },
            codex_material("v1", 60),
        )
        .unwrap();

    let profile = authority
        .create_profile(
            AccessProfileName::parse("shared-fleet").unwrap(),
            BTreeMap::from([
                (CapabilitySlot::anthropic(), claude.metadata.id.clone()),
                (CapabilitySlot::codex(), codex.metadata.id.clone()),
            ]),
        )
        .unwrap();

    let provider = SingleUseRotatingProvider::new("v1", "v1");
    let mut vms = Vec::with_capacity(VM_COUNT);
    let mut servers = Vec::with_capacity(VM_COUNT);

    for _ in 0..VM_COUNT {
        let env_id = EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap();
        let binding = EnvironmentAccessBinding {
            environment_id: env_id.clone(),
            profile_id: profile.profile.id.clone(),
            profile_revision: profile.profile.revision,
        };
        authority
            .create_environment_access_binding(binding.clone())
            .unwrap();
        let claude_placeholder = authority
            .environment_credential_placeholder(
                &env_id,
                1,
                &CapabilitySlot::anthropic(),
                &claude.metadata.id,
                Some(&binding),
            )
            .unwrap()
            .as_str()
            .to_owned();
        let codex_placeholder = authority
            .environment_credential_placeholder(
                &env_id,
                1,
                &CapabilitySlot::codex(),
                &codex.metadata.id,
                Some(&binding),
            )
            .unwrap()
            .as_str()
            .to_owned();
        let (_client, broker, server) = connect_vm_broker(
            &authority,
            &store,
            &env_id,
            1,
            &binding,
            Arc::clone(&provider),
        )
        .await;
        vms.push((broker, claude_placeholder, codex_placeholder));
        servers.push(server);
    }

    let barrier = Arc::new(Barrier::new(VM_COUNT));
    let mut handles = Vec::with_capacity(VM_COUNT);
    for (idx, (broker, claude_placeholder, codex_placeholder)) in vms.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for wave in 0..2u8 {
                let (status, _, _) = collect_response(
                    broker
                        .execute_front_door(claude_messages_request(&claude_placeholder))
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "vm {idx} claude wave {wave}");

                let (status, _, body) = collect_response(
                    broker
                        .execute_front_door(claude_managed_refresh_request([idx as u8; 16]))
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "vm {idx} claude refresh wave {wave}"
                );
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let returned = parsed["access_token"].as_str().unwrap();
                assert_eq!(returned, format!("sk-ant-oat01-{claude_placeholder}"));

                let (status, _, _) = collect_response(
                    broker
                        .execute_front_door(codex_responses_request(&codex_placeholder))
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "vm {idx} codex wave {wave}");

                let (status, _, body) = collect_response(
                    broker
                        .execute_front_door(codex_managed_refresh_request())
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "vm {idx} codex refresh wave {wave}");
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let returned = parsed["access_token"].as_str().unwrap();
                assert_eq!(returned, codex_placeholder);
            }
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
    for server in servers {
        server.await.unwrap().unwrap();
    }

    let state = provider.state.lock().unwrap();
    assert_eq!(state.claude_refreshes, 1, "exactly one Claude refresh");
    assert_eq!(state.claude_duplicate_refreshes, 0);
    assert_eq!(state.claude_bearers.len(), VM_COUNT * 2);
    assert!(
        state
            .claude_bearers
            .iter()
            .all(|b| b == &state.claude_rotated_access),
        "every VM used the rotated Claude access token"
    );
    assert_eq!(state.codex_refreshes, 1, "exactly one Codex refresh");
    assert_eq!(state.codex_duplicate_refreshes, 0);
    assert_eq!(state.codex_bearers.len(), VM_COUNT * 2);
    assert!(
        state
            .codex_bearers
            .iter()
            .all(|b| b == &state.codex_rotated_access),
        "every VM used the rotated Codex access token"
    );
    drop(state);

    let listed = authority.list_credentials().unwrap();
    for id in [&claude.metadata.id, &codex.metadata.id] {
        let record = listed.iter().find(|r| &r.metadata.id == id).unwrap();
        assert_eq!(record.metadata.status, CredentialStatus::Active);
        assert_eq!(record.metadata.revocation_generation, 2);
    }
}

#[tokio::test]
async fn local_vm_interception_across_sleep_refreshes_and_honors_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let store = SharedStore::default();
    let authority = Arc::new(
        LocalCredentialAuthority::open(
            &temp.path().join("authority"),
            store.clone(),
            builtin_provider_catalog(),
        )
        .unwrap(),
    );

    let claude = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("anthropic").unwrap(),
                authentication_kind: CredentialAuthKind::ClaudeSignIn,
                display_name: "sleep-claude".into(),
                account_hint: Some("local-6367@example.invalid".into()),
                expires_at_unix: None,
            },
            claude_material("sleep1", 60),
        )
        .unwrap();
    let codex = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("openai").unwrap(),
                authentication_kind: CredentialAuthKind::OAuth,
                display_name: "sleep-codex".into(),
                account_hint: Some("local-6367@example.invalid".into()),
                expires_at_unix: None,
            },
            codex_material("sleep1", 60),
        )
        .unwrap();
    let profile = authority
        .create_profile(
            AccessProfileName::parse("sleep-profile").unwrap(),
            BTreeMap::from([
                (CapabilitySlot::anthropic(), claude.metadata.id.clone()),
                (CapabilitySlot::codex(), codex.metadata.id.clone()),
            ]),
        )
        .unwrap();
    let env_id = EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap();
    let binding = EnvironmentAccessBinding {
        environment_id: env_id.clone(),
        profile_id: profile.profile.id.clone(),
        profile_revision: profile.profile.revision,
    };
    authority
        .create_environment_access_binding(binding.clone())
        .unwrap();

    // Epoch 1 (pre-hibernate): obtain placeholders, then sleep (disconnect channel).
    let claude_placeholder = authority
        .environment_credential_placeholder(
            &env_id,
            1,
            &CapabilitySlot::anthropic(),
            &claude.metadata.id,
            Some(&binding),
        )
        .unwrap()
        .as_str()
        .to_owned();
    let codex_placeholder = authority
        .environment_credential_placeholder(
            &env_id,
            1,
            &CapabilitySlot::codex(),
            &codex.metadata.id,
            Some(&binding),
        )
        .unwrap()
        .as_str()
        .to_owned();
    let provider1 = SingleUseRotatingProvider::new("sleep1", "sleep1");
    let (client1, broker1, server1) = connect_vm_broker(
        &authority,
        &store,
        &env_id,
        1,
        &binding,
        Arc::clone(&provider1),
    )
    .await;
    drop(client1);
    drop(broker1);
    server1.await.unwrap().unwrap();

    // Epoch 2 (post-hibernate): expired placeholder managed refreshes succeed cleanly.
    let (_client2, broker2, server2) = connect_vm_broker(
        &authority,
        &store,
        &env_id,
        2,
        &binding,
        Arc::clone(&provider1),
    )
    .await;
    let (status, _, body) = collect_response(
        broker2
            .execute_front_door(claude_managed_refresh_request([0xAB; 16]))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claude_refresh_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        claude_refresh_json["access_token"].as_str(),
        Some(format!("sk-ant-oat01-{claude_placeholder}").as_str())
    );

    let (status, _, body) = collect_response(
        broker2
            .execute_front_door(codex_managed_refresh_request())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let codex_refresh_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        codex_refresh_json["access_token"].as_str(),
        Some(codex_placeholder.as_str())
    );
    {
        let state = provider1.state.lock().unwrap();
        assert_eq!(state.claude_refreshes, 1);
        assert_eq!(state.codex_refreshes, 1);
    }
    drop(_client2);
    drop(broker2);
    server2.await.unwrap().unwrap();

    // Rotate in a second expiring pair to prove the first proxied request after
    // resume refreshes an expired real token (ACCESS_TOKEN_REFRESH_WINDOW_SECONDS).
    let claude2 = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("anthropic").unwrap(),
                authentication_kind: CredentialAuthKind::ClaudeSignIn,
                display_name: "sleep-claude-2".into(),
                account_hint: Some("local-6367@example.invalid".into()),
                expires_at_unix: None,
            },
            claude_material("sleep2", 60),
        )
        .unwrap();
    let codex2 = authority
        .add_credential(
            NewCredential {
                provider: ProviderId::parse("openai").unwrap(),
                authentication_kind: CredentialAuthKind::OAuth,
                display_name: "sleep-codex-2".into(),
                account_hint: Some("local-6367@example.invalid".into()),
                expires_at_unix: None,
            },
            codex_material("sleep2", 60),
        )
        .unwrap();
    let updated_profile = authority
        .update_profile(
            &profile.profile.id,
            profile.profile.revision,
            BTreeMap::from([
                (CapabilitySlot::anthropic(), claude2.metadata.id.clone()),
                (CapabilitySlot::codex(), codex2.metadata.id.clone()),
            ]),
        )
        .unwrap();
    let binding2 = EnvironmentAccessBinding {
        environment_id: env_id.clone(),
        profile_id: updated_profile.profile.id.clone(),
        profile_revision: updated_profile.profile.revision,
    };

    let provider2 = SingleUseRotatingProvider::new("sleep2", "sleep2");
    let (client3, broker3, server3) = connect_vm_broker(
        &authority,
        &store,
        &env_id,
        3,
        &binding2,
        Arc::clone(&provider2),
    )
    .await;
    let claude2_placeholder = authority
        .environment_credential_placeholder(
            &env_id,
            3,
            &CapabilitySlot::anthropic(),
            &claude2.metadata.id,
            Some(&binding2),
        )
        .unwrap()
        .as_str()
        .to_owned();
    let codex2_placeholder = authority
        .environment_credential_placeholder(
            &env_id,
            3,
            &CapabilitySlot::codex(),
            &codex2.metadata.id,
            Some(&binding2),
        )
        .unwrap()
        .as_str()
        .to_owned();
    // Placeholders stay stable across suspend/hibernate and profile reselection.
    assert_eq!(claude2_placeholder, claude_placeholder);
    assert_eq!(codex2_placeholder, codex_placeholder);

    let (status, _, _) = collect_response(
        broker3
            .execute_front_door(claude_messages_request(&claude2_placeholder))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = collect_response(
        broker3
            .execute_front_door(codex_responses_request(&codex2_placeholder))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    {
        let state = provider2.state.lock().unwrap();
        assert_eq!(state.claude_refreshes, 1);
        assert_eq!(state.codex_refreshes, 1);
        assert_eq!(
            state.claude_bearers,
            std::slice::from_ref(&state.claude_rotated_access)
        );
        assert_eq!(
            state.codex_bearers,
            std::slice::from_ref(&state.codex_rotated_access)
        );
    }
    drop(client3);
    drop(broker3);
    server3.await.unwrap().unwrap();

    // Suspend -> revoke Claude credential while suspended -> resume epoch 4.
    authority.revoke_credential(&claude2.metadata.id).unwrap();
    let provider3 = SingleUseRotatingProvider::new("unused", "unused");
    let (_client4, broker4, server4) = connect_vm_broker(
        &authority,
        &store,
        &env_id,
        4,
        &binding2,
        Arc::clone(&provider3),
    )
    .await;
    let (status, headers, _) = collect_response(
        broker4
            .execute_front_door(claude_messages_request(&claude2_placeholder))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(REFUSAL_HEADER).and_then(|v| v.to_str().ok()),
        Some("credential_revoked")
    );
    let (status, _, body) = collect_response(
        broker4
            .execute_front_door(claude_managed_refresh_request([0xCD; 16]))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["error"].as_str(), Some("invalid_grant"));
    {
        let state = provider3.state.lock().unwrap();
        assert_eq!(state.claude_refreshes, 0);
        assert!(state.claude_bearers.is_empty());
    }
    drop(_client4);
    drop(broker4);
    server4.await.unwrap().unwrap();
}
