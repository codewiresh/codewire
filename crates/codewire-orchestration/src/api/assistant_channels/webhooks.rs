//! Per-Sandbox verified inbound messaging webhook, wake-on-event, and
//! deterministic thread-to-agent dispatch for Assistant channels (#6875).
//!
//! Security invariants:
//! - Each Sandbox has its own opaque webhook URL
//!   (`/api/webhooks/channels/messaging/{webhook_id}`) and per-Sandbox sealed
//!   signing secret (no shared platform secret).
//! - Verifies HMAC-SHA256 against that Sandbox's unsealed signing secret and
//!   requires an explicit match in
//!   `environment_inbound_channels.messaging_allowed_senders` (an empty
//!   allowlist fails closed and never wakes or prompts any Sandbox).
//! - Shared-ingress Gmail, Slack, and Sendblue webhooks are intentionally
//!   deferred to a follow-up PR with verified tenant-account binding.

use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use codewire_proto::codewire::v1::{
    EnvironmentAgentAction, EnvironmentAgentControl, EnvironmentAgentLaunch,
    GetEnvironmentAgentInfoRequest, MutateEnvironmentAgentRequest,
    mutate_environment_agent_request::Operation,
};
use codewire_server_core::auth::AuthUser;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use sqlx::Row;

use crate::api::{
    ApiState,
    environments::{resume_environment_core, start_environment_core},
    platform_agents,
};

const WAKE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const WAKE_POLL_TIMEOUT: Duration = Duration::from_secs(90);

type HmacSha256 = Hmac<Sha256>;

/// Target Sandbox matched for an inbound channel event.
struct InboundTarget {
    environment_id: String,
    organization_id: String,
    creator_user_id: String,
    agent: String,
    wake_on_event: bool,
}

#[derive(Clone, Debug)]
struct InboundEvent {
    channel: &'static str,
    thread_key: String,
    sender: String,
    prompt: String,
}

/// `POST /api/webhooks/channels/messaging/{webhook_id}`
///
/// Uses the Sandbox's own sealed webhook signing secret (stored per-Sandbox in
/// `environment_inbound_channels`), never a shared platform secret.
pub async fn messaging_webhook(
    State(state): State<ApiState>,
    Path(webhook_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if webhook_id.is_empty() || webhook_id.len() > 64 {
        return (StatusCode::NOT_FOUND, "unknown messaging webhook").into_response();
    }

    let row = sqlx::query(
        "SELECT ic.environment_id, ic.organization_id, e.created_by, ic.agent, ic.wake_on_event, \
                ic.messaging_allowed_senders, ic.messaging_webhook_secret_ciphertext \
         FROM environment_inbound_channels ic \
         JOIN environments e ON e.id = ic.environment_id \
         JOIN organizations o ON o.id = ic.organization_id \
         WHERE ic.messaging_webhook_id = $1 \
           AND o.assistant_channels_enabled = TRUE \
           AND ic.enabled = TRUE \
           AND ic.messaging_enabled = TRUE \
           AND e.created_by IS NOT NULL",
    )
    .bind(&webhook_id)
    .fetch_optional(&state.pool)
    .await;

    let Ok(Some(row)) = row else {
        return (StatusCode::NOT_FOUND, "unknown messaging webhook").into_response();
    };

    let environment_id: String = row.get("environment_id");
    let organization_id: String = row.get("organization_id");
    let sealed_secret: Option<String> = row.get("messaging_webhook_secret_ciphertext");
    let Some(secret) = sealed_secret.as_deref().and_then(|sealed| {
        super::unseal_messaging_webhook_secret(
            &state.session_secret,
            &organization_id,
            &environment_id,
            &webhook_id,
            sealed,
        )
    }) else {
        return (
            StatusCode::UNAUTHORIZED,
            "messaging webhook signing secret is not configured for this Sandbox",
        )
            .into_response();
    };

    if !verify_messaging_signature(&headers, &body, &secret) {
        return (
            StatusCode::UNAUTHORIZED,
            "invalid messaging webhook signature",
        )
            .into_response();
    }

    #[derive(Deserialize)]
    struct MessagingPayload {
        event_id: String,
        from: String,
        #[serde(default)]
        thread_id: Option<String>,
        text: String,
    }
    let Ok(payload) = serde_json::from_slice::<MessagingPayload>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid messaging JSON payload").into_response();
    };
    let sender = payload.from.trim();
    if payload.event_id.is_empty() || sender.is_empty() || payload.text.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "missing event_id, from, or text").into_response();
    }

    // Explicit allowlist required: empty `messaging_allowed_senders` fails closed.
    let allowed_senders: Vec<String> = row.get("messaging_allowed_senders");
    if !allowed_senders.iter().any(|allowed| allowed == sender) {
        return StatusCode::OK.into_response();
    }

    let dedup_key = format!("{webhook_id}:{}", payload.event_id);
    if !record_event_once(&state, "messaging", &dedup_key).await {
        return StatusCode::OK.into_response();
    }

    let thread_key = format!(
        "messaging:{}",
        payload
            .thread_id
            .as_deref()
            .filter(|t| !t.is_empty())
            .unwrap_or(sender)
    );
    let prompt = format!("[Inbound iMessage/SMS from {}]\n{}", sender, payload.text);
    let inbound = InboundEvent {
        channel: "messaging",
        thread_key,
        sender: sender.to_owned(),
        prompt,
    };

    let target = InboundTarget {
        environment_id,
        organization_id,
        creator_user_id: row.get("created_by"),
        agent: row.get("agent"),
        wake_on_event: row.get("wake_on_event"),
    };
    tokio::spawn(async move {
        dispatch_inbound_event(state, target, inbound).await;
    });
    StatusCode::OK.into_response()
}

pub fn verify_messaging_signature(headers: &HeaderMap, body: &[u8], secret: &str) -> bool {
    let Some(signature) = [
        "x-codewire-messaging-signature",
        "x-linq-signature",
        "x-blooio-signature",
        "x-webhook-signature",
    ]
    .into_iter()
    .find_map(|name| headers.get(name).and_then(|v| v.to_str().ok())) else {
        return false;
    };
    let provided_hex = signature.strip_prefix("sha256=").unwrap_or(signature);
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = hex_lower(&mac.finalize().into_bytes());
    constant_time_eq(provided_hex.as_bytes(), expected.as_bytes())
}

async fn record_event_once(state: &ApiState, provider: &str, event_id: &str) -> bool {
    let result = sqlx::query(
        "INSERT INTO environment_channel_events (provider, event_id) VALUES ($1, $2) \
         ON CONFLICT (provider, event_id) DO NOTHING",
    )
    .bind(provider)
    .bind(event_id)
    .execute(&state.pool)
    .await;
    match result {
        Ok(done) => done.rows_affected() == 1,
        Err(error) => {
            tracing::warn!(%error, provider, "failed to record inbound channel event");
            false
        }
    }
}

/// Wake target Sandbox if needed and route the event to its durable thread
/// agent session (`Launch` for new thread, `Message` for existing thread).
async fn dispatch_inbound_event(state: ApiState, target: InboundTarget, event: InboundEvent) {
    let user = AuthUser {
        user_id: target.creator_user_id.clone(),
        org_id: Some(target.organization_id.clone()),
        is_admin: false,
        via_api_key: false,
    };
    if !ensure_sandbox_running(&state, &user, &target).await {
        tracing::warn!(
            environment_id = %target.environment_id,
            channel = event.channel,
            "skipping inbound event: Sandbox not running and wake failed or disabled"
        );
        return;
    }

    let existing: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT agent_session_id, driver_id, launch_generation \
         FROM environment_channel_threads \
         WHERE environment_id = $1 AND channel = $2 AND thread_key = $3",
    )
    .bind(&target.environment_id)
    .bind(event.channel)
    .bind(&event.thread_key)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let info_req = GetEnvironmentAgentInfoRequest {
        org_id: target.organization_id.clone(),
        environment_id: target.environment_id.clone(),
        ..Default::default()
    };
    let Ok(info) = platform_agents::info(&state, &user, &info_req).await else {
        tracing::warn!(
            environment_id = %target.environment_id,
            "failed to read EnvironmentAgentInfo for inbound dispatch"
        );
        return;
    };
    let Some(scope) = info.scope.into_option() else {
        return;
    };

    if let Some((session_id, driver_id, launch_generation)) = existing {
        let control_req = MutateEnvironmentAgentRequest {
            org_id: target.organization_id.clone(),
            environment_id: target.environment_id.clone(),
            request_id: uuid::Uuid::new_v4().to_string(),
            expected_scope: Some(scope.clone()).into(),
            operation: Some(Operation::Control(Box::new(EnvironmentAgentControl {
                action: EnvironmentAgentAction::Message.into(),
                session_id: session_id.clone(),
                driver_id: driver_id.clone(),
                expected_launch_generation: launch_generation as u64,
                text: event.prompt.clone(),
                ..Default::default()
            }))),
            ..Default::default()
        };
        if platform_agents::mutate(state.clone(), user.clone(), control_req)
            .await
            .is_ok()
        {
            let _ = sqlx::query(
                "UPDATE environment_channel_threads SET last_message_at = NOW() \
                 WHERE environment_id = $1 AND channel = $2 AND thread_key = $3",
            )
            .bind(&target.environment_id)
            .bind(event.channel)
            .bind(&event.thread_key)
            .execute(&state.pool)
            .await;
            return;
        }
    }

    // Launch a fresh durable agent session for this thread.
    let desired_kind = match target.agent.as_str() {
        "claude" => Some(codewire_proto::codewire::v1::EnvironmentAgentKind::Claude),
        "codex" => Some(codewire_proto::codewire::v1::EnvironmentAgentKind::Codex),
        "agy" => Some(codewire_proto::codewire::v1::EnvironmentAgentKind::Agy),
        _ => None,
    };
    let support = desired_kind
        .and_then(|kind| {
            info.agents
                .iter()
                .find(|a| a.agent.as_known() == Some(kind))
        })
        .or_else(|| info.agents.first());
    let Some(support) = support else {
        tracing::warn!(
            environment_id = %target.environment_id,
            agent = %target.agent,
            "no supported agent available in Sandbox for inbound channel"
        );
        return;
    };
    let launch_req = MutateEnvironmentAgentRequest {
        org_id: target.organization_id.clone(),
        environment_id: target.environment_id.clone(),
        request_id: uuid::Uuid::new_v4().to_string(),
        expected_scope: Some(scope).into(),
        operation: Some(Operation::Launch(Box::new(EnvironmentAgentLaunch {
            agent: support.agent,
            name: format!("{}: {}", event.channel, event.sender),
            prompt: Some(event.prompt),
            expected_provider_sha256: support.provider_sha256.clone(),
            expected_provider_size: support.provider_size,
            expected_provider_version: support.provider_version.clone(),
            ..Default::default()
        }))),
        ..Default::default()
    };
    match platform_agents::mutate(state.clone(), user, launch_req).await {
        Ok(resp) => {
            if let Some(op) = resp.operation.into_option() {
                let _ = sqlx::query(
                    "INSERT INTO environment_channel_threads \
                        (environment_id, channel, thread_key, agent_session_id, driver_id, launch_generation, last_message_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, NOW()) \
                     ON CONFLICT (environment_id, channel, thread_key) DO UPDATE SET \
                        agent_session_id = EXCLUDED.agent_session_id, \
                        driver_id = EXCLUDED.driver_id, \
                        launch_generation = EXCLUDED.launch_generation, \
                        last_message_at = NOW()",
                )
                .bind(&target.environment_id)
                .bind(event.channel)
                .bind(&event.thread_key)
                .bind(&op.session_id)
                .bind(&op.driver_id)
                .bind(op.launch_generation as i64)
                .execute(&state.pool)
                .await;
            }
        }
        Err(error) => {
            tracing::warn!(
                environment_id = %target.environment_id,
                channel = event.channel,
                ?error,
                "failed to launch agent session for inbound channel event"
            );
        }
    }
}

async fn ensure_sandbox_running(state: &ApiState, user: &AuthUser, target: &InboundTarget) -> bool {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT state, pod_ip FROM environments WHERE id = $1 AND organization_id = $2",
    )
    .bind(&target.environment_id)
    .bind(&target.organization_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some((env_state, pod_ip)) = row else {
        return false;
    };
    if env_state == "running" && pod_ip.as_deref().is_some_and(|ip| !ip.is_empty()) {
        return true;
    }
    if !target.wake_on_event {
        return false;
    }
    if env_state == "suspended" {
        let _ =
            resume_environment_core(state, user, &target.organization_id, &target.environment_id)
                .await;
    } else if env_state == "stopped" {
        let _ =
            start_environment_core(state, user, &target.organization_id, &target.environment_id)
                .await;
    }
    let deadline = tokio::time::Instant::now() + WAKE_POLL_TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(WAKE_POLL_INTERVAL).await;
        let current: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT state, pod_ip FROM environments WHERE id = $1 AND organization_id = $2",
        )
        .bind(&target.environment_id)
        .bind(&target.organization_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
        if let Some((s, ip)) = current
            && s == "running"
            && ip.as_deref().is_some_and(|ip| !ip.is_empty())
        {
            return true;
        }
    }
    false
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn messaging_signature_verifies_hmac_and_rejects_tamper() {
        let secret = "test-messaging-secret";
        let body = br#"{"event_id":"e1","from":"+15551234567","text":"hello"}"#;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let sig = format!("sha256={}", hex_lower(&mac.finalize().into_bytes()));

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-codewire-messaging-signature",
            HeaderValue::from_str(&sig).unwrap(),
        );
        assert!(verify_messaging_signature(&headers, body, secret));
        assert!(!verify_messaging_signature(&headers, b"{}", secret));
        assert!(!verify_messaging_signature(&headers, body, "wrong-secret"));
    }
}
