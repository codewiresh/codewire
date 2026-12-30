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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundTarget {
    pub environment_id: String,
    pub environment_name: String,
    pub organization_id: String,
    pub creator_user_id: String,
    pub agent: String,
    pub wake_on_event: bool,
    pub messaging_default: bool,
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
         JOIN environments e \
           ON e.id = ic.environment_id \
          AND e.org_id = ic.organization_id \
         JOIN organizations o ON o.id = ic.organization_id \
         JOIN users u ON u.id = e.created_by \
         JOIN org_members m \
           ON m.org_id = ic.organization_id \
          AND m.user_id = u.id \
         WHERE ic.messaging_webhook_id = $1 \
           AND o.assistant_channels_enabled = TRUE \
           AND o.deletion_state = 'active' \
           AND o.suspended_at IS NULL \
           AND u.enabled = TRUE \
           AND u.suspended_at IS NULL \
           AND ic.enabled = TRUE \
           AND ic.messaging_enabled = TRUE \
           AND e.destroyed_at IS NULL \
           AND e.deletion_requested_at IS NULL",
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
        environment_name: String::new(),
        organization_id,
        creator_user_id: row.get("created_by"),
        agent: row.get("agent"),
        wake_on_event: row.get("wake_on_event"),
        messaging_default: false,
    };
    tokio::spawn(async move {
        dispatch_inbound_event(state, target, inbound).await;
    });
    StatusCode::OK.into_response()
}

/// `POST /api/webhooks/channels/sendblue`
///
/// Shared Sendblue `receive` webhook with constant-time `sb-signing-secret`
/// verification and verified phone-number ownership binding (#6875):
/// 1. If the message carries a pending one-time pairing code (`CW-XXXXXX`)
///    matching `from_number`, marks that pairing verified and records
///    `(organization_id, user_id, phone_number)` in `verified_messaging_phones`
///    without waking any Sandbox.
/// 2. Otherwise deduplicates on `("messaging", "sendblue:<message_handle>")`
///    and dispatches only to Sandboxes that both have an attached active
///    `sendblue` credential for `from_number` AND a matching verified ownership
///    row in `verified_messaging_phones`.
pub async fn sendblue_webhook(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(expected_secret) = super::sendblue_webhook_secret_env() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Sendblue webhook signing secret is not configured",
        )
            .into_response();
    };
    if !verify_sendblue_secret(&headers, &expected_secret) {
        return (
            StatusCode::UNAUTHORIZED,
            "invalid Sendblue webhook signing secret",
        )
            .into_response();
    }

    #[derive(Deserialize)]
    struct SendblueReceivePayload {
        #[serde(default)]
        from_number: String,
        #[serde(default)]
        content: String,
        #[serde(default)]
        is_outbound: bool,
        #[serde(default)]
        message_handle: String,
        #[serde(default)]
        id: String,
    }
    let Ok(payload) = serde_json::from_slice::<SendblueReceivePayload>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid Sendblue JSON payload").into_response();
    };
    if payload.is_outbound {
        return StatusCode::OK.into_response();
    }
    let Some(sender) = super::normalize_e164_phone(&payload.from_number) else {
        return StatusCode::OK.into_response();
    };
    let text = payload.content.trim();
    if text.is_empty() {
        return StatusCode::OK.into_response();
    }

    // Step 1: Check for a pending text-first pairing code from this exact phone
    // inside a single atomic transaction so pairing state and verified phone
    // ownership can never diverge (and DB errors trigger a 500 retry instead of
    // silently returning 200 OK).
    for candidate in super::extract_sendblue_pairing_candidates(text) {
        let code_hash = super::hash_sendblue_pairing_code(&candidate);
        match try_consume_sendblue_pairing(&state.pool, &sender, &code_hash).await {
            Ok(true) => return StatusCode::OK.into_response(),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%error, "failed to process Sendblue phone pairing candidate");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }

    // Step 2: Deduplicate regular inbound messages under provider = "messaging"
    // with `sendblue:` prefix so replays never re-prompt the agent.
    let raw_event_id = if !payload.message_handle.trim().is_empty() {
        payload.message_handle.trim().to_owned()
    } else if !payload.id.trim().is_empty() {
        payload.id.trim().to_owned()
    } else {
        return StatusCode::OK.into_response();
    };
    let dedup_key = format!("sendblue:{raw_event_id}");
    if !record_event_once(&state, "messaging", &dedup_key).await {
        return StatusCode::OK.into_response();
    }

    // Step 3: Route strictly to ONE Sandbox in the same organization whose
    // attached active personal `sendblue` credential matches `sender` AND whose
    // phone ownership is verified in `verified_messaging_phones`:
    // - `@<sandbox-name> <message>` routes to that specific enabled Sandbox.
    // - Plain texts route to the single default enabled Sandbox (no fan-out).
    let targets = match resolve_verified_sendblue_inbound_targets(&state.pool, &sender).await {
        Ok(targets) => targets,
        Err(error) => {
            tracing::warn!(%error, "failed to resolve verified Sendblue inbound targets");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    if let Some((target, body_text)) = select_sendblue_target(targets, text) {
        let thread_key = format!("sendblue:{sender}");
        let prompt = format!("[Inbound iMessage/SMS from {sender}]\n{body_text}");
        let inbound = InboundEvent {
            channel: "messaging",
            thread_key,
            sender,
            prompt,
        };
        let state_clone = state.clone();
        tokio::spawn(async move {
            dispatch_inbound_event(state_clone, target, inbound).await;
        });
    }
    StatusCode::OK.into_response()
}

/// Verify a pending Sendblue phone pairing candidate atomically, requiring the
/// initiating user to still be an enabled, non-suspended member of an active,
/// non-suspended organization (#6406). Returns `Ok(true)` when the message
/// matched a pending or already-consumed pairing code.
async fn try_consume_sendblue_pairing(
    pool: &sqlx::PgPool,
    sender: &str,
    code_hash: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let matched: Option<(String, String, String)> = sqlx::query_as(
        "UPDATE sendblue_phone_pairings p \
         SET status = 'verified', verified_at = NOW() \
         FROM organizations o, users u, org_members m \
         WHERE p.phone_number = $1 \
           AND p.code_hash = $2 \
           AND p.status = 'pending' \
           AND p.expires_at > NOW() \
           AND o.id = p.organization_id \
           AND o.deletion_state = 'active' \
           AND o.suspended_at IS NULL \
           AND u.id = p.user_id \
           AND u.enabled = TRUE \
           AND u.suspended_at IS NULL \
           AND m.org_id = p.organization_id \
           AND m.user_id = p.user_id \
         RETURNING p.id, p.user_id, p.organization_id",
    )
    .bind(sender)
    .bind(code_hash)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some((pairing_id, user_id, organization_id)) = matched {
        sqlx::query(
            "INSERT INTO verified_messaging_phones \
                (organization_id, user_id, phone_number, verified_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (organization_id, user_id, phone_number) \
             DO UPDATE SET verified_at = NOW()",
        )
        .bind(&organization_id)
        .bind(&user_id)
        .bind(sender)
        .execute(&mut *tx)
        .await?;
        // Notify `codewire-credential-service` on commit so one replica
        // immediately replies to confirm phone verification without
        // exposing Sendblue API keys to orchestration.
        if let Err(error) =
            sqlx::query("SELECT pg_notify('codewire_sendblue_pairing_verified', $1)")
                .bind(format!("{pairing_id}|{sender}"))
                .execute(&mut *tx)
                .await
        {
            tracing::warn!(%error, "failed to emit Sendblue pairing verification notification");
        }
        tx.commit().await?;
        return Ok(true);
    }

    let already_consumed: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
            SELECT 1 FROM sendblue_phone_pairings \
            WHERE phone_number = $1 \
              AND code_hash = $2 \
              AND status IN ('verified', 'completed') \
              AND expires_at > NOW() \
         )",
    )
    .bind(sender)
    .bind(code_hash)
    .fetch_one(&mut *tx)
    .await?;
    Ok(already_consumed)
}

/// Select the single target Sandbox for an inbound Sendblue text (#6875).
///
/// If `text` begins with `@<sandbox-name>` matching one of `targets`
/// (case-insensitive), routes to that Sandbox and strips the `@<sandbox-name>`
/// prefix (plus optional `:` / `,` and whitespace). Otherwise routes to the
/// first target in `targets` (ordered by `messaging_default DESC, updated_at DESC`).
pub fn select_sendblue_target(
    targets: Vec<InboundTarget>,
    text: &str,
) -> Option<(InboundTarget, String)> {
    if targets.is_empty() {
        return None;
    }
    let trimmed = text.trim();
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let token_end = after_at
            .find(|c: char| c.is_whitespace() || c == ':' || c == ',')
            .unwrap_or(after_at.len());
        let token = &after_at[..token_end];
        if !token.is_empty()
            && let Some(pos) = targets.iter().position(|t| {
                !t.environment_name.is_empty() && t.environment_name.eq_ignore_ascii_case(token)
            })
        {
            let rest = after_at[token_end..]
                .trim_start_matches(|c: char| c.is_whitespace() || c == ':' || c == ',');
            let body = if rest.is_empty() {
                trimmed.to_owned()
            } else {
                rest.to_owned()
            };
            let target = targets.into_iter().nth(pos)?;
            return Some((target, body));
        }
    }
    targets
        .into_iter()
        .next()
        .map(|target| (target, trimmed.to_owned()))
}

pub async fn resolve_verified_sendblue_inbound_targets(
    pool: &sqlx::PgPool,
    sender: &str,
) -> Result<Vec<InboundTarget>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT DISTINCT \
                ic.environment_id, COALESCE(e.name, '') AS environment_name, \
                ic.organization_id, e.created_by, \
                ic.agent, ic.wake_on_event, ic.messaging_default, ic.updated_at \
         FROM environment_inbound_channels ic \
         JOIN environments e \
           ON e.id = ic.environment_id \
          AND e.org_id = ic.organization_id \
         JOIN organizations o ON o.id = ic.organization_id \
         JOIN users u ON u.id = e.created_by \
         JOIN org_members m \
           ON m.org_id = ic.organization_id \
          AND m.user_id = u.id \
         JOIN platform_environment_access_bindings b \
           ON b.environment_id = ic.environment_id \
         JOIN platform_access_profile_entries ape \
           ON ape.profile_id = b.profile_id \
          AND ape.revision = b.profile_revision \
          AND ape.capability_slot = 'messaging' \
         JOIN platform_credentials pc \
           ON pc.id = ape.credential_id \
          AND pc.provider = 'sendblue' \
          AND pc.status = 'active' \
          AND pc.user_id IS NOT NULL \
          AND pc.account_hint = $1 \
          AND (pc.organization_id IS NULL OR pc.organization_id = ic.organization_id) \
         JOIN users cu \
           ON cu.id = pc.user_id \
          AND cu.enabled = TRUE \
          AND cu.suspended_at IS NULL \
         JOIN org_members cm \
           ON cm.org_id = ic.organization_id \
          AND cm.user_id = pc.user_id \
         JOIN verified_messaging_phones vp \
           ON vp.organization_id = ic.organization_id \
          AND vp.phone_number = $1 \
          AND vp.user_id = pc.user_id \
         WHERE o.assistant_channels_enabled = TRUE \
           AND o.deletion_state = 'active' \
           AND o.suspended_at IS NULL \
           AND u.enabled = TRUE \
           AND u.suspended_at IS NULL \
           AND ic.enabled = TRUE \
           AND ic.messaging_enabled = TRUE \
           AND e.destroyed_at IS NULL \
           AND e.deletion_requested_at IS NULL \
         ORDER BY ic.messaging_default DESC, ic.updated_at DESC, ic.environment_id ASC",
    )
    .bind(sender)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| InboundTarget {
            environment_id: row.get("environment_id"),
            environment_name: row.get("environment_name"),
            organization_id: row.get("organization_id"),
            creator_user_id: row.get("created_by"),
            agent: row.get("agent"),
            wake_on_event: row.get("wake_on_event"),
            messaging_default: row.get("messaging_default"),
        })
        .collect())
}

pub fn verify_sendblue_secret(headers: &HeaderMap, expected_secret: &str) -> bool {
    if expected_secret.is_empty() {
        return false;
    }
    let mut values = headers.get_all("sb-signing-secret").iter();
    let Some(first) = values.next() else {
        return false;
    };
    // Fail closed if duplicate `sb-signing-secret` headers are supplied.
    if values.next().is_some() {
        return false;
    }
    let Ok(provided) = first.to_str() else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected_secret.as_bytes())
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

/// Re-verify live Sandbox creator membership, enabled status, and active
/// organization standing before waking or prompting a Sandbox (#6406).
async fn creator_has_inbound_authority(pool: &sqlx::PgPool, target: &InboundTarget) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS ( \
            SELECT 1 \
            FROM environments e \
            JOIN organizations o ON o.id = e.org_id \
            JOIN users u ON u.id = e.created_by \
            JOIN org_members m ON m.org_id = e.org_id AND m.user_id = u.id \
            WHERE e.id = $1 \
              AND e.org_id = $2 \
              AND e.created_by = $3 \
              AND e.destroyed_at IS NULL \
              AND e.deletion_requested_at IS NULL \
              AND o.assistant_channels_enabled = TRUE \
              AND o.deletion_state = 'active' \
              AND o.suspended_at IS NULL \
              AND u.enabled = TRUE \
              AND u.suspended_at IS NULL \
         )",
    )
    .bind(&target.environment_id)
    .bind(&target.organization_id)
    .bind(&target.creator_user_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

/// Wake target Sandbox if needed and route the event to its durable thread
/// agent session (`Launch` for new thread, `Message` for existing thread).
async fn dispatch_inbound_event(state: ApiState, target: InboundTarget, event: InboundEvent) {
    if !creator_has_inbound_authority(&state.pool, &target).await {
        return;
    }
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
    if !creator_has_inbound_authority(&state.pool, &target).await {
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

async fn load_sandbox_runtime_readiness(
    pool: &sqlx::PgPool,
    environment_id: &str,
    organization_id: &str,
) -> Option<(String, bool)> {
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT e.state, \
                CASE \
                  WHEN e.runtime_backend = 'host' THEN EXISTS ( \
                    SELECT 1 FROM host_environments he \
                    WHERE he.host_id = e.host_id \
                      AND he.environment_id = e.id \
                      AND he.state = 'running' \
                  ) \
                  ELSE COALESCE(seb.pod_ip, '') <> '' \
                END \
         FROM environments e \
         LEFT JOIN sandbox_environment_backend seb ON seb.environment_id = e.id \
         WHERE e.id = $1 \
           AND e.org_id = $2 \
           AND e.destroyed_at IS NULL \
           AND e.deletion_requested_at IS NULL",
    )
    .bind(environment_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    row
}

async fn ensure_sandbox_running(state: &ApiState, user: &AuthUser, target: &InboundTarget) -> bool {
    if !creator_has_inbound_authority(&state.pool, target).await {
        return false;
    }
    let Some((env_state, endpoint_ready)) = load_sandbox_runtime_readiness(
        &state.pool,
        &target.environment_id,
        &target.organization_id,
    )
    .await
    else {
        return false;
    };
    if env_state == "running" && endpoint_ready {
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
        if !creator_has_inbound_authority(&state.pool, target).await {
            return false;
        }
        if let Some((s, ready)) = load_sandbox_runtime_readiness(
            &state.pool,
            &target.environment_id,
            &target.organization_id,
        )
        .await
            && s == "running"
            && ready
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

    #[test]
    fn sendblue_secret_verifies_header_and_fails_closed() {
        let mut headers = HeaderMap::new();
        assert!(!verify_sendblue_secret(&headers, "sb-secret"));
        headers.insert("sb-signing-secret", HeaderValue::from_static("sb-secret"));
        assert!(verify_sendblue_secret(&headers, "sb-secret"));
        assert!(!verify_sendblue_secret(&headers, "wrong-secret"));
        assert!(!verify_sendblue_secret(&headers, ""));
        // Duplicate `sb-signing-secret` headers must fail closed.
        headers.append("sb-signing-secret", HeaderValue::from_static("sb-secret"));
        assert!(!verify_sendblue_secret(&headers, "sb-secret"));
    }

    #[test]
    fn select_sendblue_target_routes_default_and_at_box_without_fanout() {
        let make = |id: &str, name: &str, is_default: bool| InboundTarget {
            environment_id: id.into(),
            environment_name: name.into(),
            organization_id: "org-1".into(),
            creator_user_id: "u-1".into(),
            agent: "claude".into(),
            wake_on_event: true,
            messaging_default: is_default,
        };
        let targets = vec![
            make("env-default", "assistant", true),
            make("env-work", "work-box", false),
        ];

        // Plain text routes only to the default Sandbox.
        let (chosen, body) = select_sendblue_target(targets.clone(), "check my calendar").unwrap();
        assert_eq!(chosen.environment_id, "env-default");
        assert_eq!(body, "check my calendar");

        // `@<sandbox-name>` routes to that named Sandbox (case-insensitive) and strips the prefix.
        let (chosen, body) =
            select_sendblue_target(targets.clone(), "@Work-Box: run the tests").unwrap();
        assert_eq!(chosen.environment_id, "env-work");
        assert_eq!(body, "run the tests");

        // Unknown `@mention` falls back to the default Sandbox without dropping the message.
        let (chosen, body) = select_sendblue_target(targets, "@everyone status update").unwrap();
        assert_eq!(chosen.environment_id, "env-default");
        assert_eq!(body, "@everyone status update");
    }
}

#[cfg(test)]
mod database_tests {
    use super::*;
    use axum::http::HeaderValue;

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn db_inbound_webhooks_refuse_departed_or_disabled_creators_and_suspended_orgs()
    -> anyhow::Result<()> {
        use anyhow::ensure;

        let db = crate::test_database_support::TestDatabase::create().await?;
        let result = async {
            let state = crate::api::test_state::offline(db.pool.clone()).await;
            sqlx::query("INSERT INTO users (id, email) VALUES ('u-wh-1', 'uwh1@example.test')")
                .execute(&db.pool)
                .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by, assistant_channels_enabled) \
                 VALUES ('org-wh-1', 'WH Org', 'wh-org', 'u-wh-1', TRUE)",
            )
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) \
                 VALUES ('om-wh-1', 'org-wh-1', 'u-wh-1', 'owner')",
            )
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO environments (id, org_id, created_by, type, name, state, project_spec) \
                 VALUES ('env-wh-1', 'org-wh-1', 'u-wh-1', 'sandbox', 'wh-box', 'running', '{}'::jsonb)",
            )
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO sandbox_environment_backend (environment_id, namespace, pod_ip) \
                 VALUES ('env-wh-1', 'dev-sandboxes', '10.42.0.5')",
            )
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO platform_credentials \
                    (id, user_id, organization_id, provider, authentication_kind, display_name, account_hint, status, revocation_generation, material_generation) \
                 VALUES ('cred-wh-1', 'u-wh-1', NULL, 'sendblue', 'api_key', 'iMessage', '+15557654321', 'active', 1, 1)",
            )
            .execute(&db.pool)
            .await?;
            let mut profile_tx = db.pool.begin().await?;
            sqlx::query("SET CONSTRAINTS ALL DEFERRED")
                .execute(&mut *profile_tx)
                .await?;
            sqlx::query(
                "INSERT INTO platform_access_profiles (id, user_id, organization_id, name, current_revision) \
                 VALUES ('prof-wh-1', 'u-wh-1', NULL, 'default', 1)",
            )
            .execute(&mut *profile_tx)
            .await?;
            sqlx::query(
                "INSERT INTO platform_access_profile_revisions (profile_id, revision) \
                 VALUES ('prof-wh-1', 1)",
            )
            .execute(&mut *profile_tx)
            .await?;
            profile_tx.commit().await?;
            sqlx::query(
                "INSERT INTO platform_access_profile_entries (profile_id, revision, capability_slot, credential_id) \
                 VALUES ('prof-wh-1', 1, 'messaging', 'cred-wh-1')",
            )
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO platform_environment_access_bindings (environment_id, profile_id, profile_revision) \
                 VALUES ('env-wh-1', 'prof-wh-1', 1)",
            )
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO verified_messaging_phones (organization_id, user_id, phone_number) \
                 VALUES ('org-wh-1', 'u-wh-1', '+15557654321')",
            )
            .execute(&db.pool)
            .await?;

            let webhook_id = "wh-6406-test";
            let webhook_secret = "synthetic-webhook-signing-secret";
            let sealed = super::super::seal_messaging_webhook_secret(
                &state.session_secret,
                "org-wh-1",
                "env-wh-1",
                webhook_id,
                webhook_secret,
            )
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            sqlx::query(
                "INSERT INTO environment_inbound_channels \
                    (environment_id, organization_id, enabled, agent, wake_on_event, messaging_enabled, messaging_default, \
                     messaging_allowed_senders, messaging_webhook_id, messaging_webhook_secret_ciphertext) \
                 VALUES ('env-wh-1', 'org-wh-1', TRUE, 'claude', TRUE, TRUE, TRUE, ARRAY['+15557654321'], $1, $2)",
            )
            .bind(webhook_id)
            .bind(&sealed)
            .execute(&db.pool)
            .await?;

            let sign_post = |event_id: &str| {
                let payload = serde_json::json!({
                    "event_id": event_id,
                    "from": "+15557654321",
                    "text": "hello sandbox"
                })
                .to_string();
                let mut mac = HmacSha256::new_from_slice(webhook_secret.as_bytes()).unwrap();
                mac.update(payload.as_bytes());
                let sig = format!("sha256={}", hex_lower(&mac.finalize().into_bytes()));
                let mut headers = HeaderMap::new();
                headers.insert(
                    "x-codewire-messaging-signature",
                    HeaderValue::from_str(&sig).unwrap(),
                );
                (headers, Bytes::from(payload))
            };

            let target = InboundTarget {
                environment_id: "env-wh-1".into(),
                environment_name: "wh-box".into(),
                organization_id: "org-wh-1".into(),
                creator_user_id: "u-wh-1".into(),
                agent: "claude".into(),
                wake_on_event: true,
                messaging_default: true,
            };
            let auth_user = AuthUser {
                user_id: "u-wh-1".into(),
                org_id: Some("org-wh-1".into()),
                is_admin: false,
                via_api_key: false,
            };

            // Active, enabled member passes target resolution, running check, and webhook ingress.
            ensure!(
                resolve_verified_sendblue_inbound_targets(&db.pool, "+15557654321")
                    .await?
                    .len()
                    == 1
            );
            ensure!(ensure_sandbox_running(&state, &auth_user, &target).await);
            let (headers, body) = sign_post("ev-live");
            let resp = messaging_webhook(
                State(state.clone()),
                Path(webhook_id.to_owned()),
                headers,
                body,
            )
            .await;
            ensure!(resp.status() == StatusCode::OK);

            // Each loss of standing must fail closed on both webhook ingress and Sendblue resolution.
            for (label, apply_sql, restore_sql) in [
                (
                    "disabled creator",
                    "UPDATE users SET enabled = FALSE WHERE id = 'u-wh-1'",
                    "UPDATE users SET enabled = TRUE WHERE id = 'u-wh-1'",
                ),
                (
                    "suspended creator",
                    "UPDATE users SET enabled = FALSE, suspended_at = NOW() WHERE id = 'u-wh-1'",
                    "UPDATE users SET enabled = TRUE, suspended_at = NULL WHERE id = 'u-wh-1'",
                ),
                (
                    "departed creator",
                    "DELETE FROM org_members WHERE org_id = 'org-wh-1' AND user_id = 'u-wh-1'",
                    "INSERT INTO org_members (id, org_id, user_id, role) VALUES ('om-wh-1', 'org-wh-1', 'u-wh-1', 'owner')",
                ),
                (
                    "suspended organization",
                    "UPDATE organizations SET suspended_at = NOW(), suspended_for = 'u-wh-1' WHERE id = 'org-wh-1'",
                    "UPDATE organizations SET suspended_at = NULL, suspended_for = NULL WHERE id = 'org-wh-1'",
                ),
                (
                    "deleting organization",
                    "UPDATE organizations SET deletion_state = 'deleting', deletion_generation = 1, \
                     deletion_operation_id = 'op-1', deletion_workflow_id = 'wf-1', \
                     deletion_requested_at = NOW(), deletion_phase = 'stopping' WHERE id = 'org-wh-1'",
                    "UPDATE organizations SET deletion_state = 'active', deletion_generation = 0, \
                     deletion_operation_id = NULL, deletion_workflow_id = NULL, \
                     deletion_requested_at = NULL, deletion_phase = NULL WHERE id = 'org-wh-1'",
                ),
            ] {
                sqlx::query(apply_sql).execute(&db.pool).await?;
                let resolved =
                    resolve_verified_sendblue_inbound_targets(&db.pool, "+15557654321").await?;
                ensure!(
                    resolved.is_empty(),
                    "{label}: Sendblue target resolution did not fail closed"
                );
                let ev_id = format!("ev-denied-{}", label.replace(' ', "-"));
                let (headers, body) = sign_post(&ev_id);
                let resp = messaging_webhook(
                    State(state.clone()),
                    Path(webhook_id.to_owned()),
                    headers,
                    body,
                )
                .await;
                ensure!(
                    resp.status() == StatusCode::NOT_FOUND,
                    "{label}: expected 404 NOT_FOUND from messaging_webhook, got {}",
                    resp.status()
                );
                let recorded: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM environment_channel_events WHERE event_id = $1)",
                )
                .bind(format!("{webhook_id}:{ev_id}"))
                .fetch_one(&db.pool)
                .await?;
                ensure!(!recorded, "{label}: denied webhook recorded an event");
                ensure!(
                    !ensure_sandbox_running(&state, &auth_user, &target).await,
                    "{label}: ensure_sandbox_running did not fail closed"
                );

                // A pending Sendblue phone pairing must also refuse verification while standing is lost.
                let pairing_id = format!("pair-{}", label.replace(' ', "-"));
                let pairing_hash = format!("hash-{}", label.replace(' ', "-"));
                sqlx::query(
                    "INSERT INTO sendblue_phone_pairings \
                        (id, user_id, organization_id, phone_number, code_hash, status, expires_at) \
                     VALUES ($1, 'u-wh-1', 'org-wh-1', '+15550001111', $2, 'pending', NOW() + INTERVAL '10 minutes')",
                )
                .bind(&pairing_id)
                .bind(&pairing_hash)
                .execute(&db.pool)
                .await?;
                ensure!(
                    !try_consume_sendblue_pairing(&db.pool, "+15550001111", &pairing_hash).await?,
                    "{label}: Sendblue phone pairing should not verify while standing is lost"
                );

                sqlx::query(restore_sql).execute(&db.pool).await?;
                ensure!(
                    try_consume_sendblue_pairing(&db.pool, "+15550001111", &pairing_hash).await?,
                    "{label}: Sendblue phone pairing should verify once standing is restored"
                );
            }

            Ok(())
        }
        .await;
        db.finish(result).await
    }

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn db_inbound_channels_enforces_sandbox_creator_ownership() -> anyhow::Result<()> {
        use crate::api::assistant_channels::{
            InboundChannelsConfig, get_environment_inbound_channels_core,
            set_environment_inbound_channels_core,
        };
        use crate::test_database_support::TestDatabase;

        let db = TestDatabase::create().await?;
        let result = async {
            let org_id = "org-inbound-authz";
            let creator_id = "user-inbound-creator";
            let member_id = "user-inbound-member";
            let admin_id = "user-inbound-admin";
            let private_env_id = "env-inbound-private";
            let org_env_id = "env-inbound-org";

            for (uid, email) in [
                (creator_id, "creator@example.test"),
                (member_id, "member@example.test"),
                (admin_id, "admin@example.test"),
            ] {
                sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                    .bind(uid)
                    .bind(email)
                    .execute(&db.pool)
                    .await?;
            }
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by, assistant_channels_enabled) \
                 VALUES ($1, 'Inbound Authz Org', 'inbound-authz-org', $2, TRUE)",
            )
            .bind(org_id)
            .bind(admin_id)
            .execute(&db.pool)
            .await?;
            for (uid, role) in [
                (creator_id, "member"),
                (member_id, "member"),
                (admin_id, "admin"),
            ] {
                sqlx::query(
                    "INSERT INTO org_members (id, org_id, user_id, role, created_at) \
                     VALUES ($1, $2, $3, $4, NOW())",
                )
                .bind(format!("mem-{uid}"))
                .bind(org_id)
                .bind(uid)
                .bind(role)
                .execute(&db.pool)
                .await?;
            }
            for (env_id, visibility) in [(private_env_id, "private"), (org_env_id, "organization")]
            {
                sqlx::query(
                    "INSERT INTO environments (id, org_id, created_by, type, name, state, visibility, project_spec) \
                     VALUES ($1, $2, $3, 'sandbox', $1, 'running', $4, '{}'::jsonb)",
                )
                .bind(env_id)
                .bind(org_id)
                .bind(creator_id)
                .bind(visibility)
                .execute(&db.pool)
                .await?;
            }
            // Even an explicit `owner` grant on the private Sandbox must not allow
            // configuring inbound webhooks that execute under `created_by`.
            sqlx::query(
                "INSERT INTO environment_access (id, environment_id, user_id, permission, granted_by) \
                 VALUES ('grant-admin-owner', $1, $2, 'owner', $3)",
            )
            .bind(private_env_id)
            .bind(admin_id)
            .bind(creator_id)
            .execute(&db.pool)
            .await?;

            let state = crate::api::test_state::offline(db.pool.clone()).await;
            let auth = |uid: &str| AuthUser {
                user_id: uid.to_owned(),
                org_id: Some(org_id.to_owned()),
                is_admin: false,
                via_api_key: false,
            };
            let creator = auth(creator_id);
            let member = auth(member_id);
            let admin = auth(admin_id);

            let mut attacker_cfg = InboundChannelsConfig::disabled_default(private_env_id.into());
            attacker_cfg.enabled = true;
            attacker_cfg.messaging_enabled = true;
            attacker_cfg.messaging_allowed_senders = vec!["+15550009999".into()];

            // Non-creator org member and org admin (even with explicit owner grant
            // or organization visibility) are both denied read and write fail-closed.
            for caller in [&member, &admin] {
                for env_id in [private_env_id, org_env_id] {
                    let get_err =
                        get_environment_inbound_channels_core(&state, caller, org_id, env_id)
                            .await
                            .expect_err("non-creator must be denied inbound channel read");
                    assert_eq!(get_err.status(), StatusCode::FORBIDDEN);

                    let mut cfg = attacker_cfg.clone();
                    cfg.environment_id = env_id.to_owned();
                    let set_err = set_environment_inbound_channels_core(
                        &state,
                        caller,
                        org_id,
                        cfg,
                        Some("attacker-secret"),
                    )
                    .await
                    .expect_err("non-creator must be denied inbound channel write");
                    assert_eq!(set_err.status(), StatusCode::FORBIDDEN);
                }
            }

            let row_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM environment_inbound_channels WHERE organization_id = $1",
            )
            .bind(org_id)
            .fetch_one(&db.pool)
            .await?;
            assert_eq!(row_count, 0, "failed writes must not create channel rows");

            // Creator can configure and read their own Sandbox's inbound channels.
            let mut creator_cfg = InboundChannelsConfig::disabled_default(private_env_id.into());
            creator_cfg.enabled = true;
            creator_cfg.messaging_enabled = true;
            creator_cfg.messaging_allowed_senders = vec!["+15551234567".into()];
            let saved = set_environment_inbound_channels_core(
                &state,
                &creator,
                org_id,
                creator_cfg,
                Some("creator-secret"),
            )
            .await
            .expect("creator must be allowed to configure inbound channels");
            assert!(
                saved
                    .messaging_webhook_path
                    .starts_with("/api/webhooks/channels/messaging/")
            );
            assert!(saved.messaging_webhook_secret_configured);

            let fetched =
                get_environment_inbound_channels_core(&state, &creator, org_id, private_env_id)
                    .await
                    .expect("creator must be allowed to read inbound channels");
            assert_eq!(fetched.messaging_webhook_path, saved.messaging_webhook_path);

            // Non-creators still cannot read the generated webhook path or overwrite it.
            for caller in [&member, &admin] {
                assert_eq!(
                    get_environment_inbound_channels_core(&state, caller, org_id, private_env_id)
                    .await
                    .expect_err("non-creator must not read webhook path")
                    .status(),
                    StatusCode::FORBIDDEN
                );
            }
            Ok(())
        }
        .await;
        db.finish(result).await
    }
}
