//! Per-Sandbox opt-in inbound channels, thread-to-agent routing, and verified
//! webhook ingress for Assistant channels (#6875).
//!
//! Every control-plane read/write verifies organization membership and
//! `organizations.assistant_channels_enabled = true`; per-Sandbox inbound
//! channel configuration additionally requires Sandbox creator ownership.
//! Inbound channels default to `enabled = false` for every Sandbox.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use axum::http::StatusCode;
use base64::Engine as _;
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use sqlx::Row;

use super::ApiState;
use super::environments::{coded, require_environment_access};

const INBOUND_CHANNEL_ACCESS_DENIED: &str = "Sandbox not found or access denied";

pub mod webhooks;

const MAX_GMAIL_FILTER_BYTES: usize = 512;
const MAX_SLACK_CHANNELS: usize = 64;
const MAX_MESSAGING_SENDERS: usize = 64;
const MAX_SENDER_BYTES: usize = 254;
const MAX_WEBHOOK_SECRET_BYTES: usize = 512;
const WEBHOOK_SECRET_DOMAIN: &[u8] = b"codewire:assistant-channels:messaging-webhook-secret:v1:";
const SENDBLUE_PAIRING_TTL_SECS: i64 = 15 * 60;
const SENDBLUE_PAIRING_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundChannelsConfig {
    pub environment_id: String,
    pub enabled: bool,
    pub agent: String,
    pub wake_on_event: bool,
    pub gmail_enabled: bool,
    pub gmail_filter: String,
    pub slack_enabled: bool,
    pub slack_channel_ids: Vec<String>,
    pub messaging_enabled: bool,
    pub messaging_allowed_senders: Vec<String>,
    pub messaging_webhook_path: String,
    pub messaging_webhook_secret_configured: bool,
    pub messaging_verified_sender: String,
    pub messaging_default: bool,
}

impl InboundChannelsConfig {
    pub fn disabled_default(environment_id: String) -> Self {
        Self {
            environment_id,
            enabled: false,
            agent: "claude".to_owned(),
            wake_on_event: true,
            gmail_enabled: false,
            gmail_filter: String::new(),
            slack_enabled: false,
            slack_channel_ids: Vec::new(),
            messaging_enabled: false,
            messaging_allowed_senders: Vec::new(),
            messaging_webhook_path: String::new(),
            messaging_webhook_secret_configured: false,
            messaging_verified_sender: String::new(),
            messaging_default: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendbluePairingStarted {
    pub pairing_id: String,
    pub code: String,
    pub sendblue_number: String,
    pub phone_number: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendbluePairingStatus {
    pub status: String,
    pub phone_number: String,
    pub sendblue_number: String,
    pub expires_at_unix: u64,
}

fn messaging_webhook_path(webhook_id: Option<&str>) -> String {
    match webhook_id {
        Some(id) if !id.is_empty() => format!("/api/webhooks/channels/messaging/{id}"),
        _ => String::new(),
    }
}

fn generate_messaging_webhook_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut id = String::with_capacity(35);
    id.push_str("wh_");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn webhook_secret_cipher(session_secret: &str) -> Aes256Gcm {
    let mut hasher = Sha256::new();
    hasher.update(WEBHOOK_SECRET_DOMAIN);
    hasher.update(session_secret.as_bytes());
    let key = hasher.finalize();
    Aes256Gcm::new_from_slice(&key).expect("SHA-256 output is 32 bytes")
}

pub(crate) fn seal_messaging_webhook_secret(
    session_secret: &str,
    org_id: &str,
    env_id: &str,
    webhook_id: &str,
    plaintext: &str,
) -> AppResult<String> {
    if plaintext.len() > MAX_WEBHOOK_SECRET_BYTES {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_messaging_webhook_secret",
            "messaging webhook signing secret is too long",
        ));
    }
    let cipher = webhook_secret_cipher(session_secret);
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let aad = format!("{org_id}:{env_id}:{webhook_id}");
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "webhook_secret_seal_failed",
                "failed to seal messaging webhook secret",
            )
        })?;
    let mut combined = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(format!(
        "v1:{}",
        base64::engine::general_purpose::STANDARD.encode(combined)
    ))
}

pub(crate) fn unseal_messaging_webhook_secret(
    session_secret: &str,
    org_id: &str,
    env_id: &str,
    webhook_id: &str,
    sealed: &str,
) -> Option<String> {
    let encoded = sealed.strip_prefix("v1:")?;
    let combined = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    if combined.len() <= 12 {
        return None;
    }
    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let cipher = webhook_secret_cipher(session_secret);
    let aad = format!("{org_id}:{env_id}:{webhook_id}");
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .ok()?;
    String::from_utf8(plaintext).ok()
}

/// Validate a strict E.164 phone number (`+` followed by 7..=15 digits, first digit 1..=9).
pub fn is_valid_e164_phone(value: &str) -> bool {
    let Some(digits) = value.strip_prefix('+') else {
        return false;
    };
    let len = digits.len();
    (7..=15).contains(&len)
        && matches!(digits.as_bytes()[0], b'1'..=b'9')
        && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Normalize a user-provided or webhook phone string into canonical E.164.
pub fn normalize_e164_phone(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let candidate = if trimmed.starts_with('+') {
        format!("+{digits}")
    } else if let Some(rest) = digits.strip_prefix("00") {
        format!("+{rest}")
    } else if digits.len() == 11 && digits.starts_with('1') {
        format!("+{digits}")
    } else {
        return None;
    };
    is_valid_e164_phone(&candidate).then_some(candidate)
}

pub(crate) fn hash_sendblue_pairing_code(code: &str) -> String {
    let normalized = code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"codewire:sendblue-pairing:v1:");
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn extract_sendblue_pairing_candidates(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in content.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        let upper = raw.trim_matches('-').to_ascii_uppercase();
        if upper.len() == 9
            && let Some(suffix) = upper.strip_prefix("CW-")
            && suffix
                .bytes()
                .all(|b| SENDBLUE_PAIRING_ALPHABET.contains(&b))
            && !out.contains(&upper)
        {
            out.push(upper);
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

fn generate_sendblue_pairing_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut id = String::with_capacity(36);
    id.push_str("sbp_");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn generate_sendblue_pairing_code() -> String {
    let mut bytes = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut code = String::with_capacity(9);
    code.push_str("CW-");
    for byte in bytes {
        let idx = (byte as usize) % SENDBLUE_PAIRING_ALPHABET.len();
        code.push(SENDBLUE_PAIRING_ALPHABET[idx] as char);
    }
    code
}

pub(crate) fn sendblue_from_number_env() -> Option<String> {
    std::env::var("CODEWIRE_SENDBLUE_FROM_NUMBER")
        .ok()
        .and_then(|v| normalize_e164_phone(&v))
}

pub(crate) fn sendblue_webhook_secret_env() -> Option<String> {
    std::env::var("CODEWIRE_SENDBLUE_WEBHOOK_SECRET")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Validate an E.164 phone number (`+15551234567`) or Apple ID email address.
pub fn is_valid_messaging_sender(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_SENDER_BYTES {
        return false;
    }
    if value.starts_with('+') {
        return is_valid_e164_phone(value);
    }
    // Allow Apple ID email addresses (`user@icloud.com`).
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

fn validate_config(mut config: InboundChannelsConfig) -> AppResult<InboundChannelsConfig> {
    if config.environment_id.trim().is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_environment_id",
            "environment_id is required",
        ));
    }
    let agent = if config.agent.trim().is_empty() {
        "claude".to_owned()
    } else {
        config.agent.trim().to_owned()
    };
    if !matches!(agent.as_str(), "claude" | "codex" | "agy") {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_agent",
            "agent must be claude, codex, or agy",
        ));
    }
    config.agent = agent;
    config.gmail_filter = config.gmail_filter.trim().to_owned();
    if config.gmail_filter.len() > MAX_GMAIL_FILTER_BYTES {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_gmail_filter",
            "gmail_filter exceeds maximum length",
        ));
    }
    if config.slack_channel_ids.len() > MAX_SLACK_CHANNELS {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "too_many_slack_channels",
            "at most 64 Slack channels may be configured",
        ));
    }
    let mut normalized_channels = Vec::with_capacity(config.slack_channel_ids.len());
    for channel in config.slack_channel_ids {
        let trimmed = channel.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_slack_channel",
                "Slack channel IDs must be alphanumeric",
            ));
        }
        if !normalized_channels.iter().any(|c| c == trimmed) {
            normalized_channels.push(trimmed.to_owned());
        }
    }
    config.slack_channel_ids = normalized_channels;

    if config.messaging_allowed_senders.len() > MAX_MESSAGING_SENDERS {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "too_many_senders",
            "at most 64 allowed messaging senders may be configured",
        ));
    }
    let mut normalized_senders = Vec::with_capacity(config.messaging_allowed_senders.len());
    for sender in config.messaging_allowed_senders {
        let trimmed = sender.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_messaging_sender(trimmed) {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_messaging_sender",
                "messaging senders must be E.164 phone numbers (+15551234567) or Apple ID emails",
            ));
        }
        if !normalized_senders.iter().any(|s| s == trimmed) {
            normalized_senders.push(trimmed.to_owned());
        }
    }
    config.messaging_allowed_senders = normalized_senders;
    Ok(config)
}

async fn require_org_feature(state: &ApiState, user: &AuthUser, org_id: &str) -> AppResult<()> {
    user_org_role(&state.pool, user, org_id)
        .await?
        .ok_or_else(|| {
            coded(
                StatusCode::FORBIDDEN,
                "forbidden",
                "not a member of organization",
            )
        })?;

    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT assistant_channels_enabled FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&state.pool)
            .await?;

    if enabled != Some(true) {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "assistant_channels_disabled",
            "Assistant channels are not enabled for this organization",
        ));
    }
    Ok(())
}

/// Enforces org membership, the assistant-channels feature flag, owner-level
/// Sandbox access, and strict creator ownership (`environments.created_by`),
/// because inbound webhooks dispatch agent actions under the creator's identity.
async fn require_inbound_channel_owner(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<()> {
    require_org_feature(state, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "owner",
        INBOUND_CHANNEL_ACCESS_DENIED,
    )
    .await?;

    let creator_id: Option<String> =
        sqlx::query_scalar("SELECT created_by FROM environments WHERE id = $1 AND org_id = $2")
            .bind(env_id)
            .bind(org_id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();

    if creator_id.as_deref() != Some(user.user_id.as_str()) {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "access_denied",
            INBOUND_CHANNEL_ACCESS_DENIED,
        ));
    }
    Ok(())
}

/// Resolve the single verified E.164 phone number attached to a Sandbox via its
/// active Sendblue credential (`platform_credentials.account_hint` +
/// `verified_messaging_phones`).
async fn resolve_verified_sendblue_sender(
    state: &ApiState,
    org_id: &str,
    env_id: &str,
) -> AppResult<String> {
    let sender: Option<String> = sqlx::query_scalar(
        "SELECT pc.account_hint \
         FROM platform_environment_access_bindings b \
         JOIN platform_access_profile_entries ape \
           ON ape.profile_id = b.profile_id \
          AND ape.revision = b.profile_revision \
          AND ape.capability_slot = 'messaging' \
         JOIN platform_credentials pc \
           ON pc.id = ape.credential_id \
          AND pc.provider = 'sendblue' \
          AND pc.status = 'active' \
          AND pc.user_id IS NOT NULL \
          AND pc.account_hint IS NOT NULL \
          AND (pc.organization_id IS NULL OR pc.organization_id = $2) \
         JOIN verified_messaging_phones vp \
           ON vp.organization_id = $2 \
          AND vp.phone_number = pc.account_hint \
          AND vp.user_id = pc.user_id \
         WHERE b.environment_id = $1 \
         LIMIT 1",
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(sender.unwrap_or_default())
}

pub async fn get_environment_inbound_channels_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<InboundChannelsConfig> {
    require_inbound_channel_owner(state, user, org_id, env_id).await?;
    let verified_sender = resolve_verified_sendblue_sender(state, org_id, env_id).await?;
    let row = sqlx::query(
        "SELECT environment_id, enabled, agent, wake_on_event, gmail_enabled, gmail_filter, \
                slack_enabled, slack_channel_ids, messaging_enabled, messaging_allowed_senders, \
                messaging_webhook_id, messaging_webhook_secret_ciphertext IS NOT NULL AS has_webhook_secret, \
                messaging_default \
         FROM environment_inbound_channels \
         WHERE environment_id = $1 AND organization_id = $2",
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = row else {
        let mut defaults = InboundChannelsConfig::disabled_default(env_id.to_owned());
        defaults.messaging_verified_sender = verified_sender;
        return Ok(defaults);
    };

    let webhook_id: Option<String> = row.get("messaging_webhook_id");
    Ok(InboundChannelsConfig {
        environment_id: row.get("environment_id"),
        enabled: row.get("enabled"),
        agent: row.get("agent"),
        wake_on_event: row.get("wake_on_event"),
        gmail_enabled: row.get("gmail_enabled"),
        gmail_filter: row.get("gmail_filter"),
        slack_enabled: row.get("slack_enabled"),
        slack_channel_ids: row.get("slack_channel_ids"),
        messaging_enabled: row.get("messaging_enabled"),
        messaging_allowed_senders: row.get("messaging_allowed_senders"),
        messaging_webhook_path: messaging_webhook_path(webhook_id.as_deref()),
        messaging_webhook_secret_configured: row.get("has_webhook_secret"),
        messaging_verified_sender: verified_sender,
        messaging_default: row.get("messaging_default"),
    })
}

pub async fn set_environment_inbound_channels_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    mut config: InboundChannelsConfig,
    messaging_webhook_secret: Option<&str>,
) -> AppResult<InboundChannelsConfig> {
    config = validate_config(config)?;
    require_inbound_channel_owner(state, user, org_id, &config.environment_id).await?;

    let existing: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT messaging_webhook_id, messaging_webhook_secret_ciphertext \
         FROM environment_inbound_channels \
         WHERE environment_id = $1 AND organization_id = $2",
    )
    .bind(&config.environment_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let (existing_webhook_id, existing_secret_ciphertext) = existing.unwrap_or((None, None));
    let new_secret = messaging_webhook_secret
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let webhook_id = match existing_webhook_id {
        Some(id) if !id.is_empty() => Some(id),
        _ if config.messaging_enabled || new_secret.is_some() => {
            Some(generate_messaging_webhook_id())
        }
        _ => None,
    };

    let secret_ciphertext = match (new_secret, webhook_id.as_deref()) {
        (Some(secret), Some(id)) => Some(seal_messaging_webhook_secret(
            &state.session_secret,
            org_id,
            &config.environment_id,
            id,
            secret,
        )?),
        _ => existing_secret_ciphertext,
    };

    if !config.messaging_enabled {
        config.messaging_default = false;
    }

    let mut tx = state.pool.begin().await?;
    if config.messaging_default {
        // Keep at most one default Sendblue inbound Sandbox per user/org so
        // plain texts never fan out across multiple enabled Sandboxes.
        sqlx::query(
            "UPDATE environment_inbound_channels ic \
             SET messaging_default = FALSE, updated_at = NOW() \
             FROM environments e \
             WHERE ic.environment_id = e.id \
               AND ic.organization_id = $1 \
               AND ic.environment_id <> $2 \
               AND e.org_id = $1 \
               AND e.created_by = $3 \
               AND ic.messaging_default = TRUE",
        )
        .bind(org_id)
        .bind(&config.environment_id)
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO environment_inbound_channels ( \
            environment_id, organization_id, enabled, agent, wake_on_event, \
            gmail_enabled, gmail_filter, slack_enabled, slack_channel_ids, \
            messaging_enabled, messaging_allowed_senders, \
            messaging_webhook_id, messaging_webhook_secret_ciphertext, \
            messaging_default, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW()) \
         ON CONFLICT (environment_id) DO UPDATE SET \
            enabled = EXCLUDED.enabled, \
            agent = EXCLUDED.agent, \
            wake_on_event = EXCLUDED.wake_on_event, \
            gmail_enabled = EXCLUDED.gmail_enabled, \
            gmail_filter = EXCLUDED.gmail_filter, \
            slack_enabled = EXCLUDED.slack_enabled, \
            slack_channel_ids = EXCLUDED.slack_channel_ids, \
            messaging_enabled = EXCLUDED.messaging_enabled, \
            messaging_allowed_senders = EXCLUDED.messaging_allowed_senders, \
            messaging_webhook_id = EXCLUDED.messaging_webhook_id, \
            messaging_webhook_secret_ciphertext = EXCLUDED.messaging_webhook_secret_ciphertext, \
            messaging_default = EXCLUDED.messaging_default, \
            updated_at = NOW()",
    )
    .bind(&config.environment_id)
    .bind(org_id)
    .bind(config.enabled)
    .bind(&config.agent)
    .bind(config.wake_on_event)
    .bind(config.gmail_enabled)
    .bind(&config.gmail_filter)
    .bind(config.slack_enabled)
    .bind(&config.slack_channel_ids)
    .bind(config.messaging_enabled)
    .bind(&config.messaging_allowed_senders)
    .bind(&webhook_id)
    .bind(&secret_ciphertext)
    .bind(config.messaging_default)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    config.messaging_webhook_path = messaging_webhook_path(webhook_id.as_deref());
    config.messaging_webhook_secret_configured = secret_ciphertext.is_some();
    config.messaging_verified_sender =
        resolve_verified_sendblue_sender(state, org_id, &config.environment_id).await?;
    Ok(config)
}

pub async fn start_sendblue_pairing_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    raw_phone_number: &str,
) -> AppResult<SendbluePairingStarted> {
    require_org_feature(state, user, org_id).await?;
    let Some(sendblue_number) = sendblue_from_number_env() else {
        return Err(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "sendblue_not_configured",
            "Codewire's Sendblue phone number is not configured for this environment",
        ));
    };
    if sendblue_webhook_secret_env().is_none() {
        return Err(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "sendblue_not_configured",
            "Codewire's Sendblue webhook secret is not configured for this environment",
        ));
    }
    let Some(phone_number) = normalize_e164_phone(raw_phone_number) else {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_phone_number",
            "Enter a valid phone number with country code (for example, +1 555 123 4567)",
        ));
    };
    if phone_number == sendblue_number {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_phone_number",
            "Enter your personal phone number, not Codewire's Sendblue number",
        ));
    }

    let recent_attempts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) \
         FROM sendblue_phone_pairings \
         WHERE user_id = $1 \
           AND created_at > NOW() - INTERVAL '15 minutes'",
    )
    .bind(&user.user_id)
    .fetch_one(&state.pool)
    .await?;
    if recent_attempts >= 5 {
        return Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "sendblue_pairing_rate_limited",
            "Too many iMessage pairing attempts. Wait a few minutes and try again.",
        ));
    }

    let pairing_id = generate_sendblue_pairing_id();
    let code = generate_sendblue_pairing_code();
    let code_hash = hash_sendblue_pairing_code(&code);
    let expires_at =
        time::OffsetDateTime::now_utc() + time::Duration::seconds(SENDBLUE_PAIRING_TTL_SECS);
    let expires_at_unix = u64::try_from(expires_at.unix_timestamp()).unwrap_or(0);

    // Expire any previous pending pairing for this user + org so only the
    // latest code is active.
    sqlx::query(
        "UPDATE sendblue_phone_pairings \
         SET status = 'expired' \
         WHERE user_id = $1 AND organization_id = $2 AND status = 'pending'",
    )
    .bind(&user.user_id)
    .bind(org_id)
    .execute(&state.pool)
    .await?;

    sqlx::query(
        "INSERT INTO sendblue_phone_pairings \
            (id, user_id, organization_id, phone_number, code_hash, status, expires_at) \
         VALUES ($1, $2, $3, $4, $5, 'pending', $6)",
    )
    .bind(&pairing_id)
    .bind(&user.user_id)
    .bind(org_id)
    .bind(&phone_number)
    .bind(&code_hash)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    Ok(SendbluePairingStarted {
        pairing_id,
        code,
        sendblue_number,
        phone_number,
        expires_at_unix,
    })
}

pub async fn check_sendblue_pairing_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    pairing_id: &str,
) -> AppResult<SendbluePairingStatus> {
    require_org_feature(state, user, org_id).await?;
    let trimmed_id = pairing_id.trim();
    if trimmed_id.is_empty() || trimmed_id.len() > 64 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_pairing_id",
            "pairing_id is required",
        ));
    }
    let row = sqlx::query(
        "SELECT phone_number, status, expires_at \
         FROM sendblue_phone_pairings \
         WHERE id = $1 AND user_id = $2 AND organization_id = $3",
    )
    .bind(trimmed_id)
    .bind(&user.user_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = row else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "pairing_not_found",
            "Sendblue pairing challenge not found",
        ));
    };
    let phone_number: String = row.get("phone_number");
    let raw_status: String = row.get("status");
    let expires_at: time::OffsetDateTime = row.get("expires_at");
    let status = if raw_status == "pending" && expires_at <= time::OffsetDateTime::now_utc() {
        "expired".to_owned()
    } else {
        raw_status
    };
    let expires_at_unix = u64::try_from(expires_at.unix_timestamp()).unwrap_or(0);
    Ok(SendbluePairingStatus {
        status,
        phone_number,
        sendblue_number: sendblue_from_number_env().unwrap_or_default(),
        expires_at_unix,
    })
}

pub async fn complete_sendblue_pairing_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    pairing_id: &str,
) -> AppResult<String> {
    require_org_feature(state, user, org_id).await?;
    let trimmed_id = pairing_id.trim();
    if trimmed_id.is_empty() || trimmed_id.len() > 64 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_pairing_id",
            "pairing_id is required",
        ));
    }
    let phone: Option<String> = sqlx::query_scalar(
        "UPDATE sendblue_phone_pairings \
         SET status = 'completed' \
         WHERE id = $1 \
           AND user_id = $2 \
           AND organization_id = $3 \
           AND status = 'verified' \
           AND expires_at > NOW() \
         RETURNING phone_number",
    )
    .bind(trimmed_id)
    .bind(&user.user_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(phone_number) = phone else {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "pairing_not_verified",
            "Phone number verification text has not been received yet or has expired",
        ));
    };
    Ok(phone_number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messaging_sender_validation_accepts_e164_and_apple_id_emails() {
        assert!(is_valid_messaging_sender("+15551234567"));
        assert!(is_valid_messaging_sender("+442079460958"));
        assert!(is_valid_messaging_sender("alex@icloud.com"));
        assert!(!is_valid_messaging_sender(""));
        assert!(!is_valid_messaging_sender("15551234567"));
        assert!(!is_valid_messaging_sender("+05551234567"));
        assert!(!is_valid_messaging_sender("not-an-email"));
        assert!(!is_valid_messaging_sender("a@b"));
    }

    #[test]
    fn config_validation_rejects_unknown_agents_and_invalid_senders() {
        let mut cfg = InboundChannelsConfig::disabled_default("env-1".into());
        cfg.agent = "unknown".into();
        assert!(validate_config(cfg).is_err());

        let mut cfg = InboundChannelsConfig::disabled_default("env-1".into());
        cfg.messaging_allowed_senders = vec!["not-e164".into()];
        assert!(validate_config(cfg).is_err());

        let mut cfg = InboundChannelsConfig::disabled_default("env-1".into());
        cfg.agent = "codex".into();
        cfg.messaging_allowed_senders = vec![" +15551234567 ".into(), "+15551234567".into()];
        let validated = validate_config(cfg).unwrap();
        assert_eq!(validated.messaging_allowed_senders, vec!["+15551234567"]);
    }

    #[test]
    fn messaging_webhook_secret_seals_and_binds_to_sandbox_aad() {
        let sealed = seal_messaging_webhook_secret(
            "session-secret-material",
            "org-1",
            "env-1",
            "wh_abc123",
            "linq-whsec-demo",
        )
        .expect("seal succeeds");
        assert!(sealed.starts_with("v1:"));
        assert!(!sealed.contains("linq-whsec-demo"));
        assert_eq!(
            unseal_messaging_webhook_secret(
                "session-secret-material",
                "org-1",
                "env-1",
                "wh_abc123",
                &sealed,
            )
            .as_deref(),
            Some("linq-whsec-demo")
        );
        assert!(
            unseal_messaging_webhook_secret(
                "session-secret-material",
                "org-1",
                "env-2",
                "wh_abc123",
                &sealed,
            )
            .is_none()
        );
        assert!(
            unseal_messaging_webhook_secret(
                "wrong-session-secret",
                "org-1",
                "env-1",
                "wh_abc123",
                &sealed,
            )
            .is_none()
        );
    }

    #[test]
    fn sendblue_pairing_helpers_normalize_extract_and_hash() {
        assert_eq!(
            normalize_e164_phone("+1 (555) 123-4567").as_deref(),
            Some("+15551234567")
        );
        assert_eq!(
            normalize_e164_phone("0044 20 7946 0958").as_deref(),
            Some("+442079460958")
        );
        assert_eq!(
            normalize_e164_phone("1-555-123-4567").as_deref(),
            Some("+15551234567")
        );
        assert!(normalize_e164_phone("555-1234").is_none());

        let code = generate_sendblue_pairing_code();
        assert!(code.starts_with("CW-"));
        assert_eq!(code.len(), 9);
        assert_eq!(
            extract_sendblue_pairing_candidates(&format!("Please link {code} thanks!")),
            vec![code.clone()]
        );
        assert_eq!(
            extract_sendblue_pairing_candidates("cw-ab34cd"),
            vec!["CW-AB34CD".to_owned()]
        );
        // Ambiguous characters (0, O, 1, I) are excluded from the pairing alphabet.
        assert!(extract_sendblue_pairing_candidates("CW-000000").is_empty());
        assert_eq!(
            hash_sendblue_pairing_code("cw-ab34cd"),
            hash_sendblue_pairing_code("CW-AB34CD")
        );
    }
}
