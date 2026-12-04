//! Per-Sandbox opt-in inbound channels, thread-to-agent routing, and verified
//! webhook ingress for Assistant channels (#6875).
//!
//! Every control-plane read/write verifies organization membership and
//! `organizations.assistant_channels_enabled = true`. Inbound channels default
//! to `enabled = false` for every Sandbox.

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
use super::environments::coded;

pub mod webhooks;

const MAX_GMAIL_FILTER_BYTES: usize = 512;
const MAX_SLACK_CHANNELS: usize = 64;
const MAX_MESSAGING_SENDERS: usize = 64;
const MAX_SENDER_BYTES: usize = 254;
const MAX_WEBHOOK_SECRET_BYTES: usize = 512;
const WEBHOOK_SECRET_DOMAIN: &[u8] = b"codewire:assistant-channels:messaging-webhook-secret:v1:";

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
        }
    }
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

/// Validate an E.164 phone number (`+15551234567`) or Apple ID email address.
pub fn is_valid_messaging_sender(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_SENDER_BYTES {
        return false;
    }
    if let Some(digits) = value.strip_prefix('+') {
        let len = digits.len();
        return (7..=15).contains(&len)
            && matches!(digits.as_bytes()[0], b'1'..=b'9')
            && digits.bytes().all(|b| b.is_ascii_digit());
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

async fn require_org_access_and_feature(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<()> {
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

    let env_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM environments WHERE id = $1 AND organization_id = $2")
            .bind(env_id)
            .bind(org_id)
            .fetch_optional(&state.pool)
            .await?;

    if env_exists.is_none() {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "environment_not_found",
            "Sandbox not found in organization",
        ));
    }
    Ok(())
}

pub async fn get_environment_inbound_channels_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<InboundChannelsConfig> {
    require_org_access_and_feature(state, user, org_id, env_id).await?;
    let row = sqlx::query(
        "SELECT environment_id, enabled, agent, wake_on_event, gmail_enabled, gmail_filter, \
                slack_enabled, slack_channel_ids, messaging_enabled, messaging_allowed_senders, \
                messaging_webhook_id, messaging_webhook_secret_ciphertext IS NOT NULL AS has_webhook_secret \
         FROM environment_inbound_channels \
         WHERE environment_id = $1 AND organization_id = $2",
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = row else {
        return Ok(InboundChannelsConfig::disabled_default(env_id.to_owned()));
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
    require_org_access_and_feature(state, user, org_id, &config.environment_id).await?;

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

    sqlx::query(
        "INSERT INTO environment_inbound_channels ( \
            environment_id, organization_id, enabled, agent, wake_on_event, \
            gmail_enabled, gmail_filter, slack_enabled, slack_channel_ids, \
            messaging_enabled, messaging_allowed_senders, \
            messaging_webhook_id, messaging_webhook_secret_ciphertext, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NOW()) \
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
    .execute(&state.pool)
    .await?;

    config.messaging_webhook_path = messaging_webhook_path(webhook_id.as_deref());
    config.messaging_webhook_secret_configured = secret_ciphertext.is_some();
    Ok(config)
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
}
