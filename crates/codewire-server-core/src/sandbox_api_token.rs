//! Short-lived sandbox API tokens (`cwsb_`, #6978, `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! A sandbox API token is minted by orchestration on the Pod-bound
//! workspace-binding listener (`8087`) and held strictly in host `pod-runtime`
//! memory outside the guest microVM:
//!
//! `cwsb_` || `base64url(claims)` || `.` || `base64url(HMAC-SHA256(key, base64url(claims)))`
//! with `key = HMAC-SHA256(session_secret, SANDBOX_API_TOKEN_KEY_LABEL)`.
//!
//! The derived key never signs anything else (domain-separated from `peer_token`
//! and internal HMAC keys). Every product RPC using a `cwsb_` token validates
//! the signature, expiry window, and live database state (sandbox running,
//! matching `operation_generation`, active org, enabled creator who is still an
//! org member), and resolves to a distinct fail-closed [`SandboxPrincipal`]
//! rather than an [`crate::auth::AuthUser`].

use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;

use crate::error::AppError;

/// Prefix that distinguishes sandbox API tokens from `cw_` API keys and opaque
/// OAuth / user tokens without ambiguity or fallthrough.
pub const SANDBOX_API_TOKEN_PREFIX: &str = "cwsb_";
/// Lifetime of one sandbox API token. Host `pod-runtime` refreshes at half.
pub const SANDBOX_API_TOKEN_LIFETIME_SECS: i64 = 5 * 60;
/// Clock skew tolerated between issuer and validator.
pub const SANDBOX_API_TOKEN_LEEWAY_SECS: i64 = 30;
/// Derivation label for the HMAC key that signs sandbox API tokens.
const SANDBOX_API_TOKEN_KEY_LABEL: &[u8] = b"codewire/sandbox-api-token/v1";
/// Longest token accepted, well above a real one (~350 bytes).
const MAX_SANDBOX_API_TOKEN_BYTES: usize = 1024;
/// Environment variable that enables in-sandbox API token minting and
/// verification (#6978). Defaults to off until observed on Kind and Dev.
pub const SANDBOX_API_AUTH_ENABLED_ENV: &str = "CODEWIRE_SANDBOX_API_AUTH_ENABLED";
/// Environment variable that enables agent-to-agent Mesh peer messaging and
/// peer commands for in-sandbox tokens (#7478). Defaults to off until observed
/// on Kind and Dev.
pub const AGENT_MESH_ENABLED_ENV: &str = "CODEWIRE_AGENT_MESH_ENABLED";

fn parse_env_bool(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Reads [`SANDBOX_API_AUTH_ENABLED_ENV`] as a boolean (defaults to `false`).
pub fn enabled_from_env() -> bool {
    parse_env_bool(SANDBOX_API_AUTH_ENABLED_ENV)
}

/// Reads [`AGENT_MESH_ENABLED_ENV`] as a boolean (defaults to `false`).
pub fn agent_mesh_enabled_from_env() -> bool {
    parse_env_bool(AGENT_MESH_ENABLED_ENV)
}

/// Returns `true` when `token` carries the `cwsb_` prefix.
pub fn is_sandbox_api_token(token: &str) -> bool {
    token.starts_with(SANDBOX_API_TOKEN_PREFIX)
}

/// Default and hard upper bounds for Phase 2 opt-in `sandbox:spawn` (#7192).
pub const DEFAULT_SPAWN_MAX_DEPTH: i32 = 1;
pub const MAX_SPAWN_MAX_DEPTH: i32 = 3;
pub const DEFAULT_SPAWN_MAX_CHILDREN: i32 = 5;
pub const MAX_SPAWN_MAX_CHILDREN: i32 = 20;

/// Capabilities a [`SandboxPrincipal`] may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxCapability {
    /// Read-only inspection of the Sandbox's own metadata, daemon status, and
    /// ports (`docs/dev/SANDBOX-API-AUTH.md`, Phase 1).
    SelfRead,
    /// Agent-to-agent Mesh peer listing and managed-conversation messaging on
    /// the Sandbox's own Mesh network (#7478).
    MeshMessage,
    /// Agent-to-agent Mesh peer command execution, session launch, and
    /// terminal messaging on the Sandbox's own Mesh network (#7478).
    MeshCommand,
    /// Opt-in delegated creation and management of strict descendant Sandboxes
    /// (`docs/dev/SANDBOX-API-AUTH.md`, Phase 2, #7192).
    Spawn,
}

impl SandboxCapability {
    const fn bit(self) -> u32 {
        match self {
            Self::SelfRead => 1 << 0,
            Self::MeshMessage => 1 << 1,
            Self::MeshCommand => 1 << 2,
            Self::Spawn => 1 << 3,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfRead => "self-read",
            Self::MeshMessage => "mesh-message",
            Self::MeshCommand => "mesh-command",
            Self::Spawn => "sandbox:spawn",
        }
    }
}

/// Closed bitmask of [`SandboxCapability`] grants carried by a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxCapabilities(u32);

impl SandboxCapabilities {
    const ALL_KNOWN_BITS: u32 = SandboxCapability::SelfRead.bit()
        | SandboxCapability::MeshMessage.bit()
        | SandboxCapability::MeshCommand.bit()
        | SandboxCapability::Spawn.bit();

    pub const fn self_read() -> Self {
        Self(SandboxCapability::SelfRead.bit())
    }

    pub const fn with(self, capability: SandboxCapability) -> Self {
        Self(self.0 | capability.bit())
    }

    pub const fn with_spawn(self, can_spawn: bool) -> Self {
        if can_spawn {
            self.with(SandboxCapability::Spawn)
        } else {
            self
        }
    }

    /// Capabilities for a Sandbox attached to a Mesh network with the given
    /// network-level peer access policy (`"ports"`, `"managed"`, `"commands"`),
    /// when `agent_mesh_enabled` is true.
    pub fn for_mesh_network_policy(agent_mesh_enabled: bool, peer_access: Option<&str>) -> Self {
        let mut caps = Self::self_read();
        if !agent_mesh_enabled {
            return caps;
        }
        match peer_access {
            Some("managed") => caps = caps.with(SandboxCapability::MeshMessage),
            Some("commands") => {
                caps = caps
                    .with(SandboxCapability::MeshMessage)
                    .with(SandboxCapability::MeshCommand);
            }
            _ => {}
        }
        caps
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Parses a wire bitmask, refusing zero or unknown capability bits.
    pub fn from_bits_checked(bits: u32) -> Option<Self> {
        if bits == 0 || (bits & !Self::ALL_KNOWN_BITS) != 0 {
            return None;
        }
        Some(Self(bits))
    }

    pub const fn allows(self, capability: SandboxCapability) -> bool {
        (self.0 & capability.bit()) != 0
    }

    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for capability in [
            SandboxCapability::SelfRead,
            SandboxCapability::MeshMessage,
            SandboxCapability::MeshCommand,
            SandboxCapability::Spawn,
        ] {
            if self.allows(capability) {
                out.push(capability.as_str());
            }
        }
        out
    }
}

/// Inputs required to mint a sandbox API token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxApiIssueInput<'a> {
    pub environment_id: &'a str,
    pub pod_uid: &'a str,
    pub org_id: &'a str,
    pub creator_user_id: &'a str,
    pub generation: i64,
    pub capabilities: SandboxCapabilities,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Cryptographically verified claims from a `cwsb_` token before live DB
/// confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxApiClaims {
    pub environment_id: String,
    pub pod_uid: String,
    pub org_id: String,
    pub creator_user_id: String,
    pub generation: i64,
    pub capabilities: SandboxCapabilities,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Live-verified sandbox identity attached to a Connect request instead of
/// [`crate::auth::AuthUser`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPrincipal {
    pub environment_id: String,
    pub pod_uid: String,
    pub environment_name: Option<String>,
    pub org_id: String,
    pub creator_user_id: String,
    pub generation: i64,
    pub capabilities: SandboxCapabilities,
}

impl SandboxPrincipal {
    /// Whether `requested_org` and `requested_env` refer to this sandbox.
    /// Empty strings select self; `"self"` selects self; a non-empty org must
    /// match `self.org_id`; a non-empty environment must match either
    /// `self.environment_id` or `self.environment_name`.
    pub fn targets_self(&self, requested_org: &str, requested_env: &str) -> bool {
        let org_ok = requested_org.is_empty() || requested_org == self.org_id;
        if !org_ok {
            return false;
        }
        if requested_env.is_empty() || requested_env == "self" {
            return true;
        }
        if requested_env == self.environment_id {
            return true;
        }
        self.environment_name
            .as_deref()
            .is_some_and(|name| !name.is_empty() && name == requested_env)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SandboxApiTokenError {
    #[error("invalid sandbox API token: {0}")]
    Invalid(Cow<'static, str>),
    #[error("sandbox API token expired")]
    Expired,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireClaims {
    v: u8,
    env: String,
    pod: String,
    org: String,
    usr: String,
    #[serde(rename = "gen")]
    generation: i64,
    cap: u32,
    iat: i64,
    exp: i64,
}

fn derived_key(secret: &str) -> Result<[u8; 32], SandboxApiTokenError> {
    if secret.is_empty() {
        return Err(SandboxApiTokenError::Invalid(Cow::Borrowed(
            "missing secret",
        )));
    }
    let mut key = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("hmac init")))?;
    key.update(SANDBOX_API_TOKEN_KEY_LABEL);
    Ok(key.finalize().into_bytes().into())
}

/// Mints a short-lived `cwsb_` sandbox API token.
pub fn issue(
    secret: &str,
    input: &SandboxApiIssueInput<'_>,
) -> Result<String, SandboxApiTokenError> {
    if input.environment_id.is_empty()
        || input.pod_uid.is_empty()
        || input.org_id.is_empty()
        || input.creator_user_id.is_empty()
        || input.generation <= 0
        || input.issued_at <= 0
        || input.expires_at <= input.issued_at
        || input.expires_at - input.issued_at > SANDBOX_API_TOKEN_LIFETIME_SECS
    {
        return Err(SandboxApiTokenError::Invalid(Cow::Borrowed(
            "invalid claims",
        )));
    }
    let key = derived_key(secret)?;
    let wire = WireClaims {
        v: 1,
        env: input.environment_id.to_owned(),
        pod: input.pod_uid.to_owned(),
        org: input.org_id.to_owned(),
        usr: input.creator_user_id.to_owned(),
        generation: input.generation,
        cap: input.capabilities.bits(),
        iat: input.issued_at,
        exp: input.expires_at,
    };
    let payload = serde_json::to_vec(&wire)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("encode claims")))?;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let encoded = engine.encode(&payload);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("hmac init")))?;
    mac.update(encoded.as_bytes());
    Ok(format!(
        "{SANDBOX_API_TOKEN_PREFIX}{encoded}.{}",
        engine.encode(mac.finalize().into_bytes())
    ))
}

/// Validates the signature, schema, capabilities, and expiry window at unix
/// second `now`. Callers must still verify live database state before admitting
/// a request.
pub fn validate(
    secret: &str,
    token: &str,
    now: i64,
) -> Result<SandboxApiClaims, SandboxApiTokenError> {
    if token.len() <= SANDBOX_API_TOKEN_PREFIX.len() || token.len() > MAX_SANDBOX_API_TOKEN_BYTES {
        return Err(SandboxApiTokenError::Invalid(Cow::Borrowed(
            "invalid format",
        )));
    }
    let body =
        token
            .strip_prefix(SANDBOX_API_TOKEN_PREFIX)
            .ok_or(SandboxApiTokenError::Invalid(Cow::Borrowed(
                "invalid prefix",
            )))?;
    let (payload_part, signature_part) = body
        .split_once('.')
        .filter(|(_, signature)| !signature.contains('.'))
        .ok_or(SandboxApiTokenError::Invalid(Cow::Borrowed(
            "invalid format",
        )))?;
    let key = derived_key(secret)?;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signature = engine
        .decode(signature_part)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("invalid signature")))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("hmac init")))?;
    mac.update(payload_part.as_bytes());
    mac.verify_slice(&signature)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("invalid signature")))?;
    let payload = engine
        .decode(payload_part)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("invalid payload")))?;
    let claims: WireClaims = serde_json::from_slice(&payload)
        .map_err(|_| SandboxApiTokenError::Invalid(Cow::Borrowed("invalid claims")))?;
    let capabilities = SandboxCapabilities::from_bits_checked(claims.cap).ok_or(
        SandboxApiTokenError::Invalid(Cow::Borrowed("invalid capabilities")),
    )?;
    if claims.v != 1
        || claims.env.is_empty()
        || claims.pod.is_empty()
        || claims.org.is_empty()
        || claims.usr.is_empty()
        || claims.generation <= 0
        || claims.iat <= 0
        || claims.exp <= claims.iat
    {
        return Err(SandboxApiTokenError::Invalid(Cow::Borrowed(
            "invalid claims",
        )));
    }
    if claims.exp + SANDBOX_API_TOKEN_LEEWAY_SECS < now {
        return Err(SandboxApiTokenError::Expired);
    }
    if claims.exp > now + SANDBOX_API_TOKEN_LIFETIME_SECS + SANDBOX_API_TOKEN_LEEWAY_SECS {
        return Err(SandboxApiTokenError::Invalid(Cow::Borrowed(
            "expiry beyond one lifetime",
        )));
    }
    Ok(SandboxApiClaims {
        environment_id: claims.env,
        pod_uid: claims.pod,
        org_id: claims.org,
        creator_user_id: claims.usr,
        generation: claims.generation,
        capabilities,
        issued_at: claims.iat,
        expires_at: claims.exp,
    })
}

#[derive(sqlx::FromRow)]
struct LiveSandboxRow {
    name: Option<String>,
}

/// Validates a `cwsb_` bearer token cryptographically and against live
/// database state (`environments`, `sandbox_workspace_bindings`,
/// `organizations`, `users`, `org_members`).
pub async fn authenticate_sandbox_api_token(
    pool: &PgPool,
    secret: &str,
    token: &str,
) -> Result<SandboxPrincipal, AppError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AppError::InternalMsg("system clock before epoch".into()))?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| AppError::InternalMsg("clock overflow".into()))?;
    let claims = validate(secret, token, now).map_err(|_| AppError::Unauthorized)?;

    let row: Option<LiveSandboxRow> = if let Some(host_id) = claims.pod_uid.strip_prefix("host:") {
        sqlx::query_as(
            r#"SELECT e.name
                 FROM environments e
                 JOIN hosts h
                   ON h.id = e.host_id
                  AND h.id = $5
                  AND h.revoked_at IS NULL
                 JOIN organizations o ON o.id = e.org_id
                 JOIN users u ON u.id = e.created_by
                 JOIN org_members m ON m.org_id = e.org_id AND m.user_id = u.id
                WHERE e.id = $1
                  AND e.org_id = $2
                  AND e.created_by = $3
                  AND e.state = 'running'
                  AND e.environment_operation_generation = $4
                  AND o.deletion_state = 'active'
                  AND o.suspended_at IS NULL
                  AND u.enabled = true
                  AND u.suspended_at IS NULL"#,
        )
        .bind(&claims.environment_id)
        .bind(&claims.org_id)
        .bind(&claims.creator_user_id)
        .bind(claims.generation)
        .bind(host_id)
        .fetch_optional(pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT e.name
                 FROM environments e
                 JOIN sandbox_workspace_bindings b
                   ON b.environment_id = e.id
                  AND b.pod_uid = $5
                  AND b.released_at IS NULL
                 JOIN organizations o ON o.id = e.org_id
                 JOIN users u ON u.id = e.created_by
                 JOIN org_members m ON m.org_id = e.org_id AND m.user_id = u.id
                WHERE e.id = $1
                  AND e.org_id = $2
                  AND e.created_by = $3
                  AND e.state = 'running'
                  AND e.environment_operation_generation = $4
                  AND o.deletion_state = 'active'
                  AND o.suspended_at IS NULL
                  AND u.enabled = true
                  AND u.suspended_at IS NULL"#,
        )
        .bind(&claims.environment_id)
        .bind(&claims.org_id)
        .bind(&claims.creator_user_id)
        .bind(claims.generation)
        .bind(&claims.pod_uid)
        .fetch_optional(pool)
        .await?
    };

    let row = row.ok_or(AppError::Unauthorized)?;
    Ok(SandboxPrincipal {
        environment_id: claims.environment_id,
        pod_uid: claims.pod_uid,
        environment_name: row.name,
        org_id: claims.org_id,
        creator_user_id: claims.creator_user_id,
        generation: claims.generation,
        capabilities: claims.capabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "sandbox-api-test-secret";
    const NOW: i64 = 1_795_000_000;

    fn sample_input() -> SandboxApiIssueInput<'static> {
        SandboxApiIssueInput {
            environment_id: "550e8400-e29b-41d4-a716-446655440000",
            pod_uid: "11111111-2222-3333-4444-555555555555",
            org_id: "org-123",
            creator_user_id: "user-456",
            generation: 7,
            capabilities: SandboxCapabilities::self_read(),
            issued_at: NOW,
            expires_at: NOW + SANDBOX_API_TOKEN_LIFETIME_SECS,
        }
    }

    #[test]
    fn round_trip_validates_claims() {
        let token = issue(SECRET, &sample_input()).expect("issue valid sandbox token");
        assert!(is_sandbox_api_token(&token));
        let claims = validate(SECRET, &token, NOW + 10).expect("validate token");
        assert_eq!(
            claims.environment_id,
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(claims.pod_uid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(claims.org_id, "org-123");
        assert_eq!(claims.creator_user_id, "user-456");
        assert_eq!(claims.generation, 7);
        assert!(claims.capabilities.allows(SandboxCapability::SelfRead));
        assert_eq!(claims.capabilities.names(), vec!["self-read"]);
    }

    #[test]
    fn rejects_wrong_secret_and_tampering() {
        let token = issue(SECRET, &sample_input()).expect("issue token");
        assert!(matches!(
            validate("other-secret", &token, NOW),
            Err(SandboxApiTokenError::Invalid(_))
        ));
        let mut tampered = token.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
        let tampered = String::from_utf8(tampered).expect("ascii token");
        assert!(matches!(
            validate(SECRET, &tampered, NOW),
            Err(SandboxApiTokenError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_expired_and_overlong_lifetime() {
        let token = issue(SECRET, &sample_input()).expect("issue token");
        assert_eq!(
            validate(
                SECRET,
                &token,
                NOW + SANDBOX_API_TOKEN_LIFETIME_SECS + SANDBOX_API_TOKEN_LEEWAY_SECS + 1
            ),
            Err(SandboxApiTokenError::Expired)
        );
        let mut too_long = sample_input();
        too_long.expires_at = NOW + SANDBOX_API_TOKEN_LIFETIME_SECS + 1;
        assert!(matches!(
            issue(SECRET, &too_long),
            Err(SandboxApiTokenError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_unknown_capability_bits() {
        assert_eq!(SandboxCapabilities::from_bits_checked(0), None);
        assert_eq!(SandboxCapabilities::from_bits_checked(1 << 5), None);
        assert_eq!(
            SandboxCapabilities::from_bits_checked(1),
            Some(SandboxCapabilities::self_read())
        );
        let mesh_caps = SandboxCapabilities::for_mesh_network_policy(true, Some("commands"));
        assert_eq!(
            SandboxCapabilities::from_bits_checked(mesh_caps.bits()),
            Some(mesh_caps)
        );
        assert_eq!(
            mesh_caps.names(),
            vec!["self-read", "mesh-message", "mesh-command"]
        );
        assert_eq!(
            SandboxCapabilities::for_mesh_network_policy(true, Some("managed")).names(),
            vec!["self-read", "mesh-message"]
        );
        assert_eq!(
            SandboxCapabilities::for_mesh_network_policy(true, Some("ports")).names(),
            vec!["self-read"]
        );
        assert_eq!(
            SandboxCapabilities::for_mesh_network_policy(false, Some("commands")).names(),
            vec!["self-read"]
        );
    }

    #[test]
    fn domain_separated_from_peer_token() {
        let peer =
            crate::peer_token::issue(SECRET, "550e8400-e29b-41d4-a716-446655440000", 7, NOW + 60)
                .expect("issue peer token");
        let forged = format!("{SANDBOX_API_TOKEN_PREFIX}{peer}");
        assert!(matches!(
            validate(SECRET, &forged, NOW),
            Err(SandboxApiTokenError::Invalid(_))
        ));
    }

    #[test]
    fn principal_targets_self_enforces_org_and_env() {
        let principal = SandboxPrincipal {
            environment_id: "env-self".into(),
            pod_uid: "11111111-2222-3333-4444-555555555555".into(),
            environment_name: Some("my-box".into()),
            org_id: "org-1".into(),
            creator_user_id: "user-1".into(),
            generation: 2,
            capabilities: SandboxCapabilities::self_read(),
        };
        assert!(principal.targets_self("", ""));
        assert!(principal.targets_self("org-1", ""));
        assert!(principal.targets_self("org-1", "self"));
        assert!(principal.targets_self("org-1", "env-self"));
        assert!(principal.targets_self("org-1", "my-box"));
        assert!(!principal.targets_self("org-2", "env-self"));
        assert!(!principal.targets_self("org-1", "env-sibling"));
        assert!(!principal.targets_self("org-1", "other-box"));
    }
}
