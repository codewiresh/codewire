//! Short-lived Ed25519-signed data-plane capability tokens (#9266).
//!
//! Enables zero-network-RTT local authorization on `cw-metal-worker` for
//! guest vsock tunnels (`cw exec`, `cw shell`, `cw cp`) without synchronous
//! `POST /v1/attest` calls or cluster-wide static bearer tokens on Edge
//! gateways.
//!
//! Authority separation:
//! - [`CapabilityAuthority`] lives on the control plane (`MetalDriver`) and
//!   mints short-lived (`<= 60 s`) Ed25519-signed tokens bound to
//!   `(org_id, environment_id, vm_id, node_id, scope, migration_epoch, aud,
//!   jti, exp)`.
//! - [`CapabilityVerifier`] holds only Ed25519 public verifying keys on
//!   `cw-metal-worker` (supporting multi-key rotation via `kid`), so a
//!   compromised compute node can never forge a capability token.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroize as _;

use crate::error::WorkerError;
use crate::types::validate_vm_id;

/// HTTP header carrying a signed capability token alongside control-plane or
/// Edge mTLS requests.
pub const CAPABILITY_TOKEN_HEADER: &str = "x-codewire-capability-token";

/// Wire prefix identifying a v1 Ed25519 capability token.
pub const CAPABILITY_TOKEN_PREFIX: &str = "cwcap.v1.";

/// Domain separator prefixed to every capability token signing transcript.
/// Distinct from `codewire.metal.migration.epoch.v1` and inline binding
/// transcripts so signatures can never cross protocol domains.
pub const CAPABILITY_DOMAIN_SEPARATOR: &str = "codewire.metal.capability.v1";

/// Supported payload schema version.
pub const CAPABILITY_TOKEN_VERSION: u8 = 1;

/// Maximum serialized token length accepted before decoding (DoS bound).
pub const MAX_CAPABILITY_TOKEN_BYTES: usize = 4096;

/// Default short-lived capability token TTL in seconds.
pub const DEFAULT_CAPABILITY_TTL_SECS: i64 = 60;

/// Strict upper bound on capability token lifetime in seconds (#9266).
pub const MAX_CAPABILITY_TTL_SECS: i64 = 60;

/// Default maximum tolerated forward clock skew (seconds) for `iat`/`nbf`.
/// Expiry (`exp`) is always a hard deadline and is never extended by skew.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: i64 = 5;

/// Hard upper bound on configurable clock skew tolerance (seconds).
pub const HARD_MAX_CLOCK_SKEW_SECS: i64 = 10;

/// Default bounded capacity for the in-memory single-use `jti` replay cache.
pub const DEFAULT_REPLAY_CACHE_MAX_ENTRIES: usize = 16_384;

/// Maximum length of individual identifier claims (`org_id`, `environment_id`,
/// `node_id`, `jti`, `kid`).
const MAX_CLAIM_ID_BYTES: usize = 128;

/// Closed set of authorized data-plane capability scopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityScope {
    /// Non-interactive / streaming command execution (`POST /v1/vms/{id}/tunnel/exec`).
    Exec,
    /// Interactive terminal PTY over `cw-daemon` (`POST /v1/vms/{id}/tunnel/daemon`).
    Shell,
    /// File transfer (`FileService`) over `cw-daemon` (`POST /v1/vms/{id}/tunnel/daemon`).
    Files,
    /// Raw SSH stream to guest `sshd` (`POST /v1/vms/{id}/tunnel/ssh`).
    Ssh,
}

impl CapabilityScope {
    /// Return `true` only when this scope authorizes opening the worker's
    /// guest vsock tunnel `target`.
    pub fn permits_tunnel_target(self, target: &str) -> bool {
        match self {
            Self::Exec => target == "exec",
            Self::Shell | Self::Files => target == "daemon",
            Self::Ssh => target == "ssh",
        }
    }

    /// Map a worker tunnel target name to its default least-privilege scope.
    pub fn for_tunnel_target(target: &str) -> Option<Self> {
        match target {
            "exec" => Some(Self::Exec),
            "daemon" => Some(Self::Files),
            "ssh" => Some(Self::Ssh),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Shell => "shell",
            Self::Files => "files",
            Self::Ssh => "ssh",
        }
    }
}

/// Closed set of audiences accepted by capability verifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CapabilityAudience {
    /// Direct or proxied `cw-metal-worker` guest vsock data-plane tunnels.
    #[serde(rename = "cw-metal-worker.data-plane.v1")]
    MetalWorkerDataPlane,
}

impl CapabilityAudience {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MetalWorkerDataPlane => "cw-metal-worker.data-plane.v1",
        }
    }
}

/// Signed claims payload carried inside a `cwcap.v1.` token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityClaims {
    pub v: u8,
    pub kid: String,
    pub jti: String,
    pub aud: CapabilityAudience,
    pub org_id: String,
    pub environment_id: String,
    pub vm_id: String,
    pub node_id: String,
    pub scope: CapabilityScope,
    pub migration_epoch: u64,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    #[serde(default)]
    pub single_use: bool,
}

/// Parameters for minting a short-lived signed capability token.
#[derive(Clone, Debug)]
pub struct CapabilityIssueParams {
    pub org_id: String,
    pub environment_id: String,
    pub vm_id: String,
    pub node_id: String,
    pub scope: CapabilityScope,
    pub aud: CapabilityAudience,
    pub migration_epoch: u64,
    pub now_unix_secs: i64,
    pub ttl_secs: i64,
    pub single_use: bool,
}

/// Result of minting a capability token. Redacts the raw token string in
/// `Debug` output so bearer material never leaks into logs or traces.
#[derive(Clone, PartialEq, Eq)]
pub struct MintedCapabilityToken {
    token: String,
    pub claims: CapabilityClaims,
}

impl std::fmt::Debug for MintedCapabilityToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedCapabilityToken")
            .field("token", &"[REDACTED]")
            .field("jti", &self.claims.jti)
            .field("kid", &self.claims.kid)
            .field("vm_id", &self.claims.vm_id)
            .field("node_id", &self.claims.node_id)
            .field("scope", &self.claims.scope)
            .field("exp", &self.claims.exp)
            .finish()
    }
}

impl MintedCapabilityToken {
    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn into_token(self) -> String {
        self.token
    }
}

/// Expected local context verified against a presented capability token on
/// `cw-metal-worker`.
#[derive(Clone, Copy, Debug)]
pub struct CapabilityExpectation<'a> {
    pub audience: CapabilityAudience,
    pub node_id: &'a str,
    pub vm_id: &'a str,
    pub tunnel_target: &'a str,
    pub now_unix_secs: i64,
}

/// Typed fail-closed verification error for capability tokens.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityVerifyError {
    #[error("malformed capability token: {0}")]
    MalformedToken(&'static str),

    #[error("unknown capability token key id")]
    UnknownKeyId,

    #[error("invalid capability token signature")]
    InvalidSignature,

    #[error("unsupported capability token version {0}")]
    UnsupportedVersion(u8),

    #[error("invalid capability token claims: {0}")]
    InvalidClaims(&'static str),

    #[error("capability token TTL {ttl_secs}s exceeds maximum {max_secs}s")]
    TtlExceedsMaximum { ttl_secs: i64, max_secs: i64 },

    #[error("capability token expired at {exp} (now {now})")]
    Expired { exp: i64, now: i64 },

    #[error(
        "capability token timestamp {claim_ts} exceeds allowed clock skew ({max_skew_secs}s at now {now})"
    )]
    ClockSkewExceeded {
        claim_ts: i64,
        now: i64,
        max_skew_secs: i64,
    },

    #[error("capability token audience mismatch")]
    AudienceMismatch,

    #[error("capability token node binding mismatch")]
    NodeMismatch,

    #[error("capability token VM binding mismatch")]
    VmMismatch,

    #[error("capability token organization binding mismatch")]
    OrgMismatch,

    #[error("capability token environment binding mismatch")]
    EnvironmentMismatch,

    #[error("capability token scope does not permit target")]
    ScopeDenied,

    #[error("capability token migration epoch {presented_epoch} is stale (active {active_epoch})")]
    StaleEpoch {
        active_epoch: u64,
        presented_epoch: u64,
    },

    #[error("single-use capability token jti has already been redeemed")]
    ReplayedToken,

    #[error("capability token replay cache is saturated")]
    ReplayCacheFull,

    #[error("capability token verifier is not configured")]
    VerifierUnconfigured,
}

impl CapabilityVerifyError {
    /// Convert a verification failure into the corresponding [`WorkerError`]
    /// HTTP status mapping.
    pub fn into_worker_error(self, vm_id: &str) -> WorkerError {
        match self {
            Self::MalformedToken(_)
            | Self::UnknownKeyId
            | Self::InvalidSignature
            | Self::Expired { .. }
            | Self::ClockSkewExceeded { .. }
            | Self::ReplayedToken => WorkerError::Unauthorized,
            Self::StaleEpoch {
                active_epoch,
                presented_epoch,
            } => WorkerError::StaleEpoch {
                vm_id: vm_id.to_owned(),
                active_epoch,
                presented_epoch,
            },
            Self::ReplayCacheFull => WorkerError::CapacityExhausted(self.to_string()),
            Self::UnsupportedVersion(_)
            | Self::InvalidClaims(_)
            | Self::TtlExceedsMaximum { .. }
            | Self::AudienceMismatch
            | Self::NodeMismatch
            | Self::VmMismatch
            | Self::OrgMismatch
            | Self::EnvironmentMismatch
            | Self::ScopeDenied
            | Self::VerifierUnconfigured => WorkerError::Forbidden(self.to_string()),
        }
    }
}

/// Return `true` when `token` carries the `cwcap.v1.` wire prefix.
pub fn is_capability_token(token: &str) -> bool {
    token.starts_with(CAPABILITY_TOKEN_PREFIX)
}

/// Constant-time string equality comparing SHA-256 digests so neither byte
/// differences nor length mismatches leak via timing.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    bool::from(ha.ct_eq(&hb))
}

/// Deterministic 16-hex-char key identifier derived from an Ed25519 public key.
pub fn key_id_for_verifying_key(verifying_key: &VerifyingKey) -> String {
    let digest = Sha256::digest(verifying_key.as_bytes());
    encode_hex(&digest[..8])
}

/// Control-plane Ed25519 signing authority that mints short-lived capability
/// tokens.
#[derive(Clone)]
pub struct CapabilityAuthority {
    signing_key: SigningKey,
    key_id: String,
}

impl std::fmt::Debug for CapabilityAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapabilityAuthority")
            .field("kid", &self.key_id)
            .field("verifying_key", &self.verifying_key_hex())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl CapabilityAuthority {
    /// Generate a fresh random Ed25519 capability signing key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0_u8; 32];
        OsRng.fill_bytes(&mut seed);
        let authority = Self::from_seed(seed);
        seed.zeroize();
        authority
    }

    /// Construct an authority from a 32-byte Ed25519 signing seed.
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self::from_signing_key(signing_key)
    }

    pub(crate) fn from_signing_key(signing_key: SigningKey) -> Self {
        let key_id = key_id_for_verifying_key(&signing_key.verifying_key());
        Self {
            signing_key,
            key_id,
        }
    }

    /// Construct an authority from a 64-character hex-encoded 32-byte Ed25519
    /// seed, zeroizing temporary buffers before returning.
    pub fn from_seed_hex(hex_str: &str) -> Result<Self, WorkerError> {
        let mut decoded = decode_hex(hex_str.trim()).map_err(|err| {
            WorkerError::InvalidRequest(format!("invalid capability signing seed hex: {err}"))
        })?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(WorkerError::InvalidRequest(
                "capability signing seed must be exactly 32 bytes (64 hex chars)".into(),
            ));
        }
        let mut seed = [0_u8; 32];
        seed.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self::from_seed(seed))
    }

    /// Stable key identifier (`kid`) embedded in every token minted by this
    /// authority.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Hex-encoded 32-byte Ed25519 verifying key.
    pub fn verifying_key_hex(&self) -> String {
        encode_hex(self.signing_key.verifying_key().as_bytes())
    }

    /// Export the public-key-only [`CapabilityVerifier`] for distribution to
    /// `cw-metal-worker` nodes.
    pub fn verifier(&self) -> CapabilityVerifier {
        CapabilityVerifier::from_verifying_key(self.signing_key.verifying_key())
    }

    /// Mint a short-lived (`<= 60 s`) signed capability token bound to the
    /// requested tenant, environment, VM, node, scope, and migration epoch.
    pub fn mint(
        &self,
        params: CapabilityIssueParams,
    ) -> Result<MintedCapabilityToken, WorkerError> {
        validate_claim_id(&params.org_id, "org_id")?;
        validate_claim_id(&params.environment_id, "environment_id")?;
        validate_vm_id(&params.vm_id).map_err(WorkerError::InvalidRequest)?;
        validate_claim_id(&params.node_id, "node_id")?;
        if params.migration_epoch == 0 {
            return Err(WorkerError::InvalidRequest(
                "capability migration_epoch must be >= 1".into(),
            ));
        }
        if params.ttl_secs <= 0 || params.ttl_secs > MAX_CAPABILITY_TTL_SECS {
            return Err(WorkerError::InvalidRequest(format!(
                "capability ttl_secs {} must be in 1..={MAX_CAPABILITY_TTL_SECS}",
                params.ttl_secs
            )));
        }
        let exp = params
            .now_unix_secs
            .checked_add(params.ttl_secs)
            .ok_or_else(|| {
                WorkerError::InvalidRequest("capability token expiry timestamp overflow".into())
            })?;

        let claims = CapabilityClaims {
            v: CAPABILITY_TOKEN_VERSION,
            kid: self.key_id.clone(),
            jti: Uuid::new_v4().simple().to_string(),
            aud: params.aud,
            org_id: params.org_id,
            environment_id: params.environment_id,
            vm_id: params.vm_id,
            node_id: params.node_id,
            scope: params.scope,
            migration_epoch: params.migration_epoch,
            iat: params.now_unix_secs,
            nbf: params.now_unix_secs,
            exp,
            single_use: params.single_use,
        };
        let payload_bytes = serde_json::to_vec(&claims).map_err(|err| {
            WorkerError::Credentials(format!("serialize capability claims: {err}"))
        })?;
        let transcript = signing_transcript(&payload_bytes);
        let signature = self.signing_key.sign(&transcript);
        let encoded_payload = URL_SAFE_NO_PAD.encode(&payload_bytes);
        let encoded_sig = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        let token = format!("{CAPABILITY_TOKEN_PREFIX}{encoded_payload}.{encoded_sig}");
        if token.len() > MAX_CAPABILITY_TOKEN_BYTES {
            return Err(WorkerError::InvalidRequest(
                "minted capability token exceeds maximum wire length".into(),
            ));
        }
        Ok(MintedCapabilityToken { token, claims })
    }
}

/// Public-key-only Ed25519 capability verifier held on `cw-metal-worker`.
/// Supports multiple concurrent verifying keys (`kid` lookup) for zero-downtime
/// key rotation and enforces fail-closed clock skew and TTL bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityVerifier {
    keys: Vec<(String, VerifyingKey)>,
    max_clock_skew_secs: i64,
}

impl CapabilityVerifier {
    pub(crate) fn from_verifying_key(verifying_key: VerifyingKey) -> Self {
        let kid = key_id_for_verifying_key(&verifying_key);
        Self {
            keys: vec![(kid, verifying_key)],
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        }
    }

    /// Parse a single 64-char hex Ed25519 public key into a verifier.
    pub fn from_public_key_hex(hex_str: &str) -> Result<Self, WorkerError> {
        let key = parse_verifying_key_hex(hex_str)?;
        Ok(Self::from_verifying_key(key))
    }

    /// Parse a comma-separated list of 64-char hex Ed25519 public keys for
    /// zero-downtime key rotation. Rejects empty lists and malformed keys.
    pub fn from_public_keys_csv(csv: &str) -> Result<Self, WorkerError> {
        let mut keys: Vec<(String, VerifyingKey)> = Vec::new();
        for entry in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let key = parse_verifying_key_hex(entry)?;
            let kid = key_id_for_verifying_key(&key);
            if !keys
                .iter()
                .any(|(existing_kid, _)| constant_time_str_eq(existing_kid, &kid))
            {
                keys.push((kid, key));
            }
        }
        if keys.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "capability verifier requires at least one Ed25519 public key".into(),
            ));
        }
        Ok(Self {
            keys,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        })
    }

    /// Return a new verifier trusting both `self`'s keys and `other`'s keys
    /// (for zero-downtime key rotation).
    pub fn with_additional_keys(mut self, other: &Self) -> Self {
        for (kid, key) in &other.keys {
            if !self
                .keys
                .iter()
                .any(|(existing_kid, _)| constant_time_str_eq(existing_kid, kid))
            {
                self.keys.push((kid.clone(), *key));
            }
        }
        self
    }

    /// Override tolerated forward clock skew for `iat`/`nbf` (bounded in
    /// `0..=HARD_MAX_CLOCK_SKEW_SECS`).
    pub fn with_max_clock_skew_secs(mut self, skew_secs: i64) -> Result<Self, WorkerError> {
        if !(0..=HARD_MAX_CLOCK_SKEW_SECS).contains(&skew_secs) {
            return Err(WorkerError::InvalidRequest(format!(
                "capability max_clock_skew_secs {skew_secs} must be in 0..={HARD_MAX_CLOCK_SKEW_SECS}"
            )));
        }
        self.max_clock_skew_secs = skew_secs;
        Ok(self)
    }

    pub fn max_clock_skew_secs(&self) -> i64 {
        self.max_clock_skew_secs
    }

    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.iter().map(|(kid, _)| kid.as_str()).collect()
    }

    /// Verify wire format, strict Ed25519 signature, structural claim
    /// invariants, TTL bound, and fail-closed clock skew/expiry.
    pub fn verify_raw(
        &self,
        token: &str,
        now_unix_secs: i64,
    ) -> Result<CapabilityClaims, CapabilityVerifyError> {
        if token.is_empty() || token.len() > MAX_CAPABILITY_TOKEN_BYTES {
            return Err(CapabilityVerifyError::MalformedToken(
                "token empty or exceeds maximum byte length",
            ));
        }
        let rest = token.strip_prefix(CAPABILITY_TOKEN_PREFIX).ok_or(
            CapabilityVerifyError::MalformedToken("missing cwcap.v1. prefix"),
        )?;
        let (payload_b64, sig_b64) =
            rest.split_once('.')
                .ok_or(CapabilityVerifyError::MalformedToken(
                    "missing signature segment",
                ))?;
        if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
            return Err(CapabilityVerifyError::MalformedToken(
                "unexpected token segment structure",
            ));
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| CapabilityVerifyError::MalformedToken("invalid payload base64url"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| CapabilityVerifyError::MalformedToken("invalid signature base64url"))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CapabilityVerifyError::MalformedToken("signature must be 64 bytes"))?;
        let signature = Signature::from_bytes(&sig_arr);

        let claims: CapabilityClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| CapabilityVerifyError::MalformedToken("invalid claims JSON"))?;
        if claims.v != CAPABILITY_TOKEN_VERSION {
            return Err(CapabilityVerifyError::UnsupportedVersion(claims.v));
        }
        validate_parsed_claims(&claims)?;

        // Match key ID in constant time across the configured rotation set so
        // verification never short-circuits on prefix bytes.
        let mut matched_key: Option<&VerifyingKey> = None;
        for (kid, key) in &self.keys {
            if constant_time_str_eq(kid, &claims.kid) {
                matched_key = Some(key);
            }
        }
        let verifying_key = matched_key.ok_or(CapabilityVerifyError::UnknownKeyId)?;

        let transcript = signing_transcript(&payload_bytes);
        verifying_key
            .verify_strict(&transcript, &signature)
            .map_err(|_| CapabilityVerifyError::InvalidSignature)?;

        validate_temporal_claims(&claims, now_unix_secs, self.max_clock_skew_secs)?;
        Ok(claims)
    }

    /// Verify token authenticity, temporal bounds, audience, node binding,
    /// VM binding, and scope-to-tunnel-target permission in a single local pass.
    pub fn verify_for_tunnel(
        &self,
        token: &str,
        expected: &CapabilityExpectation<'_>,
    ) -> Result<CapabilityClaims, CapabilityVerifyError> {
        let claims = self.verify_raw(token, expected.now_unix_secs)?;
        if claims.aud != expected.audience {
            return Err(CapabilityVerifyError::AudienceMismatch);
        }
        if !constant_time_str_eq(&claims.node_id, expected.node_id) {
            return Err(CapabilityVerifyError::NodeMismatch);
        }
        if !constant_time_str_eq(&claims.vm_id, expected.vm_id) {
            return Err(CapabilityVerifyError::VmMismatch);
        }
        if !claims.scope.permits_tunnel_target(expected.tunnel_target) {
            return Err(CapabilityVerifyError::ScopeDenied);
        }
        Ok(claims)
    }
}

/// Bounded in-memory replay guard for single-use capability token `jti`s.
///
/// Stores SHA-256 digests of redeemed `jti` values alongside their expiry
/// timestamp. Fails closed (`ReplayCacheFull`) if saturated with unexpired
/// entries rather than evicting live entries and weakening replay protection.
#[derive(Debug)]
pub struct CapabilityReplayCache {
    max_entries: usize,
    entries: Mutex<HashMap<[u8; 32], i64>>,
}

impl Default for CapabilityReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CACHE_MAX_ENTRIES)
    }
}

impl CapabilityReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Atomically verify `jti` has not been redeemed yet and record it until
    /// `exp`. Recovers poisoned locks so one panic never wedges unrelated VMs.
    pub fn check_and_record(
        &self,
        jti: &str,
        exp: i64,
        now_unix_secs: i64,
    ) -> Result<(), CapabilityVerifyError> {
        let digest: [u8; 32] = Sha256::digest(jti.as_bytes()).into();
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&existing_exp) = guard.get(&digest) {
            if existing_exp > now_unix_secs {
                return Err(CapabilityVerifyError::ReplayedToken);
            }
            guard.remove(&digest);
        }
        if guard.len() >= self.max_entries {
            guard.retain(|_, &mut entry_exp| entry_exp > now_unix_secs);
            if guard.len() >= self.max_entries {
                return Err(CapabilityVerifyError::ReplayCacheFull);
            }
        }
        guard.insert(digest, exp);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn validate_claim_id(value: &str, field: &'static str) -> Result<(), WorkerError> {
    if !is_valid_claim_id(value) {
        return Err(WorkerError::InvalidRequest(format!(
            "capability {field} must be non-empty, <= {MAX_CLAIM_ID_BYTES} bytes, and contain no whitespace or control characters"
        )));
    }
    Ok(())
}

fn is_valid_claim_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CLAIM_ID_BYTES
        && !value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn validate_parsed_claims(claims: &CapabilityClaims) -> Result<(), CapabilityVerifyError> {
    if !is_valid_claim_id(&claims.kid) {
        return Err(CapabilityVerifyError::InvalidClaims("invalid kid"));
    }
    if !is_valid_claim_id(&claims.jti) {
        return Err(CapabilityVerifyError::InvalidClaims("invalid jti"));
    }
    if !is_valid_claim_id(&claims.org_id) {
        return Err(CapabilityVerifyError::InvalidClaims("invalid org_id"));
    }
    if !is_valid_claim_id(&claims.environment_id) {
        return Err(CapabilityVerifyError::InvalidClaims(
            "invalid environment_id",
        ));
    }
    if validate_vm_id(&claims.vm_id).is_err() {
        return Err(CapabilityVerifyError::InvalidClaims("invalid vm_id"));
    }
    if !is_valid_claim_id(&claims.node_id) {
        return Err(CapabilityVerifyError::InvalidClaims("invalid node_id"));
    }
    if claims.migration_epoch == 0 {
        return Err(CapabilityVerifyError::InvalidClaims(
            "migration_epoch must be >= 1",
        ));
    }
    Ok(())
}

fn validate_temporal_claims(
    claims: &CapabilityClaims,
    now_unix_secs: i64,
    max_skew_secs: i64,
) -> Result<(), CapabilityVerifyError> {
    if claims.exp <= claims.iat {
        return Err(CapabilityVerifyError::InvalidClaims(
            "exp must be strictly greater than iat",
        ));
    }
    if claims.nbf < claims.iat || claims.nbf > claims.exp {
        return Err(CapabilityVerifyError::InvalidClaims(
            "nbf must fall within [iat, exp]",
        ));
    }
    let ttl_secs = claims
        .exp
        .checked_sub(claims.iat)
        .ok_or(CapabilityVerifyError::InvalidClaims("ttl overflow"))?;
    if ttl_secs > MAX_CAPABILITY_TTL_SECS {
        return Err(CapabilityVerifyError::TtlExceedsMaximum {
            ttl_secs,
            max_secs: MAX_CAPABILITY_TTL_SECS,
        });
    }
    let max_future_ts = now_unix_secs.saturating_add(max_skew_secs);
    if claims.iat > max_future_ts {
        return Err(CapabilityVerifyError::ClockSkewExceeded {
            claim_ts: claims.iat,
            now: now_unix_secs,
            max_skew_secs,
        });
    }
    if claims.nbf > max_future_ts {
        return Err(CapabilityVerifyError::ClockSkewExceeded {
            claim_ts: claims.nbf,
            now: now_unix_secs,
            max_skew_secs,
        });
    }
    // Expiry is a hard fail-closed deadline; never extend past `exp`.
    if now_unix_secs >= claims.exp {
        return Err(CapabilityVerifyError::Expired {
            exp: claims.exp,
            now: now_unix_secs,
        });
    }
    Ok(())
}

fn signing_transcript(payload_bytes: &[u8]) -> Vec<u8> {
    let domain = CAPABILITY_DOMAIN_SEPARATOR.as_bytes();
    let mut buf = Vec::with_capacity(8 + domain.len() + payload_bytes.len());
    push_len_prefixed(&mut buf, domain);
    push_len_prefixed(&mut buf, payload_bytes);
    buf
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, WorkerError> {
    let bytes = decode_hex(hex_str.trim()).map_err(|err| {
        WorkerError::InvalidRequest(format!("invalid capability verifier key hex: {err}"))
    })?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        WorkerError::InvalidRequest(
            "capability verifier public key must be exactly 32 bytes (64 hex chars)".into(),
        )
    })?;
    VerifyingKey::from_bytes(&key_bytes).map_err(|err| {
        WorkerError::InvalidRequest(format!("invalid Ed25519 capability verifying key: {err}"))
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = s.as_bytes();
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b).ok_or("invalid hex character")?;
        let lo = hex_nibble(lo_b).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "capability_tests.rs"]
mod tests;
