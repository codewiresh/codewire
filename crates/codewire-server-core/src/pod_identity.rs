//! Exact-purpose authentication of Kubernetes projected Pod tokens.
//!
//! Only a successful TokenReview establishes the token's authenticity. Pod
//! coordinates come from its reviewed status; the finite expiry comes from the
//! exact reviewed request bytes, never an echoed response token or configured
//! projection lifetime. This is not a verifier for opaque Codewire OAuth tokens.
//! A verified identity is not a runtime grant: callers must still check live
//! Pod UIDs/deletion, controller associations and current platform authority.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use codewire_daemon_proto::{
    COORDINATOR_SERVICE_ACCOUNT, COORDINATOR_TOKEN_AUDIENCE, CREDENTIAL_RELAY_SERVICE_ACCOUNT,
    CREDENTIAL_RELAY_TOKEN_AUDIENCE, CREDENTIAL_SERVICE_SERVICE_ACCOUNT,
    CREDENTIAL_SERVICE_TOKEN_AUDIENCE, CREDENTIAL_WORKSPACE_TOKEN_AUDIENCE,
    EGRESS_NODE_SERVICE_ACCOUNT, EGRESS_NODE_TOKEN_AUDIENCE, EGRESS_TOKEN_AUDIENCE,
    METAL_WORKER_IMAGE_PULL_TOKEN_AUDIENCE, METAL_WORKER_SERVICE_ACCOUNT,
    SANDBOX_API_PROXY_TOKEN_AUDIENCE, SANDBOX_SERVICE_ACCOUNT, WORKSPACE_BINDING_TOKEN_AUDIENCE,
};
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec, TokenReviewStatus};
use kube::api::PostParams;
use kube::{Api, Client};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, Zeroizing};

const MAX_TOKEN_BYTES: usize = 16 * 1024;
const TOKEN_REVIEW_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum remaining lifetime admitted for a Kubernetes `TokenRequest`
/// ServiceAccount JWT (1 hour plus 60 seconds for minor clock skew; #7927).
const MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECS: u64 = 3_660;
const POD_NAME_EXTRA: &str = "authentication.kubernetes.io/pod-name";
const POD_UID_EXTRA: &str = "authentication.kubernetes.io/pod-uid";
const SERVICE_ACCOUNT_USERNAME_PREFIX: &str = "system:serviceaccount:";

/// Fixed Kubernetes `TokenRequest` audience for node-maintenance RPCs (#7927).
pub const NODE_MAINTENANCE_TOKEN_AUDIENCE: &str = "codewire-node-maintenance";

/// Closed authentication purposes. A request cannot choose an arbitrary audience.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PodIdentityPurpose {
    /// Orchestration relaying a bound workspace's credential bridge to the
    /// broker. Only orchestration's own service account may present it.
    CredentialRelay,
    CredentialWorkspace,
    WorkspaceBinding,
    /// Host-side `pod-runtime` / `cw-metal-worker` Sandbox API proxy minting
    /// short-lived `cwsb_` tokens via `IssueSandboxApiToken` (#8587). Never
    /// mounted inside the guest VM.
    SandboxApiProxy,
    /// A broker-mode workspace Pod's egress stream, forwarded by cw-egress
    /// (#4000).
    Egress,
    /// `cw-metal-worker` opening a Phase-1 `ImagePull` egress stream to
    /// pre-seed base OCI images through `cw-egress` (#8109). Strictly scoped
    /// to `cw-metal-worker` in orchestration's server namespace and never
    /// accepted for workload or bound egress streams.
    MetalWorkerImagePull,
    /// cw-egress calling orchestration's `EgressService`. The caller must
    /// also check the namespace: the review pins only the account name.
    EgressNode,
    /// The credential service reporting credential uses to orchestration's
    /// `SandboxAuditService` (#6189). The caller must also check the
    /// namespace: the review pins only the account name.
    CredentialService,
    /// The coordinator reporting client access to orchestration's
    /// `SandboxAuditService` (#6189). The caller must also check the
    /// namespace: the review pins only the account name.
    Coordinator,
}

impl PodIdentityPurpose {
    pub const fn audience(self) -> &'static str {
        match self {
            Self::CredentialRelay => CREDENTIAL_RELAY_TOKEN_AUDIENCE,
            Self::CredentialWorkspace => CREDENTIAL_WORKSPACE_TOKEN_AUDIENCE,
            Self::WorkspaceBinding => WORKSPACE_BINDING_TOKEN_AUDIENCE,
            Self::SandboxApiProxy => SANDBOX_API_PROXY_TOKEN_AUDIENCE,
            Self::Egress => EGRESS_TOKEN_AUDIENCE,
            Self::MetalWorkerImagePull => METAL_WORKER_IMAGE_PULL_TOKEN_AUDIENCE,
            Self::EgressNode => EGRESS_NODE_TOKEN_AUDIENCE,
            Self::CredentialService => CREDENTIAL_SERVICE_TOKEN_AUDIENCE,
            Self::Coordinator => COORDINATOR_TOKEN_AUDIENCE,
        }
    }

    pub const fn service_account(self) -> &'static str {
        // Workspace Pods use the fixed sandbox account. Distinct audiences
        // prevent purpose substitution; live Pod role/owner checks are
        // additionally required by the runtime authority. The relay is
        // orchestration itself, under its own account.
        match self {
            Self::CredentialWorkspace
            | Self::WorkspaceBinding
            | Self::SandboxApiProxy
            | Self::Egress => SANDBOX_SERVICE_ACCOUNT,
            Self::CredentialRelay => CREDENTIAL_RELAY_SERVICE_ACCOUNT,
            Self::EgressNode => EGRESS_NODE_SERVICE_ACCOUNT,
            Self::MetalWorkerImagePull => METAL_WORKER_SERVICE_ACCOUNT,
            Self::CredentialService => CREDENTIAL_SERVICE_SERVICE_ACCOUNT,
            Self::Coordinator => COORDINATOR_SERVICE_ACCOUNT,
        }
    }
}

/// Authenticated coordinates and the original token's bounded Unix deadline.
/// No public constructor or wire deserializer can manufacture this result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPodIdentity {
    namespace: String,
    pod_name: String,
    pod_uid: String,
    purpose: PodIdentityPurpose,
    expires_at_unix: u64,
}

impl VerifiedPodIdentity {
    /// Constructs a [`VerifiedPodIdentity`] for a confidential SEV-SNP Pod
    /// authenticated via its per-boot Trustee-released binding secret rather
    /// than Kubernetes `TokenReview`.
    pub fn from_attested_confidential_binding(
        namespace: String,
        pod_name: String,
        pod_uid: String,
    ) -> Self {
        Self {
            namespace,
            pod_name,
            pod_uid,
            purpose: PodIdentityPurpose::WorkspaceBinding,
            expires_at_unix: u64::MAX,
        }
    }

    /// Constructs a [`VerifiedPodIdentity`] for a `metal-v2` VM whose per-VM
    /// scoped token was attested in constant time by its owning
    /// `cw-metal-worker` node (#8109).
    pub fn from_attested_metal_vm(
        namespace: String,
        vm_id: String,
        claim_uid: String,
        purpose: PodIdentityPurpose,
    ) -> Self {
        Self {
            namespace,
            pod_name: vm_id,
            pod_uid: claim_uid,
            purpose,
            expires_at_unix: u64::MAX,
        }
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    pub fn pod_name(&self) -> &str {
        &self.pod_name
    }
    pub fn pod_uid(&self) -> &str {
        &self.pod_uid
    }
    pub fn purpose(&self) -> PodIdentityPurpose {
        self.purpose
    }
    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }
}

/// Value-blind failures: no Kubernetes status, token parser text or source chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PodIdentityError {
    #[error("Pod identity was not authenticated")]
    Unauthenticated,
    #[error("Pod identity is not permitted")]
    PermissionDenied,
    #[error("Kubernetes Pod identity verification is unavailable")]
    Unavailable,
}

/// Authenticated Kubernetes ServiceAccount identity established by
/// `TokenReview` for an audience-bound `TokenRequest` JWT (#7927).
/// Unlike [`VerifiedPodIdentity`], this does not require Pod-bound extra
/// claims (`kubectl create token` mints ServiceAccount-scoped JWTs).
/// No public constructor or wire deserializer can manufacture this result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedServiceAccount {
    username: String,
    namespace: String,
    service_account: String,
    expires_at_unix: u64,
}

impl VerifiedServiceAccount {
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn service_account(&self) -> &str {
        &self.service_account
    }

    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }
}

/// Validates and splits a canonical Kubernetes ServiceAccount username
/// (`system:serviceaccount:<namespace>:<name>`).
pub fn parse_service_account_username(username: &str) -> Result<(&str, &str), &'static str> {
    let rest = username
        .strip_prefix(SERVICE_ACCOUNT_USERNAME_PREFIX)
        .ok_or("service account username must start with system:serviceaccount:")?;
    let (namespace, name) = rest
        .split_once(':')
        .ok_or("service account username must be system:serviceaccount:<namespace>:<name>")?;
    if name.contains(':') {
        return Err("service account username must have exactly two segments after prefix");
    }
    if !valid_exact_value(namespace, 63) || !valid_exact_value(name, 253) {
        return Err("service account namespace or name is invalid");
    }
    Ok((namespace, name))
}

/// Verifier for a single fixed Kubernetes ServiceAccount username and singleton
/// `TokenRequest` audience (#7927). Used for bounded operator RPCs such as
/// node-maintenance hibernation/resume; never accepts opaque Codewire tokens.
pub struct KubernetesServiceAccountVerifier {
    reviewer: Option<Arc<dyn TokenReviewer>>,
    expected_username: String,
    expected_namespace: String,
    expected_service_account: String,
    audience: String,
    timeout: Duration,
}

impl KubernetesServiceAccountVerifier {
    pub fn new(
        client: Option<Client>,
        expected_username: impl Into<String>,
        audience: impl Into<String>,
    ) -> anyhow::Result<Self> {
        let expected_username = expected_username.into();
        let (namespace, service_account) = parse_service_account_username(&expected_username)
            .map_err(|msg| anyhow::anyhow!("{msg}"))?;
        let audience = audience.into();
        if !valid_exact_value(&audience, 253) {
            anyhow::bail!("service account token audience is invalid");
        }
        let reviewer = client.map(|client| {
            Arc::new(KubeTokenReviewer {
                token_reviews: Api::all(client),
            }) as Arc<dyn TokenReviewer>
        });
        Ok(Self {
            reviewer,
            expected_namespace: namespace.to_owned(),
            expected_service_account: service_account.to_owned(),
            expected_username,
            audience,
            timeout: TOKEN_REVIEW_TIMEOUT,
        })
    }

    pub fn expected_username(&self) -> &str {
        &self.expected_username
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Reject duplicate/noncanonical authorization headers and malformed or
    /// expired tokens before submitting one bounded `TokenReview`.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<VerifiedServiceAccount, PodIdentityError> {
        self.review(bearer(headers)?).await
    }

    /// Reviews an exact ServiceAccount JWT after checking compact-JWS shape
    /// and finite bounded expiry.
    pub async fn authenticate_token(
        &self,
        token: &str,
    ) -> Result<VerifiedServiceAccount, PodIdentityError> {
        if !valid_exact_value(token, MAX_TOKEN_BYTES) {
            return Err(PodIdentityError::Unauthenticated);
        }
        self.review(Zeroizing::new(token.to_owned())).await
    }

    async fn review(
        &self,
        mut token: Zeroizing<String>,
    ) -> Result<VerifiedServiceAccount, PodIdentityError> {
        // Reject non-JWTs, expired tokens, or tokens exceeding the bounded TTL
        // before spending any Kubernetes TokenReview capacity.
        let now = unix_now()?;
        let pre_exp = reviewed_expiry_bounded(&token, now, MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECS)?;
        let _ = pre_exp;
        let reviewer = self
            .reviewer
            .as_ref()
            .ok_or(PodIdentityError::Unavailable)?;
        let request = SensitiveReview(TokenReview {
            metadata: Default::default(),
            spec: TokenReviewSpec {
                audiences: Some(vec![self.audience.clone()]),
                token: std::mem::take(&mut *token),
            },
            status: None,
        });
        let mut reviewed = SensitiveReview(
            tokio::time::timeout(self.timeout, reviewer.review(&request.0))
                .await
                .map_err(|_| PodIdentityError::Unavailable)??,
        );
        let status = reviewed
            .0
            .status
            .take()
            .ok_or(PodIdentityError::Unauthenticated)?;
        validated_service_account(status, &self.expected_username, &self.audience)?;
        // Only these exact reviewed request bytes supply the expiry; the
        // response spec is an untrusted echo and is never read.
        let reviewed_token = request.0.spec.token.as_str();
        if reviewed_token.is_empty() {
            return Err(PodIdentityError::Unauthenticated);
        }
        let expires_at_unix = reviewed_expiry_bounded(
            reviewed_token,
            unix_now()?,
            MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECS,
        )?;
        Ok(VerifiedServiceAccount {
            username: self.expected_username.clone(),
            namespace: self.expected_namespace.clone(),
            service_account: self.expected_service_account.clone(),
            expires_at_unix,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        reviewer: Arc<dyn TokenReviewer>,
        expected_username: &str,
        audience: &str,
    ) -> Self {
        let (namespace, service_account) =
            parse_service_account_username(expected_username).expect("valid test SA username");
        assert!(valid_exact_value(audience, 253), "valid test audience");
        Self {
            reviewer: Some(reviewer),
            expected_username: expected_username.to_owned(),
            expected_namespace: namespace.to_owned(),
            expected_service_account: service_account.to_owned(),
            audience: audience.to_owned(),
            timeout: TOKEN_REVIEW_TIMEOUT,
        }
    }
}

/// Fast syntactic check for a compact JWS (`header.payload.signature` of
/// base64url bytes, within `MAX_TOKEN_BYTES`). Used so Codewire opaque user
/// tokens (which carry no dots) never enter Kubernetes `TokenReview`.
/// Never authenticates a token; `TokenReview` remains the only authority.
pub fn looks_like_compact_jws(token: &str) -> bool {
    valid_exact_value(token, MAX_TOKEN_BYTES)
        && token.split('.').count() == 3
        && token
            .split('.')
            .all(|segment| !segment.is_empty() && segment.bytes().all(is_base64url_byte))
}

#[async_trait]
pub(crate) trait TokenReviewer: Send + Sync {
    async fn review(&self, request: &TokenReview) -> Result<TokenReview, PodIdentityError>;
}

struct KubeTokenReviewer {
    token_reviews: Api<TokenReview>,
}

#[async_trait]
impl TokenReviewer for KubeTokenReviewer {
    async fn review(&self, request: &TokenReview) -> Result<TokenReview, PodIdentityError> {
        self.token_reviews
            .create(&PostParams::default(), request)
            .await
            .map_err(|_| PodIdentityError::Unavailable)
    }
}

/// Owns token-bearing API models across success, error, timeout and cancellation.
/// The kube client's internal transport allocations remain owned by that client.
struct SensitiveReview(TokenReview);

impl Zeroize for SensitiveReview {
    fn zeroize(&mut self) {
        self.0.spec.token.zeroize();
    }
}

impl Drop for SensitiveReview {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Production verifier bound to one fixed purpose for its entire lifetime.
pub struct KubernetesPodIdentityVerifier {
    reviewer: Option<Arc<dyn TokenReviewer>>,
    purpose: PodIdentityPurpose,
    timeout: Duration,
}

impl KubernetesPodIdentityVerifier {
    pub fn new(client: Option<Client>, purpose: PodIdentityPurpose) -> Self {
        let reviewer = client.map(|client| {
            Arc::new(KubeTokenReviewer {
                token_reviews: Api::all(client),
            }) as Arc<dyn TokenReviewer>
        });
        Self {
            reviewer,
            purpose,
            timeout: TOKEN_REVIEW_TIMEOUT,
        }
    }

    /// Reject duplicate/noncanonical authorization before submitting one bounded
    /// TokenReview. Returned metadata does not authorize a platform operation.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        self.review(bearer(headers)?).await
    }

    /// [`authenticate`](Self::authenticate), refusing a Pod outside
    /// `namespace`: the review pins only the account name, so a purpose
    /// whose callers live in one namespace pins it here.
    pub async fn authenticate_in(
        &self,
        headers: &HeaderMap,
        namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        in_namespace(self.authenticate(headers).await?, namespace)
    }

    /// [`authenticate_token`](Self::authenticate_token), refusing a Pod
    /// outside `namespace`.
    pub async fn authenticate_token_in(
        &self,
        token: &str,
        namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        in_namespace(self.authenticate_token(token).await?, namespace)
    }

    /// Reviews a token carried in a request body rather than a header: the
    /// guest token cw-egress forwards (#4000). It must be the exact token, as
    /// a bearer would be.
    pub async fn authenticate_token(
        &self,
        token: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        if !valid_exact_value(token, MAX_TOKEN_BYTES) {
            return Err(PodIdentityError::Unauthenticated);
        }
        self.review(Zeroizing::new(token.to_owned())).await
    }

    async fn review(
        &self,
        mut token: Zeroizing<String>,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let reviewer = self
            .reviewer
            .as_ref()
            .ok_or(PodIdentityError::Unavailable)?;
        let request = SensitiveReview(TokenReview {
            metadata: Default::default(),
            spec: TokenReviewSpec {
                audiences: Some(vec![self.purpose.audience().to_owned()]),
                token: std::mem::take(&mut *token),
            },
            status: None,
        });
        let mut reviewed = SensitiveReview(
            tokio::time::timeout(self.timeout, reviewer.review(&request.0))
                .await
                .map_err(|_| PodIdentityError::Unavailable)??,
        );
        let status = reviewed
            .0
            .status
            .take()
            .ok_or(PodIdentityError::Unauthenticated)?;
        let (namespace, pod_name, pod_uid) = validated_coordinates(status, self.purpose)?;
        // Only these same request bytes were authenticated. The response spec
        // is an untrusted echo and must never supply identity or a longer exp.
        let reviewed_token = request.0.spec.token.as_str();
        if reviewed_token.is_empty() {
            return Err(PodIdentityError::Unauthenticated);
        }
        let expires_at_unix = reviewed_expiry(reviewed_token, unix_now()?)?;
        Ok(VerifiedPodIdentity {
            namespace,
            pod_name,
            pod_uid,
            purpose: self.purpose,
            expires_at_unix,
        })
    }

    #[cfg(test)]
    fn for_test(reviewer: Arc<dyn TokenReviewer>, purpose: PodIdentityPurpose) -> Self {
        Self {
            reviewer: Some(reviewer),
            purpose,
            timeout: TOKEN_REVIEW_TIMEOUT,
        }
    }
}

fn in_namespace(
    identity: VerifiedPodIdentity,
    namespace: &str,
) -> Result<VerifiedPodIdentity, PodIdentityError> {
    if namespace.is_empty() || identity.namespace != namespace {
        return Err(PodIdentityError::PermissionDenied);
    }
    Ok(identity)
}

/// Discards garbage before any TokenReview capacity is spent: exactly one
/// canonical bearer of at most 16 KiB that is a compact JWS (three non-empty
/// base64url segments) whose unverified `exp` lies in the future. This never
/// authenticates anything; TokenReview remains the only authentication, and
/// [`KubernetesPodIdentityVerifier::authenticate`] repeats every check.
pub fn pre_review_bearer_filter(headers: &HeaderMap) -> Result<(), PodIdentityError> {
    let token = bearer(headers)?;
    validate_compact_jws_unexpired(&token)
}

/// Audience-bound SHA-256 digest of a canonical `Authorization: Bearer` token
/// after checking compact-JWS shape and future `exp`. Used as an opaque cache
/// key so plaintext tokens are never retained in memory.
pub fn bearer_token_digest(
    headers: &HeaderMap,
    purpose: PodIdentityPurpose,
) -> Result<[u8; 32], PodIdentityError> {
    let token = bearer(headers)?;
    validate_compact_jws_unexpired(&token)?;
    Ok(audience_bound_token_sha256(purpose, &token))
}

/// Audience-bound SHA-256 digest of an exact forwarded token after checking
/// compact-JWS shape and future `exp`. Used as an opaque cache key so
/// plaintext tokens are never retained in memory.
pub fn exact_token_digest(
    token: &str,
    purpose: PodIdentityPurpose,
) -> Result<[u8; 32], PodIdentityError> {
    if !valid_exact_value(token, MAX_TOKEN_BYTES) {
        return Err(PodIdentityError::Unauthenticated);
    }
    validate_compact_jws_unexpired(token)?;
    Ok(audience_bound_token_sha256(purpose, token))
}

fn validate_compact_jws_unexpired(token: &str) -> Result<(), PodIdentityError> {
    if token.split('.').count() != 3
        || !token
            .split('.')
            .all(|segment| !segment.is_empty() && segment.bytes().all(is_base64url_byte))
    {
        return Err(PodIdentityError::Unauthenticated);
    }
    reviewed_expiry(token, unix_now()?).map(|_| ())
}

fn audience_bound_token_sha256(purpose: PodIdentityPurpose, token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(purpose.audience().as_bytes());
    hasher.update([0u8]);
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Extracts one canonical `Authorization: Bearer <token>` value of at most
/// 16 KiB without assuming compact-JWS shape, so callers can dispatch attested
/// confidential binding secrets separately from Kubernetes `TokenReview`.
pub fn bearer_token(headers: &HeaderMap) -> Result<Zeroizing<String>, PodIdentityError> {
    bearer(headers)
}

fn bearer(headers: &HeaderMap) -> Result<Zeroizing<String>, PodIdentityError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next().ok_or(PodIdentityError::Unauthenticated)?;
    if values.next().is_some() {
        return Err(PodIdentityError::Unauthenticated);
    }
    let value = value
        .to_str()
        .map_err(|_| PodIdentityError::Unauthenticated)?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or(PodIdentityError::Unauthenticated)?;
    if !valid_exact_value(token, MAX_TOKEN_BYTES) {
        return Err(PodIdentityError::Unauthenticated);
    }
    Ok(Zeroizing::new(token.to_owned()))
}

fn validated_service_account(
    status: TokenReviewStatus,
    expected_username: &str,
    expected_audience: &str,
) -> Result<(), PodIdentityError> {
    if status.authenticated != Some(true) || status.error.is_some() {
        return Err(PodIdentityError::Unauthenticated);
    }
    if !matches!(status.audiences.as_deref(), Some([audience]) if audience == expected_audience) {
        return Err(PodIdentityError::Unauthenticated);
    }
    let user = status.user.ok_or(PodIdentityError::Unauthenticated)?;
    let username = user.username.ok_or(PodIdentityError::Unauthenticated)?;
    if username != expected_username {
        return Err(PodIdentityError::PermissionDenied);
    }
    Ok(())
}

fn validated_coordinates(
    status: TokenReviewStatus,
    purpose: PodIdentityPurpose,
) -> Result<(String, String, String), PodIdentityError> {
    if status.authenticated != Some(true) || status.error.is_some() {
        return Err(PodIdentityError::Unauthenticated);
    }
    if !matches!(status.audiences.as_deref(), Some([audience]) if audience == purpose.audience()) {
        return Err(PodIdentityError::Unauthenticated);
    }
    let user = status.user.ok_or(PodIdentityError::Unauthenticated)?;
    let username = user.username.ok_or(PodIdentityError::Unauthenticated)?;
    let suffix = format!(":{}", purpose.service_account());
    let namespace = username
        .strip_prefix(SERVICE_ACCOUNT_USERNAME_PREFIX)
        .and_then(|value| value.strip_suffix(&suffix))
        .filter(|value| valid_exact_value(value, 63) && !value.contains(':'))
        .ok_or(PodIdentityError::PermissionDenied)?;
    let extra = user.extra.ok_or(PodIdentityError::PermissionDenied)?;
    let pod_name = singular_extra(&extra, POD_NAME_EXTRA, 253)?;
    let pod_uid = singular_extra(&extra, POD_UID_EXTRA, 128)?;
    Ok((
        namespace.to_owned(),
        pod_name.to_owned(),
        pod_uid.to_owned(),
    ))
}

fn singular_extra<'a>(
    extra: &'a std::collections::BTreeMap<String, Vec<String>>,
    key: &str,
    max_len: usize,
) -> Result<&'a str, PodIdentityError> {
    let values = extra.get(key).ok_or(PodIdentityError::PermissionDenied)?;
    let [value] = values.as_slice() else {
        return Err(PodIdentityError::PermissionDenied);
    };
    if !valid_exact_value(value, max_len) {
        return Err(PodIdentityError::PermissionDenied);
    }
    Ok(value)
}

fn valid_exact_value(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.is_ascii()
        && !value.chars().any(char::is_whitespace)
        && !value.chars().any(char::is_control)
}

#[derive(Deserialize)]
struct ProjectedExpiry {
    exp: u64,
}

fn reviewed_expiry_bounded(
    token: &str,
    now: u64,
    max_ttl_secs: u64,
) -> Result<u64, PodIdentityError> {
    let exp = reviewed_expiry(token, now)?;
    let remaining = exp.saturating_sub(now);
    if remaining > max_ttl_secs {
        return Err(PodIdentityError::Unauthenticated);
    }
    Ok(exp)
}

fn reviewed_expiry(token: &str, now: u64) -> Result<u64, PodIdentityError> {
    // Kubernetes projected tokens are compact JWTs. Their signature and issuer
    // are verified by TokenReview, not by this expiry-only JSON extraction.
    let mut parts = token.split('.');
    let header = parts.next().filter(|value| !value.is_empty());
    let payload = parts.next().filter(|value| !value.is_empty());
    let signature = parts.next().filter(|value| !value.is_empty());
    if header.is_none() || signature.is_none() || parts.next().is_some() {
        return Err(PodIdentityError::Unauthenticated);
    }
    let payload = payload.ok_or(PodIdentityError::Unauthenticated)?;
    let mut decoded = Zeroizing::new(Vec::with_capacity(payload.len()));
    URL_SAFE_NO_PAD
        .decode_vec(payload, &mut decoded)
        .map_err(|_| PodIdentityError::Unauthenticated)?;
    let claims: ProjectedExpiry =
        serde_json::from_slice(&decoded).map_err(|_| PodIdentityError::Unauthenticated)?;
    let remaining = claims
        .exp
        .checked_sub(now)
        .filter(|value| *value > 0)
        .ok_or(PodIdentityError::Unauthenticated)?;
    if claims.exp > i64::MAX as u64
        || Instant::now()
            .checked_add(Duration::from_secs(remaining))
            .is_none()
    {
        return Err(PodIdentityError::Unauthenticated);
    }
    Ok(claims.exp)
}

fn unix_now() -> Result<u64, PodIdentityError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| PodIdentityError::Unavailable)
}

#[cfg(test)]
mod tests;
