//! Minting a Sandbox's identity token (docs/dev/SANDBOX-IDENTITY.md,
//! "Minting" and "Kill switches"), once `IssueIdentityToken` has
//! authenticated the caller as its bound Pod
//! (`workspace_binding::service::identity`). In this order:
//!
//! 1. the circuit breaker;
//! 2. the organization's limit, once the Sandbox's organization is read;
//! 3. the organization (not suspended or being deleted), then the Sandbox
//!    (running, its access not suspended);
//! 4. the kill switches;
//! 5. the organization's registration of the audience;
//! 6. the cache;
//! 7. the signature, with the key version that signs now, and its row in
//!    `identity_mints`.
//!
//! So a stopped Sandbox gets no token from here, not even a cached one.
//! Every refusal is one of the spec's names, and none carries a value.

mod breaker;
mod cache;
pub mod limits;
mod store;

use std::sync::Arc;

use async_trait::async_trait;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::audience::CanonicalAudience;
use super::config::{IdentitySettings, IssuerBase, MintingSwitch, SignerConfig};
use super::keys::{KeySet, SigningKey, SigningRefusal};
use super::token::{
    CredentialTokenSubject, LOCAL_MAX_LIFETIME_SECONDS, SubjectFacts, TokenPlacement, TokenSubject,
    TrustDomain, UnsignedToken, new_jti,
};
use super::transit::{JwsSignature, TransitError, TransitKeyClient};
use breaker::CircuitBreaker;
pub use breaker::{TRIP_AFTER_FAILURES, TRIP_FOR};
use cache::{CacheKey, TokenCache};
pub(crate) use limits::MintLimits;
use store::{MintRecord, MintStore, OrgStanding, PgMintStore};

/// Why no token was issued. Each is a refusal name of the spec; the RPC
/// sends the name as its error message, and the daemon and `cw identity
/// token` read it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintRefusal {
    /// The resource isn't an `https` URI, or isn't registered for the
    /// organization: one answer for both.
    InvalidTarget,
    NotRunning,
    /// The organization is suspended or being deleted, the Sandbox's access
    /// is suspended, or a kill switch is on.
    IdentityStopped,
    ResourceExhausted,
    /// The breaker is open, identity is off, or OpenBao can't sign.
    IdentityUnavailable,
    KeyNotYetPublished,
}

impl MintRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidTarget => "invalid_target",
            Self::NotRunning => "not_running",
            Self::IdentityStopped => "identity_stopped",
            Self::ResourceExhausted => "resource_exhausted",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::KeyNotYetPublished => "key_not_yet_published",
        }
    }

    pub fn connect(self) -> connectrpc::ConnectError {
        use connectrpc::ConnectError;
        let name = self.name();
        match self {
            Self::InvalidTarget => ConnectError::invalid_argument(name),
            Self::NotRunning => ConnectError::failed_precondition(name),
            Self::IdentityStopped => ConnectError::permission_denied(name),
            Self::ResourceExhausted => ConnectError::resource_exhausted(name),
            Self::IdentityUnavailable | Self::KeyNotYetPublished => ConnectError::unavailable(name),
        }
    }
}

/// Inputs for minting a local VM's short-lived OIDC identity token (#6755).
pub struct LocalMintRequest<'a> {
    pub org_id: &'a str,
    pub owner_user_id: &'a str,
    pub vm_id: &'a str,
    pub resource: &'a str,
    pub environment_name: Option<&'a str>,
}

/// An issued token. Never logged.
pub struct IssuedToken {
    pub token: Zeroizing<String>,
    pub expires_at: i64,
}

/// The OpenBao calls a mint makes. [`TransitKeyClient`] in production.
#[async_trait]
pub(crate) trait IdentitySigner: Send + Sync {
    async fn read_key(&self) -> Result<KeySet, TransitError>;
    async fn sign(&self, key: SigningKey, input: &[u8]) -> Result<JwsSignature, TransitError>;
}

#[async_trait]
impl IdentitySigner for TransitKeyClient {
    async fn read_key(&self) -> Result<KeySet, TransitError> {
        TransitKeyClient::read_key(self).await
    }
    async fn sign(&self, key: SigningKey, input: &[u8]) -> Result<JwsSignature, TransitError> {
        TransitKeyClient::sign(self, key, input).await
    }
}

/// Minting for one orchestration replica.
pub struct IdentityMinting {
    issuer_base: IssuerBase,
    cache_origin: Option<IssuerBase>,
    trust_domain: TrustDomain,
    signer: Arc<dyn IdentitySigner>,
    store: Arc<dyn MintStore>,
    breaker: CircuitBreaker,
    limits: MintLimits,
    cache: TokenCache,
}

impl IdentityMinting {
    /// Minting for enabled identity: its own OpenBao login under the signer
    /// role, its own database pool, and the trust domain under the
    /// deployment's public origin, which must be an https DNS origin.
    pub fn from_settings(
        settings: &IdentitySettings,
        switch: MintingSwitch,
        kube: kube::Client,
        database_url: &str,
        public_origin: &str,
    ) -> anyhow::Result<Self> {
        let SignerConfig::OpenBaoTransit(transit) = &settings.signer;
        Ok(Self::new(
            settings.issuer_base.clone(),
            TrustDomain::from_public_origin(public_origin)?,
            Arc::new(super::transit_key_client(transit, kube)?),
            Arc::new(PgMintStore::connect_lazy(database_url)?),
            switch,
        )
        .with_cache_origin(settings.cache_origin.clone()))
    }

    pub(crate) fn new(
        issuer_base: IssuerBase,
        trust_domain: TrustDomain,
        signer: Arc<dyn IdentitySigner>,
        store: Arc<dyn MintStore>,
        switch: MintingSwitch,
    ) -> Self {
        Self {
            issuer_base,
            cache_origin: None,
            trust_domain,
            signer,
            store,
            breaker: CircuitBreaker::new(switch),
            limits: MintLimits::default(),
            cache: TokenCache::default(),
        }
    }

    pub(crate) fn with_cache_origin(mut self, cache_origin: Option<IssuerBase>) -> Self {
        self.cache_origin = cache_origin;
        self
    }

    /// Returns `(cache_origin, org_id, write_scope, read_scopes)` when
    /// `CODEWIRE_CACHE_ORIGIN` is configured and the sandbox's organization
    /// has build cache enabled. Returns `None` on any disabled org, stopped
    /// org, or transient lookup error so workspace binding never fails on
    /// cache configuration.
    pub(crate) async fn build_cache_attachment(
        &self,
        environment_id: &str,
    ) -> Option<(String, String, String, Vec<String>)> {
        let origin = self.cache_origin.as_ref()?;
        let now = OffsetDateTime::now_utc();
        let subject = self.store.subject(environment_id, now).await.ok()??;
        if subject.stopped || subject.access_suspended {
            return None;
        }
        self.store
            .cache_org_policy_version(&subject.org_id)
            .await
            .ok()??;
        let is_main_writer = subject.groups.iter().any(|g| g == "cache-writers")
            || subject
                .expiring_grants
                .iter()
                .any(|g| g.group_name == "cache-writers" && g.expires_at > now);
        let (write_scope, read_scopes) = if is_main_writer {
            ("main".to_owned(), vec!["main".to_owned()])
        } else {
            let resolved = match subject.cache_scope.as_deref() {
                Some("user") => format!("user/{}", subject.created_by.to_ascii_lowercase()),
                Some(scope) if !scope.is_empty() => scope.to_owned(),
                _ => format!("sandbox/{}", environment_id.to_ascii_lowercase()),
            };
            (resolved.clone(), vec![resolved, "main".to_owned()])
        };
        Some((
            origin.as_str().to_owned(),
            subject.org_id,
            write_scope,
            read_scopes,
        ))
    }

    async fn resolve_registration(
        &self,
        org_id: &str,
        audience: &str,
    ) -> Result<store::Registration, MintRefusal> {
        // Built-in platform audience for Codewire Cache (`docs/dev/BUILD-CACHE.md`):
        // `{CODEWIRE_CACHE_ORIGIN}/orgs/{caller_org_id}`. Keeps `AudienceDenylist`
        // strict for user-registered audiences while allowing enabled orgs to mint
        // tokens strictly for their own org UUID.
        if let Some(origin) = &self.cache_origin {
            let expected = format!("{}/orgs/{org_id}", origin.as_str());
            if audience == expected {
                let policy_version = self
                    .store
                    .cache_org_policy_version(org_id)
                    .await
                    .map_err(|_| MintRefusal::IdentityUnavailable)?
                    .ok_or(MintRefusal::InvalidTarget)?;
                return Ok(store::Registration {
                    visible_groups: None,
                    lifetime_seconds: 600,
                    claim_created_by: true,
                    claim_environment_name: false,
                    version: policy_version,
                });
            }
        }
        self.store
            .registration(org_id, audience)
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?
            .ok_or(MintRefusal::InvalidTarget)
    }

    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: MintLimits) -> Self {
        self.limits = limits;
        self
    }

    pub(crate) fn limits(&self) -> &MintLimits {
        &self.limits
    }

    /// A token for the authenticated, bound Sandbox `environment_id` and
    /// the canonical `audience`, at `now`.
    pub(crate) async fn mint(
        &self,
        environment_id: &str,
        audience: &str,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, MintRefusal> {
        if !self.breaker.allows(std::time::Instant::now()) {
            return Err(MintRefusal::IdentityUnavailable);
        }
        let sandbox = self
            .store
            .subject(environment_id, now)
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?
            .ok_or(MintRefusal::NotRunning)?;
        if !self.limits.admit_org(&sandbox.org_id) {
            return Err(MintRefusal::ResourceExhausted);
        }
        if sandbox.org != OrgStanding::Active {
            return Err(MintRefusal::IdentityStopped);
        }
        if !sandbox.running {
            return Err(MintRefusal::NotRunning);
        }
        if sandbox.access_suspended || sandbox.stopped {
            return Err(MintRefusal::IdentityStopped);
        }
        let registration = self.resolve_registration(&sandbox.org_id, audience).await?;
        let issued_at = now.unix_timestamp();
        let mut active_groups = sandbox.groups.clone();
        let mut max_expires_at: Option<i64> = None;
        for grant in &sandbox.expiring_grants {
            let grant_exp = grant.expires_at.unix_timestamp();
            if grant_exp <= issued_at {
                continue;
            }
            let is_permanent = sandbox.groups.iter().any(|name| name == &grant.group_name);
            if !is_permanent {
                active_groups.push(grant.group_name.clone());
                let visible = grant.group_name != "all"
                    && registration
                        .visible_groups
                        .as_deref()
                        .is_none_or(|visible| visible.contains(&grant.group_name));
                if visible {
                    max_expires_at = Some(match max_expires_at {
                        Some(current) => current.min(grant_exp),
                        None => grant_exp,
                    });
                }
            }
        }
        let subject = TokenSubject::new(&SubjectFacts {
            issuer_base: &self.issuer_base,
            trust_domain: &self.trust_domain,
            org_id: &sandbox.org_id,
            environment_id,
            placement: TokenPlacement::Cloud,
            owner_user_id: None,
            created_by: &sandbox.created_by,
            environment_name: sandbox.name.as_deref(),
            groups: &active_groups,
            audience,
            visible_groups: registration.visible_groups.as_deref(),
            lifetime_seconds: i64::from(registration.lifetime_seconds),
            claim_created_by: registration.claim_created_by,
            claim_environment_name: registration.claim_environment_name,
            cache_scope: sandbox.cache_scope.as_deref(),
        });
        let key = CacheKey {
            environment_id: environment_id.to_owned(),
            audience: audience.to_owned(),
            groups_version: sandbox.groups_version,
            audience_version: registration.version,
        };
        if let Some(cached) = self.cache.get(&key, &subject, issued_at, max_expires_at) {
            return Ok(IssuedToken {
                token: cached.token,
                expires_at: cached.expires_at,
            });
        }

        let signing_key = self.signing_key(now).await?;
        let jti = new_jti().map_err(|_| MintRefusal::IdentityUnavailable)?;
        let unsigned = UnsignedToken::new_with_expiry_cap(
            &subject,
            signing_key,
            issued_at,
            &jti,
            max_expires_at,
        );
        let signature = match self
            .signer
            .sign(signing_key, unsigned.signing_input())
            .await
        {
            Ok(signature) => {
                self.breaker.signed();
                signature
            }
            Err(error) => {
                self.breaker.failed(std::time::Instant::now());
                tracing::warn!(error = %error, audience, "sandbox identity signing failed");
                return Err(MintRefusal::IdentityUnavailable);
            }
        };
        let expires_at = unsigned.expires_at();
        let kid = signing_key.kid();
        // A token whose mint isn't logged is never handed out.
        self.store
            .record(&MintRecord {
                jti,
                environment_id: environment_id.to_owned(),
                org_id: sandbox.org_id.clone(),
                audience: audience.to_owned(),
                kid: kid.clone(),
                groups_version: sandbox.groups_version,
                audience_version: registration.version,
                minted_at: now,
            })
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?;
        let token = unsigned.signed(&signature);
        self.cache
            .insert(key, subject, token.clone(), issued_at, expires_at);
        tracing::info!(
            environment_id,
            audience,
            kid,
            "sandbox identity token minted"
        );
        Ok(IssuedToken { token, expires_at })
    }

    /// Mint a short-lived OIDC identity token for a local VM owned by
    /// `request.owner_user_id` in `request.org_id` (#6755).
    ///
    /// Carries `placement: "local"`, `sandbox_id: "local:<vm_uuid>"`,
    /// `owner_user_id`, `org_id`, and `aud: <canonical resource>`, with TTL
    /// capped at 300 seconds and `<org_id>:all` only (no cloud Sandbox groups).
    pub async fn mint_local(
        &self,
        request: LocalMintRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, MintRefusal> {
        if !self.breaker.allows(std::time::Instant::now()) {
            return Err(MintRefusal::IdentityUnavailable);
        }
        if request.resource.len() > codewire_daemon_proto::IDENTITY_RESOURCE_MAX_BYTES {
            return Err(MintRefusal::InvalidTarget);
        }
        let audience =
            CanonicalAudience::parse(request.resource).map_err(|_| MintRefusal::InvalidTarget)?;
        let valid_vm_id = uuid::Uuid::parse_str(request.vm_id)
            .is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == request.vm_id);
        if !valid_vm_id {
            return Err(MintRefusal::InvalidTarget);
        }
        let sandbox_id = format!("local:{}", request.vm_id);
        if !self.limits.admit_local(&sandbox_id) {
            return Err(MintRefusal::ResourceExhausted);
        }
        let local = self
            .store
            .local_subject(request.org_id, request.owner_user_id)
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?
            .ok_or(MintRefusal::IdentityStopped)?;
        if !self.limits.admit_org(request.org_id) {
            return Err(MintRefusal::ResourceExhausted);
        }
        if local.org != OrgStanding::Active || local.user_suspended || local.org_stopped {
            return Err(MintRefusal::IdentityStopped);
        }
        let registration = self
            .resolve_registration(request.org_id, audience.as_str())
            .await?;
        let environment_name = request
            .environment_name
            .map(str::trim)
            .filter(|name| !name.is_empty() && name.len() <= 128);
        let subject = TokenSubject::new(&SubjectFacts {
            issuer_base: &self.issuer_base,
            trust_domain: &self.trust_domain,
            org_id: request.org_id,
            environment_id: &sandbox_id,
            placement: TokenPlacement::Local,
            owner_user_id: Some(request.owner_user_id),
            created_by: request.owner_user_id,
            environment_name,
            groups: &[],
            audience: audience.as_str(),
            visible_groups: registration.visible_groups.as_deref(),
            lifetime_seconds: i64::from(registration.lifetime_seconds)
                .min(LOCAL_MAX_LIFETIME_SECONDS),
            claim_created_by: registration.claim_created_by,
            claim_environment_name: registration.claim_environment_name,
            cache_scope: None,
        });
        let key = CacheKey {
            environment_id: sandbox_id.clone(),
            audience: audience.as_str().to_owned(),
            groups_version: 0,
            audience_version: registration.version,
        };
        let issued_at = now.unix_timestamp();
        if let Some(cached) = self.cache.get(&key, &subject, issued_at, None) {
            return Ok(IssuedToken {
                token: cached.token,
                expires_at: cached.expires_at,
            });
        }

        let signing_key = self.signing_key(now).await?;
        let jti = new_jti().map_err(|_| MintRefusal::IdentityUnavailable)?;
        let unsigned = UnsignedToken::new(&subject, signing_key, issued_at, &jti);
        let signature = match self
            .signer
            .sign(signing_key, unsigned.signing_input())
            .await
        {
            Ok(signature) => {
                self.breaker.signed();
                signature
            }
            Err(error) => {
                self.breaker.failed(std::time::Instant::now());
                tracing::warn!(
                    error = %error,
                    audience = audience.as_str(),
                    "local sandbox identity signing failed"
                );
                return Err(MintRefusal::IdentityUnavailable);
            }
        };
        let expires_at = unsigned.expires_at();
        let kid = signing_key.kid();
        // A token whose mint isn't logged is never handed out.
        self.store
            .record(&MintRecord {
                jti,
                environment_id: sandbox_id.clone(),
                org_id: request.org_id.to_owned(),
                audience: audience.as_str().to_owned(),
                kid: kid.clone(),
                groups_version: 0,
                audience_version: registration.version,
                minted_at: now,
            })
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?;
        let token = unsigned.signed(&signature);
        self.cache
            .insert(key, subject, token.clone(), issued_at, expires_at);
        tracing::info!(
            environment_id = %sandbox_id,
            org_id = request.org_id,
            audience = audience.as_str(),
            kid,
            placement = "local",
            "local sandbox identity token minted"
        );
        Ok(IssuedToken { token, expires_at })
    }

    /// Mint a short-lived (60s) proxy-only SPIFFE/OIDC JWT for AWS STS
    /// `AssumeRoleWithWebIdentity` (`sub = spiffe://<trust_domain>/org/<org_id>/credential/<credential_id>`,
    /// `aud = "sts.amazonaws.com"`).
    ///
    /// Structurally disjoint from guest sandbox tokens (`/sandbox/<env_id>`):
    /// never cached in the guest token cache and never handed to a guest VM.
    pub async fn mint_credential_token(
        &self,
        org_id: &str,
        credential_id: &str,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, MintRefusal> {
        if !self.breaker.allows(std::time::Instant::now()) {
            return Err(MintRefusal::IdentityUnavailable);
        }
        let valid_id = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !valid_id(org_id) || !valid_id(credential_id) {
            return Err(MintRefusal::InvalidTarget);
        }
        if !self.limits.admit_org(org_id) {
            return Err(MintRefusal::ResourceExhausted);
        }
        let Some((standing, org_stopped)) = self
            .store
            .org_credential_standing(org_id)
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?
        else {
            return Err(MintRefusal::IdentityStopped);
        };
        if standing != OrgStanding::Active || org_stopped {
            return Err(MintRefusal::IdentityStopped);
        }

        let subject = CredentialTokenSubject::new(
            &self.issuer_base,
            &self.trust_domain,
            org_id,
            credential_id,
        );
        let issued_at = now.unix_timestamp();
        let signing_key = self.signing_key(now).await?;
        let jti = new_jti().map_err(|_| MintRefusal::IdentityUnavailable)?;
        let unsigned = UnsignedToken::new_credential(&subject, signing_key, issued_at, &jti);
        let signature = match self
            .signer
            .sign(signing_key, unsigned.signing_input())
            .await
        {
            Ok(signature) => {
                self.breaker.signed();
                signature
            }
            Err(error) => {
                self.breaker.failed(std::time::Instant::now());
                tracing::warn!(
                    error = %error,
                    org_id,
                    credential_id,
                    "credential identity signing failed"
                );
                return Err(MintRefusal::IdentityUnavailable);
            }
        };
        let expires_at = unsigned.expires_at();
        let kid = signing_key.kid();
        self.store
            .record(&MintRecord {
                jti,
                environment_id: format!("credential:{credential_id}"),
                org_id: org_id.to_owned(),
                audience: subject.aud().to_owned(),
                kid: kid.clone(),
                groups_version: 0,
                audience_version: 0,
                minted_at: now,
            })
            .await
            .map_err(|_| MintRefusal::IdentityUnavailable)?;
        let token = unsigned.signed(&signature);
        tracing::info!(
            org_id,
            credential_id,
            audience = subject.aud(),
            kid,
            "proxy-only credential identity token minted"
        );
        Ok(IssuedToken { token, expires_at })
    }

    /// The key version that signs at `now`, read from OpenBao for this mint.
    async fn signing_key(&self, now: OffsetDateTime) -> Result<SigningKey, MintRefusal> {
        let key_set = match self.signer.read_key().await {
            Ok(key_set) => key_set,
            Err(error) => {
                self.breaker.failed(std::time::Instant::now());
                tracing::warn!(error = %error, "sandbox identity key read failed");
                return Err(MintRefusal::IdentityUnavailable);
            }
        };
        key_set.signing_key(now).map_err(|refusal| match refusal {
            SigningRefusal::NotYetPublished(_) => MintRefusal::KeyNotYetPublished,
            SigningRefusal::Drift => {
                tracing::error!("{refusal}; minting refuses to sign");
                MintRefusal::IdentityUnavailable
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
