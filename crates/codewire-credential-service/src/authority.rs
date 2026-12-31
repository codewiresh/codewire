use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use codewire_access::{
    AccessProfile, EnvironmentId, GrantContext, GrantPlacement, Owner, OwnerId, Placement,
    builtin_provider_catalog,
};
use codewire_credential_broker::bound_secret::{BoundSecretLeaseError, BoundSecretRow};
use codewire_credential_broker::platform::bridge::{
    PlatformBridgeAuthenticationError, PlatformBridgeAuthenticator, RelayCaller,
};
use codewire_credential_broker::platform::{
    PlatformPodIdentity, PlatformRuntimeAuthority, PlatformRuntimeError, PlatformRuntimeSession,
};
use codewire_credential_broker::timing::{self, Phase};
#[cfg(feature = "enrollment")]
use codewire_platform_credentials::PlatformCredentialStore;
use codewire_platform_credentials::{
    PersonalConfirmation, PlatformAccessProfileStore, PlatformBindingMetadata, PlatformProfileError,
};
use codewire_project::PlatformProjectionSelection;
use codewire_protected_store::secret_envelope::KekProvider;
use codewire_server_core::pod_identity::{
    KubernetesPodIdentityVerifier, PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity,
};
use http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use kube::Client;
use sqlx::PgPool;
use tokio::time::Instant;
use tonic::metadata::MetadataMap;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::objects::{Lineage, LineageNames, valid_name, validate_lineage, verified_shape};
use crate::projection::ProjectionMetadata;

pub(crate) mod host;
pub(crate) mod metal;

pub(crate) const WORKSPACE_AUTHORIZATION: &str = "x-codewire-workspace-authorization-bin";
const ASCII_WORKSPACE_AUTHORIZATION: &str = "x-codewire-workspace-authorization";
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const AUTHORITY_TIMEOUT: Duration = Duration::from_secs(5);
type Error = PlatformRuntimeError;

/// One explicit authority assignment for the three runtime consumers. Keeping
/// these constructors together prevents normal composition from silently
/// reusing the credential-material authority for application values.
#[cfg(any(feature = "enrollment", test))]
pub(crate) struct RuntimeKekAuthorities {
    #[cfg(feature = "enrollment")]
    credential: Arc<dyn KekProvider>,
    application: Arc<dyn KekProvider>,
}

#[cfg(any(feature = "enrollment", test))]
impl RuntimeKekAuthorities {
    pub(crate) fn new(
        _credential: Arc<dyn KekProvider>,
        application: Arc<dyn KekProvider>,
    ) -> Self {
        Self {
            #[cfg(feature = "enrollment")]
            credential: _credential,
            application,
        }
    }

    #[cfg(feature = "enrollment")]
    pub(crate) fn credential_store(&self, pool: PgPool) -> Arc<PlatformCredentialStore> {
        Arc::new(PlatformCredentialStore::new(
            pool,
            TimedKekProvider::wrap(self.credential.clone()),
            builtin_provider_catalog(),
        ))
    }

    pub(crate) fn kubernetes_authenticator(
        &self,
        client: Client,
        pool: PgPool,
        relay_namespace: String,
    ) -> KubernetesPlatformBridgeAuthenticator {
        KubernetesPlatformBridgeAuthenticator::new(
            client,
            pool,
            self.application.clone(),
            relay_namespace,
        )
    }

    #[cfg(feature = "enrollment")]
    pub(crate) fn credential_provider(&self) -> Arc<dyn KekProvider> {
        self.credential.clone()
    }

    #[cfg(feature = "enrollment")]
    pub(crate) fn delegation_provider(&self) -> Arc<dyn KekProvider> {
        self.application.clone()
    }
}

#[cfg(any(feature = "enrollment", test))]
pub(crate) use timed_kek::TimedKekProvider;

#[cfg(any(feature = "enrollment", test))]
mod timed_kek {
    use std::sync::Arc;

    use async_trait::async_trait;
    use codewire_credential_broker::timing::{self, Phase};
    use codewire_protected_store::secret_envelope::{
        DEK_BYTES, DekContext, GeneratedDek, KekProvider, KekProviderKind, SecretEnvelopeError,
        WrappedDek,
    };
    use zeroize::Zeroizing;

    /// Forwards every KEK operation unchanged and exactly once, and adds only
    /// the wall time of `unwrap` to the current request's timing line.
    pub(crate) struct TimedKekProvider(Arc<dyn KekProvider>);

    impl TimedKekProvider {
        pub(crate) fn wrap(inner: Arc<dyn KekProvider>) -> Arc<dyn KekProvider> {
            Arc::new(Self(inner))
        }
    }

    #[async_trait]
    impl KekProvider for TimedKekProvider {
        fn kind(&self) -> KekProviderKind {
            self.0.kind()
        }

        async fn generate(
            &self,
            context: &DekContext,
        ) -> Result<GeneratedDek, SecretEnvelopeError> {
            self.0.generate(context).await
        }

        async fn unwrap(
            &self,
            context: &DekContext,
            wrapped: &WrappedDek,
        ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
            timing::timed(Phase::Unwrap, self.0.unwrap(context, wrapped)).await
        }

        async fn rewrap(
            &self,
            context: &DekContext,
            wrapped: &WrappedDek,
        ) -> Result<WrappedDek, SecretEnvelopeError> {
            self.0.rewrap(context, wrapped).await
        }

        async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError> {
            self.0.authority_id().await
        }
    }
}

/// Production-only construction: callers cannot inject purported verified IDs.
///
/// Private metadata is exactly one ordinary authorization bearer for the
/// credential relay (orchestration) and one binary
/// x-codewire-workspace-authorization-bin whose decoded bytes are canonical
/// "Bearer ..." for the workspace. The relay must mark that binary metadata
/// value sensitive. The ASCII lookalike is rejected, not treated as a fallback.
/// Only fixed purpose TokenReviews establish identity; no cookie, public user
/// bearer or guest scope is accepted.
///
/// The relay identity is pinned to orchestration's service account (by its
/// purpose) and to `relay_namespace`, the server namespace this service and
/// orchestration share. A pod-bound relay token stops reviewing once its Pod
/// is gone, so no Pod read is needed for it.
/// Internal client used by the hosted credential service to request a
/// short-lived (60s) proxy-only SPIFFE/OIDC JWT from orchestration's
/// `IdentityMinting::mint_credential_token` for AWS STS
/// `AssumeRoleWithWebIdentity`.
#[async_trait]
pub(crate) trait CredentialIdentityMinter: Send + Sync {
    async fn mint_credential_identity_token(
        &self,
        org_id: &str,
        credential_id: &str,
    ) -> Result<Zeroizing<String>, Error>;
}

pub struct KubernetesPlatformBridgeAuthenticator {
    client: Client,
    pool: PgPool,
    relay_verifier: KubernetesPodIdentityVerifier,
    workspace_verifier: KubernetesPodIdentityVerifier,
    relay_namespace: String,
    provider: Arc<dyn KekProvider>,
    identity_minter: Option<Arc<dyn CredentialIdentityMinter>>,
}

impl KubernetesPlatformBridgeAuthenticator {
    pub fn new(
        client: Client,
        pool: PgPool,
        provider: Arc<dyn KekProvider>,
        relay_namespace: String,
    ) -> Self {
        Self {
            relay_verifier: KubernetesPodIdentityVerifier::new(
                Some(client.clone()),
                PodIdentityPurpose::CredentialRelay,
            ),
            workspace_verifier: KubernetesPodIdentityVerifier::new(
                Some(client.clone()),
                PodIdentityPurpose::CredentialWorkspace,
            ),
            client,
            pool,
            relay_namespace,
            provider,
            identity_minter: None,
        }
    }

    /// Attach the internal orchestration identity minter so hosted
    /// `bedrock-oidc` credentials can obtain proxy-only SPIFFE/OIDC JWTs.
    #[cfg(feature = "enrollment")]
    pub(crate) fn with_identity_minter(
        mut self,
        minter: Arc<dyn CredentialIdentityMinter>,
    ) -> Self {
        self.identity_minter = Some(minter);
        self
    }

    fn authority_source(&self) -> AuthoritySource {
        AuthoritySource {
            client: self.client.clone(),
            pool: self.pool.clone(),
            provider: self.provider.clone(),
            profiles: PlatformAccessProfileStore::new(
                self.pool.clone(),
                builtin_provider_catalog(),
            ),
            identity_minter: self.identity_minter.clone(),
        }
    }
}

#[async_trait]
impl PlatformBridgeAuthenticator for KubernetesPlatformBridgeAuthenticator {
    type Authority = KubernetesPlatformRuntimeAuthority;

    async fn authenticate(
        &self,
        metadata: &MetadataMap,
    ) -> Result<Arc<Self::Authority>, PlatformBridgeAuthenticationError> {
        // Validate complete inputs before any verifier/network call; Pod and
        // host-placed metadata are strictly mutually exclusive.
        match authentication_mode(metadata)? {
            AuthenticationHeaders::Pod {
                relay: relay_headers,
                workspace: workspace_headers,
            } => tokio::time::timeout(AUTHORITY_TIMEOUT, async {
                // Two concurrent TokenReviews; the epoch line records their wall time.
                let (relay, workspace) = timing::timed_count(Phase::TokenReview, 2, async {
                    tokio::try_join!(
                        self.relay_verifier.authenticate(&relay_headers),
                        self.workspace_verifier.authenticate(&workspace_headers),
                    )
                })
                .await
                .map_err(authentication_error)?;
                // Only these metadata-only opaque verifier results are retained.
                let identities = Identities::new(relay, workspace, &self.relay_namespace)
                    .map_err(runtime_auth_error)?;
                let authority = self.authority_source();
                let initial = identities
                    .bounded(authority.resolve(&identities, None))
                    .await
                    .map_err(runtime_auth_error)?;
                Ok(Arc::new(KubernetesPlatformRuntimeAuthority {
                    authority,
                    mode: RuntimeAuthorityMode::Pod {
                        identities,
                        initial: Box::new(initial),
                    },
                }))
            })
            .await
            .map_err(|_| PlatformBridgeAuthenticationError::Unavailable)?,
            AuthenticationHeaders::Host {
                relay: relay_headers,
                target,
            } => tokio::time::timeout(AUTHORITY_TIMEOUT, async {
                let relay = timing::timed_count(
                    Phase::TokenReview,
                    1,
                    self.relay_verifier.authenticate(&relay_headers),
                )
                .await
                .map_err(authentication_error)?;
                let identity = host::HostIdentity::new(relay, target, &self.relay_namespace)
                    .map_err(runtime_auth_error)?;
                let authority = self.authority_source();
                let initial = identity
                    .bounded(host::resolve(&authority, &identity))
                    .await
                    .map_err(runtime_auth_error)?;
                Ok(Arc::new(KubernetesPlatformRuntimeAuthority {
                    authority,
                    mode: RuntimeAuthorityMode::Host {
                        identity,
                        initial: Box::new(initial),
                    },
                }))
            })
            .await
            .map_err(|_| PlatformBridgeAuthenticationError::Unavailable)?,
            AuthenticationHeaders::MetalV2 {
                relay: relay_headers,
                target,
            } => tokio::time::timeout(AUTHORITY_TIMEOUT, async {
                let relay = timing::timed_count(
                    Phase::TokenReview,
                    1,
                    self.relay_verifier.authenticate(&relay_headers),
                )
                .await
                .map_err(authentication_error)?;
                let identity = metal::MetalIdentity::new(relay, target, &self.relay_namespace)
                    .map_err(runtime_auth_error)?;
                let authority = self.authority_source();
                let initial = identity
                    .bounded(metal::resolve(&authority, &identity))
                    .await
                    .map_err(runtime_auth_error)?;
                Ok(Arc::new(KubernetesPlatformRuntimeAuthority {
                    authority,
                    mode: RuntimeAuthorityMode::MetalV2 {
                        identity,
                        initial: Box::new(initial),
                    },
                }))
            })
            .await
            .map_err(|_| PlatformBridgeAuthenticationError::Unavailable)?,
        }
    }

    /// The relay TokenReview alone: orchestration's service account, in the
    /// shared server namespace, not expired. A workspace authorization is
    /// refused here rather than ignored, so a relay-only call can never be
    /// mistaken for a workspace's.
    async fn authenticate_relay(
        &self,
        metadata: &MetadataMap,
    ) -> Result<RelayCaller, PlatformBridgeAuthenticationError> {
        let headers = relay_authentication_headers(metadata)?;
        tokio::time::timeout(AUTHORITY_TIMEOUT, async {
            let relay = self
                .relay_verifier
                .authenticate(&headers)
                .await
                .map_err(authentication_error)?;
            relay_caller(&relay, &self.relay_namespace).map_err(runtime_auth_error)
        })
        .await
        .map_err(|_| PlatformBridgeAuthenticationError::Unavailable)?
    }
}

/// A verified relay identity as the caller of a relay-only method.
fn relay_caller(relay: &VerifiedPodIdentity, relay_namespace: &str) -> Result<RelayCaller, Error> {
    verified_shape(relay)?;
    if relay.purpose() != PodIdentityPurpose::CredentialRelay
        || !valid_name(relay_namespace, true)
        || relay.namespace() != relay_namespace
        || relay.expires_at_unix() <= unix_now()?
    {
        return Err(Error::Denied);
    }
    Ok(RelayCaller {
        pod_uid: platform_pod(relay)?.uid,
    })
}

/// Captures the original verified identities, finite deadline and exact
/// initial database/profile/controller selection. No public constructor, wire
/// deserializer, credential value or protected-material cache exists.
pub struct KubernetesPlatformRuntimeAuthority {
    pub(crate) authority: AuthoritySource,
    pub(crate) mode: RuntimeAuthorityMode,
}

pub(crate) enum RuntimeAuthorityMode {
    Pod {
        identities: Identities,
        initial: Box<Resolved>,
    },
    Host {
        identity: host::HostIdentity,
        initial: Box<host::HostResolved>,
    },
    MetalV2 {
        identity: metal::MetalIdentity,
        initial: Box<metal::MetalResolved>,
    },
}

impl KubernetesPlatformRuntimeAuthority {
    pub(crate) fn environment_id(&self) -> &str {
        match &self.mode {
            RuntimeAuthorityMode::Pod { initial, .. } => &initial.scope.environment_id,
            RuntimeAuthorityMode::Host { initial, .. } => &initial.scope.environment_id,
            RuntimeAuthorityMode::MetalV2 { initial, .. } => &initial.scope.environment_id,
        }
    }

    pub(crate) fn generation(&self) -> i64 {
        match &self.mode {
            RuntimeAuthorityMode::Pod { initial, .. } => initial.scope.generation,
            RuntimeAuthorityMode::Host { initial, .. } => initial.scope.generation,
            RuntimeAuthorityMode::MetalV2 { initial, .. } => initial.scope.generation,
        }
    }

    /// Runtime `(environment_id, generation)` coordinates spoken by the guest
    /// daemon for AEAD `EnvironmentProjection` sealing.
    pub(crate) fn wire_coordinates(&self) -> Result<(Uuid, u64), Error> {
        match &self.mode {
            RuntimeAuthorityMode::Pod { .. } | RuntimeAuthorityMode::MetalV2 { .. } => {
                let environment =
                    Uuid::parse_str(self.environment_id()).map_err(|_| Error::Denied)?;
                let generation = u64::try_from(self.generation())
                    .ok()
                    .filter(|generation| *generation > 0)
                    .ok_or(Error::Denied)?;
                Ok((environment, generation))
            }
            RuntimeAuthorityMode::Host { identity, .. } => Ok((
                identity.target.vm_environment_id,
                identity.target.vm_generation,
            )),
        }
    }

    pub(crate) fn selection(&self) -> &PlatformProjectionSelection {
        match &self.mode {
            RuntimeAuthorityMode::Pod { initial, .. } => &initial.selection,
            RuntimeAuthorityMode::Host { initial, .. } => &initial.selection,
            RuntimeAuthorityMode::MetalV2 { initial, .. } => &initial.selection,
        }
    }
}

#[async_trait]
impl PlatformRuntimeAuthority for KubernetesPlatformRuntimeAuthority {
    async fn mint_bedrock_web_identity_token(
        &self,
        org_id: &str,
        credential_id: &codewire_access::CredentialId,
    ) -> Result<Zeroizing<String>, Error> {
        let minter = self
            .authority
            .identity_minter
            .as_ref()
            .ok_or(Error::Unavailable)?;
        minter
            .mint_credential_identity_token(org_id, credential_id.as_str())
            .await
    }

    async fn project_environment(
        &self,
        request: codewire_daemon_proto::codewire::bridge::v1::EnvironmentProjectionRequest,
        application_key: Option<codewire_access::ApplicationSecretKey>,
    ) -> Result<Vec<u8>, Error> {
        self.project(request, application_key).await
    }

    async fn bound_secrets(&self) -> Result<Vec<codewire_access::FirstBindSecret>, Error> {
        self.bound_secret_grants().await
    }

    async fn bound_secrets_for_admitted_epoch(
        &self,
    ) -> Result<Vec<codewire_access::FirstBindSecret>, Error> {
        self.bound_secret_grants_after_authority().await
    }

    fn initial_session(&self) -> Option<PlatformRuntimeSession> {
        match &self.mode {
            RuntimeAuthorityMode::Pod {
                identities,
                initial,
            } => identities
                .ensure_live()
                .ok()
                .map(|()| initial.session.clone()),
            RuntimeAuthorityMode::Host { identity, initial } => identity
                .ensure_live()
                .ok()
                .map(|()| initial.session.clone()),
            RuntimeAuthorityMode::MetalV2 { identity, initial } => identity
                .ensure_live()
                .ok()
                .map(|()| initial.session.clone()),
        }
    }

    async fn bound_secret_row(
        &self,
        secret: &codewire_access::FirstBindSecret,
        host: &str,
    ) -> Result<BoundSecretRow, BoundSecretLeaseError> {
        crate::bound_lease::lease_row(&self.lease_source(), secret, host).await
    }

    async fn bound_secret_value(
        &self,
        secret: &codewire_access::FirstBindSecret,
        host: &str,
    ) -> Result<(u64, Zeroizing<Vec<u8>>), BoundSecretLeaseError> {
        crate::bound_lease::lease_value(&self.lease_source(), secret, host).await
    }

    async fn current_session(&self) -> Result<PlatformRuntimeSession, Error> {
        match &self.mode {
            RuntimeAuthorityMode::Pod {
                identities,
                initial,
            } => {
                let current = identities
                    .bounded(self.authority.resolve(identities, Some(initial)))
                    .await?;
                if !initial.same_authority(&current) {
                    return Err(Error::Denied);
                }
                identities.ensure_live()?;
                Ok(current.session)
            }
            RuntimeAuthorityMode::Host { identity, initial } => {
                let current = identity
                    .bounded(host::resolve(&self.authority, identity))
                    .await?;
                if !initial.same_authority(&current) {
                    return Err(Error::Denied);
                }
                identity.ensure_live()?;
                Ok(current.session)
            }
            RuntimeAuthorityMode::MetalV2 { identity, initial } => {
                let current = identity
                    .bounded(metal::resolve(&self.authority, identity))
                    .await?;
                if !initial.same_authority(&current) {
                    return Err(Error::Denied);
                }
                identity.ensure_live()?;
                Ok(current.session)
            }
        }
    }

    async fn epoch_projection_config(
        &self,
    ) -> Result<Option<codewire_credential_broker::platform::EpochProjectionConfig>, Error> {
        match &self.mode {
            RuntimeAuthorityMode::Pod { initial, .. } => {
                let clients = codewire_access::WorkspaceBindingClients::decode(
                    &initial.scope.managed_credential_clients,
                )
                .map_err(|_| Error::Denied)?;
                let projection_selection_sha256 =
                    initial.selection.sha256().map_err(|_| Error::Denied)?;
                Ok(Some(
                    codewire_credential_broker::platform::EpochProjectionConfig {
                        managed_credential_clients: clients.active,
                        intercepted_credential_clients: clients.intercepted,
                        projection_selection_sha256,
                    },
                ))
            }
            RuntimeAuthorityMode::MetalV2 { initial, .. } => {
                let clients = codewire_access::WorkspaceBindingClients::decode(
                    &initial.scope.managed_credential_clients,
                )
                .map_err(|_| Error::Denied)?;
                let projection_selection_sha256 =
                    initial.selection.sha256().map_err(|_| Error::Denied)?;
                Ok(Some(
                    codewire_credential_broker::platform::EpochProjectionConfig {
                        managed_credential_clients: clients.active,
                        intercepted_credential_clients: clients.intercepted,
                        projection_selection_sha256,
                    },
                ))
            }
            RuntimeAuthorityMode::Host { initial, .. } => {
                let projection_selection_sha256 =
                    initial.selection.sha256().map_err(|_| Error::Denied)?;
                let clients = match initial.profile.as_ref() {
                    None => codewire_access::ManagedCredentialClients::default(),
                    Some(profile) => codewire_access::ManagedCredentialClients::from_profile_slots(
                        profile.reserved_slots(),
                    )
                    .map_err(|_| Error::Denied)?,
                };
                Ok(Some(
                    codewire_credential_broker::platform::EpochProjectionConfig {
                        managed_credential_clients: clients,
                        intercepted_credential_clients: clients,
                        projection_selection_sha256,
                    },
                ))
            }
        }
    }
}

pub(crate) struct Identities {
    relay: VerifiedPodIdentity,
    workspace: VerifiedPodIdentity,
    expires_at_unix: u64,
    deadline: Instant,
}

impl crate::bound_lease::LeaseBounds for Identities {
    fn ensure_live(&self) -> Result<(), Error> {
        Identities::ensure_live(self)
    }

    fn read_deadline(&self) -> Result<tokio::time::Instant, Error> {
        Ok(self.deadline.min(Instant::now() + AUTHORITY_TIMEOUT))
    }
}

impl Identities {
    /// The relay must be orchestration (its purpose pins the service account)
    /// in the server namespace this service runs in; the workspace's own
    /// namespace is checked against its binding's scope at every resolve.
    pub(crate) fn new(
        relay: VerifiedPodIdentity,
        workspace: VerifiedPodIdentity,
        relay_namespace: &str,
    ) -> Result<Self, Error> {
        verified_shape(&relay)?;
        verified_shape(&workspace)?;
        if relay.purpose() != PodIdentityPurpose::CredentialRelay
            || workspace.purpose() != PodIdentityPurpose::CredentialWorkspace
            || !valid_name(relay_namespace, true)
            || relay.namespace() != relay_namespace
            || relay.pod_uid() == workspace.pod_uid()
        {
            return Err(Error::Denied);
        }
        let expires_at_unix = relay.expires_at_unix().min(workspace.expires_at_unix());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?;
        let remaining = Duration::from_secs(expires_at_unix)
            .checked_sub(now)
            .filter(|remaining| !remaining.is_zero())
            .ok_or(Error::Denied)?;
        let deadline = Instant::now().checked_add(remaining).ok_or(Error::Denied)?;
        Ok(Self {
            relay,
            workspace,
            expires_at_unix,
            deadline,
        })
    }

    pub(crate) fn ensure_live(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline || unix_now()? >= self.expires_at_unix {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(crate) async fn bounded<T>(
        &self,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        self.ensure_live()?;
        let deadline = self.deadline.min(Instant::now() + AUTHORITY_TIMEOUT);
        let result = tokio::time::timeout_at(deadline, work).await;
        self.ensure_live()?;
        result.map_err(|_| Error::Unavailable)?
    }
}

pub(crate) struct AuthoritySource {
    client: Client,
    pub(crate) pool: PgPool,
    pub(crate) provider: Arc<dyn KekProvider>,
    profiles: PlatformAccessProfileStore,
    identity_minter: Option<Arc<dyn CredentialIdentityMinter>>,
}

#[derive(Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct Scope {
    pub(crate) environment_id: String,
    pub(crate) creator: String,
    pub(crate) organization: String,
    pub(crate) generation: i64,
    pub(crate) namespace: String,
    pub(crate) claim_name: String,
    pub(crate) claim_uid: String,
    pub(crate) pod_name: String,
    /// The backend pointer: the UID of the workspace Pod orchestration bound
    /// to this environment. The reviewed workspace Pod must be exactly this one.
    pub(crate) pod_uid: String,
    /// The live binding's recorded SandboxClaim and Sandbox UIDs.
    pub(crate) binding_claim_uid: String,
    pub(crate) binding_sandbox_uid: String,
    /// Canonical managed-client selection captured when the Pod was bound.
    pub(crate) managed_credential_clients: String,
    /// The selection digest captured when the Pod was bound. The Pod keeps
    /// that selection's reserved names until its next start (#6005).
    pub(crate) projection_selection_sha256: Option<String>,
    /// `pod` (claim-time binding) or `environment` (a pre-binding Pod).
    pub(crate) credential_scope: String,
    /// Empty when the creator is no longer a member of the organization.
    pub(crate) member_id: String,
    pub(crate) member_role: String,
    pub(crate) creator_enabled: bool,
    pub(crate) profile_id: Option<String>,
    pub(crate) profile_revision: Option<i64>,
    /// A sign-in's personal confirmation.
    pub(crate) confirmed_by: Option<String>,
    /// A user token's personal confirmation (#5688); at most one is set.
    pub(crate) confirmed_by_user_token: Option<String>,
    pub(crate) profile_user: Option<String>,
    pub(crate) profile_organization: Option<String>,
}

impl Scope {
    /// `selection` rebuilt under the version of the reserved names that
    /// reproduces this binding's captured digest (#6005). A binding with no
    /// digest, or one no shipped version reproduces, admits nothing.
    fn bound_selection(
        &self,
        selection: &PlatformProjectionSelection,
    ) -> Result<PlatformProjectionSelection, Error> {
        let digest = self
            .projection_selection_sha256
            .as_deref()
            .and_then(digest_bytes)
            .ok_or(Error::Denied)?;
        match selection.bound_to(&digest) {
            Ok(Some((_, bound))) => Ok(bound),
            Ok(None) | Err(_) => Err(Error::Denied),
        }
    }

    fn context(&self) -> Result<GrantContext, Error> {
        // The Sandbox's credential authority is its creator's: none of its
        // credentials is used once they are disabled or leave (#6406).
        if !self.creator_enabled {
            return Err(Error::CreatorDisabled);
        }
        if self.member_id.is_empty() || self.member_role.is_empty() {
            return Err(Error::CreatorDeparted);
        }
        if self.generation <= 0 {
            return Err(Error::Denied);
        }
        Ok(GrantContext {
            environment_id: EnvironmentId::parse(&self.environment_id)
                .map_err(|_| Error::Denied)?,
            environment_generation: self.generation as u64,
            placement: GrantPlacement::Platform,
            user_id: OwnerId::parse(&self.creator).map_err(|_| Error::Denied)?,
            organization_id: Some(OwnerId::parse(&self.organization).map_err(|_| Error::Denied)?),
            allow_personal_credentials: self.creator_confirmed(),
            authorized_credentials: BTreeSet::new(),
        })
    }

    /// The binding's personal confirmation as this scope read it. Both
    /// columns set is never a confirmation.
    fn confirmation(&self) -> Result<PersonalConfirmation, Error> {
        let owner = |id: &str| OwnerId::parse(id).map_err(|_| Error::Denied);
        match (&self.confirmed_by, &self.confirmed_by_user_token) {
            (None, None) => Ok(PersonalConfirmation::None),
            (Some(id), None) => Ok(PersonalConfirmation::SignIn(owner(id)?)),
            (None, Some(id)) => Ok(PersonalConfirmation::UserToken(owner(id)?)),
            (Some(_), Some(_)) => Err(Error::Denied),
        }
    }

    /// The bound profile is the creator's own, and exactly one confirmation,
    /// with either credential, names the creator.
    fn creator_confirmed(&self) -> bool {
        self.profile_user.as_deref() == Some(&self.creator)
            && self.confirmation().is_ok_and(|confirmation| {
                confirmation.owner().map(OwnerId::as_str) == Some(self.creator.as_str())
            })
    }

    /// Only the creator's own sign-in confirmation admits the direct delivery
    /// exceptions; a user token's never does (#5688).
    fn direct_delivery(&self) -> bool {
        self.profile_user.as_deref() == Some(&self.creator)
            && self.confirmed_by.as_deref() == Some(&self.creator)
            && self.confirmed_by_user_token.is_none()
    }

    fn owner(&self) -> Result<Owner, Error> {
        let unconfirmed = self.confirmed_by.is_none() && self.confirmed_by_user_token.is_none();
        match (
            &self.profile_id,
            self.profile_revision,
            &self.profile_user,
            &self.profile_organization,
        ) {
            (None, None, None, None) if unconfirmed => Ok(Owner::User(
                OwnerId::parse(&self.creator).map_err(|_| Error::Denied)?,
            )),
            (Some(_), Some(revision), Some(user), None)
                if revision > 0 && user == &self.creator && self.creator_confirmed() =>
            {
                Ok(Owner::User(
                    OwnerId::parse(user).map_err(|_| Error::Denied)?,
                ))
            }
            (Some(_), Some(revision), None, Some(org))
                if revision > 0 && org == &self.organization && unconfirmed =>
            {
                Ok(Owner::Organization(
                    OwnerId::parse(org).map_err(|_| Error::Denied)?,
                ))
            }
            _ => Err(Error::Denied),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct Resolved {
    session: PlatformRuntimeSession,
    pub(crate) scope: Scope,
    pub(crate) metadata: ProjectionMetadata,
    pub(crate) selection: PlatformProjectionSelection,
    binding: Option<PlatformBindingMetadata>,
    profile: Option<AccessProfile>,
    lineage: Lineage,
    /// The name this resolve read its Sandbox under, which the epoch's later
    /// resolves start their reads from. Not authority.
    names: LineageNames,
}

impl Resolved {
    /// Everything resolved at admission stays fixed except the authorized
    /// credentials, which follow the owner's current connections.
    fn same_authority(&self, current: &Self) -> bool {
        let Self {
            session,
            scope,
            metadata,
            selection,
            binding,
            profile,
            lineage,
            // Only where later reads start: each re-reads every object, and
            // `lineage` compares what they found.
            names: _,
        } = self;
        session.same_authority(&current.session)
            && *scope == current.scope
            && *metadata == current.metadata
            && *selection == current.selection
            && *binding == current.binding
            && *profile == current.profile
            && *lineage == current.lineage
    }
}

// The exact same scope query is used inside projection capture/final locks.
// Membership remains mandatory even for the creator: it is read with a LEFT
// JOIN, and with the creator's `enabled`, only so that `Scope::context` can
// refuse a departed or disabled creator by name (#6406). Optional provider binding
// does not relax environment state, generation or backend/Pod identity.
// The workspace is authorized by its claim-time binding: the backend pointer
// names the bound Pod UID, and only that environment's live binding of that
// Pod scopes (Program #2238 B2, design section 11). An unbound or released
// runtime is never inferred from names. Every column read here is granted to
// the restricted role, and nothing else of the binding is.
macro_rules! scope_query {
    ($state_predicate:literal) => {
        concat!(
            "SELECT e.id AS environment_id,e.created_by AS creator,e.org_id AS organization, \
     e.environment_operation_generation AS generation,s.namespace,s.sandbox_claim_name AS claim_name, \
     s.sandbox_claim_uid AS claim_uid,s.pod_name,s.pod_uid, \
     w.claim_uid AS binding_claim_uid,w.sandbox_uid AS binding_sandbox_uid, \
     w.managed_credential_clients,w.projection_selection_sha256,w.credential_scope, \
     COALESCE(m.id,'') AS member_id,COALESCE(m.role,'') AS member_role,u.enabled AS creator_enabled, \
     b.profile_id,b.profile_revision,b.personal_owner_confirmed_by AS confirmed_by, \
     b.personal_owner_confirmed_by_user_token AS confirmed_by_user_token, \
     p.user_id AS profile_user,p.organization_id AS profile_organization \
     FROM public.environments e \
     JOIN public.users u ON u.id=e.created_by \
     JOIN public.organizations o ON o.id=e.org_id AND o.deletion_state='active' \
     LEFT JOIN public.org_members m ON m.org_id=e.org_id AND m.user_id=e.created_by \
     JOIN public.sandbox_environment_backend s ON s.environment_id=e.id \
     JOIN public.sandbox_workspace_bindings w ON w.environment_id=e.id AND w.pod_uid=s.pod_uid \
     AND w.released_at IS NULL \
     LEFT JOIN public.platform_environment_access_bindings b ON b.environment_id=e.id \
     LEFT JOIN public.platform_access_profiles p ON p.id=b.profile_id \
     WHERE e.id=$1 AND e.type='sandbox' AND ",
            $state_predicate,
            " AND e.desired_state='started' \
     AND e.deletion_requested_at IS NULL AND e.environment_operation_generation>0 \
     AND s.sandbox_claim_name IS NOT NULL AND s.sandbox_claim_uid IS NOT NULL AND s.pod_name IS NOT NULL \
     AND s.pod_uid IS NOT NULL AND s.bound_at IS NOT NULL"
        )
    };
}
pub(crate) const SCOPE_QUERY: &str = scope_query!("e.state='running'");

/// The environment the reviewed workspace Pod is bound to: its live claim-time
/// binding, keyed by the Pod UID (the baseline schema's primary key, which never
/// moves to another environment). The scope query then also requires the
/// backend pointer to name this Pod. Every column read here is already granted
/// to the restricted role for the scope query's join.
const BOUND_ENVIRONMENT_QUERY: &str = "SELECT w.environment_id FROM public.sandbox_workspace_bindings w \
     WHERE w.pod_uid=$1 AND w.released_at IS NULL";

/// One statement in place of `SCOPE_QUERY` followed by `METADATA_QUERY`. Both
/// are plain reads that lock nothing, so one snapshot for both is the separate
/// reads when nothing commits between them.
///
/// `OFFSET 0` keeps PostgreSQL from flattening the scope subquery, so the
/// metadata function runs only for a complete scope row, after the backend
/// and binding joins have matched, and never for an environment row that one
/// of them rejects. Membership is a LEFT JOIN there, so it also runs for a
/// departed creator's row, which `Scope::context` then refuses.
///
/// Residual difference, which fails closed: for a scope row, the metadata is
/// now read before the namespace, `context()` and `owner()` checks, where the
/// separate code read it only after they passed. The read locks nothing, so
/// it can change only which error is returned: a database failure in it now
/// returns Unavailable where one of those checks would have returned Denied.
pub(crate) const SCOPE_AND_METADATA_QUERY: &str = concat!(
    "SELECT scope.environment_id, scope.creator, scope.organization, scope.generation, \
     scope.namespace, scope.claim_name, scope.claim_uid, scope.pod_name, scope.pod_uid, \
     scope.binding_claim_uid, scope.binding_sandbox_uid, scope.managed_credential_clients, \
     scope.projection_selection_sha256, scope.credential_scope, scope.member_id, scope.member_role, \
     scope.creator_enabled, scope.profile_id, \
     scope.profile_revision, scope.confirmed_by, scope.confirmed_by_user_token, \
     scope.profile_user, scope.profile_organization, \
     metadata.organization_selected, metadata.user_placement, metadata.project_reference, \
     metadata.credential_reference, metadata.ordinary_keys, metadata.selection_valid \
     FROM (",
    scope_query!("e.state='running'"),
    " OFFSET 0) AS scope CROSS JOIN LATERAL \
     public.codewire_platform_projection_metadata(scope.environment_id) AS metadata"
);

pub(crate) const METAL_SCOPE_AND_METADATA_QUERY: &str = concat!(
    "SELECT scope.environment_id, scope.creator, scope.organization, scope.generation, \
     scope.namespace, scope.claim_name, scope.claim_uid, scope.pod_name, scope.pod_uid, \
     scope.binding_claim_uid, scope.binding_sandbox_uid, scope.managed_credential_clients, \
     scope.projection_selection_sha256, scope.credential_scope, scope.member_id, scope.member_role, \
     scope.creator_enabled, scope.profile_id, \
     scope.profile_revision, scope.confirmed_by, scope.confirmed_by_user_token, \
     scope.profile_user, scope.profile_organization, \
     metadata.organization_selected, metadata.user_placement, metadata.project_reference, \
     metadata.credential_reference, metadata.ordinary_keys, metadata.selection_valid \
     FROM (",
    scope_query!("s.namespace='metal-v2' AND e.state IN ('creating', 'running')"),
    " OFFSET 0) AS scope CROSS JOIN LATERAL \
     public.codewire_platform_projection_metadata(scope.environment_id) AS metadata"
);

#[derive(sqlx::FromRow)]
pub(crate) struct ScopeAndMetadata {
    #[sqlx(flatten)]
    pub(crate) scope: Scope,
    #[sqlx(flatten)]
    pub(crate) metadata: ProjectionMetadata,
}

impl AuthoritySource {
    /// The environment of the workspace Pod's live binding. An unbound or
    /// released Pod never scopes.
    async fn bound_environment(&self, workspace_pod_uid: &str) -> Result<String, Error> {
        sqlx::query_scalar(BOUND_ENVIRONMENT_QUERY)
            .bind(workspace_pod_uid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Denied)
    }

    /// The scope and its projection metadata, read together.
    async fn scope_and_metadata(&self, environment: &str) -> Result<ScopeAndMetadata, Error> {
        // Membership is required, never the public environment API's creator
        // shortcut: `Scope::context` refuses a row without it. Incomplete
        // backend or consent never infers scope.
        sqlx::query_as(SCOPE_AND_METADATA_QUERY)
            .bind(environment)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Denied)
    }

    /// As [`Self::scope_and_metadata`] for bound `metal-v2` VMs, which may
    /// admit epoch #1 while `e.state = 'creating'` after TX1 pre-commits their
    /// live binding (#8613).
    async fn metal_scope_and_metadata(&self, environment: &str) -> Result<ScopeAndMetadata, Error> {
        sqlx::query_as(METAL_SCOPE_AND_METADATA_QUERY)
            .bind(environment)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Denied)
    }

    /// Record each completed resolve's Kubernetes and SQL time for the timing
    /// line of the request or epoch admission that asked for it. `admission`
    /// is the epoch's admission resolve, for every resolve after it.
    async fn resolve(
        &self,
        identities: &Identities,
        admission: Option<&Resolved>,
    ) -> Result<Resolved, Error> {
        let started = std::time::Instant::now();
        let mut kubernetes = Duration::ZERO;
        let resolved = self
            .resolve_timed(identities, admission, &mut kubernetes)
            .await;
        timing::record_resolve(kubernetes, started.elapsed());
        resolved
    }

    async fn resolve_timed(
        &self,
        identities: &Identities,
        admission: Option<&Resolved>,
        kubernetes: &mut Duration,
    ) -> Result<Resolved, Error> {
        identities.ensure_live()?;
        // The scope query needs the environment. At admission it is the one the
        // reviewed workspace Pod is bound to, by its UID; no label names it.
        // Every later resolve in the epoch must reach the admission's scope
        // anyway (`same_authority` compares whole scopes), so it queries the
        // admission's environment and starts its Sandbox read under the
        // admission's name.
        let (environment, names) = match admission {
            None => (
                self.bound_environment(identities.workspace.pod_uid())
                    .await?,
                None,
            ),
            Some(admission) => (
                admission.scope.environment_id.clone(),
                Some(&admission.names),
            ),
        };
        let ScopeAndMetadata { scope, metadata } = self.scope_and_metadata(&environment).await?;
        if scope.namespace != identities.workspace.namespace() {
            return Err(Error::Denied);
        }
        let mut context = scope.context()?;
        let owner = scope.owner()?;
        let (binding, profile) = if scope.profile_id.is_some() {
            // The binding read, then the bound revision for the scope's owner,
            // in one transaction; the revision is checked only after the binding.
            let (binding, profile) = self
                .profiles
                .get_binding_metadata_and_revision(&context, &owner)
                .await
                .map_err(profile_error)?;
            if Some(binding.binding.profile_id.as_str()) != scope.profile_id.as_deref()
                || Some(binding.binding.profile_revision as i64) != scope.profile_revision
                || binding.personal_confirmation != scope.confirmation()?
            {
                return Err(Error::Denied);
            }
            let profile = profile.map_err(profile_error)?;
            if profile.owner != owner
                || profile.placement != Placement::Platform
                || profile.entries.is_empty() && !profile.includes_github()
                || profile.entries.len() > 64
            {
                return Err(Error::Denied);
            }
            let mut authorized: BTreeSet<codewire_access::CredentialId> =
                profile.all_credential_ids().cloned().collect();
            let entries: Vec<String> = authorized.iter().map(ToString::to_string).collect();
            // The GitHub connection and the ownership of every selected
            // credential, read together; the connection is checked first.
            let found = codewire_platform_credentials::owned_credentials_and_github_connection(
                &self.pool,
                &owner,
                &entries,
                profile.includes_github(),
            )
            .await
            .map_err(|_| Error::Unavailable)?;
            // Every personal profile includes the account's current GitHub
            // connection. When it is missing, GitHub is omitted, not fabricated.
            let github = found.github.map_err(|_| Error::Unavailable)?;
            if let Some(ref github_id) = github {
                if !found.owned.contains(github_id.as_str()) {
                    return Err(Error::Denied);
                }
                authorized.insert(github_id.clone());
            }
            // Any selected credential belonging to another owner fails closed.
            // Credentials deleted since this profile revision was bound are
            // omitted from `authorized` so remaining capabilities and the
            // Sandbox keep running (#7819).
            if found.has_other_owner {
                return Err(Error::Denied);
            }
            authorized.retain(|id| found.owned.contains(id.as_str()));
            context.authorized_credentials = authorized;
            (Some(binding), Some(profile))
        } else {
            (None, None)
        };
        // The selection digest was captured when the environment was created
        // and binds reserved names, not connection state: connecting or
        // deleting GitHub later changes only the authorized credentials above.
        let reserved_keys = codewire_project::platform_projection_reserved_keys(
            profile.iter().flat_map(|profile| profile.reserved_slots()),
        )
        .map_err(|_| Error::Denied)?;
        let selection = scope.bound_selection(&metadata.selection(&scope, reserved_keys)?)?;
        // The lineage reads run concurrently, so this adds their wall time,
        // not their sum.
        let (lineage, names) = kubernetes_read(
            kubernetes,
            validate_lineage(&self.client, &scope, names, &identities.workspace),
        )
        .await?;
        // Selecting a GitHub repository needs no profile. Orchestration records
        // that choice once, in the verified workspace Pod's binding; only then
        // is the creator's active connection authorized. A missing connection
        // is omitted, never fabricated.
        if profile.is_none()
            && lineage.managed_github()
            && let Some(github) =
                codewire_platform_credentials::active_github_connection(&self.pool, &owner)
                    .await
                    .map_err(|_| Error::Unavailable)?
        {
            context.authorized_credentials.insert(github);
        }
        // No profile/Kube await follows the final database scope reread. A
        // different binding with identical entry IDs still changes Scope.
        let current = self.scope_and_metadata(&environment).await?;
        if current.scope != scope || current.metadata != metadata {
            return Err(Error::Denied);
        }
        identities.ensure_live()?;
        let session = PlatformRuntimeSession::new(
            platform_pod(&identities.relay)?,
            platform_pod(&identities.workspace)?,
            context,
            owner,
            scope.direct_delivery(),
            identities.expires_at_unix,
        )?;
        Ok(Resolved {
            session,
            scope,
            metadata,
            selection,
            binding,
            profile,
            lineage,
            names,
        })
    }
}

/// Await Kubernetes reads and add their wall time to `elapsed`.
pub(crate) async fn kubernetes_read<T>(elapsed: &mut Duration, read: impl Future<Output = T>) -> T {
    let started = std::time::Instant::now();
    let output = read.await;
    *elapsed = elapsed.saturating_add(started.elapsed());
    output
}

fn platform_pod(identity: &VerifiedPodIdentity) -> Result<PlatformPodIdentity, Error> {
    let uid = Uuid::parse_str(identity.pod_uid()).map_err(|_| Error::Denied)?;
    if uid.is_nil() {
        return Err(Error::Denied);
    }
    Ok(PlatformPodIdentity {
        namespace: identity.namespace().into(),
        name: identity.pod_name().into(),
        uid,
    })
}

enum AuthenticationHeaders {
    Pod {
        relay: HeaderMap,
        workspace: HeaderMap,
    },
    Host {
        relay: HeaderMap,
        target: host::HostTarget,
    },
    MetalV2 {
        relay: HeaderMap,
        target: metal::MetalTarget,
    },
}

fn authentication_mode(
    metadata: &MetadataMap,
) -> Result<AuthenticationHeaders, PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    if metadata.contains_key(ASCII_WORKSPACE_AUTHORIZATION) {
        return Err(denied);
    }
    let has_workspace = metadata.get_bin(WORKSPACE_AUTHORIZATION).is_some();
    let has_host = host::has_any_host_header(metadata);
    let has_metal = metal::has_any_metal_header(metadata);
    match (has_workspace, has_host, has_metal) {
        (true, false, false) => {
            let (relay, workspace) = authentication_headers(metadata)?;
            Ok(AuthenticationHeaders::Pod { relay, workspace })
        }
        (false, true, false) => {
            let (relay, target) = host::host_authentication_headers(metadata)?;
            Ok(AuthenticationHeaders::Host { relay, target })
        }
        (false, false, true) => {
            let (relay, target) = metal::metal_authentication_headers(metadata)?;
            Ok(AuthenticationHeaders::MetalV2 { relay, target })
        }
        _ => Err(denied),
    }
}

fn authentication_headers(
    metadata: &MetadataMap,
) -> Result<(HeaderMap, HeaderMap), PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    if metadata.contains_key(ASCII_WORKSPACE_AUTHORIZATION) {
        return Err(denied);
    }
    let mut relay = metadata.get_all("authorization").iter();
    let relay = match (relay.next(), relay.next()) {
        (Some(value), None) => value,
        _ => return Err(denied),
    };
    let mut workspace = metadata.get_all_bin(WORKSPACE_AUTHORIZATION).iter();
    let workspace = match (workspace.next(), workspace.next()) {
        (Some(value), None) => value,
        _ => return Err(denied),
    };
    if workspace.as_encoded_bytes().len() > (MAX_TOKEN_BYTES + 7).div_ceil(3) * 4 {
        return Err(denied);
    }
    let workspace = Zeroizing::new(workspace.to_bytes().map_err(|_| denied)?.to_vec());
    Ok((
        canonical_headers(relay.as_encoded_bytes())?,
        canonical_headers(&workspace)?,
    ))
}

/// Exactly one relay bearer, and no workspace, host, or metal target metadata.
fn relay_authentication_headers(
    metadata: &MetadataMap,
) -> Result<HeaderMap, PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    if metadata.contains_key(ASCII_WORKSPACE_AUTHORIZATION)
        || metadata.get_bin(WORKSPACE_AUTHORIZATION).is_some()
        || host::has_any_host_header(metadata)
        || metal::has_any_metal_header(metadata)
    {
        return Err(denied);
    }
    let mut relay = metadata.get_all("authorization").iter();
    match (relay.next(), relay.next()) {
        (Some(value), None) => canonical_headers(value.as_encoded_bytes()),
        _ => Err(denied),
    }
}

fn canonical_headers(bytes: &[u8]) -> Result<HeaderMap, PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    let token = bytes.strip_prefix(b"Bearer ").ok_or(denied)?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(denied);
    }
    let parts: Vec<&[u8]> = token.split(|byte| *byte == b'.').collect();
    if parts.len() != 3
        || parts.iter().any(|part| {
            part.is_empty()
                || !part
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(denied);
    }
    let mut value = HeaderValue::from_bytes(bytes).map_err(|_| denied)?;
    value.set_sensitive(true);
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, value);
    Ok(headers)
}

pub(crate) fn kube_error(error: kube::Error) -> Error {
    match error {
        kube::Error::Api(response) if response.code == 404 => Error::Denied,
        _ => Error::Unavailable,
    }
}

fn profile_error(error: PlatformProfileError) -> Error {
    match error {
        PlatformProfileError::DatabaseUnavailable | PlatformProfileError::ClockUnavailable => {
            Error::Unavailable
        }
        _ => Error::Denied,
    }
}

fn authentication_error(error: PodIdentityError) -> PlatformBridgeAuthenticationError {
    match error {
        PodIdentityError::Unauthenticated => PlatformBridgeAuthenticationError::Unauthenticated,
        PodIdentityError::PermissionDenied => PlatformBridgeAuthenticationError::Denied,
        PodIdentityError::Unavailable => PlatformBridgeAuthenticationError::Unavailable,
    }
}

fn runtime_auth_error(error: Error) -> PlatformBridgeAuthenticationError {
    match error {
        // An epoch refused for its creator carries its reason to the daemon
        // (#6406).
        Error::Denied => PlatformBridgeAuthenticationError::Denied,
        Error::CreatorDeparted => PlatformBridgeAuthenticationError::Refused(
            codewire_access::Refusal::CredentialOwnerDeparted,
        ),
        Error::CreatorDisabled => PlatformBridgeAuthenticationError::Refused(
            codewire_access::Refusal::CredentialOwnerDisabled,
        ),
        Error::Unavailable => PlatformBridgeAuthenticationError::Unavailable,
    }
}

pub(crate) fn unix_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::Unavailable)
}

/// A binding's digest as stored: 64 hexadecimal digits.
fn digest_bytes(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(digest)
}

#[cfg(test)]
mod relay_only_tests {
    use tonic::metadata::{BinaryMetadataValue, MetadataValue};

    use super::*;

    const RELAY: &str = "Bearer aaaa.bbbb.cccc";

    fn relay_metadata() -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", MetadataValue::from_static(RELAY));
        metadata
    }

    #[test]
    fn a_relay_only_call_carries_exactly_one_relay_bearer_and_no_workspace() {
        assert!(relay_authentication_headers(&relay_metadata()).is_ok());

        let mut workspace = relay_metadata();
        workspace.insert_bin(
            WORKSPACE_AUTHORIZATION,
            BinaryMetadataValue::from_bytes(b"Bearer dddd.eeee.ffff"),
        );
        let mut ascii = relay_metadata();
        ascii.insert(
            ASCII_WORKSPACE_AUTHORIZATION,
            MetadataValue::from_static("Bearer dddd.eeee.ffff"),
        );
        let mut twice = relay_metadata();
        twice.append("authorization", MetadataValue::from_static(RELAY));
        let mut malformed = MetadataMap::new();
        malformed.insert(
            "authorization",
            MetadataValue::from_static("Bearer not-a-jwt"),
        );
        for (name, metadata) in [
            ("a workspace authorization", workspace),
            ("its ASCII lookalike", ascii),
            ("two relay bearers", twice),
            ("a malformed bearer", malformed),
            ("no bearer", MetadataMap::new()),
        ] {
            assert!(
                matches!(
                    relay_authentication_headers(&metadata),
                    Err(PlatformBridgeAuthenticationError::Unauthenticated)
                ),
                "{name}"
            );
        }

        let mut with_host = relay_metadata();
        with_host.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("11111111-1111-4111-8111-111111111111"),
        );
        assert!(matches!(
            relay_authentication_headers(&with_host),
            Err(PlatformBridgeAuthenticationError::Unauthenticated)
        ));

        let mut with_metal = relay_metadata();
        with_metal.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("11111111-1111-4111-8111-111111111111"),
        );
        assert!(matches!(
            relay_authentication_headers(&with_metal),
            Err(PlatformBridgeAuthenticationError::Unauthenticated)
        ));
    }

    #[test]
    fn authentication_mode_separates_pod_host_and_metal_headers_and_refuses_mixed() {
        let mut host_only = relay_metadata();
        host_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("11111111-1111-4111-8111-111111111111"),
        );
        host_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_ID_HEADER,
            MetadataValue::from_static("22222222-2222-4222-8222-222222222222"),
        );
        host_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
            MetadataValue::from_static("1"),
        );
        host_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("33333333-3333-4333-8333-333333333333"),
        );
        host_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER,
            MetadataValue::from_static("1"),
        );
        assert!(matches!(
            authentication_mode(&host_only),
            Ok(AuthenticationHeaders::Host { .. })
        ));

        let mut metal_only = relay_metadata();
        metal_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("11111111-1111-4111-8111-111111111111"),
        );
        metal_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER,
            MetadataValue::from_static("22222222-2222-4222-8222-222222222222"),
        );
        metal_only.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER,
            MetadataValue::from_static("1"),
        );
        assert!(matches!(
            authentication_mode(&metal_only),
            Ok(AuthenticationHeaders::MetalV2 { .. })
        ));

        let mut mixed_pod_host = host_only.clone();
        mixed_pod_host.insert_bin(
            WORKSPACE_AUTHORIZATION,
            BinaryMetadataValue::from_bytes(b"Bearer dddd.eeee.ffff"),
        );
        assert!(matches!(
            authentication_mode(&mixed_pod_host),
            Err(PlatformBridgeAuthenticationError::Unauthenticated)
        ));

        let mut mixed_pod_metal = metal_only.clone();
        mixed_pod_metal.insert_bin(
            WORKSPACE_AUTHORIZATION,
            BinaryMetadataValue::from_bytes(b"Bearer dddd.eeee.ffff"),
        );
        assert!(matches!(
            authentication_mode(&mixed_pod_metal),
            Err(PlatformBridgeAuthenticationError::Unauthenticated)
        ));

        let mut mixed_host_metal = metal_only.clone();
        mixed_host_metal.insert(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_ID_HEADER,
            MetadataValue::from_static("22222222-2222-4222-8222-222222222222"),
        );
        assert!(matches!(
            authentication_mode(&mixed_host_metal),
            Err(PlatformBridgeAuthenticationError::Unauthenticated)
        ));

        assert!(matches!(
            authentication_mode(&relay_metadata()),
            Err(PlatformBridgeAuthenticationError::Unauthenticated)
        ));
    }
}

#[cfg(test)]
#[path = "authority/scope_tests.rs"]
mod scope_tests;
