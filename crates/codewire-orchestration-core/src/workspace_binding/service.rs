//! `WorkspaceBindingService` (design §4; daemon-hosted access §3 and §5).
//!
//! Every method authenticates the same way: TokenReview of the Pod-bound
//! projected token, the live Pod by the reviewed name and UID, and the TCP
//! peer equal to that Pod's own address (S1), so a leaked token is useless
//! from any other workload. `BindWorkspace` then waits for the recorded
//! binding; the other methods require it to exist already. Each re-reads the
//! Pod → Sandbox → SandboxClaim chain and the binding before answering.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use codewire_proto::codewire::internal::v1::{
    AllocatePeerRelayRequest, AllocatePeerRelayResponse, BindWorkspaceRequest,
    BindWorkspaceResponse, BuildCacheAttachment, GitIdentity, IssueIdentityTokenRequest,
    IssueIdentityTokenResponse, IssueMeshEnrollmentRequest, IssueMeshEnrollmentResponse,
    IssueSandboxApiTokenRequest, IssueSandboxApiTokenResponse,
    MeshAttachmentReport as ProtoMeshAttachmentReport, RecordHostKeyRequest, RecordHostKeyResponse,
    RefreshAccessRequest, RefreshAccessResponse, ReportMeshAttachmentRequest,
    ReportMeshAttachmentResponse, ReportTailscaleStatusRequest, ReportTailscaleStatusResponse,
    ReportWakeRequest, ReportWakeResponse, WorkspaceAccess, WorkspaceBindingService,
    WorkspaceDefaults, WorkspaceIdentityFile, WorkspaceIdentityFiles, WorkspaceMeshAttachment,
    WorkspaceTailscaleConfig,
};
use codewire_server_core::bounded_http1::PeerAddr;
use codewire_server_core::peer_token::{self, PEER_TOKEN_LIFETIME_SECS};
use codewire_server_core::pod_identity::{
    PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity, bearer_token,
    pre_review_bearer_filter,
};
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};
use tokio::time::Instant;

use super::access::{
    self, AccessSettings, HttpRelayAllocator, RelayAllocationRequest, RelayAllocator, RelayError,
};
use super::authorize::{self, canonical_uid};
use super::disco_admission::{
    AdmissionUnavailable, DiscoKeyAdmission, DiscoKeySeen, HttpDiscoKeyAdmission,
};
use super::limits::{PodSlot, RequestLimits};
use super::metrics;
use super::self_check;
use super::store::{
    BindDefaults, BindingNotifications, BindingStore, ConfidentialBindingAuth,
    HostKeyNotifications, HostKeyRecord, InterceptionNotifications, LiveBinding, MeshAttachment,
    MeshAttachmentReport, MeshIssueOutcome, MeshReplyTarget, TailscaleStatusReport,
    WorkspaceTailscaleTarget,
};
use super::{BINDING_REQUERY_INTERVAL, MAX_BIND_WAIT};
use crate::environment_auth::{WorkspaceCredentialScope, issue_workspace_daemon_credential};
use crate::environment_mesh::{
    ENROLLMENT_LIFETIME_SECS, enrollment_code_sha256, generate_enrollment_code,
};
use crate::identity::mint::IdentityMinting;
use crate::runtime::{MemberFacts, Placement, RuntimeDriver, RuntimeFacts};
use crate::runtime_transport::RuntimeTransportZone;

mod front_door_wait;
mod identity;
mod sandbox_api;
#[cfg(test)]
pub(crate) use identity::IdentityCallError;

/// Value-blind failures (design §3.7). The daemon calls `BindWorkspace` again
/// at once on `NotFound` and backs off on everything else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindError {
    Unauthenticated,
    PermissionDenied,
    NotFound,
    ResourceExhausted,
    Unavailable,
    /// The request's own argument is malformed.
    InvalidArgument,
    /// The environment refuses the request as it stands: another host key is
    /// recorded for this generation, or no peer relay serves the Pod's node.
    FailedPrecondition,
}

impl BindError {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::ResourceExhausted => "resource_exhausted",
            Self::Unavailable => "unavailable",
            Self::InvalidArgument => "invalid_argument",
            Self::FailedPrecondition => "failed_precondition",
        }
    }

    pub(super) fn connect(self) -> ConnectError {
        match self {
            Self::Unauthenticated => {
                ConnectError::unauthenticated("workspace binding identity was not authenticated")
            }
            Self::PermissionDenied => {
                ConnectError::permission_denied("workspace binding is not permitted")
            }
            Self::NotFound => ConnectError::not_found("workspace binding is not recorded"),
            Self::ResourceExhausted => {
                ConnectError::resource_exhausted("workspace binding request limit reached")
            }
            Self::Unavailable => ConnectError::unavailable("workspace binding is unavailable"),
            Self::InvalidArgument => {
                ConnectError::invalid_argument("workspace binding request is malformed")
            }
            Self::FailedPrecondition => ConnectError::failed_precondition(
                "workspace binding request conflicts with the environment",
            ),
        }
    }
}

fn identity_error(error: PodIdentityError) -> BindError {
    match error {
        PodIdentityError::Unauthenticated => BindError::Unauthenticated,
        PodIdentityError::PermissionDenied => BindError::PermissionDenied,
        PodIdentityError::Unavailable => BindError::Unavailable,
    }
}

/// Callback used by `DeliverMeshReply` to deliver one settled reply
/// notification into the originating peer's `notify_sender_session` inbox
/// (#7478), without coupling `codewire-orchestration-core` to `api`.
#[async_trait::async_trait]
pub trait MeshReplyNotifier: Send + Sync {
    async fn notify_sender(
        &self,
        target: &MeshReplyTarget,
        terminal_state: &str,
        reply_text: &str,
        error_reason: &str,
    );
}

/// Shared state of the workspace-binding listener for one process.
pub struct WorkspaceBindingState {
    runtime: Option<Arc<dyn RuntimeDriver>>,
    store: Arc<dyn BindingStore>,
    notifications: Arc<BindingNotifications>,
    limits: RequestLimits,
    sandbox_namespace: String,
    session_secret: String,
    access: AccessSettings,
    /// The origin `cw` inside the sandbox uses as its server, or empty.
    server_url: String,
    relay: Arc<dyn RelayAllocator>,
    /// The coordinator's lookup of a relay allocation's disco keys (#5962).
    disco_admission: Arc<dyn DiscoKeyAdmission>,
    max_wait: Duration,
    requery_interval: Duration,
    /// Sandbox identity minting; `None` while identity is off.
    identity: Option<Arc<IdentityMinting>>,
    /// The deployment's hosted egress switch (#4000).
    hosted_egress: bool,
    /// Opt-in switch allowing egress TLS interception (`EnvironmentCa` /
    /// credential proxy front door) for `confidential` isolation-tier
    /// Sandboxes. Defaults to `false` (passthrough).
    confidential_interception: bool,
    /// The deployment's own names, which no bound secret is sent to (#4003):
    /// the list the secret store checks a binding against when it is set,
    /// checked again at a Pod's first bind for a name added since.
    reserved: codewire_access::ReservedHosts,
    /// Wakes this process's access probe once a key is recorded (#6790).
    host_key_notifications: Option<Arc<HostKeyNotifications>>,
    /// Wakes any concurrent `EgressService.Admit` once a first-bind
    /// interception decision is stored (#6790).
    interception_notifications: Option<Arc<InterceptionNotifications>>,
    /// Enables `IssueSandboxApiToken` (#6978).
    sandbox_api_auth_enabled: bool,
    /// Enables agent-to-agent Mesh capability minting and `DeliverMeshReply` (#7478).
    agent_mesh_enabled: bool,
    /// Optional sender-inbox notifier for `DeliverMeshReply` (#7478).
    mesh_reply_notifier: Option<Arc<dyn MeshReplyNotifier>>,
    /// Pinned Trustee AS EAR JWT verifier for confidential SEV-SNP Pods (#76, #2321).
    trustee_verifier: Option<Arc<crate::confidential_attestation::TrusteeTokenVerifier>>,
    /// Deployment-pinned runtime provenance snapshot persisted alongside each
    /// verified confidential Pod attestation (#76, #2321).
    confidential_provenance: crate::confidential_attestation::ConfidentialProvenanceSnapshot,
}

/// A host key a daemon sent with its `BindWorkspace` (#6790), recorded in
/// the same round trip once the binding is confirmed.
pub(crate) struct BindHostKey<'a> {
    pub public_key: &'a str,
    pub self_check: Option<&'a [self_check::Probe<'a>]>,
}

/// Selects whether an RPC accepts the guest-mounted workspace-binding token or
/// requires the host-only Sandbox API proxy credential (#8587).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindingAuthMode {
    WorkspaceBinding,
    SandboxApiProxy,
}

/// A caller authenticated as a live workspace Pod, calling from that Pod's
/// own address (S1). A binding method's caller holds the Pod's only request
/// slot; an identity mint holds none, so it never waits on the binding's.
struct Caller {
    identity: VerifiedPodIdentity,
    peer: IpAddr,
    member: MemberFacts,
    _slot: Option<PodSlot>,
}

/// A caller whose recorded binding and live chain were confirmed.
struct BoundCaller {
    caller: Caller,
    binding: LiveBinding,
}

impl WorkspaceBindingState {
    pub fn new(
        runtime: Option<Arc<dyn RuntimeDriver>>,
        store: Arc<dyn BindingStore>,
        notifications: Arc<BindingNotifications>,
        sandbox_namespace: &str,
        session_secret: &str,
    ) -> Self {
        Self {
            runtime,
            store,
            notifications,
            limits: RequestLimits::default(),
            sandbox_namespace: sandbox_namespace.to_owned(),
            session_secret: session_secret.to_owned(),
            access: AccessSettings::default(),
            server_url: String::new(),
            relay: Arc::new(HttpRelayAllocator::new()),
            disco_admission: Arc::new(HttpDiscoKeyAdmission::default()),
            max_wait: MAX_BIND_WAIT,
            requery_interval: BINDING_REQUERY_INTERVAL,
            identity: None,
            hosted_egress: false,
            confidential_interception: false,
            reserved: codewire_access::ReservedHosts::default(),
            host_key_notifications: None,
            interception_notifications: None,
            sandbox_api_auth_enabled: false,
            agent_mesh_enabled: false,
            mesh_reply_notifier: None,
            trustee_verifier: None,
            confidential_provenance:
                crate::confidential_attestation::ConfidentialProvenanceSnapshot::default(),
        }
    }

    /// Configures Trustee AS EAR JWT verification and deployment runtime
    /// provenance for `RecordConfidentialAttestation` (#76, #2321).
    pub fn with_confidential_attestation(
        mut self,
        verifier: Option<Arc<crate::confidential_attestation::TrusteeTokenVerifier>>,
        provenance: crate::confidential_attestation::ConfidentialProvenanceSnapshot,
    ) -> Self {
        self.trustee_verifier = verifier;
        self.confidential_provenance = provenance;
        self
    }

    /// Enables `IssueSandboxApiToken` on this listener (#6978).
    pub fn with_sandbox_api_auth(mut self, enabled: bool) -> Self {
        self.sandbox_api_auth_enabled = enabled;
        self
    }

    /// Enables agent-to-agent Mesh capability minting and `DeliverMeshReply` (#7478).
    pub fn with_agent_mesh(mut self, enabled: bool) -> Self {
        self.agent_mesh_enabled = enabled;
        self
    }

    /// Registers the callback that delivers settled Mesh replies back into the
    /// sender's `notify_sender_session` inbox (#7478).
    pub fn with_mesh_reply_notifier(mut self, notifier: Arc<dyn MeshReplyNotifier>) -> Self {
        self.mesh_reply_notifier = Some(notifier);
        self
    }

    /// The hub this process's access probes wait on for a recorded host key.
    pub fn with_host_key_notifications(mut self, hub: Arc<HostKeyNotifications>) -> Self {
        self.host_key_notifications = Some(hub);
        self
    }

    /// The hub this process's `EgressService.Admit` waits on for a first-bind
    /// interception decision.
    pub fn with_interception_notifications(mut self, hub: Arc<InterceptionNotifications>) -> Self {
        self.interception_notifications = Some(hub);
        self
    }

    fn host_key_recorded(&self, environment_id: &str) {
        if let Some(hub) = &self.host_key_notifications {
            hub.notify(environment_id);
        }
    }

    fn interception_recorded(&self, pod_uid: &str) {
        if let Some(hub) = &self.interception_notifications {
            hub.notify_all(pod_uid);
        }
    }

    /// The deployment's own names, as the secret store was built with them
    /// (#4003): a first bind refuses a bound secret sent to one of them.
    pub fn with_reserved_hosts(mut self, reserved: codewire_access::ReservedHosts) -> Self {
        self.reserved = reserved;
        self
    }

    /// Mints sandbox identity tokens with `minting`; without it every
    /// `IssueIdentityToken` is `identity_unavailable`.
    pub fn with_identity(mut self, minting: Option<Arc<IdentityMinting>>) -> Self {
        self.identity = minting;
        self
    }

    /// The deployment's hosted egress settings read at startup.
    pub fn with_egress(self, settings: crate::egress::settings::EgressSettings) -> Self {
        self.with_hosted_egress(settings.enabled)
            .with_confidential_interception(settings.confidential_interception)
    }

    /// With hosted egress on, a Pod on a VM runtime without broker mode is
    /// refused its bind (#4000): it was built from a Sandbox made before the
    /// switch, and would serve with its egress direct.
    pub fn with_hosted_egress(mut self, hosted_egress: bool) -> Self {
        self.hosted_egress = hosted_egress;
        self
    }

    /// Explicitly opts `confidential` isolation-tier Sandboxes into egress TLS
    /// interception (`EnvironmentCa` / credential proxy front door). Defaults
    /// to `false` (passthrough).
    pub fn with_confidential_interception(mut self, enabled: bool) -> Self {
        self.confidential_interception = enabled;
        self
    }

    /// The public endpoints the access grant names and the UDP relay
    /// allocator orchestration calls with its own credential.
    pub fn with_access(mut self, access: AccessSettings, relay: Arc<dyn RelayAllocator>) -> Self {
        self.access = access;
        self.relay = relay;
        self
    }

    /// The coordinator's lookup that every relay allocation's disco keys
    /// must pass (#5962). Without one, no relay is allocated.
    pub fn with_disco_admission(mut self, admission: Arc<dyn DiscoKeyAdmission>) -> Self {
        self.disco_admission = admission;
        self
    }

    /// Tells each bound daemon the deployment's public origin, `FRONTEND_URL`,
    /// so `cw` inside knows its server (#5100). Only an absolute https origin
    /// is sent; any other value, such as a host loopback, sends nothing.
    pub fn with_server_url(mut self, frontend_url: &str) -> Self {
        match codewire_daemon_proto::sandbox_server_origin(frontend_url) {
            Some(origin) => self.server_url = origin.to_owned(),
            None => tracing::info!(
                "FRONTEND_URL is not an https origin; sandboxes are not told their server"
            ),
        }
        self
    }

    #[cfg(test)]
    pub(super) fn with_limits(mut self, limits: RequestLimits) -> Self {
        self.limits = limits;
        self
    }

    #[cfg(test)]
    pub(super) fn with_timing(mut self, max_wait: Duration, requery_interval: Duration) -> Self {
        self.max_wait = max_wait;
        self.requery_interval = requery_interval;
        self
    }

    fn runtime(&self) -> Result<&dyn RuntimeDriver, BindError> {
        self.runtime.as_deref().ok_or(BindError::Unavailable)
    }

    /// The live Pod by the reviewed name; `None` when it is gone.
    async fn attested_member(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> Result<Option<MemberFacts>, BindError> {
        self.runtime()?
            .attested_member(identity)
            .await
            .map_err(|_| BindError::Unavailable)
    }

    /// Always performs a live Pod read bypassing the short-TTL metadata cache
    /// (used for `BindWorkspace` §4.6 post-wait re-reads).
    async fn attested_member_live(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> Result<Option<MemberFacts>, BindError> {
        self.runtime()?
            .attested_member_live(identity)
            .await
            .map_err(|_| BindError::Unavailable)
    }

    /// §4.1–§4.4 and S1, shared by every method, in this order.
    ///
    /// Confidential SEV-SNP Pods authenticate exclusively with their per-boot
    /// Trustee-released binding secret (`cw-attested-v1.<env_id>.<hex>`) and
    /// never via Kubernetes `TokenReview`. Non-confidential Pods authenticate
    /// via Kubernetes `TokenReview` + live Pod + peer IP.
    async fn authenticate(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<Caller, BindError> {
        let peer = peer.ok_or(BindError::Unavailable)?;
        self.authenticate_peer(
            headers,
            peer,
            false,
            true,
            BindingAuthMode::WorkspaceBinding,
        )
        .await
    }

    /// Authenticates `headers` from `peer`, enforcing pre-review and
    /// per-identity rate limits. When `live` is true, bypasses positive
    /// TokenReview and Pod metadata caches.
    async fn authenticate_peer(
        &self,
        headers: &HeaderMap,
        peer: IpAddr,
        live: bool,
        take_pod_slot: bool,
        auth_mode: BindingAuthMode,
    ) -> Result<Caller, BindError> {
        let raw_token_opt = bearer_token(headers).ok();
        let is_metal_request = {
            let metal_vm_id = raw_token_opt.as_deref().and_then(|token| {
                self.runtime()
                    .is_ok_and(|r| r.has_metal_driver())
                    .then(|| {
                        crate::runtime::metal::parse_metal_v2_binding_vm_id(
                            token,
                            auth_mode == BindingAuthMode::SandboxApiProxy,
                        )
                    })
                    .flatten()
                    .map(|vm_id| (token, vm_id))
            });
            if let Some((token, vm_id)) = metal_vm_id {
                // Multiple `metal-v2` VMs on one `cw-metal-worker` node share the
                // worker Pod IP. Gate forged-token floods on the peer's failure
                // bucket, reject already-throttled VMs before attestation, and cap
                // total worker-node burst before spending an attestation slot.
                if !self.limits.metal_auth_failures_allow(peer, token)
                    || !self.limits.identity_would_allow(vm_id)
                    || !self.limits.allow_metal_peer(peer)
                {
                    return Err(BindError::ResourceExhausted);
                }
                true
            } else {
                if !self.limits.allow_peer(peer) {
                    return Err(BindError::ResourceExhausted);
                }
                false
            }
        };

        let raw_token = raw_token_opt.ok_or(BindError::Unauthenticated)?;
        let (identity, attested_confidential) = if raw_token
            .starts_with(codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX)
        {
            if auth_mode == BindingAuthMode::SandboxApiProxy {
                return Err(BindError::Unauthenticated);
            }
            let identity = self.verify_attested_confidential(&raw_token).await?;
            (identity, true)
        } else {
            // §4.1: reject garbage before spending a TokenReview slot.
            // `metal-v2` VMs present scoped `cwmv2.<kind>.<vm_id>.<secret>`
            // tokens attested directly against `cw-metal-worker`, not K8s JWSs.
            if !is_metal_request {
                pre_review_bearer_filter(headers).map_err(identity_error)?;
            }
            // §4.2: TokenReview (or metal-v2 worker attestation) for non-confidential Pods.
            let review_result = {
                let _slot = self
                    .limits
                    .review_slot()
                    .await
                    .ok_or(BindError::Unavailable)?;
                match auth_mode {
                    BindingAuthMode::SandboxApiProxy => {
                        self.review_sandbox_api_proxy(headers).await
                    }
                    BindingAuthMode::WorkspaceBinding if live => self.review_live(headers).await,
                    BindingAuthMode::WorkspaceBinding => self.review(headers).await,
                }
            };
            let identity = match review_result {
                Ok(identity) => identity,
                Err(error) => {
                    if is_metal_request
                        && matches!(
                            error,
                            BindError::Unauthenticated | BindError::PermissionDenied
                        )
                    {
                        self.limits.record_metal_auth_failure(peer, &raw_token);
                    }
                    return Err(error);
                }
            };
            if auth_mode == BindingAuthMode::SandboxApiProxy
                && identity.purpose() != PodIdentityPurpose::SandboxApiProxy
            {
                if is_metal_request {
                    self.limits.record_metal_auth_failure(peer, &raw_token);
                }
                return Err(BindError::PermissionDenied);
            }
            (identity, false)
        };

        // §4.3: the sandbox namespace only, and one request in flight per
        // reviewed Pod. Per-VM fairness (`allow_identity`) is charged only
        // after `attest_checked` verifies `peer_is_pod`, so a stolen token
        // replayed from another IP cannot starve the legitimate VM's bucket.
        if let Err(error) = self.in_sandbox_namespace(&identity) {
            if is_metal_request {
                self.limits.record_metal_auth_failure(peer, &raw_token);
            }
            return Err(error);
        }
        let slot = if take_pod_slot {
            Some(
                self.limits
                    .pod_slot(identity.pod_uid())
                    .await
                    .ok_or(BindError::ResourceExhausted)?,
            )
        } else {
            None
        };
        match self
            .attest_checked(identity, peer, slot, live, attested_confidential)
            .await
        {
            Ok(caller) => {
                if is_metal_request {
                    if !self.limits.allow_identity(caller.identity.pod_name()) {
                        return Err(BindError::ResourceExhausted);
                    }
                    self.limits.record_verified_metal_identity(
                        peer,
                        caller.identity.pod_name(),
                        &raw_token,
                    );
                }
                Ok(caller)
            }
            Err(error) => {
                if is_metal_request && error == BindError::PermissionDenied {
                    self.limits.record_metal_auth_failure(peer, &raw_token);
                }
                Err(error)
            }
        }
    }

    async fn verify_attested_confidential(
        &self,
        token: &str,
    ) -> Result<VerifiedPodIdentity, BindError> {
        let (env_id, raw_secret) =
            codewire_daemon_proto::parse_confidential_attested_binding_token(token)
                .ok_or(BindError::Unauthenticated)?;
        let raw_secret = zeroize::Zeroizing::new(raw_secret);
        let secret_sha256 =
            codewire_daemon_proto::confidential_attested_binding_secret_sha256_hex(&raw_secret);
        match self
            .store
            .verify_confidential_binding_secret(env_id, &secret_sha256)
            .await
            .map_err(|_| BindError::Unavailable)?
        {
            ConfidentialBindingAuth::Verified {
                namespace,
                pod_name,
                pod_uid,
            } => Ok(VerifiedPodIdentity::from_attested_confidential_binding(
                namespace, pod_name, pod_uid,
            )),
            ConfidentialBindingAuth::NotRecordedYet => Err(BindError::NotFound),
            ConfidentialBindingAuth::Unauthenticated => Err(BindError::Unauthenticated),
        }
    }

    /// The TokenReview of the request's bearer. The caller holds a review
    /// slot.
    async fn review(&self, headers: &HeaderMap) -> Result<VerifiedPodIdentity, BindError> {
        metrics::observe_token_review();
        self.runtime()?
            .review_member_credential(headers)
            .await
            .map_err(identity_error)
    }

    /// Always runs a live TokenReview bypassing the short-TTL positive cache
    /// (for credential-minting RPCs).
    async fn review_live(&self, headers: &HeaderMap) -> Result<VerifiedPodIdentity, BindError> {
        metrics::observe_token_review();
        self.runtime()?
            .review_member_credential_live(headers)
            .await
            .map_err(identity_error)
    }

    /// Live review of the host-only Sandbox API proxy credential (#8587).
    async fn review_sandbox_api_proxy(
        &self,
        headers: &HeaderMap,
    ) -> Result<VerifiedPodIdentity, BindError> {
        metrics::observe_token_review();
        self.runtime()?
            .review_sandbox_api_proxy_credential(headers)
            .await
            .map_err(identity_error)
    }

    /// §4.3: a reviewed Pod of the sandbox namespace (or an attested `metal-v2`
    /// VM when `MetalDriver` is enabled) with a canonical UID.
    fn in_sandbox_namespace(&self, identity: &VerifiedPodIdentity) -> Result<(), BindError> {
        let metal_allowed = identity.namespace()
            == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
            && self.runtime().is_ok_and(|r| r.has_metal_driver());
        if (identity.namespace() != self.sandbox_namespace && !metal_allowed)
            || !canonical_uid(identity.pod_uid())
        {
            if let Ok(runtime) = self.runtime() {
                runtime.invalidate_pod_attestation(identity.pod_uid());
            }
            return Err(BindError::PermissionDenied);
        }
        Ok(())
    }

    async fn attest_checked(
        &self,
        identity: VerifiedPodIdentity,
        peer: IpAddr,
        slot: Option<PodSlot>,
        live: bool,
        attested_confidential: bool,
    ) -> Result<Caller, BindError> {
        let member = if live {
            self.attested_member_live(&identity).await?
        } else {
            self.attested_member(&identity).await?
        };
        let Some(member) = member else {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::NotFound);
        };
        if !authorize::direct_bindable_pod(&member, &identity)
            && authorize::bindable_pod(&member, &identity).is_none()
        {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::PermissionDenied);
        }
        let is_confidential = member
            .labels
            .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
            .map(String::as_str)
            == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL);
        if is_confidential != attested_confidential {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::PermissionDenied);
        }
        if !authorize::peer_is_pod(&member, peer) {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::PermissionDenied);
        }
        Ok(Caller {
            identity,
            peer,
            member,
            _slot: slot,
        })
    }

    /// §4.6: the freshly read Pod, its Sandbox and SandboxClaim still match
    /// the recorded binding, the binding is Pod-scoped, and it is still the
    /// same live binding. Returns the Sandbox as read.
    async fn confirm(
        &self,
        caller: &Caller,
        member: &MemberFacts,
        binding: &LiveBinding,
    ) -> Result<RuntimeFacts, BindError> {
        self.confirm_with_runtime(caller, member, binding, None, true)
            .await
    }

    async fn confirm_with_runtime(
        &self,
        caller: &Caller,
        member: &MemberFacts,
        binding: &LiveBinding,
        prefetched_runtime: Option<(String, Option<RuntimeFacts>)>,
        recheck_live_binding: bool,
    ) -> Result<RuntimeFacts, BindError> {
        let identity = &caller.identity;
        if authorize::is_direct_pod(member) {
            if !authorize::direct_bound_pod(member, identity, binding)
                || !authorize::peer_is_pod(member, caller.peer)
            {
                return Err(BindError::PermissionDenied);
            }
            if self.hosted_egress
                && (!member.has_spec
                    || crate::egress::pre_switch::pod_made_before(
                        true,
                        &member.labels,
                        &member.annotations,
                        &member.spec_json,
                    ))
            {
                return Err(BindError::FailedPrecondition);
            }
            if recheck_live_binding {
                let current = self
                    .store
                    .live_binding(
                        identity.pod_uid(),
                        identity.namespace(),
                        identity.pod_name(),
                    )
                    .await
                    .map_err(|_| BindError::Unavailable)?;
                let Some(current) = current else {
                    self.runtime()?
                        .invalidate_pod_attestation(identity.pod_uid());
                    return Err(BindError::NotFound);
                };
                if current != *binding {
                    self.runtime()?
                        .invalidate_pod_attestation(identity.pod_uid());
                    return Err(BindError::PermissionDenied);
                }
            }
            return Ok(RuntimeFacts {
                api_version: None,
                kind: None,
                name: None,
                namespace: Some(binding.namespace.clone()),
                uid: Some(binding.sandbox_uid.clone()),
                terminating: false,
                controllers: Vec::new(),
                labels: std::collections::BTreeMap::new(),
                template_containers: None,
                template_init_containers: None,
                json: serde_json::Value::Null,
            });
        }
        let owner =
            authorize::bound_pod(member, identity, binding).ok_or(BindError::PermissionDenied)?;
        if !authorize::peer_is_pod(member, caller.peer) {
            return Err(BindError::PermissionDenied);
        }
        let sandbox = match prefetched_runtime {
            Some((name, runtime)) if name == owner.name => {
                runtime.ok_or(BindError::PermissionDenied)?
            }
            _ => {
                let placement = Placement::new(&binding.namespace);
                self.runtime()?
                    .attested_runtime(&placement, &owner.name)
                    .await
                    .map_err(|_| BindError::Unavailable)?
                    .ok_or(BindError::PermissionDenied)?
            }
        };
        if !authorize::bound_sandbox(&sandbox, &owner, binding) {
            return Err(BindError::PermissionDenied);
        }
        // A legacy Pod keeps its environment token; it never binds here.
        if binding.credential_scope != WorkspaceCredentialScope::Pod {
            return Err(BindError::PermissionDenied);
        }
        // The binding may have been released or moved while the chain was
        // re-read; answer only from a binding that is still the same and live.
        let current = self
            .store
            .live_binding(
                identity.pod_uid(),
                identity.namespace(),
                identity.pod_name(),
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        let Some(current) = current else {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::NotFound);
        };
        if current != *binding {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::PermissionDenied);
        }
        Ok(sandbox)
    }

    /// An already-bound caller: every method except `BindWorkspace`.
    async fn bound(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<BoundCaller, BindError> {
        let caller = self.authenticate(headers, peer).await?;
        self.bound_caller(caller).await
    }

    /// An already-bound caller authenticated via live verification and live Pod
    /// read (for credential-minting RPCs).
    async fn bound_live(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<BoundCaller, BindError> {
        let peer = peer.ok_or(BindError::Unavailable)?;
        let caller = self
            .authenticate_peer(headers, peer, true, true, BindingAuthMode::WorkspaceBinding)
            .await?;
        self.bound_caller(caller).await
    }

    /// An already-bound caller authenticated strictly via the host-only Sandbox
    /// API proxy credential (never the guest-mounted workspace-binding token;
    /// #8587).
    async fn bound_sandbox_api_proxy(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<BoundCaller, BindError> {
        let peer = peer.ok_or(BindError::Unavailable)?;
        let caller = self
            .authenticate_peer(headers, peer, true, true, BindingAuthMode::SandboxApiProxy)
            .await?;
        self.bound_caller(caller).await
    }

    /// The recorded binding of an authenticated caller, confirmed against
    /// the live chain.
    async fn bound_caller(&self, caller: Caller) -> Result<BoundCaller, BindError> {
        let identity = &caller.identity;
        let binding = self
            .store
            .live_binding(
                identity.pod_uid(),
                identity.namespace(),
                identity.pod_name(),
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        let Some(binding) = binding else {
            self.runtime()?
                .invalidate_pod_attestation(identity.pod_uid());
            return Err(BindError::NotFound);
        };
        self.confirm(&caller, &caller.member, &binding).await?;
        Ok(BoundCaller { caller, binding })
    }

    /// The whole §4 decision for one `BindWorkspace` request.
    #[cfg(test)]
    pub(crate) async fn bind(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        wait_seconds: u32,
        host_key: Option<BindHostKey<'_>>,
    ) -> Result<BindWorkspaceResponse, BindError> {
        self.bind_with_restart(headers, peer, wait_seconds, host_key, false)
            .await
    }

    /// The whole §4 decision for one `BindWorkspace` request, recording an
    /// in-place `daemon_restarted` unplanned restart when `daemon_restarted`
    /// is set on a Pod that had already completed its initial bind (#6096).
    pub(crate) async fn bind_with_restart(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        wait_seconds: u32,
        host_key: Option<BindHostKey<'_>>,
        daemon_restarted: bool,
    ) -> Result<BindWorkspaceResponse, BindError> {
        if host_key
            .as_ref()
            .is_some_and(|key| !access::valid_host_key(key.public_key))
        {
            return Err(BindError::InvalidArgument);
        }
        let caller = self.authenticate(headers, peer).await?;

        // §4.5: the recorded binding, waiting when none exists yet.
        let wait = self
            .max_wait
            .min(Duration::from_secs(u64::from(wait_seconds)));
        let (binding, waited_for) = self
            .wait_for_binding(&caller, wait)
            .await?
            .ok_or(BindError::NotFound)?;

        // §4.6: when the direct warm Pod's freshly attested metadata (fetched
        // within the last 2s by `authenticate`) already proves this exact
        // binding (including the stamped `environment_id` label), reuse it
        // without a redundant second kube-apiserver GET Pod; otherwise re-read
        // the live Pod (and Sandbox).
        let placement = Placement::new(&binding.namespace);
        let reuse_direct_member = waited_for < Duration::from_secs(2)
            && authorize::is_direct_pod(&caller.member)
            && authorize::direct_bound_pod(&caller.member, &caller.identity, &binding);
        let (member, prefetched) = if reuse_direct_member {
            (caller.member.clone(), None)
        } else {
            let known_owner_name =
                authorize::bindable_pod(&caller.member, &caller.identity).map(|owner| owner.name);
            let (member, prefetched_sandbox) =
                tokio::join!(self.attested_member_live(&caller.identity), async {
                    let Some(owner_name) = known_owner_name.as_deref() else {
                        return Ok(None);
                    };
                    self.runtime()?
                        .attested_runtime(&placement, owner_name)
                        .await
                        .map_err(|_| BindError::Unavailable)
                },);
            let member = member?.ok_or(BindError::NotFound)?;
            let prefetched_sandbox = prefetched_sandbox?;
            let prefetched = known_owner_name.map(|name| (name, prefetched_sandbox));
            (member, prefetched)
        };
        // A Pod read without its spec can't show its runtime: refused too.
        if self.hosted_egress
            && (!member.has_spec
                || crate::egress::pre_switch::pod_made_before(
                    true,
                    &member.labels,
                    &member.annotations,
                    &member.spec_json,
                ))
        {
            tracing::warn!(
                environment_id = %binding.environment_id,
                pod_uid = caller.identity.pod_uid(),
                "refused the bind of a Pod made before hosted egress"
            );
            return Err(BindError::FailedPrecondition);
        }
        let sandbox = self
            .confirm_with_runtime(&caller, &member, &binding, prefetched, !reuse_direct_member)
            .await?;

        // §4.7: respond only while the reviewed token is still valid.
        still_valid(&caller.identity)?;

        // #5602 / #4003 / #6200 / #6790: run the interception bind-record chain
        // in parallel with `mark_vm_state_existing` and `access_grant`, then
        // record the carried host key only after those succeed and release the
        // per-Pod slot before notifying access probes so `prove_access_fast`
        // cannot wake `HostTailnetGuard` while this bind still holds `pod_slot`.
        let runtime = self.runtime()?;
        let proposed = intercepted(&member, &binding, self.confidential_interception);
        let was_already_bound = binding.interception.is_some();
        let pod_uid = member.uid.as_deref().ok_or(BindError::PermissionDenied)?;
        let is_direct = authorize::is_direct_pod(&member);
        let mark_fut = async {
            if is_direct {
                return Ok(());
            }
            runtime
                .mark_vm_state_existing(&placement, &sandbox)
                .await
                .map_err(|_| BindError::Unavailable)
        };
        let access_fut = self.access_grant(&member, &binding, !was_already_bound);
        let bind_records_fut = async {
            if let Some(decided) = binding.interception {
                return Ok::<_, BindError>(decided);
            }
            let trust_fut = self.store.record_trust(pod_uid, proposed);
            let secrets_fut = self.store.first_bind_secrets(&binding);
            let front_door_fut = async {
                if proposed {
                    Some(self.store.front_door_hosts(pod_uid).await)
                } else {
                    None
                }
            };
            let (trusted_res, secrets_res, prefetched_front_door) =
                tokio::join!(trust_fut, secrets_fut, front_door_fut);
            let trusted = trusted_res.map_err(|_| BindError::Unavailable)?;
            let bound_secrets = secrets_res.map_err(|_| BindError::Unavailable)?;
            // #6290: a first bind that would intercept is refused unless the
            // Pod's own front door reported every name its selection binds.
            if trusted && proposed {
                let reported = self
                    .wait_for_front_door_hosts(&caller.identity, pod_uid, prefetched_front_door)
                    .await?;
                self.front_door_serves_reported(pod_uid, &binding, &bound_secrets, &reported)
                    .await?;
            }
            let interception = self
                .store
                .record_interception(
                    caller.identity.pod_uid(),
                    trusted && proposed,
                    &bound_secrets,
                )
                .await
                .map_err(|_| BindError::Unavailable)?;
            self.interception_recorded(caller.identity.pod_uid());
            Ok::<_, BindError>(interception)
        };
        // For plain non-intercepted binds (`!proposed`), `bind_records_fut`
        // cannot refuse via `front_door_serves_reported`, so overlap the
        // carried host-key write and build-cache attachment lookup with
        // `mark_fut`, `access_fut`, and `bind_records_fut` (#8009). Still
        // notify `HostKeyNotifications` only after `drop(caller)` releases
        // `pod_slot`.
        let overlap_host_key = !proposed;
        let (host_key_parallel, host_key_after) = if overlap_host_key {
            (host_key, None)
        } else {
            (None, host_key)
        };
        let host_key_fut = async {
            match host_key_parallel {
                Some(key) => self.record_bind_host_key(&member, &binding, &key).await,
                None => Ok(false),
            }
        };
        let build_cache_fut = async {
            let attachment = match &self.identity {
                Some(identity) => match identity
                    .build_cache_attachment(&binding.environment_id)
                    .await
                {
                    Some((cache_origin, org_id, write_scope, read_scopes)) => {
                        let read_only = if binding.has_network_policy_assignment {
                            self.store
                                .is_locked_network_policy(&binding.environment_id)
                                .await
                                .unwrap_or(true)
                        } else {
                            false
                        };
                        let cache_endpoint = std::env::var("CODEWIRE_CACHE_INTERNAL_ENDPOINT")
                            .ok()
                            .map(|v| v.trim().to_owned())
                            .filter(|v| v.starts_with("http://") || v.starts_with("https://"))
                            .unwrap_or_default();
                        Some(BuildCacheAttachment {
                            cache_origin,
                            org_id,
                            read_only,
                            cache_endpoint,
                            write_scope: if read_only {
                                String::new()
                            } else {
                                write_scope
                            },
                            read_scopes,
                            ..Default::default()
                        })
                    }
                    None => None,
                },
                None => None,
            };
            Ok::<_, BindError>(attachment)
        };
        let ((), access, interception, parallel_host_key_recorded, build_cache) = tokio::try_join!(
            mark_fut,
            access_fut,
            bind_records_fut,
            host_key_fut,
            build_cache_fut,
        )?;
        if daemon_restarted && was_already_bound {
            match self
                .store
                .record_daemon_restarted(&binding.environment_id)
                .await
            {
                Ok(true) => {
                    tracing::info!(
                        environment_id = %binding.environment_id,
                        pod_uid,
                        "recorded in-place daemon restart (daemon_restarted)"
                    );
                }
                Ok(false) => {}
                Err(error) => {
                    // Never block the restarted daemon from rebinding and
                    // recovering the Sandbox if recording the notice fails.
                    tracing::warn!(
                        error = %error,
                        environment_id = %binding.environment_id,
                        pod_uid,
                        "failed to record in-place daemon restart; continuing bind"
                    );
                }
            }
        }
        let host_key_recorded = match host_key_after {
            Some(key) => self.record_bind_host_key(&member, &binding, &key).await?,
            None => parallel_host_key_recorded,
        };
        let mut response = respond(
            &self.session_secret,
            &caller.identity,
            binding,
            access,
            interception,
        )?;
        response.server_url.clone_from(&self.server_url);
        response.host_key_recorded = host_key_recorded;
        response.build_cache = build_cache.into();
        drop(caller);
        if host_key_recorded {
            self.host_key_recorded(&response.environment_id);
        }
        Ok(response)
    }

    /// Records the key a confirmed bind carried, as `RecordHostKey` would for
    /// the same Pod (S3, #5602). `false` when it may not be recorded here:
    /// a standard Pod whose self-check is missing or failed, or another key
    /// already recorded. The daemon then records through `RecordHostKey`,
    /// which answers that refusal itself.
    async fn record_bind_host_key(
        &self,
        member: &MemberFacts,
        binding: &LiveBinding,
        key: &BindHostKey<'_>,
    ) -> Result<bool, BindError> {
        let admitted = self_check::needs_self_check(member)
            .and_then(|required| self_check::admit(required, key.self_check))
            .is_ok();
        if !admitted {
            return Ok(false);
        }
        let recorded = self
            .store
            .record_host_key(
                &binding.environment_id,
                binding.environment_generation,
                &binding.pod_uid,
                key.public_key,
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        match recorded {
            HostKeyRecord::Recorded | HostKeyRecord::Unchanged => Ok(true),
            HostKeyRecord::Conflict => Ok(false),
        }
    }

    /// Whether `pod_uid`'s front door reported every name `binding`'s
    /// selection would bind (#6290), its bound secrets' hosts included
    /// (#4003): UNAVAILABLE, so the daemon asks again, until an admission has
    /// reported; FAILED_PRECONDITION, logged with the missing names, counted
    /// and recorded for the Pod, when one is missing, or when the bound
    /// secrets' hosts don't hold together. The create or start waiting for
    /// the Pod reads that record and ends with it.
    async fn front_door_serves_reported(
        &self,
        pod_uid: &str,
        binding: &LiveBinding,
        bound_secrets: &[codewire_access::FirstBindSecret],
        reported: &super::store::FrontDoorReport,
    ) -> Result<(), BindError> {
        let clients =
            codewire_access::WorkspaceBindingClients::decode(&binding.managed_credential_clients)
                .map_err(|_| BindError::Unavailable)?
                .intercepted;
        let intercepts = crate::egress::assignment::interception_bindings(true, clients)
            .map_err(|_| BindError::Unavailable)?;
        let needed = crate::egress::front_door_hosts::needed(&intercepts);
        let mut bound_hosts =
            match super::bound_secrets::bound_hosts(bound_secrets, &intercepts, &self.reserved) {
                Ok(hosts) => hosts,
                Err(refusal) => {
                    return Err(self.refuse_bound_secrets(pod_uid, binding, &refusal).await);
                }
            };
        let (registry_hosts, bound_cred_hosts) = tokio::try_join!(
            self.store.bound_registry_hosts(&binding.environment_id),
            self.store.bound_credential_hosts(&binding.environment_id),
        )
        .map_err(|_| BindError::Unavailable)?;
        if let Err(refusal) = super::bound_secrets::merge_registry_hosts(
            &mut bound_hosts,
            &registry_hosts,
            &intercepts,
            &self.reserved,
        ) {
            return Err(self.refuse_bound_secrets(pod_uid, binding, &refusal).await);
        }
        if let Err(refusal) = super::bound_secrets::merge_bound_credential_hosts(
            &mut bound_hosts,
            &bound_cred_hosts,
            &intercepts,
            &self.reserved,
        ) {
            return Err(self.refuse_bound_secrets(pod_uid, binding, &refusal).await);
        }
        let mut missing = crate::egress::front_door_hosts::missing(&needed, &reported.hosts);
        // A bound secret's or registry credential's hosts are in no fixed
        // table: the front door serves them only when it says it serves
        // bound-secret routes at all.
        if !reported.bound_routes {
            missing.extend(bound_hosts);
        }
        if missing.is_empty() {
            return Ok(());
        }
        metrics::observe_front_door_hosts_unserved();
        // The refusal stands whether or not this write lands; without it the
        // waiting create ends at its readiness timeout instead of by name.
        let _ = self
            .store
            .record_front_door_unserved(pod_uid, &missing)
            .await;
        tracing::warn!(
            environment_id = %binding.environment_id,
            pod_uid,
            missing = ?missing,
            reason = "front_door_hosts_unserved",
            "refused the first bind: the Pod's front door does not serve every host its selection binds"
        );
        Err(BindError::FailedPrecondition)
    }

    /// Refuses a first bind for its bound secrets (#4003), as
    /// [`Self::front_door_serves`] refuses one for its front door: counted,
    /// logged with the code and its sentence, which names hosts and keys and
    /// never a value, and kept for the Pod's waiting create or start.
    async fn refuse_bound_secrets(
        &self,
        pod_uid: &str,
        binding: &LiveBinding,
        refusal: &super::bound_secrets::BoundSecretsRefusal,
    ) -> BindError {
        metrics::observe_bound_secrets_refused(refusal.code());
        let reason = refusal.to_string();
        // The refusal stands whether or not this write lands; without it the
        // waiting create ends at its readiness timeout instead of by name.
        let _ = self
            .store
            .record_bound_secrets_refusal(pod_uid, refusal.code(), &reason)
            .await;
        tracing::warn!(
            environment_id = %binding.environment_id,
            pod_uid,
            reason = refusal.code(),
            refusal = %reason,
            "refused the first bind: the hosts of its selected bound secrets don't hold together"
        );
        BindError::FailedPrecondition
    }

    /// A fresh access grant for an already-bound Pod.
    pub(crate) async fn refresh_access(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<RefreshAccessResponse, BindError> {
        let bound = self.bound(headers, peer).await?;
        let access = self
            .access_grant(&bound.caller.member, &bound.binding, false)
            .await?;
        still_valid(&bound.caller.identity)?;
        Ok(RefreshAccessResponse {
            access: Some(access).into(),
            ..Default::default()
        })
    }

    /// Records the daemon's SSH host public key for its bound Pod, write-once
    /// per Pod (S3). The environment, generation and Pod come only from the
    /// reviewed identity and its binding.
    pub(crate) async fn record_host_key(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        public_key: &str,
        self_check: Option<&[self_check::Probe<'_>]>,
    ) -> Result<RecordHostKeyResponse, BindError> {
        if !access::valid_host_key(public_key) {
            return Err(BindError::InvalidArgument);
        }
        let bound = self.bound(headers, peer).await?;
        still_valid(&bound.caller.identity)?;
        // #5602: a standard Pod's key, and so its access_ready, waits on its
        // guest's passing egress self-check.
        let required = self_check::needs_self_check(&bound.caller.member)?;
        self_check::admit(required, self_check)?;
        let recorded = self
            .store
            .record_host_key(
                &bound.binding.environment_id,
                bound.binding.environment_generation,
                &bound.binding.pod_uid,
                public_key,
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        match recorded {
            HostKeyRecord::Recorded | HostKeyRecord::Unchanged => {
                self.host_key_recorded(&bound.binding.environment_id);
                Ok(RecordHostKeyResponse::default())
            }
            HostKeyRecord::Conflict => Err(BindError::FailedPrecondition),
        }
    }

    /// Allocates a UDP peer-relay slot for the bound environment on its
    /// node's relay, with orchestration's own allocator credential (S5).
    pub(crate) async fn allocate_peer_relay(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        request: &AllocatePeerRelayRequest,
    ) -> Result<AllocatePeerRelayResponse, BindError> {
        let client_disco: [String; 2] = match request.disco_keys.as_slice() {
            [first, second]
                if access::valid_disco_key(first)
                    && access::valid_disco_key(second)
                    && first != second =>
            {
                [first.clone(), second.clone()]
            }
            _ => return Err(BindError::InvalidArgument),
        };
        let bound = self.bound(headers, peer).await?;
        let allocator_url = self
            .node_zone(&bound.caller.member)
            .await?
            .and_then(|zone| zone.peer_relay)
            .map(|relay| relay.allocator_url.trim().to_owned())
            .filter(|url| !url.is_empty())
            .ok_or(BindError::FailedPrecondition)?;
        // The first key must be the calling environment's own daemon's and
        // the second must be bound; the coordinator says which (#5962).
        let [first, second] = &client_disco;
        let environment = bound.binding.environment_id.as_str();
        let (own, peer) = tokio::join!(
            self.disco_admission.check(first, environment),
            self.disco_admission.check(second, environment),
        );
        match (own, peer) {
            (Ok(DiscoKeySeen::Here), Ok(DiscoKeySeen::Here | DiscoKeySeen::Elsewhere)) => {}
            (Err(AdmissionUnavailable), _) | (_, Err(AdmissionUnavailable)) => {
                return Err(BindError::Unavailable);
            }
            _ => return Err(BindError::PermissionDenied),
        }
        // A pair past the environment's cap takes no relay slot (#5962).
        if !self.limits.take_relay_pair(
            &bound.binding.environment_id,
            [first.as_str(), second.as_str()],
        ) {
            return Err(BindError::ResourceExhausted);
        }
        still_valid(&bound.caller.identity)?;
        let allocation = self
            .relay
            .allocate(
                &allocator_url,
                &RelayAllocationRequest {
                    client_disco,
                    generation: request.relay_generation,
                },
            )
            .await
            .map_err(|error| match error {
                RelayError::Refused => BindError::FailedPrecondition,
                RelayError::Unavailable => BindError::Unavailable,
            })?;
        let [first, second] = allocation.endpoint.client_disco;
        Ok(AllocatePeerRelayResponse {
            relay_generation: allocation.generation,
            server_disco_key: allocation.endpoint.server_disco,
            disco_keys: vec![first, second],
            lamport_id: allocation.endpoint.lamport_id,
            vni: allocation.endpoint.vni,
            bind_lifetime_ns: allocation.endpoint.bind_lifetime_ns,
            steady_state_lifetime_ns: allocation.endpoint.steady_state_lifetime_ns,
            addr_ports: allocation.endpoint.addr_ports,
            ..Default::default()
        })
    }

    /// Issues one Mesh enrollment code to the bound Pod for its current
    /// generation (#3350). The code is returned once and stored only as its
    /// digest.
    pub(crate) async fn issue_mesh_enrollment(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<IssueMeshEnrollmentResponse, BindError> {
        let bound = self.bound(headers, peer).await?;
        if self.access.mesh_url.is_empty() {
            return Err(BindError::FailedPrecondition);
        }
        let MeshAttachment {
            org_id,
            network_id,
            node_name,
        } = self
            .store
            .mesh_attachment(&bound.binding.environment_id)
            .await
            .map_err(|_| BindError::Unavailable)?
            .ok_or(BindError::FailedPrecondition)?;
        let attachment = WorkspaceMeshAttachment {
            mesh_url: self.access.mesh_url.clone(),
            org_id,
            network_id,
            node_name,
            ..Default::default()
        };
        let code = generate_enrollment_code().map_err(|_| BindError::Unavailable)?;
        let expires_at = i64::try_from(unix_now()?)
            .map_err(|_| BindError::Unavailable)?
            .saturating_add(ENROLLMENT_LIFETIME_SECS);
        still_valid(&bound.caller.identity)?;
        let outcome = self
            .store
            .issue_mesh_enrollment(
                &bound.binding.environment_id,
                &bound.binding.pod_uid,
                bound.binding.environment_generation,
                &enrollment_code_sha256(&code),
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        match outcome {
            MeshIssueOutcome::Issued => Ok(IssueMeshEnrollmentResponse {
                enrollment_code: code,
                expires_at,
                attachment: Some(attachment).into(),
                ..Default::default()
            }),
            MeshIssueOutcome::NotAttached => Err(BindError::FailedPrecondition),
            MeshIssueOutcome::Exhausted => Err(BindError::ResourceExhausted),
        }
    }

    /// Records what the bound Pod's daemon observed of its Mesh membership.
    pub(crate) async fn report_mesh_attachment(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        report: ProtoMeshAttachmentReport,
    ) -> Result<ReportMeshAttachmentResponse, BindError> {
        let bound = self.bound(headers, peer).await?;
        let report = mesh_report(report).ok_or(BindError::InvalidArgument)?;
        still_valid(&bound.caller.identity)?;
        let recorded = self
            .store
            .report_mesh_attachment(
                &bound.binding.environment_id,
                &bound.binding.pod_uid,
                report,
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        if !recorded {
            return Err(BindError::FailedPrecondition);
        }
        Ok(ReportMeshAttachmentResponse::default())
    }

    /// Records what the bound Pod's daemon observed of its managed userspace Tailscale client.
    pub(crate) async fn report_tailscale_status(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        request: ReportTailscaleStatusRequest,
    ) -> Result<ReportTailscaleStatusResponse, BindError> {
        let bound = self.bound(headers, peer).await?;
        let status = crate::tailscale_connections::TailscaleRuntimeStatus::parse(&request.status)
            .ok_or(BindError::InvalidArgument)?;
        if request.generation == 0 {
            return Err(BindError::InvalidArgument);
        }
        let report = TailscaleStatusReport {
            generation: request.generation,
            status,
            tailnet_name: non_empty_string(request.tailnet_name),
            tailscale_ip: non_empty_string(request.tailscale_ip),
            magic_dns: non_empty_string(request.magic_dns),
            auth_url: non_empty_string(request.auth_url),
            transport: non_empty_string(request.transport),
            error_code: non_empty_string(request.error_code),
            error_message: non_empty_string(request.error_message),
        };
        still_valid(&bound.caller.identity)?;
        self.store
            .report_tailscale_status(
                &bound.binding.environment_id,
                &bound.binding.pod_uid,
                &report,
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        Ok(ReportTailscaleStatusResponse::default())
    }

    /// The bound Pod's daemon is running again after a suspend: the
    /// environment's suspended mark is cleared (#5529,
    /// `docs/dev/IDLE-STOP.md`, "Suspend"). It moves no billed second.
    pub(crate) async fn report_wake(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<ReportWakeResponse, BindError> {
        let bound = self.bound(headers, peer).await?;
        still_valid(&bound.caller.identity)?;
        self.store
            .clear_suspended(&bound.binding.environment_id)
            .await
            .map_err(|_| BindError::Unavailable)?;
        Ok(ReportWakeResponse::default())
    }

    /// The bound environment's tailnet access: a peer token for its current
    /// generation and the public endpoints its daemon may use.
    async fn access_grant(
        &self,
        member: &MemberFacts,
        binding: &LiveBinding,
        initial_bind: bool,
    ) -> Result<WorkspaceAccess, BindError> {
        let expires_at = i64::try_from(unix_now()?)
            .map_err(|_| BindError::Unavailable)?
            .saturating_add(PEER_TOKEN_LIFETIME_SECS);
        let peer_token = peer_token::issue(
            &self.session_secret,
            &binding.environment_id,
            binding.environment_generation,
            expires_at,
        )
        .map_err(|_| BindError::Unavailable)?;
        // Endpoints are best effort: a missing Service or zone only narrows
        // the paths the daemon advertises.
        let runtime = self.runtime()?;
        let placement = Placement::new(&binding.namespace);
        let direct_udp_deferred_before =
            runtime.direct_udp_endpoint_deferred(&placement, &binding.environment_id);
        let include_mesh = !self.access.mesh_url.is_empty();
        let include_identity_files = self.identity.is_some();
        let (direct_udp_endpoints, zone, grant_inputs) = tokio::join!(
            runtime.direct_udp_endpoints(&placement, &binding.environment_id),
            self.node_zone(member),
            self.store.access_grant_inputs(
                &binding.environment_id,
                include_mesh,
                include_identity_files,
            ),
        );
        // Any missing port, mesh, identity-file, or Tailscale store read fails
        // the grant rather than detaching or clearing state on the daemon.
        let grant_inputs = grant_inputs.map_err(|_| BindError::Unavailable)?;
        let app_ports = grant_inputs.app_ports;
        let mesh = grant_inputs.mesh.map(
            |MeshAttachment {
                 org_id,
                 network_id,
                 node_name,
             }| WorkspaceMeshAttachment {
                mesh_url: self.access.mesh_url.clone(),
                org_id,
                network_id,
                node_name,
                ..Default::default()
            },
        );
        let identity_files = WorkspaceIdentityFiles {
            files: grant_inputs
                .identity_files
                .into_iter()
                .map(|row| WorkspaceIdentityFile {
                    audience: row.audience,
                    file_name: row.file_name,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let tailscale = grant_inputs.tailscale.map(
            |WorkspaceTailscaleTarget {
                 desired_state,
                 generation,
                 provider,
                 control_url,
                 auth_mode,
                 client_id,
                 audience,
                 tag,
                 accept_routes,
                 hostname,
             }| WorkspaceTailscaleConfig {
                desired_state: desired_state.as_str().to_owned(),
                generation,
                provider: provider.as_str().to_owned(),
                control_url: control_url.unwrap_or_default(),
                auth_mode: auth_mode.as_str().to_owned(),
                client_id: client_id.unwrap_or_default(),
                audience: audience.unwrap_or_default(),
                tag: tag.unwrap_or_default(),
                accept_routes,
                hostname,
                ..Default::default()
            },
        );
        let zone = zone.ok().flatten();
        match missing_direct_udp_log_level(
            &direct_udp_endpoints,
            zone.as_ref(),
            self.hosted_egress,
            member,
            initial_bind
                || direct_udp_deferred_before
                || runtime.direct_udp_endpoint_deferred(&placement, &binding.environment_id),
        ) {
            MissingDirectUdpLogLevel::None => {}
            MissingDirectUdpLogLevel::Debug => tracing::debug!(
                environment_id = %binding.environment_id,
                pod_uid = %binding.pod_uid,
                namespace = %binding.namespace,
                transport_zone = zone.as_ref().map(|z| z.name.as_str()).unwrap_or(""),
                "workspace access grant has no direct UDP endpoints despite direct-UDP-capable transport zone"
            ),
            MissingDirectUdpLogLevel::Warn => tracing::warn!(
                environment_id = %binding.environment_id,
                pod_uid = %binding.pod_uid,
                namespace = %binding.namespace,
                transport_zone = zone.as_ref().map(|z| z.name.as_str()).unwrap_or(""),
                "workspace access grant has no direct UDP endpoints despite direct-UDP-capable transport zone"
            ),
        }
        let peer_relay_endpoints = zone
            .and_then(|zone| zone.peer_relay)
            .map(|relay| relay.public_endpoints)
            .unwrap_or_default();
        Ok(WorkspaceAccess {
            peer_token,
            peer_token_expires_at: expires_at,
            operation_generation: binding.environment_generation,
            coordinator_url: self.access.coordinator_url.clone(),
            direct_udp_endpoints,
            peer_relay_endpoints,
            app_ports,
            mesh: mesh.into(),
            identity_files: identity_files.into(),
            tailscale: tailscale.into(),
            ..Default::default()
        })
    }

    /// The enabled transport zone of the Pod's node, if it has one.
    async fn node_zone(
        &self,
        member: &MemberFacts,
    ) -> Result<Option<RuntimeTransportZone>, BindError> {
        let Some(zone_name) = self
            .runtime()?
            .member_transport_zone(member)
            .await
            .map_err(|_| BindError::Unavailable)?
        else {
            return Ok(None);
        };
        self.store
            .transport_zone(&zone_name)
            .await
            .map_err(|_| BindError::Unavailable)
    }

    async fn wait_for_binding(
        &self,
        caller: &Caller,
        wait: Duration,
    ) -> Result<Option<(LiveBinding, Duration)>, BindError> {
        let identity = &caller.identity;
        // Subscribe before the first query so a binding committed in between
        // leaves a stored wakeup.
        let subscription = self.notifications.subscribe(identity.pod_uid());
        let started = Instant::now();
        let deadline = started + wait;
        let is_direct_warm = authorize::is_direct_warm_pod(&caller.member);
        let mut parked_guard: Option<ParkedSlotGuard> = None;
        loop {
            if let Some(binding) = self
                .store
                .live_binding(
                    identity.pod_uid(),
                    identity.namespace(),
                    identity.pod_name(),
                )
                .await
                .map_err(|_| BindError::Unavailable)?
            {
                if let Some(mut guard) = parked_guard {
                    guard.mark_leased();
                }
                return Ok(Some((binding, started.elapsed())));
            }
            let now = Instant::now();
            if now >= deadline {
                if let Some(mut guard) = parked_guard.take() {
                    guard.clear_now().await;
                }
                return Ok(None);
            }
            if is_direct_warm {
                const DIRECT_SLOT_PARKED_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
                let guard = parked_guard.get_or_insert_with(|| ParkedSlotGuard {
                    store: Arc::clone(&self.store),
                    pod_uid: identity.pod_uid().to_owned(),
                    parked_at: None,
                    last_refresh: None,
                    disarmed: false,
                });
                let needs_refresh = guard.last_refresh.is_none_or(|t| {
                    now.saturating_duration_since(t) >= DIRECT_SLOT_PARKED_REFRESH_INTERVAL
                });
                // Best-effort heartbeat every 15s (well inside the 45s freshness window);
                // retries on the next requery tick if the DB was transiently busy.
                if needs_refresh
                    && let Ok(Some(ts)) = self
                        .store
                        .record_direct_slot_parked(identity.pod_uid())
                        .await
                {
                    guard.parked_at = Some(ts);
                    guard.last_refresh = Some(now);
                }
            }
            let tick = (deadline - now).min(self.requery_interval);
            let _ = tokio::time::timeout(tick, subscription.notified()).await;
        }
    }
}

/// Clears `warm_pool_slots.daemon_parked_at` if a parked direct warm-Pod's
/// `BindWorkspace` stream ends or disconnects before a create leases the slot.
/// The underlying SQL update only affects non-terminal (`warming`/`ready`),
/// non-`standard` rows whose `daemon_parked_at <= parked_at`, so neither a
/// concurrent lease, a faster reconnect, nor an expected `standard` VM idle
/// pause (#5602) is ever cleared.
struct ParkedSlotGuard {
    store: Arc<dyn BindingStore>,
    pod_uid: String,
    parked_at: Option<time::OffsetDateTime>,
    last_refresh: Option<Instant>,
    disarmed: bool,
}

impl ParkedSlotGuard {
    fn mark_leased(&mut self) {
        self.disarmed = true;
    }

    async fn clear_now(&mut self) {
        self.disarmed = true;
        let Some(parked_at) = self.parked_at else {
            return;
        };
        // Best-effort clear; stale parked timestamps also expire after 45s.
        let _ = self
            .store
            .clear_direct_slot_parked(&self.pod_uid, Some(parked_at))
            .await;
    }
}

impl Drop for ParkedSlotGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let Some(parked_at) = self.parked_at else {
            return;
        };
        let store = Arc::clone(&self.store);
        let pod_uid = std::mem::take(&mut self.pod_uid);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                // Best-effort cleanup on client cancel; 45s freshness window bounds staleness.
                let _ = store
                    .clear_direct_slot_parked(&pod_uid, Some(parked_at))
                    .await;
            });
        }
    }
}

/// §4.7: answer only while the reviewed token is still valid.
fn still_valid(identity: &VerifiedPodIdentity) -> Result<(), BindError> {
    if identity.expires_at_unix() <= unix_now()? {
        return Err(BindError::Unauthenticated);
    }
    Ok(())
}

/// Whether `member` or `binding` belongs to a `confidential` isolation-tier
/// sandbox. Checking both fails closed even if only one carries the tier.
fn is_confidential_sandbox(member: &MemberFacts, binding: &LiveBinding) -> bool {
    member
        .labels
        .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
        .map(String::as_str)
        == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL)
        || binding.isolation_tier == crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL
}

/// Whether this sandbox's agents are intercepted (#4001, #4002): non-confidential
/// broker-mode sandboxes intercept by default, while `confidential` sandboxes
/// default to passthrough (`false`) and intercept only when explicitly opted in
/// via `CODEWIRE_CONFIDENTIAL_EGRESS_INTERCEPTION_ENABLED`. Interception runs in
/// cw-egress's front door, so a sandbox whose egress does not go through
/// cw-egress never gets it. Decided at the Pod's first bind only; the binding
/// stores it for the Pod's life.
fn intercepted(
    member: &MemberFacts,
    binding: &LiveBinding,
    confidential_interception: bool,
) -> bool {
    let broker_mode = member
        .labels
        .get(crate::egress::admission::EGRESS_MODE_LABEL)
        .map(String::as_str)
        == Some(crate::egress::admission::EGRESS_MODE_BROKER);
    if !broker_mode {
        return false;
    }
    if is_confidential_sandbox(member, binding) {
        return confidential_interception;
    }
    true
}

fn respond(
    session_secret: &str,
    identity: &VerifiedPodIdentity,
    binding: LiveBinding,
    access: WorkspaceAccess,
    interception: bool,
) -> Result<BindWorkspaceResponse, BindError> {
    // The lookup keys on the reviewed UID; refuse anything else outright.
    if binding.pod_uid != identity.pod_uid() {
        return Err(BindError::PermissionDenied);
    }
    let daemon_credential = issue_workspace_daemon_credential(
        session_secret,
        &binding.environment_id,
        &binding.pod_uid,
    )
    .map_err(|_| BindError::Unavailable)?;
    let managed_credential_clients = if binding.managed_credential_clients.is_empty() {
        String::new()
    } else {
        codewire_access::WorkspaceBindingClients::decode(&binding.managed_credential_clients)
            .map_err(|_| BindError::Unavailable)?
            .active
            .encode()
            .to_owned()
    };
    Ok(BindWorkspaceResponse {
        environment_id: binding.environment_id,
        pod_uid: binding.pod_uid,
        operation_generation: binding.operation_generation,
        daemon_credential,
        projection_selection_sha256: binding.projection_selection_sha256.unwrap_or_default(),
        managed_credential_clients,
        access: Some(access).into(),
        working_directory: binding.working_directory,
        defaults: binding.defaults.map(workspace_defaults).into(),
        interception,
        ..Default::default()
    })
}

/// The bind response's form of the saved project defaults and Git author.
fn workspace_defaults(defaults: BindDefaults) -> WorkspaceDefaults {
    WorkspaceDefaults {
        environment: defaults.environment.into_iter().collect(),
        git: defaults
            .git
            .map(|(email, name)| GitIdentity {
                email,
                name,
                ..Default::default()
            })
            .into(),
        ..Default::default()
    }
}

/// The stored form of a daemon's report; `None` for an unknown value.
fn mesh_report(report: ProtoMeshAttachmentReport) -> Option<MeshAttachmentReport> {
    Some(match report {
        ProtoMeshAttachmentReport::Attached => MeshAttachmentReport::Attached,
        ProtoMeshAttachmentReport::Revoked => MeshAttachmentReport::Revoked,
        ProtoMeshAttachmentReport::MeshUnreachable => {
            MeshAttachmentReport::Failed("mesh_unreachable")
        }
        ProtoMeshAttachmentReport::NetworkNotFound => {
            MeshAttachmentReport::Failed("network_not_found")
        }
        ProtoMeshAttachmentReport::NotAMember => MeshAttachmentReport::Failed("not_a_member"),
        ProtoMeshAttachmentReport::NodeNameTaken => MeshAttachmentReport::Failed("node_name_taken"),
        ProtoMeshAttachmentReport::Refused => MeshAttachmentReport::Failed("refused"),
        ProtoMeshAttachmentReport::Unspecified => return None,
    })
}

fn unix_now() -> Result<u64, BindError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| BindError::Unavailable)
}

/// Registers the binding RPC. Mount it only on the dedicated listener.
pub fn workspace_binding_router(state: Arc<WorkspaceBindingState>) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(WorkspaceBindingConnectService { state }))
}

struct WorkspaceBindingConnectService {
    state: Arc<WorkspaceBindingState>,
}

fn peer_of(ctx: &RequestContext) -> Option<IpAddr> {
    ctx.extensions()
        .get::<PeerAddr>()
        .map(|PeerAddr(peer)| peer.ip())
}

fn observe<T>(method: &'static str, result: Result<T, BindError>) -> ServiceResult<T> {
    match result {
        Ok(response) => {
            metrics::observe_request(method, "ok");
            connectrpc::Response::ok(response)
        }
        Err(error) => {
            metrics::observe_request(method, error.code());
            Err(error.connect())
        }
    }
}

#[allow(refining_impl_trait)]
impl WorkspaceBindingService for WorkspaceBindingConnectService {
    async fn bind_workspace(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, BindWorkspaceRequest>,
    ) -> ServiceResult<BindWorkspaceResponse> {
        let probes = request.guest_carried_self_check.as_option().map(|check| {
            check
                .probes
                .iter()
                .map(|probe| self_check::Probe {
                    name: probe.name,
                    target: probe.target,
                    refused: probe.refused,
                })
                .collect::<Vec<_>>()
        });
        let host_key = (!request.public_key_openssh.is_empty()).then(|| BindHostKey {
            public_key: request.public_key_openssh,
            self_check: probes.as_deref(),
        });
        let result = self
            .state
            .bind_with_restart(
                ctx.headers(),
                peer_of(&ctx),
                request.wait_seconds,
                host_key,
                request.daemon_restarted,
            )
            .await;
        observe("bind_workspace", result)
    }

    async fn refresh_access(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, RefreshAccessRequest>,
    ) -> ServiceResult<RefreshAccessResponse> {
        let result = self
            .state
            .refresh_access(ctx.headers(), peer_of(&ctx))
            .await;
        observe("refresh_access", result)
    }

    async fn record_host_key(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RecordHostKeyRequest>,
    ) -> ServiceResult<RecordHostKeyResponse> {
        let probes = request.guest_carried_self_check.as_option().map(|check| {
            check
                .probes
                .iter()
                .map(|probe| self_check::Probe {
                    name: probe.name,
                    target: probe.target,
                    refused: probe.refused,
                })
                .collect::<Vec<_>>()
        });
        let result = self
            .state
            .record_host_key(
                ctx.headers(),
                peer_of(&ctx),
                request.public_key_openssh,
                probes.as_deref(),
            )
            .await;
        observe("record_host_key", result)
    }

    async fn allocate_peer_relay(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AllocatePeerRelayRequest>,
    ) -> ServiceResult<AllocatePeerRelayResponse> {
        let result = self
            .state
            .allocate_peer_relay(ctx.headers(), peer_of(&ctx), &request.to_owned_message())
            .await;
        observe("allocate_peer_relay", result)
    }

    async fn issue_mesh_enrollment(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, IssueMeshEnrollmentRequest>,
    ) -> ServiceResult<IssueMeshEnrollmentResponse> {
        let result = self
            .state
            .issue_mesh_enrollment(ctx.headers(), peer_of(&ctx))
            .await;
        observe("issue_mesh_enrollment", result)
    }

    async fn report_mesh_attachment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportMeshAttachmentRequest>,
    ) -> ServiceResult<ReportMeshAttachmentResponse> {
        let report = request
            .report
            .as_known()
            .unwrap_or(ProtoMeshAttachmentReport::Unspecified);
        let result = self
            .state
            .report_mesh_attachment(ctx.headers(), peer_of(&ctx), report)
            .await;
        observe("report_mesh_attachment", result)
    }

    async fn report_wake(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ReportWakeRequest>,
    ) -> ServiceResult<ReportWakeResponse> {
        let result = self.state.report_wake(ctx.headers(), peer_of(&ctx)).await;
        observe("report_wake", result)
    }

    async fn issue_identity_token(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, IssueIdentityTokenRequest>,
    ) -> ServiceResult<IssueIdentityTokenResponse> {
        let result = self
            .state
            .issue_identity_token(ctx.headers(), peer_of(&ctx), request.resource)
            .await;
        identity::observe(result)
    }

    async fn report_tailscale_status(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportTailscaleStatusRequest>,
    ) -> ServiceResult<ReportTailscaleStatusResponse> {
        let result = self
            .state
            .report_tailscale_status(ctx.headers(), peer_of(&ctx), request.to_owned_message())
            .await;
        observe("report_tailscale_status", result)
    }

    async fn issue_sandbox_api_token(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, IssueSandboxApiTokenRequest>,
    ) -> ServiceResult<IssueSandboxApiTokenResponse> {
        let result = self
            .state
            .issue_sandbox_api_token(ctx.headers(), peer_of(&ctx))
            .await;
        sandbox_api::observe_sandbox_api_token(result)
    }

    async fn deliver_mesh_reply(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::DeliverMeshReplyRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::DeliverMeshReplyResponse> {
        let result = self
            .state
            .deliver_mesh_reply(ctx.headers(), peer_of(&ctx), request.to_owned_message())
            .await;
        observe("deliver_mesh_reply", result)
    }

    async fn record_confidential_attestation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::RecordConfidentialAttestationRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::RecordConfidentialAttestationResponse>
    {
        let result = self
            .state
            .record_confidential_attestation(
                ctx.headers(),
                peer_of(&ctx),
                request.to_owned_message(),
            )
            .await;
        observe("record_confidential_attestation", result)
    }
}

const MAX_MESH_REPLY_TEXT_BYTES: usize = 64 * 1024;
const MAX_MESH_ERROR_REASON_BYTES: usize = 2048;

impl WorkspaceBindingState {
    pub(crate) async fn deliver_mesh_reply(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        request: codewire_proto::codewire::internal::v1::DeliverMeshReplyRequest,
    ) -> Result<codewire_proto::codewire::internal::v1::DeliverMeshReplyResponse, BindError> {
        if !self.agent_mesh_enabled {
            return Err(BindError::FailedPrecondition);
        }
        let message_id = uuid::Uuid::parse_str(request.message_id.trim())
            .map_err(|_| BindError::InvalidArgument)?
            .hyphenated()
            .to_string();
        let terminal_state = request.terminal_state.trim();
        if !matches!(
            terminal_state,
            "completed" | "error" | "interrupted" | "unknown"
        ) {
            return Err(BindError::InvalidArgument);
        }
        if request.reply_text.len() > MAX_MESH_REPLY_TEXT_BYTES
            || request.error_reason.len() > MAX_MESH_ERROR_REASON_BYTES
        {
            return Err(BindError::InvalidArgument);
        }
        let bound = self.bound_live(headers, peer).await?;
        still_valid(&bound.caller.identity)?;

        let target = self
            .store
            .settle_mesh_message(&message_id, &bound.binding.environment_id, terminal_state)
            .await
            .map_err(|_| BindError::Unavailable)?
            .ok_or(BindError::PermissionDenied)?;

        if !target.already_delivered
            && target.notify_sender_session.is_some()
            && let Some(notifier) = &self.mesh_reply_notifier
        {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                notifier.notify_sender(
                    &target,
                    terminal_state,
                    &request.reply_text,
                    &request.error_reason,
                ),
            )
            .await;
        }

        Ok(
            codewire_proto::codewire::internal::v1::DeliverMeshReplyResponse {
                delivered: true,
                ..Default::default()
            },
        )
    }
}

fn non_empty_string(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MissingDirectUdpLogLevel {
    None,
    Debug,
    Warn,
}

pub(super) fn missing_direct_udp_log_level(
    direct_udp_endpoints: &[String],
    zone: Option<&RuntimeTransportZone>,
    hosted_egress: bool,
    member: &MemberFacts,
    direct_udp_deferred: bool,
) -> MissingDirectUdpLogLevel {
    if !should_warn_missing_direct_udp_endpoints(direct_udp_endpoints, zone, hosted_egress, member)
    {
        return MissingDirectUdpLogLevel::None;
    }
    if direct_udp_deferred {
        MissingDirectUdpLogLevel::Debug
    } else {
        MissingDirectUdpLogLevel::Warn
    }
}

/// Returns `true` when an access grant unexpectedly omits direct-UDP endpoints
/// for a Pod placed in a `direct_udp`-capable transport zone.
///
/// In broker mode (`hosted_egress = true`), only `standard` Pods receive a
/// direct-UDP LoadBalancer (#6836); `commodity` and `confidential` stay closed
/// (#5002), so missing endpoints on those profiles are expected.
pub(super) fn should_warn_missing_direct_udp_endpoints(
    direct_udp_endpoints: &[String],
    zone: Option<&RuntimeTransportZone>,
    hosted_egress: bool,
    member: &MemberFacts,
) -> bool {
    if !direct_udp_endpoints.is_empty() {
        return false;
    }
    if zone.and_then(|z| z.direct_udp.as_ref()).is_none() {
        return false;
    }
    if hosted_egress {
        return member
            .spec_json
            .get("runtimeClassName")
            .and_then(serde_json::Value::as_str)
            == Some(crate::sandbox::template::RUNTIME_CLASS_STANDARD);
    }
    true
}

impl WorkspaceBindingState {
    /// Verifies and records per-Pod Trustee EAR attestation evidence for a
    /// bound confidential SEV-SNP sandbox (#76, #2321).
    pub(crate) async fn record_confidential_attestation(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        request: codewire_proto::codewire::internal::v1::RecordConfidentialAttestationRequest,
    ) -> Result<
        codewire_proto::codewire::internal::v1::RecordConfidentialAttestationResponse,
        BindError,
    > {
        let ear_token = zeroize::Zeroizing::new(request.ear_token);
        let Some(verifier) = self.trustee_verifier.as_deref() else {
            return Err(BindError::FailedPrecondition);
        };
        let Some(proto_meta) = request.report_metadata.into_option() else {
            return Err(BindError::InvalidArgument);
        };
        let metadata = submitted_metadata_from_proto(proto_meta)?;

        let bound = self.bound(headers, peer).await?;
        still_valid(&bound.caller.identity)?;
        let is_confidential = bound
            .caller
            .member
            .labels
            .get("codewire.sh/isolation-tier")
            .map(String::as_str)
            == Some("confidential");
        if !is_confidential {
            return Err(BindError::FailedPrecondition);
        }

        let Some((manifest_sha256_fingerprint, init_data_sha256)) = self
            .store
            .lookup_confidential_storage_binding(&bound.binding.environment_id)
            .await
            .map_err(|_| BindError::Unavailable)?
        else {
            return Err(BindError::FailedPrecondition);
        };

        let verified = verifier
            .verify_ear_and_metadata(
                ear_token,
                &metadata,
                crate::confidential_attestation::ExpectedAttestationBinding {
                    environment_id: &bound.binding.environment_id,
                    manifest_sha256_fingerprint: &manifest_sha256_fingerprint,
                    init_data_sha256: &init_data_sha256,
                },
                self.confidential_provenance.clone(),
                time::OffsetDateTime::now_utc(),
            )
            .map_err(|error| {
                tracing::warn!(
                    environment_id = %bound.binding.environment_id,
                    pod_uid = %bound.binding.pod_uid,
                    reason = %error,
                    "confidential attestation verification refused"
                );
                match error {
                    crate::confidential_attestation::AttestationVerifyError::InvalidInput(_) => {
                        BindError::InvalidArgument
                    }
                    crate::confidential_attestation::AttestationVerifyError::Unconfigured
                    | crate::confidential_attestation::AttestationVerifyError::VerificationFailed(
                        _,
                    ) => BindError::FailedPrecondition,
                }
            })?;

        let recorded = self
            .store
            .record_confidential_attestation(
                &bound.binding.environment_id,
                bound.binding.environment_generation,
                &bound.binding.pod_uid,
                &verified,
            )
            .await
            .map_err(|_| BindError::Unavailable)?;
        if !recorded {
            return Err(BindError::FailedPrecondition);
        }
        Ok(
            codewire_proto::codewire::internal::v1::RecordConfidentialAttestationResponse {
                recorded: true,
                ..Default::default()
            },
        )
    }
}

fn tcb_from_proto(
    tcb: codewire_proto::codewire::internal::v1::SnpTcbVersion,
) -> Result<crate::confidential_attestation::SanitizedTcbVersion, BindError> {
    let to_u8 = |value: u32| u8::try_from(value).map_err(|_| BindError::InvalidArgument);
    Ok(crate::confidential_attestation::SanitizedTcbVersion {
        fmc: tcb.fmc.map(to_u8).transpose()?,
        bootloader: to_u8(tcb.bootloader)?,
        tee: to_u8(tcb.tee)?,
        snp: to_u8(tcb.snp)?,
        microcode: to_u8(tcb.microcode)?,
    })
}

fn submitted_metadata_from_proto(
    meta: codewire_proto::codewire::internal::v1::SnpReportMetadata,
) -> Result<crate::confidential_attestation::SubmittedSnpMetadata, BindError> {
    let to_u8 = |value: u32| u8::try_from(value).map_err(|_| BindError::InvalidArgument);
    let reported_tcb = tcb_from_proto(
        meta.reported_tcb
            .into_option()
            .ok_or(BindError::InvalidArgument)?,
    )?;
    let current_tcb = tcb_from_proto(
        meta.current_tcb
            .into_option()
            .ok_or(BindError::InvalidArgument)?,
    )?;
    let committed_tcb = tcb_from_proto(
        meta.committed_tcb
            .into_option()
            .ok_or(BindError::InvalidArgument)?,
    )?;
    Ok(crate::confidential_attestation::SubmittedSnpMetadata {
        report_version: meta.report_version,
        vmpl: meta.vmpl,
        guest_svn: meta.guest_svn,
        sig_algo: meta.sig_algo,
        policy: meta.policy,
        plat_info: meta.plat_info,
        cpuid_family: meta.cpuid_family.map(to_u8).transpose()?,
        cpuid_model: meta.cpuid_model.map(to_u8).transpose()?,
        cpuid_stepping: meta.cpuid_stepping.map(to_u8).transpose()?,
        firmware_current: meta.firmware_current,
        firmware_committed: meta.firmware_committed,
        reported_tcb,
        current_tcb,
        committed_tcb,
    })
}
