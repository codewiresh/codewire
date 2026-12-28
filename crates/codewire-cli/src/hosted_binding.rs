//! Claim-time binding of an identity-free hosted daemon (Program #2238 B2,
//! design §8).
//!
//! An unbound daemon exposes only its local readiness marker. It long-polls
//! `WorkspaceBindingService.BindWorkspace` on the dedicated orchestration
//! listener with its Pod-bound projected token, validates the response against
//! its own downward-API Pod UID, installs the credential file and the selected
//! Codex configuration, and only then listens. It never listens on an
//! unvalidated response and never exits while unbound. Neither the projected
//! token nor the daemon credential is ever logged.
//!
//! The listener serves TLS with the orchestration internal identity, checked
//! on every call against the mounted public roots (#2460) or, in a
//! confidential workspace, its measured roots (B2c). Besides the
//! binding, the same Pod-bound exchange refreshes the daemon's access grant,
//! records its SSH host public key and allocates UDP peer-relay endpoints.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use codewire_daemon::access::{
    AccessFields, IdentityFileFields, MeshFields, TailscaleFields, WorkspaceAccessGrant,
};
#[cfg(any(target_os = "linux", test))]
use codewire_daemon::identity_socket::{IdentityRefusal, IssuedIdentityToken};
use codewire_daemon::{BindResponseFields, WorkspaceBinding, WorkspaceBindingConfig};
#[cfg(any(target_os = "linux", test))]
use codewire_proto::codewire::internal::v1::{
    AllocatePeerRelayRequest, AllocatePeerRelayResponse, IssueIdentityTokenRequest,
    IssueMeshEnrollmentRequest, MeshAttachmentReport, RecordHostKeyRequest, RefreshAccessRequest,
    ReportMeshAttachmentRequest, ReportTailscaleStatusRequest, ReportWakeRequest,
};
use codewire_proto::codewire::internal::v1::{
    BindWorkspaceRequest, BindWorkspaceResponse, RecordConfidentialAttestationRequest,
    WorkspaceAccess, WorkspaceBindingServiceClient,
};
#[cfg(target_os = "linux")]
use codewire_proto::codewire::internal::v1::{
    DeliverMeshReplyRequest, IssueSandboxApiTokenRequest,
};
use codewire_tls::ConnectOriginTransport;
use connectrpc::client::{CallOptions, ClientConfig};
use connectrpc::{ConnectError, ErrorCode};
use http::HeaderValue;
use http::header::AUTHORIZATION;
use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

/// The projected token is a compact JWS well below this bound.
const MAX_BINDING_TOKEN_BYTES: usize = 16 * 1024;

/// Retry pacing for the binding loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BindTiming {
    /// Server-side wait requested per attempt (clamped by the server).
    pub wait_seconds: u32,
    /// Client deadline beyond the requested wait.
    pub deadline_margin: Duration,
    /// First backoff after an error other than `not_found`.
    pub initial_backoff: Duration,
    /// Backoff ceiling.
    pub max_backoff: Duration,
    /// A `not_found` that returns faster than this is paced to it, so an
    /// abnormal immediate answer never becomes a tight loop.
    pub minimum_attempt: Duration,
}

impl Default for BindTiming {
    fn default() -> Self {
        Self {
            wait_seconds: codewire_daemon::config::WORKSPACE_BINDING_WAIT_SECONDS,
            deadline_margin: Duration::from_secs(10),
            initial_backoff: Duration::from_millis(150),
            max_backoff: Duration::from_secs(10),
            minimum_attempt: Duration::from_secs(1),
        }
    }
}

impl BindTiming {
    fn deadline(&self) -> Duration {
        Duration::from_secs(u64::from(self.wait_seconds)) + self.deadline_margin
    }
}

/// Why one attempt did not produce an accepted binding. Value-blind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptError {
    /// Nothing recorded yet after the server's wait: call again at once.
    NotFound,
    /// The listener refused or failed the call with this code.
    Rejected(ErrorCode),
    /// The projected token is missing or malformed.
    IdentityUnavailable,
    /// The response failed validation; it is never served.
    InvalidResponse,
}

impl AttemptError {
    fn label(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Rejected(ErrorCode::Unauthenticated) => "unauthenticated",
            Self::Rejected(ErrorCode::PermissionDenied) => "permission_denied",
            Self::Rejected(ErrorCode::ResourceExhausted) => "resource_exhausted",
            Self::Rejected(ErrorCode::Unavailable) => "unavailable",
            Self::Rejected(ErrorCode::DeadlineExceeded) => "deadline_exceeded",
            Self::Rejected(_) => "rejected",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::InvalidResponse => "invalid_response",
        }
    }
}

/// Validated build-cache attachment from `BindWorkspaceResponse` (#5935).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BuildCacheBinding {
    pub cache_origin: String,
    pub cache_endpoint: Option<String>,
    pub org_id: String,
    pub read_only: bool,
    pub write_scope: Option<String>,
    pub read_scopes: Vec<String>,
}

/// A binding the daemon accepted, with its access grant when the listener
/// issued one.
#[derive(Debug)]
pub(crate) struct BoundWorkspace {
    pub binding: WorkspaceBinding,
    pub access: Option<WorkspaceAccessGrant>,
    /// What to write before serving (#3684). Its `Debug` shows no value.
    #[cfg(unix)]
    pub defaults: Option<codewire_daemon::workspace_defaults::WorkspaceDefaults>,
    /// The bind recorded the host key this client sent with it (#6790).
    #[cfg(target_os = "linux")]
    pub host_key_recorded: bool,
    /// Build cache attachment for the loopback proxy (#5935).
    #[cfg(target_os = "linux")]
    pub build_cache: Option<BuildCacheBinding>,
}

#[cfg(target_os = "linux")]
fn parse_build_cache(
    cache: &codewire_proto::codewire::internal::v1::BuildCacheAttachment,
) -> Option<BuildCacheBinding> {
    let origin = codewire_daemon_proto::sandbox_server_origin(&cache.cache_origin);
    let org_id = cache.org_id.trim();
    let cache_endpoint = Some(cache.cache_endpoint.trim())
        .filter(|v| v.starts_with("http://") || v.starts_with("https://"))
        .map(str::to_owned);
    let write_scope = Some(cache.write_scope.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let read_scopes: Vec<String> = cache
        .read_scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    match (origin, !org_id.is_empty()) {
        (Some(cache_origin), true) => Some(BuildCacheBinding {
            cache_origin: cache_origin.to_owned(),
            cache_endpoint,
            org_id: org_id.to_owned(),
            read_only: cache.read_only,
            write_scope,
            read_scopes,
        }),
        _ => {
            tracing::warn!(
                origin_present = !cache.cache_origin.is_empty(),
                org_present = !org_id.is_empty(),
                "ignoring invalid build_cache attachment from bind response"
            );
            None
        }
    }
}

/// The daemon's form of the binding's saved project defaults and Git author.
#[cfg(unix)]
fn workspace_defaults(
    defaults: &codewire_proto::codewire::internal::v1::WorkspaceDefaults,
) -> codewire_daemon::workspace_defaults::WorkspaceDefaults {
    codewire_daemon::workspace_defaults::WorkspaceDefaults {
        environment: defaults
            .environment
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        git: defaults
            .git
            .as_option()
            .map(|git| codewire_daemon::workspace_defaults::GitAuthor {
                email: git.email.clone(),
                name: git.name.clone(),
            }),
    }
}

/// The Connect client for one daemon's binding exchange.
pub(crate) struct BindingClient {
    client: WorkspaceBindingServiceClient<ConnectOriginTransport>,
    token_path: PathBuf,
    timing: BindTiming,
    /// The listener admits one in-flight request per Pod: every call holds
    /// this for its whole duration.
    in_flight: tokio::sync::Mutex<()>,
    /// Identity tokens have limits of their own and take no Pod slot, so
    /// they never queue behind the binding's calls. One at a time keeps this
    /// Pod within the listener's two connections per peer.
    #[cfg(any(target_os = "linux", test))]
    identity_in_flight: tokio::sync::Mutex<()>,
    /// A guest-carried daemon's passed self-check (#5602), sent with its
    /// host key; none for any other daemon.
    #[cfg(target_os = "linux")]
    guest_carried_self_check:
        std::sync::Mutex<Option<codewire_proto::codewire::internal::v1::GuestCarriedSelfCheck>>,
    /// The host public key every bind attempt sends, so the bind records it
    /// in the same round trip (#6790); none when the daemon already has a
    /// key of its own.
    #[cfg(target_os = "linux")]
    bind_host_key: std::sync::Mutex<Option<String>>,
    /// True when this daemon started in a Pod whose `/codewire/run` already
    /// held an installed binding credential from an earlier daemon instance
    /// (#6096).
    daemon_restarted: std::sync::atomic::AtomicBool,
}

/// The public roots the binding listener's certificate must chain to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BindingRoots<'a> {
    /// A standard workspace's mounted roots, reread on every call.
    Mounted(&'a Path),
    /// A confidential workspace's measured roots (B2c), held in memory and
    /// never read from a file.
    Measured(&'a str),
}

impl BindingClient {
    /// HTTPS only, verified against `roots`, and HTTP/1.1 only: the
    /// tenant-reachable listener refuses HTTP/2. Fails without usable roots.
    /// The daemon calls [`Self::routed`]; tests reach a looked-up origin.
    #[cfg(test)]
    pub(crate) fn new(
        binding_url: &str,
        roots: BindingRoots<'_>,
        token_path: &Path,
        timing: BindTiming,
    ) -> anyhow::Result<Self> {
        Self::routed(binding_url, roots, token_path, timing, None)
    }

    /// [`Self::new`], reaching the listener at a fixed address through
    /// `route`'s dial when given: a hosted egress Pod resolves no names and
    /// leaves by its Pod interface (#4000).
    pub(crate) fn routed(
        binding_url: &str,
        roots: BindingRoots<'_>,
        token_path: &Path,
        timing: BindTiming,
        route: Option<(std::net::SocketAddr, codewire_tls::PeerDial)>,
    ) -> anyhow::Result<Self> {
        let origin = binding_url.trim_end_matches('/');
        let transport = match roots {
            BindingRoots::Mounted(path) => ConnectOriginTransport::for_origin(origin, path),
            BindingRoots::Measured(pem) => {
                ConnectOriginTransport::for_origin_with_fixed_roots(origin, pem.as_bytes())
            }
        }
        .map_err(|_| anyhow::anyhow!("workspace binding requires an https origin and roots"))?
        .http1_only();
        let transport = match route {
            Some((peer, dial)) => transport.dialing_through(peer, dial),
            None => transport,
        };
        let config = ClientConfig::new(origin.parse()?).with_default_timeout(timing.deadline());
        Ok(Self {
            client: WorkspaceBindingServiceClient::new(transport, config),
            token_path: token_path.to_owned(),
            timing,
            in_flight: tokio::sync::Mutex::new(()),
            #[cfg(any(target_os = "linux", test))]
            identity_in_flight: tokio::sync::Mutex::new(()),
            #[cfg(target_os = "linux")]
            guest_carried_self_check: std::sync::Mutex::new(None),
            #[cfg(target_os = "linux")]
            bind_host_key: std::sync::Mutex::new(None),
            daemon_restarted: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Call options carrying the current projected token. It is reread every
    /// time, because the kubelet rotates it.
    async fn authorized(&self) -> Result<CallOptions, AttemptError> {
        let token = read_binding_token(&self.token_path)
            .await
            .ok_or(AttemptError::IdentityUnavailable)?;
        call_options(&token).ok_or(AttemptError::IdentityUnavailable)
    }

    /// Sends `public_key_openssh` with every later bind attempt.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_bind_host_key(&self, public_key_openssh: String) {
        *self
            .bind_host_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(public_key_openssh);
    }

    /// Marks bind attempts from this client as an in-place daemon restart in
    /// an already-bound Pod (#6096).
    pub(crate) fn set_daemon_restarted(&self, restarted: bool) {
        self.daemon_restarted
            .store(restarted, std::sync::atomic::Ordering::Relaxed);
    }

    fn bind_request(&self) -> BindWorkspaceRequest {
        let daemon_restarted = self
            .daemon_restarted
            .load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        {
            let public_key_openssh = self
                .bind_host_key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .unwrap_or_default();
            let guest_carried_self_check = if public_key_openssh.is_empty() {
                Default::default()
            } else {
                self.guest_carried_self_check
                    .lock()
                    .ok()
                    .and_then(|check| check.clone())
                    .map(::buffa::MessageField::some)
                    .unwrap_or_default()
            };
            BindWorkspaceRequest {
                wait_seconds: self.timing.wait_seconds,
                public_key_openssh,
                guest_carried_self_check,
                daemon_restarted,
                ..Default::default()
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            BindWorkspaceRequest {
                wait_seconds: self.timing.wait_seconds,
                daemon_restarted,
                ..Default::default()
            }
        }
    }

    /// One `BindWorkspace` call.
    pub(crate) async fn attempt(
        &self,
        config: &WorkspaceBindingConfig,
    ) -> Result<BoundWorkspace, AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        let response: BindWorkspaceResponse = match self
            .client
            .bind_workspace_with_options(self.bind_request(), options)
            .await
        {
            Ok(response) => response.into_owned(),
            Err(error) => return Err(classify(&error)),
        };
        let fields = BindResponseFields {
            environment_id: &response.environment_id,
            pod_uid: &response.pod_uid,
            operation_generation: response.operation_generation,
            daemon_credential: &response.daemon_credential,
            projection_selection_sha256: &response.projection_selection_sha256,
            managed_credential_clients: &response.managed_credential_clients,
            working_directory: &response.working_directory,
            server_url: &response.server_url,
        };
        let accepted = config.validate(&fields);
        // The response owns copies of the credential and peer token; wipe
        // them either way.
        let mut response = response;
        drop(Zeroizing::new(std::mem::take(
            &mut response.daemon_credential,
        )));
        let access = match response.access.as_option() {
            None => Ok(None),
            Some(access) => validate_access(access).map(Some),
        };
        if let Some(access) = response.access.as_option_mut() {
            drop(Zeroizing::new(std::mem::take(&mut access.peer_token)));
        }
        let binding = accepted
            .map_err(|_| AttemptError::InvalidResponse)?
            .with_interception(response.interception);
        // The grant names the environment's current operation generation,
        // which may move on after the binding's.
        Ok(BoundWorkspace {
            binding,
            access: access?,
            #[cfg(unix)]
            defaults: response.defaults.as_option().map(workspace_defaults),
            #[cfg(target_os = "linux")]
            host_key_recorded: response.host_key_recorded,
            #[cfg(target_os = "linux")]
            build_cache: response.build_cache.as_option().and_then(parse_build_cache),
        })
    }

    /// Non-blocking (`wait_seconds = 0`) binding lookup for `pod-runtime`'s
    /// host-terminated tailnet: verifies the returned Pod UID matches
    /// `expected_pod_uid`, wipes `daemon_credential` immediately so it is never
    /// held outside the guest VM, and returns `(environment_id, access)`.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn fetch_bound_access(
        &self,
        expected_pod_uid: &str,
    ) -> Result<(uuid::Uuid, Option<WorkspaceAccessGrant>), AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        let mut response: BindWorkspaceResponse = match self
            .client
            .bind_workspace_with_options(
                BindWorkspaceRequest {
                    wait_seconds: 0,
                    ..Default::default()
                },
                options,
            )
            .await
        {
            Ok(response) => response.into_owned(),
            Err(error) => return Err(classify(&error)),
        };
        drop(Zeroizing::new(std::mem::take(
            &mut response.daemon_credential,
        )));
        let access = match response.access.as_option() {
            None => Ok(None),
            Some(access) => validate_access(access).map(Some),
        };
        if let Some(access) = response.access.as_option_mut() {
            drop(Zeroizing::new(std::mem::take(&mut access.peer_token)));
        }
        let expected_uid = uuid::Uuid::parse_str(expected_pod_uid.trim())
            .map_err(|_| AttemptError::InvalidResponse)?;
        let returned_uid = uuid::Uuid::parse_str(response.pod_uid.trim())
            .map_err(|_| AttemptError::InvalidResponse)?;
        if returned_uid != expected_uid {
            return Err(AttemptError::InvalidResponse);
        }
        let environment_id = uuid::Uuid::parse_str(response.environment_id.trim())
            .map_err(|_| AttemptError::InvalidResponse)?;
        Ok((environment_id, access?))
    }

    /// A fresh access grant for the bound Pod.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn refresh_access(&self) -> Result<WorkspaceAccessGrant, AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        let mut response = self
            .client
            .refresh_access_with_options(RefreshAccessRequest::default(), options)
            .await
            .map_err(|error| classify(&error))?
            .into_owned();
        let access = response
            .access
            .as_option()
            .ok_or(AttemptError::InvalidResponse)
            .and_then(validate_access);
        if let Some(access) = response.access.as_option_mut() {
            drop(Zeroizing::new(std::mem::take(&mut access.peer_token)));
        }
        access
    }

    /// Keeps a guest-carried daemon's passed self-check, which every later
    /// host-key record carries.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_guest_carried_self_check(
        &self,
        check: codewire_proto::codewire::internal::v1::GuestCarriedSelfCheck,
    ) {
        if let Ok(mut held) = self.guest_carried_self_check.lock() {
            *held = Some(check);
        }
    }

    /// Record this Pod's SSH host public key (`ssh-ed25519 <base64>`).
    /// Recording the same key again succeeds; a different key for the same
    /// environment and generation is `failed_precondition`.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn record_host_key(
        &self,
        public_key_openssh: &str,
    ) -> Result<(), AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        self.client
            .record_host_key_with_options(
                RecordHostKeyRequest {
                    public_key_openssh: public_key_openssh.to_owned(),
                    #[cfg(target_os = "linux")]
                    guest_carried_self_check: self
                        .guest_carried_self_check
                        .lock()
                        .ok()
                        .and_then(|check| check.clone())
                        .map(::buffa::MessageField::some)
                        .unwrap_or_default(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|_| ())
            .map_err(|error| classify(&error))
    }

    /// Allocate a UDP peer-relay endpoint between this environment's node
    /// (`disco_keys[0]`) and one peer (`disco_keys[1]`).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn allocate_peer_relay(
        &self,
        disco_keys: [String; 2],
        relay_generation: u32,
    ) -> Result<AllocatePeerRelayResponse, AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        self.client
            .allocate_peer_relay_with_options(
                AllocatePeerRelayRequest {
                    disco_keys: disco_keys.to_vec(),
                    relay_generation,
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|response| response.into_owned())
            .map_err(|error| classify(&error))
    }
}

impl BindingClient {
    /// One Mesh enrollment code for this Pod's next Mesh peer stream, and the
    /// network it joins (#3350). The code is never logged and is dropped
    /// after its one use.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn issue_mesh_enrollment(
        &self,
    ) -> Result<(Zeroizing<String>, codewire_daemon::access::MeshTarget), AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        let mut response = self
            .client
            .issue_mesh_enrollment_with_options(IssueMeshEnrollmentRequest::default(), options)
            .await
            .map_err(|error| classify(&error))?
            .into_owned();
        let code = Zeroizing::new(std::mem::take(&mut response.enrollment_code));
        let target = response
            .attachment
            .as_option()
            .and_then(|mesh| {
                codewire_daemon::access::MeshTarget::from_fields(&MeshFields {
                    mesh_url: &mesh.mesh_url,
                    org_id: &mesh.org_id,
                    network_id: &mesh.network_id,
                    node_name: &mesh.node_name,
                })
            })
            .ok_or(AttemptError::InvalidResponse)?;
        let well_formed = code
            .strip_prefix("cw_eenr_")
            .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if !well_formed {
            return Err(AttemptError::InvalidResponse);
        }
        Ok((code, target))
    }

    /// Record what this Pod's daemon observed of its Mesh membership.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn report_mesh_attachment(
        &self,
        report: MeshAttachmentReport,
    ) -> Result<(), AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        self.client
            .report_mesh_attachment_with_options(
                ReportMeshAttachmentRequest {
                    report: report.into(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|_| ())
            .map_err(|error| classify(&error))
    }

    /// Tell orchestration this Pod's daemon is running again after a
    /// suspend, which clears the Sandbox's suspended mark (#5529).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn report_wake(&self) -> Result<(), AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        self.client
            .report_wake_with_options(ReportWakeRequest::default(), options)
            .await
            .map(|_| ())
            .map_err(|error| classify(&error))
    }

    /// Record what this Pod's daemon observed of its managed userspace Tailscale client (#5741).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn report_tailscale_status(
        &self,
        report: codewire_daemon::tailscale::TailscaleStatusUpdate,
    ) -> Result<(), AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        self.client
            .report_tailscale_status_with_options(
                ReportTailscaleStatusRequest {
                    generation: report.generation,
                    status: report.status.to_owned(),
                    tailnet_name: report.tailnet_name.unwrap_or_default(),
                    tailscale_ip: report.tailscale_ip.unwrap_or_default(),
                    magic_dns: report.magic_dns.unwrap_or_default(),
                    auth_url: report.auth_url.unwrap_or_default(),
                    transport: report.transport.unwrap_or_default(),
                    error_code: report.error_code.unwrap_or_default(),
                    error_message: report.error_message.unwrap_or_default(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|_| ())
            .map_err(|error| classify(&error))
    }

    /// Submits the confidential SEV-SNP Trustee EAR attestation receipt once
    /// for this bound Pod (#76, #2321).
    pub(crate) async fn record_confidential_attestation(
        &self,
        request: RecordConfidentialAttestationRequest,
    ) -> Result<bool, AttemptError> {
        let _in_flight = self.in_flight.lock().await;
        let options = self.authorized().await?;
        self.client
            .record_confidential_attestation_with_options(request, options)
            .await
            .map(|resp| resp.into_owned().recorded)
            .map_err(|error| classify(&error))
    }
}

impl BindingClient {
    /// A sandbox identity token for `resource`, or the refusal orchestration
    /// named. The token is never logged.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn issue_identity_token(
        &self,
        resource: &str,
    ) -> Result<IssuedIdentityToken, IdentityRefusal> {
        let _in_flight = self.identity_in_flight.lock().await;
        let options = self
            .authorized()
            .await
            .map_err(|_| IdentityRefusal::IdentityUnavailable)?
            .with_timeout(IDENTITY_CALL_TIMEOUT);
        let mut response = self
            .client
            .issue_identity_token_with_options(
                IssueIdentityTokenRequest {
                    resource: resource.to_owned(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map_err(|error| identity_refusal(&error))?
            .into_owned();
        let token = Zeroizing::new(std::mem::take(&mut response.token));
        let well_formed = token.len() <= MAX_IDENTITY_TOKEN_BYTES
            && token.split('.').count() == 3
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|now| i64::try_from(now.as_secs()).ok())
            .unwrap_or(i64::MAX);
        if !well_formed || response.expires_at <= now {
            return Err(IdentityRefusal::IdentityUnavailable);
        }
        Ok(IssuedIdentityToken {
            token,
            expires_at: response.expires_at,
        })
    }
}

#[cfg(target_os = "linux")]
impl BindingClient {
    /// A short-lived `cwsb_` sandbox API token for the host `pod-runtime` API
    /// proxy (#6978, `docs/dev/SANDBOX-API-AUTH.md`). Never logged.
    pub(crate) async fn issue_sandbox_api_token(
        &self,
    ) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        let options = self
            .authorized()
            .await
            .map_err(|_| SandboxApiMintError::Unavailable)?
            .with_timeout(IDENTITY_CALL_TIMEOUT);
        let mut response = self
            .client
            .issue_sandbox_api_token_with_options(IssueSandboxApiTokenRequest::default(), options)
            .await
            .map_err(|error| match error.code {
                ErrorCode::FailedPrecondition => SandboxApiMintError::Disabled,
                _ => SandboxApiMintError::Unavailable,
            })?
            .into_owned();
        let token = Zeroizing::new(std::mem::take(&mut response.token));
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|now| i64::try_from(now.as_secs()).ok())
            .unwrap_or(i64::MAX);
        if !token.starts_with("cwsb_")
            || token.len() > MAX_IDENTITY_TOKEN_BYTES
            || response.expires_at <= now
            || response.environment_id.is_empty()
            || response.org_id.is_empty()
            || response.server_url.is_empty()
        {
            return Err(SandboxApiMintError::Unavailable);
        }
        Ok(IssuedSandboxApiToken {
            token,
            issued_at: now,
            expires_at: response.expires_at,
            environment_id: response.environment_id,
            org_id: response.org_id,
            server_url: response.server_url,
            capabilities: response.capabilities,
        })
    }

    /// Reports a settled Mesh message reply to orchestration on `:8087` so
    /// orchestration can wake `GetMeshMessage` waiters and deliver one reply
    /// notification into the sender's inbox (#7478).
    #[allow(dead_code)]
    pub(crate) async fn deliver_mesh_reply(
        &self,
        message_id: String,
        terminal_state: String,
        reply_text: String,
        error_reason: String,
    ) -> Result<bool, SandboxApiMintError> {
        let options = self
            .authorized()
            .await
            .map_err(|_| SandboxApiMintError::Unavailable)?
            .with_timeout(IDENTITY_CALL_TIMEOUT);
        let response = self
            .client
            .deliver_mesh_reply_with_options(
                DeliverMeshReplyRequest {
                    message_id,
                    terminal_state,
                    reply_text,
                    error_reason,
                    ..Default::default()
                },
                options,
            )
            .await
            .map_err(|error| match error.code {
                ErrorCode::FailedPrecondition => SandboxApiMintError::Disabled,
                _ => SandboxApiMintError::Unavailable,
            })?
            .into_owned();
        Ok(response.delivered)
    }
}

/// A short-lived `cwsb_` token and sandbox metadata minted on port 8087 for
/// host `pod-runtime` (#6978).
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct IssuedSandboxApiToken {
    pub(crate) token: Zeroizing<String>,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) environment_id: String,
    pub(crate) org_id: String,
    pub(crate) server_url: String,
    pub(crate) capabilities: Vec<String>,
}

/// Why `IssueSandboxApiToken` returned no token.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SandboxApiMintError {
    #[error("in-sandbox API authentication is not enabled for this sandbox")]
    Disabled,
    #[error("sandbox API token service is temporarily unavailable")]
    Unavailable,
}

/// A token is a few hundred bytes of claims; this leaves room for many
/// groups.
#[cfg(any(target_os = "linux", test))]
const MAX_IDENTITY_TOKEN_BYTES: usize = 16 * 1024;
/// Inside the socket client's own bound.
#[cfg(any(target_os = "linux", test))]
const IDENTITY_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The refusal a Connect error names. A refusal's message is its name. A
/// refusal-shaped name the daemon doesn't know is one added later,
/// [`IdentityRefusal::Unrecognized`], so a token file never keeps a token
/// past it. A deadline and every other failure, authentication's included,
/// is `identity_unavailable`.
#[cfg(any(target_os = "linux", test))]
fn identity_refusal(error: &ConnectError) -> IdentityRefusal {
    let named = error
        .message
        .as_deref()
        .and_then(IdentityRefusal::from_name)
        .filter(|refusal| match refusal {
            IdentityRefusal::InvalidTarget => error.code == ErrorCode::InvalidArgument,
            IdentityRefusal::NotRunning => error.code == ErrorCode::FailedPrecondition,
            IdentityRefusal::IdentityStopped => error.code == ErrorCode::PermissionDenied,
            IdentityRefusal::ResourceExhausted => error.code == ErrorCode::ResourceExhausted,
            IdentityRefusal::IdentityUnavailable | IdentityRefusal::KeyNotYetPublished => {
                error.code == ErrorCode::Unavailable
            }
            IdentityRefusal::LocalLoginRequired | IdentityRefusal::Unrecognized => false,
        });
    let added_later = || {
        error.message.as_deref().is_some_and(|message| {
            IdentityRefusal::from_name(message).is_none()
                && (1..=64).contains(&message.len())
                && message.starts_with(|first: char| first.is_ascii_lowercase())
                && message
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
    };
    named.unwrap_or_else(|| match error.code {
        ErrorCode::ResourceExhausted => IdentityRefusal::ResourceExhausted,
        // A deadline is the call's own; authentication names nothing of
        // identity's.
        ErrorCode::DeadlineExceeded | ErrorCode::Unauthenticated => {
            IdentityRefusal::IdentityUnavailable
        }
        _ if added_later() => IdentityRefusal::Unrecognized,
        _ => IdentityRefusal::IdentityUnavailable,
    })
}

fn validate_access(access: &WorkspaceAccess) -> Result<WorkspaceAccessGrant, AttemptError> {
    WorkspaceAccessGrant::validate(
        &AccessFields {
            peer_token: &access.peer_token,
            peer_token_expires_at: access.peer_token_expires_at,
            operation_generation: access.operation_generation,
            coordinator_url: &access.coordinator_url,
            direct_udp_endpoints: &access.direct_udp_endpoints,
            peer_relay_endpoints: &access.peer_relay_endpoints,
            app_ports: &access.app_ports,
            mesh: access.mesh.as_option().map(|mesh| MeshFields {
                mesh_url: &mesh.mesh_url,
                org_id: &mesh.org_id,
                network_id: &mesh.network_id,
                node_name: &mesh.node_name,
            }),
            identity_files: access.identity_files.as_option().map(|list| {
                list.files
                    .iter()
                    .map(|file| IdentityFileFields {
                        audience: &file.audience,
                        file_name: &file.file_name,
                    })
                    .collect()
            }),
            tailscale: access.tailscale.as_option().map(|ts| TailscaleFields {
                desired_state: &ts.desired_state,
                generation: ts.generation,
                provider: &ts.provider,
                control_url: &ts.control_url,
                auth_mode: &ts.auth_mode,
                client_id: &ts.client_id,
                audience: &ts.audience,
                tag: &ts.tag,
                accept_routes: ts.accept_routes,
                hostname: &ts.hostname,
            }),
        },
        SystemTime::now(),
    )
    .map_err(|_| AttemptError::InvalidResponse)
}

fn classify(error: &ConnectError) -> AttemptError {
    let outcome = match error.code {
        ErrorCode::NotFound => AttemptError::NotFound,
        code => AttemptError::Rejected(code),
    };
    // The listener names each call's trace, so a refused or failed call's
    // line leads to it (docs/CONFIGURATION.md, "Tracing"). `not_found` is the
    // binding's expected wait, called again at once.
    if outcome != AttemptError::NotFound {
        if let Some(trace_id) = codewire_client::response_trace_id(error.response_headers()) {
            tracing::info!(
                code = error.code.as_str(),
                trace_id,
                "workspace binding call answered with an error"
            );
        } else {
            // A call the listener never answered: what failed on the way,
            // as a kind only (#5602), never the message.
            tracing::info!(
                code = error.code.as_str(),
                transport = transport_failure(error),
                "workspace binding call got no answer"
            );
        }
    }
    outcome
}

/// The kind of a call's transport failure, carrying no peer or value: `tls`
/// for a failed handshake, else the first I/O error's kind in its sources,
/// or `none` when it has no source, as when the TLS trust could not be
/// loaded before any dial.
fn transport_failure(error: &ConnectError) -> String {
    if codewire_tls::is_tls_failure(error) {
        return "tls".to_owned();
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return format!("{:?}", io.kind());
        }
        source = cause.source();
    }
    "none".to_owned()
}

/// Poll interval while a pre-booted warm standby waits for its claiming
/// tenant's projected binding token file to appear (#8109).
const PREBOOT_TOKEN_POLL: Duration = Duration::from_millis(2);
#[cfg(target_os = "linux")]
const MAX_INLINE_BINDING_BYTES: usize = 32 * 1024;
#[cfg(target_os = "linux")]
const INLINE_BINDING_CLOCK_SKEW_SECS: i64 = 60;

/// Result of binding either via verified inline vsock payload (`from_inline = true`)
/// or via the standard `BindWorkspace` HTTPS RPC (`from_inline = false`).
#[cfg(target_os = "linux")]
pub(crate) struct InlineBindResult {
    pub bound: BoundWorkspace,
    /// When a pre-booted warm standby adopted orchestration's `claim_uid` from
    /// a verified `SignedInlineBinding`, carries the adopted Pod UID.
    pub adopted_pod_uid: Option<String>,
    pub from_inline: bool,
    /// SSH host key generated strictly after projected tenant tokens arrived on
    /// disk (post-CRNG reseed on golden snapshot restore) so pre-booted golden
    /// snapshots never freeze a shared host private key in RAM (#8109).
    pub bind_host_key: Option<codewire_workspace_access::daemon_access::PendingHostKey>,
    /// Optional open in-VM Unix socket connected from guest PID 1 when the
    /// `SignedInlineBinding` was pushed over `inline-bind.sock`, allowing
    /// `cw-daemon` to reply directly with `InlineBindAckFile` without tmpfs
    /// polling (#8109).
    pub ack_stream: Option<std::os::unix::net::UnixStream>,
}

#[cfg(target_os = "linux")]
fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[cfg(target_os = "linux")]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Fail-closed verification of `<token_dir>/inline-binding.json` carried over
/// `HostedMessage::Tokens` (#8109). Returns `Ok(None)` when no inline binding
/// file is present, `Ok(Some(...))` when every cryptographic and policy check
/// passes, and `Err(reason)` when a present file fails verification (caller
/// logs and falls back to `BindWorkspace` RPC).
#[cfg(target_os = "linux")]
pub(crate) async fn try_verify_inline_binding(
    token_path: &Path,
    config: &WorkspaceBindingConfig,
    pubkey_hex: Option<&str>,
    allow_pod_uid_adoption: bool,
    now_unix_secs: i64,
) -> Result<Option<(BoundWorkspace, Option<String>)>, &'static str> {
    if config.measured().is_some() {
        return Ok(None);
    }
    let Some(token_dir) = token_path.parent() else {
        return Ok(None);
    };
    let inline_path = token_dir.join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
    let file = match tokio::fs::File::open(&inline_path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("read_error"),
    };
    let Some(pubkey_hex) = pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("missing_pubkey");
    };
    let mut raw = Zeroizing::new(Vec::with_capacity(1024));
    file.take((MAX_INLINE_BINDING_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .await
        .map_err(|_| "read_error")?;
    if raw.len() > MAX_INLINE_BINDING_BYTES {
        return Err("oversized");
    }
    let inline: codewire_vmm_guest_probe::hosted_control::SignedInlineBinding =
        serde_json::from_slice(&raw).map_err(|_| "malformed_json")?;
    let binding_token = read_binding_token(token_path)
        .await
        .ok_or("binding_token_unavailable")?;
    verify_inline_binding_payload(
        inline,
        &binding_token,
        config,
        Some(pubkey_hex),
        allow_pod_uid_adoption,
        now_unix_secs,
    )
    .map(Some)
}

/// Fail-closed cryptographic and policy verification of a
/// [`codewire_vmm_guest_probe::hosted_control::SignedInlineBinding`] paired
/// with its live binding token, shared by both file-based and Unix-socket
/// handover paths (#8109).
#[cfg(target_os = "linux")]
pub(crate) fn verify_inline_binding_payload(
    inline: codewire_vmm_guest_probe::hosted_control::SignedInlineBinding,
    binding_token: &str,
    config: &WorkspaceBindingConfig,
    pubkey_hex: Option<&str>,
    allow_pod_uid_adoption: bool,
    now_unix_secs: i64,
) -> Result<(BoundWorkspace, Option<String>), &'static str> {
    if config.measured().is_some() {
        return Err("confidential_forbidden");
    }
    let Some(pubkey_hex) = pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("missing_pubkey");
    };
    inline.validate().map_err(|_| "invalid_fields")?;
    if now_unix_secs > inline.expires_at_unix_secs
        || now_unix_secs.saturating_add(INLINE_BINDING_CLOCK_SKEW_SECS) < inline.issued_at_unix_secs
    {
        return Err("expired_or_not_yet_valid");
    }

    // Token fencing: binding_token_sha256 must match the live projected token.
    if binding_token.is_empty() {
        return Err("binding_token_unavailable");
    }
    let expected_digest =
        codewire_vmm_guest_probe::hosted_control::binding_token_sha256_hex(binding_token);
    if !ct_eq_bytes(
        expected_digest.as_bytes(),
        inline.binding_token_sha256.as_bytes(),
    ) {
        return Err("token_digest_mismatch");
    }

    // Ed25519 signature verification against immutable boot-time pubkey.
    let key_bytes: [u8; 32] = decode_hex_bytes(pubkey_hex)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("invalid_pubkey")?;
    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).map_err(|_| "invalid_pubkey")?;
    let sig_bytes: [u8; 64] = decode_hex_bytes(&inline.signature_hex)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("invalid_signature_hex")?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(&inline.canonical_signing_bytes(), &signature)
        .map_err(|_| "signature_verification_failed")?;

    // Pod UID fencing: non-prebooted VMs must match their boot pod_uid;
    // pre-booted warm standbys may adopt the signed claim pod_uid.
    let (effective_config, adopted_pod_uid) = if inline.pod_uid == config.pod_uid() {
        (config.clone(), None)
    } else if allow_pod_uid_adoption {
        let adopted = config
            .for_restored_pod(inline.pod_uid.clone(), None)
            .map_err(|_| "invalid_adopted_pod_uid")?;
        (adopted, Some(inline.pod_uid.clone()))
    } else {
        return Err("pod_uid_mismatch");
    };

    let fields = BindResponseFields {
        environment_id: &inline.environment_id,
        pod_uid: &inline.pod_uid,
        operation_generation: inline.operation_generation,
        daemon_credential: &inline.daemon_credential,
        projection_selection_sha256: &inline.projection_selection_sha256,
        managed_credential_clients: &inline.managed_credential_clients,
        working_directory: &inline.working_directory,
        server_url: &inline.server_url,
    };
    let binding = effective_config
        .validate(&fields)
        .map_err(|_| "binding_validation_failed")?
        .with_interception(inline.interception);
    Ok((
        BoundWorkspace {
            binding,
            access: None,
            #[cfg(unix)]
            defaults: inline.has_defaults.then(|| {
                codewire_daemon::workspace_defaults::WorkspaceDefaults {
                    environment: inline.defaults_environment.clone(),
                    git: inline.git_email.as_ref().zip(inline.git_name.as_ref()).map(
                        |(email, name)| codewire_daemon::workspace_defaults::GitAuthor {
                            email: email.clone(),
                            name: name.clone(),
                        },
                    ),
                }
            }),
            #[cfg(target_os = "linux")]
            host_key_recorded: false,
            #[cfg(target_os = "linux")]
            build_cache: None,
        },
        adopted_pod_uid,
    ))
}

#[cfg(target_os = "linux")]
const MAX_INLINE_SOCKET_PUSH_BYTES: usize = MAX_INLINE_BINDING_BYTES + 4 * 1024;
#[cfg(target_os = "linux")]
const INLINE_SOCKET_READ_TIMEOUT: Duration = Duration::from_millis(500);

/// Listening in-VM Unix domain socket (`/codewire/run/daemon/inline-bind.sock`)
/// owned by a pre-booted non-confidential standby `cw-daemon`.
///
/// Kept bound across `bind_with_check_and_pause` idle-pause and post-systemd
/// golden-snapshot boundaries so guest PID 1's `connect()` queues in the kernel
/// immediately on claim/resume without `ECONNREFUSED` or fallback to
/// `inline-bind-ack.json` polling. Unlinked automatically on drop.
#[cfg(target_os = "linux")]
pub(crate) struct InlineBindSocket {
    listener: tokio::net::UnixListener,
    path: PathBuf,
    expected_peer_uid: u32,
}

#[cfg(target_os = "linux")]
impl InlineBindSocket {
    /// Binds `inline-bind.sock` inside `state_dir` with mode `0o600`
    /// (fail-closed) and requires connecting peers to have UID 0 (guest PID 1).
    pub(crate) fn bind(state_dir: &Path) -> Option<Self> {
        Self::bind_with_expected_peer_uid(state_dir, 0)
    }

    pub(crate) fn bind_with_expected_peer_uid(
        state_dir: &Path,
        expected_peer_uid: u32,
    ) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt as _;

        if std::fs::create_dir_all(state_dir).is_err() {
            return None;
        }
        let socket_path = state_dir.join(codewire_daemon_proto::INLINE_BIND_SOCKET_NAME);
        let _ = std::fs::remove_file(&socket_path);
        let listener = tokio::net::UnixListener::bind(&socket_path).ok()?;
        if std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).is_err() {
            let _ = std::fs::remove_file(&socket_path);
            return None;
        }
        Some(Self {
            listener,
            path: socket_path,
            expected_peer_uid,
        })
    }

    async fn accept(&self) -> std::io::Result<tokio::net::UnixStream> {
        let (stream, _) = self.listener.accept().await?;
        Ok(stream)
    }

    async fn try_accept(&self) -> Option<tokio::net::UnixStream> {
        tokio::select! {
            biased;
            accepted = self.accept() => accepted.ok(),
            () = std::future::ready(()) => None,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for InlineBindSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(target_os = "linux")]
async fn read_inline_binding_from_socket_stream(
    mut stream: tokio::net::UnixStream,
    expected_peer_uid: u32,
    config: &WorkspaceBindingConfig,
    pubkey_hex: Option<&str>,
    allow_pod_uid_adoption: bool,
    now_unix_secs: i64,
) -> Result<
    (
        BoundWorkspace,
        Option<String>,
        std::os::unix::net::UnixStream,
    ),
    &'static str,
> {
    if config.measured().is_some() {
        return Err("confidential_forbidden");
    }
    let peer_cred = stream.peer_cred().map_err(|_| "peer_cred_error")?;
    if peer_cred.uid() != expected_peer_uid {
        return Err("unauthorized_peer_uid");
    }
    let raw = tokio::time::timeout(INLINE_SOCKET_READ_TIMEOUT, async {
        let mut header = [0_u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|_| "socket_read_error")?;
        let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| "oversized")?;
        if len == 0 || len > MAX_INLINE_SOCKET_PUSH_BYTES {
            return Err("oversized");
        }
        let mut raw = Zeroizing::new(vec![0_u8; len]);
        stream
            .read_exact(&mut raw)
            .await
            .map_err(|_| "socket_read_error")?;
        Ok(raw)
    })
    .await
    .map_err(|_| "socket_read_timeout")??;
    let push: codewire_vmm_guest_probe::hosted_control::InlineBindSocketPush =
        serde_json::from_slice(&raw).map_err(|_| "malformed_json")?;
    let (bound, adopted_pod_uid) = verify_inline_binding_payload(
        push.inline_binding.clone(),
        &push.binding_token,
        config,
        pubkey_hex,
        allow_pod_uid_adoption,
        now_unix_secs,
    )?;
    let std_stream = stream.into_std().map_err(|_| "socket_convert_error")?;
    let _ = std_stream.set_nonblocking(false);
    Ok((bound, adopted_pod_uid, std_stream))
}

/// Like [`bind_until_accepted`], checking for a verified signed inline binding
/// carried over `HostedMessage::Tokens` before dialing `BindWorkspace` over
/// HTTPS (#8109). Falls back cleanly to `BindWorkspace` if no inline binding is
/// present or if verification fails.
///
/// `prepare_host_key` is invoked at most once, strictly AFTER the projected
/// binding token file or verified `inline-bind.sock` push arrives, so
/// pre-booted warm standbys and post-systemd golden snapshots never generate
/// or freeze an SSH host private key in RAM before tenant activation and CRNG
/// reseed.
#[cfg(target_os = "linux")]
pub(crate) async fn bind_until_accepted_with_inline(
    client: &BindingClient,
    config: &WorkspaceBindingConfig,
    pubkey_hex: Option<&str>,
    allow_pod_uid_adoption: bool,
    inline_socket: Option<&InlineBindSocket>,
    mut prepare_host_key: impl FnMut()
        -> Option<codewire_workspace_access::daemon_access::PendingHostKey>,
    mut on_inline_fallback: impl FnMut(),
) -> InlineBindResult {
    let timing = client.timing;
    let mut backoff = timing.initial_backoff;
    let mut attempts = 0_u64;
    let mut logged_waiting_for_token = false;
    let mut inline_checked_failed = false;
    let mut host_key_prepared = false;
    let mut bind_host_key = None;
    let inline_socket = if config.measured().is_none() {
        inline_socket
    } else {
        None
    };
    loop {
        if !inline_checked_failed
            && let Some(socket) = inline_socket
            && let Some(stream) = socket.try_accept().await
        {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(0);
            match read_inline_binding_from_socket_stream(
                stream,
                socket.expected_peer_uid,
                config,
                pubkey_hex,
                allow_pod_uid_adoption,
                now,
            )
            .await
            {
                Ok((bound, adopted_pod_uid, ack_stream)) => {
                    if !host_key_prepared {
                        bind_host_key = prepare_host_key();
                    }
                    tracing::info!(
                        adopted_pod_uid = adopted_pod_uid.is_some(),
                        "workspace binding accepted inline over in-VM unix socket"
                    );
                    return InlineBindResult {
                        bound,
                        adopted_pod_uid,
                        from_inline: true,
                        bind_host_key,
                        ack_stream: Some(ack_stream),
                    };
                }
                Err(reason) => {
                    tracing::warn!(
                        reason,
                        "inline workspace binding socket push failed verification; falling back"
                    );
                }
            }
        }
        let token_present = tokio::fs::try_exists(&client.token_path).await.ok() == Some(true);
        if token_present && !host_key_prepared {
            bind_host_key = prepare_host_key();
            host_key_prepared = true;
        }
        if !inline_checked_failed && token_present {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(0);
            match try_verify_inline_binding(
                &client.token_path,
                config,
                pubkey_hex,
                allow_pod_uid_adoption,
                now,
            )
            .await
            {
                Ok(Some((bound, adopted_pod_uid))) => {
                    tracing::info!(
                        adopted_pod_uid = adopted_pod_uid.is_some(),
                        "workspace binding accepted inline over vsock"
                    );
                    return InlineBindResult {
                        bound,
                        adopted_pod_uid,
                        from_inline: true,
                        bind_host_key,
                        ack_stream: None,
                    };
                }
                Ok(None) => {
                    // No inline binding file present; release the preboot
                    // egress task before dialing BindWorkspace RPC.
                    inline_checked_failed = true;
                    on_inline_fallback();
                }
                Err(reason) => {
                    tracing::warn!(
                        reason,
                        "inline workspace binding verification failed; falling back to BindWorkspace RPC"
                    );
                    inline_checked_failed = true;
                    on_inline_fallback();
                }
            }
        }
        if !token_present && let Some(socket) = inline_socket {
            if !logged_waiting_for_token {
                logged_waiting_for_token = true;
                tracing::info!(
                    "workspace binding waiting for projected binding token or inline-bind.sock push (pre-booted standby)"
                );
            }
            tokio::select! {
                biased;
                accepted = socket.accept() => {
                    if let Ok(stream) = accepted {
                        let now = SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .ok()
                            .and_then(|d| i64::try_from(d.as_secs()).ok())
                            .unwrap_or(0);
                        match read_inline_binding_from_socket_stream(
                            stream,
                            socket.expected_peer_uid,
                            config,
                            pubkey_hex,
                            allow_pod_uid_adoption,
                            now,
                        )
                        .await
                        {
                            Ok((bound, adopted_pod_uid, ack_stream)) => {
                                if !host_key_prepared {
                                    bind_host_key = prepare_host_key();
                                }
                                tracing::info!(
                                    adopted_pod_uid = adopted_pod_uid.is_some(),
                                    "workspace binding accepted inline over in-VM unix socket"
                                );
                                return InlineBindResult {
                                    bound,
                                    adopted_pod_uid,
                                    from_inline: true,
                                    bind_host_key,
                                    ack_stream: Some(ack_stream),
                                };
                            }
                            Err(reason) => {
                                tracing::warn!(
                                    reason,
                                    "inline workspace binding socket push failed verification; falling back"
                                );
                            }
                        }
                    }
                    continue;
                }
                () = tokio::time::sleep(PREBOOT_TOKEN_POLL) => {
                    continue;
                }
            }
        }
        attempts = attempts.saturating_add(1);
        let started = tokio::time::Instant::now();
        let error = match client.attempt(config).await {
            Ok(bound) => {
                tracing::info!(
                    attempts,
                    access = bound.access.is_some(),
                    "workspace binding accepted"
                );
                return InlineBindResult {
                    bound,
                    adopted_pod_uid: None,
                    from_inline: false,
                    bind_host_key,
                    ack_stream: None,
                };
            }
            Err(error) => error,
        };
        if error == AttemptError::NotFound {
            backoff = timing.initial_backoff;
            tracing::debug!(
                attempts,
                "workspace binding not recorded yet; calling again"
            );
            tokio::time::sleep_until(started + timing.minimum_attempt).await;
            continue;
        }
        if error == AttemptError::IdentityUnavailable
            && tokio::fs::try_exists(&client.token_path).await.ok() == Some(false)
        {
            if !logged_waiting_for_token {
                logged_waiting_for_token = true;
                tracing::info!(
                    "workspace binding waiting for projected binding token (pre-booted standby)"
                );
            }
            backoff = timing.initial_backoff;
            tokio::time::sleep(PREBOOT_TOKEN_POLL).await;
            continue;
        }
        let pause = jittered(backoff);
        tracing::warn!(
            attempts,
            outcome = error.label(),
            retry_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
            "workspace binding attempt failed; retrying"
        );
        tokio::time::sleep(pause).await;
        backoff = (backoff * 2).min(timing.max_backoff);
    }
}

/// Call until an accepted binding arrives. `not_found` is called again at
/// once (paced to `minimum_attempt`); a missing token file in a pre-booted
/// warm standby waits locally without entering exponential backoff so claim
/// binds immediately once `HostedMessage::Tokens` writes the token; every
/// other outcome backs off exponentially with jitter. This never returns an
/// error and never exits.
#[allow(dead_code)]
pub(crate) async fn bind_until_accepted(
    client: &BindingClient,
    config: &WorkspaceBindingConfig,
) -> BoundWorkspace {
    let timing = client.timing;
    let mut backoff = timing.initial_backoff;
    let mut attempts = 0_u64;
    let mut logged_waiting_for_token = false;
    loop {
        attempts = attempts.saturating_add(1);
        let started = tokio::time::Instant::now();
        let error = match client.attempt(config).await {
            Ok(bound) => {
                tracing::info!(
                    attempts,
                    access = bound.access.is_some(),
                    "workspace binding accepted"
                );
                return bound;
            }
            Err(error) => error,
        };
        if error == AttemptError::NotFound {
            backoff = timing.initial_backoff;
            tracing::debug!(
                attempts,
                "workspace binding not recorded yet; calling again"
            );
            tokio::time::sleep_until(started + timing.minimum_attempt).await;
            continue;
        }
        if error == AttemptError::IdentityUnavailable
            && tokio::fs::try_exists(&client.token_path).await.ok() == Some(false)
        {
            if !logged_waiting_for_token {
                logged_waiting_for_token = true;
                tracing::info!(
                    "workspace binding waiting for projected binding token (pre-booted standby)"
                );
            }
            backoff = timing.initial_backoff;
            tokio::time::sleep(PREBOOT_TOKEN_POLL).await;
            continue;
        }
        let pause = jittered(backoff);
        tracing::warn!(
            attempts,
            outcome = error.label(),
            retry_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
            "workspace binding attempt failed; retrying"
        );
        tokio::time::sleep(pause).await;
        backoff = (backoff * 2).min(timing.max_backoff);
    }
}

/// A uniformly random pause in `[backoff / 2, backoff]`.
fn jittered(backoff: Duration) -> Duration {
    use rand::Rng as _;
    let half = backoff / 2;
    let span = u64::try_from((backoff - half).as_millis()).unwrap_or(0);
    half + Duration::from_millis(rand::thread_rng().gen_range(0..=span))
}

async fn read_binding_token(path: &Path) -> Option<Zeroizing<String>> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut token = Zeroizing::new(String::with_capacity(2048));
    file.take((MAX_BINDING_TOKEN_BYTES + 1) as u64)
        .read_to_string(&mut token)
        .await
        .ok()?;
    (!token.is_empty()
        && token.len() <= MAX_BINDING_TOKEN_BYTES
        && token.is_ascii()
        && !token.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then_some(token)
}

fn call_options(token: &str) -> Option<CallOptions> {
    let authorization = Zeroizing::new(format!("Bearer {token}"));
    let mut value = HeaderValue::try_from(authorization.as_str()).ok()?;
    value.set_sensitive(true);
    CallOptions::default()
        .try_with_header(AUTHORIZATION, value)
        .ok()
}

#[cfg(test)]
#[path = "hosted_binding/tests.rs"]
mod tests;
