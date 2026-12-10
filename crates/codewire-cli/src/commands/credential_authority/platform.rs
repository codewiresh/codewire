//! Explicit saved-owner OAuth connector. The native authority owns admission;
//! this adapter owns no store, background driver, reconnect or replay policy.

use std::future::Future;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use buffa::Message as _;
use codewire_access::{CapabilitySlot, CredentialPlaceholder};
use codewire_client::{
    ClientConfig, ClientError, CodewireClient, CredentialDelegationOpen,
    CredentialDelegationProfile, CredentialDelegationStream, DelegateCredentialsRequest,
    DelegateCredentialsResponse, FileCredentialStore, OAuthClient, RefreshingTokenProvider,
    StaticTokenProvider, TokenProvider as _, credential_bridge as public_bridge,
    delegate_credentials_request, delegate_credentials_response,
};
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES, CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
    codewire::bridge::v1 as bridge,
};
use codewire_local_credentials::{
    PlatformCredentialBinding, PlatformCredentialConnection, PlatformCredentialConnector,
    PlatformCredentialInput, PlatformCredentialOutput,
};
use futures::{StreamExt as _, future::BoxFuture, stream};
use prost::Message as _;
use tokio::time::Instant;
use tonic::Status;

use crate::config;

mod bound_secrets;
mod front_door;
mod seed_placeholders;

const MAX_AUTH_FILE_BYTES: u64 = 64 * 1024;
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// With nothing sent upstream for this long, one keepalive goes up, and the
/// server's answer comes back down. Both directions then carry data well
/// inside the platform edge's idle limits: ingress-nginx ends a request whose
/// body is silent for 60 seconds, and Cloudflare a response silent for 125
/// (#2702). Only against a server that said it answers keepalives.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(25);

pub(super) struct NativePlatformCredentialConnector {
    /// The longest a connection to the platform may take to open. `None`
    /// leaves only the caller's deadline. The authority's own tests use
    /// `None`: they decide whose login this is and what it reaches, and a
    /// starved test host must not turn that into a transport failure (#3123).
    connect_timeout: Option<Duration>,
}

impl Default for NativePlatformCredentialConnector {
    fn default() -> Self {
        Self {
            connect_timeout: Some(SEND_TIMEOUT),
        }
    }
}

impl PlatformCredentialConnector for NativePlatformCredentialConnector {
    fn connect(
        &self,
        binding: PlatformCredentialBinding,
        ready: bridge::CredentialBridgeReady,
        input: PlatformCredentialInput,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<PlatformCredentialOutput, Status>> {
        let connecting = self.connect_joinable(binding, ready, input, deadline);
        Box::pin(async move { Ok(connecting.await?.0) })
    }

    fn connect_joinable(
        &self,
        binding: PlatformCredentialBinding,
        ready: bridge::CredentialBridgeReady,
        input: PlatformCredentialInput,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<PlatformCredentialConnection, Status>> {
        let connect_timeout = self.connect_timeout;
        Box::pin(async move {
            tokio::time::timeout_at(deadline, async move {
                live(deadline)?;
                binding.validate()?;
                let open = opening(&binding, ready)?;
                let client = authenticated_client(&binding, deadline, connect_timeout).await?;
                live(deadline)?;
                let admitted = client
                    .delegate_credentials(open)
                    .await
                    .map_err(client_error)?;
                live(deadline)?;
                // The epoch's handle stays in this process: the joiner keeps
                // it, and the relay only ever reaches its channel (#4909).
                let joiner = admitted.front_door_epoch.map(|epoch| {
                    std::sync::Arc::new(front_door::NativeFrontDoorJoiner { client, epoch })
                        as std::sync::Arc<dyn codewire_local_credentials::PlatformFrontDoorJoiner>
                });
                Ok((
                    relay(admitted.stream, admitted.accepts_keepalive, input),
                    joiner,
                ))
            })
            .await
            .map_err(|_| expired())?
        })
    }

    fn github_connected(
        &self,
        binding: PlatformCredentialBinding,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<bool, Status>> {
        let connect_timeout = self.connect_timeout;
        Box::pin(async move {
            tokio::time::timeout_at(deadline, async move {
                live(deadline)?;
                binding.validate()?;
                // As the selection's creator, exactly as a delegation opens.
                let client = authenticated_client(&binding, deadline, connect_timeout).await?;
                live(deadline)?;
                account_github_connected(&client).await
            })
            .await
            .map_err(|_| expired())?
        })
    }

    fn environment_credential_placeholders(
        &self,
        binding: PlatformCredentialBinding,
        environment_id: String,
        environment_generation: u64,
        slots: Vec<CapabilitySlot>,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<Vec<(CapabilitySlot, CredentialPlaceholder)>, Status>> {
        let connect_timeout = self.connect_timeout;
        Box::pin(async move {
            tokio::time::timeout_at(deadline, async move {
                live(deadline)?;
                binding.validate()?;
                // The boot's own Ready, as its delegation will open with it.
                let ready = bridge::CredentialBridgeReady {
                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                    environment_id,
                    environment_generation,
                };
                let open = opening(&binding, ready)?;
                let client = authenticated_client(&binding, deadline, connect_timeout).await?;
                live(deadline)?;
                seed_placeholders::ask(&client, open, &slots).await
            })
            .await
            .map_err(|_| expired())?
        })
    }

    fn environment_bound_secrets(
        &self,
        binding: PlatformCredentialBinding,
        environment_id: String,
        environment_generation: u64,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<Option<codewire_access::PlatformBootRecord>, Status>> {
        let connect_timeout = self.connect_timeout;
        Box::pin(async move {
            tokio::time::timeout_at(deadline, async move {
                live(deadline)?;
                binding.validate()?;
                let ready = bridge::CredentialBridgeReady {
                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                    environment_id,
                    environment_generation,
                };
                let open = opening(&binding, ready)?;
                let client = authenticated_client(&binding, deadline, connect_timeout).await?;
                live(deadline)?;
                bound_secrets::ask(&client, open).await
            })
            .await
            .map_err(|_| expired())?
        })
    }
}

const CREDENTIAL_METADATA_PAGE_SIZE: i32 = 100;
const MAX_CREDENTIAL_METADATA_PAGES: usize = 10;

/// Whether the authenticated account has an active, unexpired GitHub OAuth
/// connection: the same facts the platform's delegation authority requires
/// before it authorizes GitHub for a launch. Reads metadata only.
async fn account_github_connected(client: &CodewireClient) -> Result<bool, Status> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| unavailable())?
        .as_secs();
    let mut page_token = String::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..MAX_CREDENTIAL_METADATA_PAGES {
        let response = client
            .list_credentials(codewire_client::ListCredentialsRequest {
                page_size: CREDENTIAL_METADATA_PAGE_SIZE,
                page_token,
                ..Default::default()
            })
            .await
            .map_err(client_error)?;
        if response.credentials.len() > CREDENTIAL_METADATA_PAGE_SIZE as usize {
            return Err(unavailable());
        }
        if response.credentials.iter().any(|credential| {
            credential.provider == "github"
                && credential.authentication_kind
                    == codewire_client::CredentialAuthenticationKind::Oauth
                && credential.status == codewire_client::CredentialStatus::Active
                && credential
                    .expires_at_unix
                    .is_none_or(|expires| expires > now)
        }) {
            return Ok(true);
        }
        if response.next_page_token.is_empty() {
            return Ok(false);
        }
        if !seen.insert(response.next_page_token.clone()) {
            return Err(unavailable());
        }
        page_token = response.next_page_token;
    }
    Err(unavailable())
}

fn opening(
    binding: &PlatformCredentialBinding,
    ready: bridge::CredentialBridgeReady,
) -> Result<CredentialDelegationOpen, Status> {
    let id = uuid::Uuid::parse_str(&ready.environment_id).map_err(|_| denied())?;
    if ready.protocol_version != CREDENTIAL_BRIDGE_PROTOCOL_VERSION
        || id.is_nil()
        || id.to_string() != ready.environment_id
        || ready.environment_generation == 0
        || ready.environment_generation > i64::MAX as u64
    {
        return Err(denied());
    }
    Ok(CredentialDelegationOpen {
        runtime: Some(public_bridge::CredentialBridgeOpen {
            protocol_version: ready.protocol_version,
            environment_id: ready.environment_id,
            environment_generation: ready.environment_generation,
            ..Default::default()
        })
        .into(),
        org_id: binding.selection.organization.clone(),
        selection_sha256: binding.selection_sha256.to_vec(),
        project_id: binding.selection.project_id.clone(),
        project_environment_id: binding.selection.project_environment_id.clone(),
        user_secrets: binding.selection.user_selected,
        organization_secrets: binding.selection.organization_selected,
        profile: binding
            .selection
            .profile
            .as_ref()
            .map(|(id, revision)| CredentialDelegationProfile {
                profile_id: id.clone(),
                profile_revision: *revision,
                ..Default::default()
            })
            .into(),
        ordinary_environment_keys: binding.selection.ordinary_keys.iter().cloned().collect(),
        reserved_environment_keys: binding.selection.reserved_keys.iter().cloned().collect(),
        front_door: binding.front_door,
        bound_secrets: binding
            .boot_record
            .as_ref()
            .map(bound_secrets::to_wire)
            .into(),
        ..Default::default()
    })
}

async fn authenticated_client(
    binding: &PlatformCredentialBinding,
    deadline: Instant,
    connect_timeout: Option<Duration>,
) -> Result<CodewireClient, Status> {
    live(deadline)?;
    validate_directory(&binding.config_directory)?;
    let entry_dir = config::servers::resolve_bound_server_dir(
        &binding.config_directory,
        &binding.server_url,
        &binding.selection.creator,
    )
    .map_err(|_| denied())?;
    validate_directory(&entry_dir)?;
    validate_file(&entry_dir.join("config.json"))?;
    let saved = config::load_platform_config(&entry_dir).map_err(|_| denied())?;
    if !config::same_server_url(&saved.server_url, &binding.server_url) {
        return Err(denied());
    }
    // Never derive an origin, directory, API key or organization from ambient
    // environment/defaults. Current default_org does not retarget a pinned VM.
    let path = config::oauth_credentials_path(&entry_dir);
    validate_file(&path)?;
    live(deadline)?;
    let http = confined_http(&binding.server_url, connect_timeout)?;
    let oauth = OAuthClient::for_server_url_with_http(&binding.server_url, http.clone())
        .map_err(client_error)?;
    // This is the existing normal saved OAuth reader and atomic refresh writer.
    // The explicit canonical owner-only directory is trusted host state, not a
    // guest path. Keep bounded metadata and deadline checks around its small
    // synchronous reads/writes; do not detach them and claim cancellation.
    let provider =
        RefreshingTokenProvider::from_store(oauth.clone(), FileCredentialStore::at(path))
            .map_err(|_| denied())?;
    live(deadline)?;
    let token = provider.token().await.map_err(client_error)?;
    live(deadline)?;
    if token.expose_secret().starts_with("cw_") {
        return Err(denied());
    }
    let user = oauth.userinfo(&token).await.map_err(|_| denied())?;
    live(deadline)?;
    if user.sub != binding.selection.creator {
        return Err(denied());
    }
    // Exactly the bearer used by UserInfo goes to the generated admission RPC.
    // A second refresh/login lookup cannot substitute another original user.
    // The server rechecks membership of Open's exact pinned organization.
    CodewireClient::with_http(
        ClientConfig::new(&binding.server_url).map_err(client_error)?,
        StaticTokenProvider::from_token(token),
        http,
    )
    .map_err(client_error)
}

fn confined_http(
    server: &str,
    connect_timeout: Option<Duration>,
) -> Result<reqwest::Client, Status> {
    // The binding records no pinned CA yet (#4121), so this trusts what an
    // unpinned ClientConfig trusts.
    let builder = ClientConfig::new(server)
        .map_err(|_| denied())?
        .http_client_builder()
        .map_err(|_| unavailable())?
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    let builder = match connect_timeout {
        Some(timeout) => builder.connect_timeout(timeout),
        None => builder,
    };
    let builder = if url::Url::parse(server).map_err(|_| denied())?.scheme() == "http" {
        builder.http2_prior_knowledge()
    } else {
        builder
    };
    builder.build().map_err(|_| unavailable())
}

fn validate_directory(path: &Path) -> Result<(), Status> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| denied())?;
    if !path.is_absolute()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
        || std::fs::canonicalize(path).map_err(|_| denied())? != path
    {
        return Err(denied());
    }
    Ok(())
}

fn validate_file(path: &Path) -> Result<(), Status> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| denied())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_AUTH_FILE_BYTES
        || std::fs::canonicalize(path).map_err(|_| denied())? != path
    {
        return Err(denied());
    }
    Ok(())
}

// Private generic seam keeps synthetic relay tests on the real single-owner
// loop; production uses only the existing generated client stream.
trait Upstream: Send + 'static {
    fn send(
        &mut self,
        request: DelegateCredentialsRequest,
    ) -> impl Future<Output = Result<(), Status>> + Send;
    fn receive(
        &mut self,
    ) -> impl Future<Output = Result<Option<DelegateCredentialsResponse>, Status>> + Send;
}

impl Upstream for CredentialDelegationStream {
    async fn send(&mut self, request: DelegateCredentialsRequest) -> Result<(), Status> {
        CredentialDelegationStream::send(self, request)
            .await
            .map_err(|error| client_error(error.into()))
    }

    async fn receive(&mut self) -> Result<Option<DelegateCredentialsResponse>, Status> {
        let response = self
            .message::<DelegateCredentialsResponse>()
            .await
            .map_err(|error| client_error(error.into()))?;
        response
            .map(|message| {
                if message.bytes().len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES + 8 {
                    return Err(denied());
                }
                Ok(message.to_owned_message())
            })
            .transpose()
    }
}

/// Keepalives of one admitted stream: when the next is due, and whether one
/// still waits for its answer. A second is never sent before that answer.
struct Keepalive {
    due: Instant,
    pending: bool,
}

/// `keepalive` is the admitted server's `accepts_keepalive`; an older server
/// ends a stream that carries one, so none is sent to it.
fn relay(
    upstream: impl Upstream,
    keepalive: bool,
    input: PlatformCredentialInput,
) -> PlatformCredentialOutput {
    let keepalive = keepalive.then(|| Keepalive {
        due: Instant::now() + KEEPALIVE_IDLE,
        pending: false,
    });
    Box::pin(stream::try_unfold(
        (upstream, input, keepalive),
        |(mut upstream, mut input, mut keepalive)| async move {
            loop {
                let due = keepalive
                    .as_ref()
                    .filter(|keepalive| !keepalive.pending)
                    .map(|keepalive| keepalive.due);
                tokio::select! {
                    next = upstream.receive() => {
                        let Some(response) = next? else { return Ok(None); };
                        if matches!(
                            response.output,
                            Some(delegate_credentials_response::Output::Keepalive(_))
                        ) {
                            // Only the answer to the one keepalive sent.
                            match keepalive.as_mut() {
                                Some(keepalive) if keepalive.pending => {
                                    keepalive.pending = false;
                                    continue;
                                }
                                _ => return Err(denied()),
                            }
                        }
                        return Ok(Some((decode(response)?, (upstream, input, keepalive))));
                    }
                    next = input.next() => {
                        let Some(request) = next else { return Ok(None); };
                        let request = encode(request.map_err(|_| unavailable())?)?;
                        send(&mut upstream, request).await?;
                        if let Some(keepalive) = keepalive.as_mut() {
                            keepalive.due = Instant::now() + KEEPALIVE_IDLE;
                        }
                    }
                    () = sleep_until_some(due) => {
                        send(&mut upstream, keepalive_request()).await?;
                        if let Some(keepalive) = keepalive.as_mut() {
                            keepalive.pending = true;
                            keepalive.due = Instant::now() + KEEPALIVE_IDLE;
                        }
                    }
                }
            }
        },
    ))
}

async fn send(
    upstream: &mut impl Upstream,
    request: DelegateCredentialsRequest,
) -> Result<(), Status> {
    tokio::time::timeout(SEND_TIMEOUT, upstream.send(request))
        .await
        .map_err(|_| unavailable())?
}

async fn sleep_until_some(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

fn keepalive_request() -> DelegateCredentialsRequest {
    DelegateCredentialsRequest {
        input: Some(delegate_credentials_request::Input::Keepalive(
            Box::default(),
        )),
        ..Default::default()
    }
}

fn encode(
    frame: bridge::CredentialBridgeGuestMessage,
) -> Result<DelegateCredentialsRequest, Status> {
    // A front-door session's frames are unknown frames on a delegation.
    if frame.payload.is_none()
        || matches!(
            frame.payload,
            Some(bridge::credential_bridge_guest_message::Payload::Ready(_))
        )
        || frame
            .payload
            .as_ref()
            .is_some_and(|payload| payload.is_front_door())
        || frame.encoded_len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
    {
        return Err(denied());
    }
    let public =
        public_bridge::CredentialBridgeGuestMessage::decode_from_slice(&frame.encode_to_vec())
            .map_err(|_| denied())?;
    Ok(DelegateCredentialsRequest {
        input: Some(delegate_credentials_request::Input::Frame(Box::new(public))),
        ..Default::default()
    })
}

fn decode(
    response: DelegateCredentialsResponse,
) -> Result<bridge::CredentialBridgeHostMessage, Status> {
    let Some(delegate_credentials_response::Output::Frame(frame)) = response.output else {
        return Err(denied());
    };
    if frame.payload.is_none()
        || matches!(
            frame.payload,
            Some(public_bridge::credential_bridge_host_message::Payload::Open(_))
        )
        || frame.encoded_len() as usize > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
    {
        return Err(denied());
    }
    let frame = bridge::CredentialBridgeHostMessage::decode(frame.encode_to_vec().as_slice())
        .map_err(|_| denied())?;
    // A front-door session's frames are unknown frames on a delegation.
    if frame
        .payload
        .as_ref()
        .is_some_and(|payload| payload.is_front_door())
    {
        return Err(denied());
    }
    Ok(frame)
}

fn send_timeout() -> Duration {
    SEND_TIMEOUT
}

fn live(deadline: Instant) -> Result<(), Status> {
    if Instant::now() >= deadline {
        Err(expired())
    } else {
        Ok(())
    }
}

fn client_error(error: ClientError) -> Status {
    match error.code() {
        codewire_client::ErrorCode::Unauthenticated
        | codewire_client::ErrorCode::PermissionDenied => denied(),
        codewire_client::ErrorCode::DeadlineExceeded => expired(),
        _ => unavailable(),
    }
}

fn denied() -> Status {
    Status::permission_denied("native platform credential authority denied")
}
fn unavailable() -> Status {
    Status::unavailable("native platform credential transport unavailable")
}
fn expired() -> Status {
    Status::deadline_exceeded("native platform credential setup expired")
}

#[cfg(test)]
mod tests;
