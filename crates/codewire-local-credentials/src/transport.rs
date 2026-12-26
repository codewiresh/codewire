use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio_stream::{Stream, StreamExt as _, wrappers::UnixListenerStream};
use tonic::transport::{Channel, Endpoint};

#[cfg(unix)]
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _,
};

use codewire_protected_store::ProtectedStoreError;

use crate::{LocalCredentialError, ensure_private_root, validate_private_parent};

// Bump this for every change an older authority lacks, including behavior or
// provider-catalog changes that leave the wire layout intact, with its
// AUTHORITY_PROTOCOL_CHANGES row. An older authority in the range keeps
// serving until a boot command finds no local VM running and replaces it.
pub(crate) const AUTHORITY_PROTOCOL_VERSION: u32 = 42;
/// The oldest authority protocol this cw works with (v0.3.388's). A running
/// authority in [minimum, current] keeps serving after a cw update.
pub(crate) const MINIMUM_AUTHORITY_PROTOCOL_VERSION: u32 = 15;
/// What each authority protocol after the minimum changed, oldest first.
/// Every protocol in (minimum, current] needs a row, so a bump says what an
/// older authority lacks; its test enforces that.
#[cfg(test)]
const AUTHORITY_PROTOCOL_CHANGES: &[(u32, &str)] = &[
    (
        16,
        "EvaluateEnvironmentGrants answers a platform environment's GitHub question (#2850)",
    ),
    (
        17,
        "admits and leases a Claude sign-in, and EvaluateEnvironmentGrants names the Anthropic grant's kind (#4714)",
    ),
    (
        18,
        "keeps a default profile: SetDefaultAccessProfile, is_default on every profile read, and the default cannot be deleted (#4717)",
    ),
    (
        19,
        "GetEnvironmentCredentialPlaceholders gives a boot its credential placeholders, and placeholders derive from the binding's profile revision (#3999)",
    ),
    (
        20,
        "EnsureEnvironmentBroker carries the network policy's answer for GitHub, and the broker refuses the managed GitHub credential when it is no (#4926)",
    ),
    (
        21,
        "admits a Claude subscription token, with its shape checked and a one-year expiry (#4945)",
    ),
    (
        22,
        "EnsureEnvironmentBroker carries a boot's secrets, held in memory and handed to each broker on an inherited descriptor (#3999)",
    ),
    (
        23,
        "ProbeProtectedStore writes and deletes a canary in the store before a provider sign-in (#4826)",
    ),
    (
        24,
        "RevokeCredentialAtProvider revokes, then asks a Codex sign-in's provider through a confined executor (#4717)",
    ),
    (
        25,
        "a credential's name is unique per provider (store schema 7), and a new name may not start with a provider id and / (#4928)",
    ),
    (
        26,
        "a credential child sends a refresh's bundle in Commit and the authority stages it, so the child only reads its store (#5539)",
    ),
    (
        27,
        "EnsureEnvironmentBroker carries the bound hosts the network policy allows by rule, and the broker forwards a request without a placeholder only to one of them (#5555)",
    ),
    (
        28,
        "DelegateFrontDoor joins a platform-delegated broker's front-door session to its admitted delegation (#4909)",
    ),
    (
        29,
        "an add's store write and the store probe hold no database lock, so a frozen keyring never stalls another request (#5413)",
    ),
    (
        30,
        "rotation, deletion, the journal's reconcile and refresh admission, abort and promotion run on their own connection, so a frozen keyring inside one never stalls a revoke, a listing or a lease (#5413)",
    ),
    (
        31,
        "a workload secret's set, delete and a launch's projection run on the material connection, and listing and rename show only ready secrets, so a frozen keyring never stalls a secrets listing or another VM's launch (#5413)",
    ),
    (
        32,
        "RateLimitCredentialRefresh and RateLimitRepositoryCredentialRefresh close a started refresh the provider rate-limited with its wait, and a refresh during that wait is refused as rate-limited with the seconds left (#4975)",
    ),
    (
        33,
        "the repository and provider revocation executors receive their one value in their lease and open no store (#4984)",
    ),
    (
        34,
        "DeleteCredential.revoke_first revokes and deletes as one step that the store refuses before any change while a profile or a local VM's profile revision selects the credential (#6128)",
    ),
    (
        35,
        "GetEnvironmentCredentialPlaceholders with platform asks the platform for a platform boot's seed placeholders (#4001)",
    ),
    (
        36,
        "admits and leases an Antigravity sign-in, and revokes an active Google OAuth credential at Google (#6555)",
    ),
    (
        37,
        "a workload secret's set carries its binding, plain, and an empty value for a change that needs none, and its metadata the binding (#4003)",
    ),
    (
        38,
        "RecordBootBoundSecrets gives a local VM's boot its bound secrets' record, a projection keeps a placeholder for one recorded bound and made plain since, and a broker leases a recorded secret on its channel (#4003)",
    ),
    (
        39,
        "GetPlatformBootBoundSecrets asks the platform for a platform boot's sealed record of its platform sources' bound secrets, and a platform binding carries that record to its delegation (#4003)",
    ),
    (
        40,
        "secret project environments (store schema 9): environment CRUD, environment-scoped workload secrets, and optional project_environment_id on projections and platform bindings (#6314)",
    ),
    (
        41,
        "host-bound generic bearer and HTTP Basic credentials (store schema 10): AddBoundCredential, bound_binding on Credential, and bound/<id> entries in access profiles (#5043)",
    ),
    (
        42,
        "local VM host-bound credential runtime interception: EvaluateEnvironmentBoundCredentials on the authority and GetBoundCredentialGrants / LeaseBoundCredential on the broker lease channel (#5043)",
    ),
];
const _: () = assert!(MINIMUM_AUTHORITY_PROTOCOL_VERSION <= AUTHORITY_PROTOCOL_VERSION);

/// An authority capability newer than the minimum protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityFeature {
    /// `EvaluateEnvironmentGrants` with `platform`: whether a platform
    /// environment's creator has GitHub connected. An older authority ignores
    /// the field and evaluates a local binding instead.
    PlatformGithub,
    /// A Claude sign-in: stored, leased as Claude Code's login and named in
    /// the Anthropic grant. An older authority refuses to store one.
    ClaudeSignIn,
    /// The store's default profile: set, read and kept from deletion. An
    /// older authority has no default.
    DefaultProfile,
    /// `GetEnvironmentCredentialPlaceholders`, for a boot that intercepts its
    /// agent hosts. An older authority has no such call, and derives its
    /// leases' placeholders from the VM generation.
    CredentialPlaceholders,
    /// `EnsureEnvironmentBroker` with the network policy's answer for
    /// GitHub: the broker it starts refuses the managed GitHub credential
    /// when the answer is no. An older authority ignores the field and
    /// serves GitHub whatever the policy says.
    NetworkPolicyGithub,
    /// A Claude subscription token, stored with a one-year expiry. An older
    /// authority refuses to store one.
    ClaudeToken,
    /// `EnsureEnvironmentBroker.boot_secrets`, carried to each broker on an
    /// inherited descriptor (#3999). An older authority drops them, and its
    /// brokers could never pair with the front door.
    BootSecrets,
    /// `ProbeProtectedStore`: whether the store accepts a write now, asked
    /// before a provider sign-in. An older authority answers Unimplemented.
    StoreProbe,
    /// `RevokeCredentialAtProvider`: a revoke that also asks the credential's
    /// provider (#4717). An older authority only revokes in Codewire.
    ProviderRevocation,
    /// A credential's name is unique per provider, not across providers
    /// (#4928): a Claude sign-in and a Codex sign-in may share one. An older
    /// authority refuses the second name, and accepts a new name starting
    /// with a provider id and `/`.
    NamesPerProvider,
    /// `EnsureEnvironmentBroker.network_policy_allowed_hosts`: the broker
    /// it starts forwards a front-door request carrying no placeholder only
    /// to a host the policy allows by rule (#5555). An older authority
    /// ignores the field and forwards every such request.
    NetworkPolicyHosts,
    /// `DelegateFrontDoor`: a platform-delegated broker's front-door session,
    /// joined to its admitted delegation (#4909). An older authority answers
    /// Unimplemented, and its platform boots don't intercept.
    FrontDoorDelegation,
    /// `DeleteCredential.revoke_first`: the store refuses a delete that a
    /// profile or a local VM's profile revision blocks before it revokes
    /// anything (#6128). An older authority ignores the field.
    DeleteGate,
    /// `GetEnvironmentCredentialPlaceholders.platform`: a platform boot's
    /// seed placeholders, asked of the platform (#4001). An older authority
    /// ignores the field and evaluates a local binding instead, so it is
    /// never asked, and the boot falls back as for a refused call.
    PlatformCredentialPlaceholders,
    /// An Antigravity sign-in (`google` OAuth): stored, leased as a
    /// placeholder-only Antigravity login, and revoked at Google (#6555).
    AntigravitySignIn,
    /// A workload secret's binding: set, kept by a new value, listed, and
    /// an empty value for a change that needs none (#4003). An older
    /// authority ignores the binding and stores the value plain, so it is
    /// never asked.
    SecretBindings,
    /// `RecordBootBoundSecrets`, the boot record it carries to each broker
    /// and projection, and a broker's bound-secret grants and leases (#4003).
    /// An older authority has no such call, so a boot can't record its bound
    /// secrets and is refused.
    BootBoundSecrets,
    /// `GetPlatformBootBoundSecrets`, and the platform record a binding
    /// carries to its delegation (#4003). An older authority has no such
    /// call and drops the record, so its platform boots record nothing.
    PlatformBootBoundSecrets,
    /// Secret project environments and their scoped workload secrets (#6314).
    /// An older authority lacks these RPCs and drops `project_environment_id`
    /// on bindings.
    SecretProjectEnvironments,
    /// Host-bound generic bearer and HTTP Basic credentials (#5043):
    /// `AddBoundCredential`, `bound_binding` on `Credential`, and `bound/<id>`
    /// entries in local access profiles. An older authority lacks this RPC
    /// and rejects `bound/<id>` profile slots.
    BoundCredentials,
    /// Local VM runtime wiring for generic host-bound credentials (#5043):
    /// `EvaluateEnvironmentBoundCredentials` on the authority plus
    /// `GetBoundCredentialGrants` and `LeaseBoundCredential` on the broker
    /// lease channel. An older authority cannot intercept bound credential
    /// hosts for local VMs.
    BoundCredentialInterception,
}

impl AuthorityFeature {
    pub const ALL: [Self; 21] = [
        Self::PlatformGithub,
        Self::ClaudeSignIn,
        Self::DefaultProfile,
        Self::CredentialPlaceholders,
        Self::NetworkPolicyGithub,
        Self::ClaudeToken,
        Self::BootSecrets,
        Self::StoreProbe,
        Self::ProviderRevocation,
        Self::NamesPerProvider,
        Self::NetworkPolicyHosts,
        Self::FrontDoorDelegation,
        Self::DeleteGate,
        Self::PlatformCredentialPlaceholders,
        Self::AntigravitySignIn,
        Self::SecretBindings,
        Self::BootBoundSecrets,
        Self::PlatformBootBoundSecrets,
        Self::SecretProjectEnvironments,
        Self::BoundCredentials,
        Self::BoundCredentialInterception,
    ];

    /// The protocol that introduced it.
    pub const fn since(self) -> u32 {
        match self {
            Self::PlatformGithub => 16,
            Self::ClaudeSignIn => 17,
            Self::DefaultProfile => 18,
            Self::CredentialPlaceholders => 19,
            Self::NetworkPolicyGithub => 20,
            Self::ClaudeToken => 21,
            Self::BootSecrets => 22,
            Self::StoreProbe => 23,
            Self::ProviderRevocation => 24,
            Self::NamesPerProvider => 25,
            Self::NetworkPolicyHosts => 27,
            Self::FrontDoorDelegation => 28,
            Self::DeleteGate => 34,
            Self::PlatformCredentialPlaceholders => 35,
            Self::AntigravitySignIn => 36,
            Self::SecretBindings => 37,
            Self::BootBoundSecrets => 38,
            Self::PlatformBootBoundSecrets => 39,
            Self::SecretProjectEnvironments => 40,
            Self::BoundCredentials => 41,
            Self::BoundCredentialInterception => 42,
        }
    }

    /// Whether an authority reporting `protocol` serves it.
    pub const fn served_by(self, protocol: u32) -> bool {
        protocol >= self.since()
    }
}
const AUTHORITY_SOCKET_FILE: &str = "authority.sock";
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A call that may reach the protected store waits past the store's own
/// bound (120 s for Secret Service, twice for a timed-out write and its
/// rollback), so the authority's definite answer always arrives first
/// (#5271).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(255);
/// The authority's info, which every client asks for first, so a hung
/// authority is caught at once rather than after a store bound.
pub(crate) const INFO_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound for `ShutdownAuthority` so a wedged authority never stalls a restart
/// for the full store request timeout.
pub(crate) const SHUTDOWN_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Handshake and initial `GetAuthorityInfo` bounds used when probing an
/// authority endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeTimeouts {
    pub connect: Duration,
    pub info: Duration,
}

impl ProbeTimeouts {
    pub const DEFAULT: Self = Self {
        connect: CONNECT_TIMEOUT,
        info: INFO_REQUEST_TIMEOUT,
    };

    pub(crate) fn clamp(self, max: Duration) -> Self {
        Self {
            connect: self.connect.min(max),
            info: self.info.min(max),
        }
    }
}

/// The longest Unix socket path the kernel accepts, excluding the NUL.
#[cfg(target_os = "macos")]
pub const MAXIMUM_SOCKET_PATH_BYTES: usize = 103;
#[cfg(not(target_os = "macos"))]
pub const MAXIMUM_SOCKET_PATH_BYTES: usize = 107;

#[derive(Clone, Debug)]
pub struct AuthorityRuntimeConfig {
    /// The credential root: the authority's private state under HOME.
    pub root: PathBuf,
    pub executable: PathBuf,
    /// The short private directory that holds the authority's sockets (its
    /// endpoint and each repository SSH runtime), outside HOME so their paths
    /// fit the kernel's bound for any HOME (#2745). The caller prepares it.
    pub socket_dir: PathBuf,
}

impl AuthorityRuntimeConfig {
    pub fn socket(&self) -> PathBuf {
        self.socket_dir.join(AUTHORITY_SOCKET_FILE)
    }

    /// Where an authority from a cw before #2745 listens, inside the
    /// credential root, and where a supervisor from before #2735 (v0.3.388)
    /// dials it. A client still uses a compatible one that is running there;
    /// a new authority replaces the dead endpoint and listens there too.
    pub fn legacy_socket(&self) -> PathBuf {
        self.root.join(AUTHORITY_SOCKET_FILE)
    }

    pub fn validate(&self) -> Result<(), AuthorityRuntimeError> {
        if !self.root.is_absolute()
            || !self.executable.is_absolute()
            || !self.socket_dir.is_absolute()
        {
            return Err(AuthorityRuntimeError::InvalidConfiguration);
        }
        check_socket_path(&self.socket())?;
        let executable = fs::canonicalize(&self.executable)
            .map_err(|_| AuthorityRuntimeError::InvalidConfiguration)?;
        if executable != self.executable {
            return Err(AuthorityRuntimeError::InvalidConfiguration);
        }
        Ok(())
    }

    pub(crate) fn prepare_root(&self) -> Result<(), AuthorityRuntimeError> {
        self.validate()?;
        if !self.root.exists() {
            #[cfg(not(unix))]
            return Err(AuthorityRuntimeError::UnsupportedPlatform);

            #[cfg(unix)]
            {
                let parent = self
                    .root
                    .parent()
                    .ok_or(AuthorityRuntimeError::InvalidPrivatePath)?;
                if !parent.exists() {
                    ensure_private_root(parent).map_err(AuthorityRuntimeError::Credential)?;
                }
                validate_private_parent(&self.root).map_err(AuthorityRuntimeError::Credential)?;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder
                    .create(&self.root)
                    .map_err(|_| AuthorityRuntimeError::InvalidPrivatePath)?;
            }
        }
        ensure_private_root(&self.root).map_err(AuthorityRuntimeError::Credential)
    }
}

/// Refuses a socket path the kernel cannot bind, naming it, its length and
/// the limit.
pub fn check_socket_path(path: &Path) -> Result<(), AuthorityRuntimeError> {
    let length = path.as_os_str().len();
    if length > MAXIMUM_SOCKET_PATH_BYTES {
        return Err(AuthorityRuntimeError::SocketPathTooLong {
            path: path.to_owned(),
            length,
            limit: MAXIMUM_SOCKET_PATH_BYTES,
        });
    }
    Ok(())
}

/// The socket directory must be this user's private directory: a real
/// directory, mode 0700, at its canonical path.
#[cfg(unix)]
pub(crate) fn validate_socket_dir(directory: &Path) -> Result<(), AuthorityRuntimeError> {
    let metadata =
        fs::symlink_metadata(directory).map_err(|_| AuthorityRuntimeError::InvalidPrivatePath)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != current_uid()
        || metadata.mode() & 0o7777 != 0o700
        || fs::canonicalize(directory).map_err(|_| AuthorityRuntimeError::InvalidPrivatePath)?
            != directory
    {
        return Err(AuthorityRuntimeError::InvalidPrivatePath);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SocketIdentity {
    device: u64,
    inode: u64,
    uid: u32,
}

impl SocketIdentity {
    pub(crate) fn capture_if_present(path: &Path) -> Result<Option<Self>, AuthorityRuntimeError> {
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(AuthorityRuntimeError::UnsupportedPlatform)
        }

        #[cfg(unix)]
        {
            let metadata = match fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(AuthorityRuntimeError::InvalidPrivateSocket),
            };
            let identity = Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                uid: metadata.uid(),
            };
            if !metadata.file_type().is_socket()
                || metadata.file_type().is_symlink()
                || metadata.uid() != current_uid()
                || metadata.mode() & 0o7777 != 0o600
            {
                return Err(AuthorityRuntimeError::InvalidPrivateSocket);
            }
            Ok(Some(identity))
        }
    }

    fn capture(path: &Path) -> Result<Self, AuthorityRuntimeError> {
        Self::capture_if_present(path)?.ok_or(AuthorityRuntimeError::InvalidPrivateSocket)
    }

    fn revalidate(&self, path: &Path) -> Result<(), AuthorityRuntimeError> {
        if &Self::capture(path)? == self {
            Ok(())
        } else {
            Err(AuthorityRuntimeError::InvalidPrivateSocket)
        }
    }
}

/// Staging filename in the already-validated private socket directory. Always
/// at most as long as [`AUTHORITY_SOCKET_FILE`] (14 bytes), so it fits
/// [`MAXIMUM_SOCKET_PATH_BYTES`] whenever the target socket path does.
fn staging_socket_name(pid: u32) -> String {
    format!(".a{pid:x}.tmp")
}

/// Bind a Unix listener at `target` without ever publishing a socket whose
/// permissions are wider than `0o600`.
///
/// `UnixListener::bind` creates the socket with `0o777 & ~umask` (typically
/// `0o700` under `umask 0o077`), leaving a window before `chmod(0o600)` where a
/// concurrent client checking [`SocketIdentity::capture`] observes an invalid
/// mode. Staging in the same validated `0o700` directory, setting `0o600`,
/// validating, and atomically renaming into `target` eliminates both that mode
/// race and any `NotFound` gap when replacing a stale socket.
#[cfg(unix)]
fn bind_private_socket(
    target: &Path,
) -> Result<(UnixListener, SocketIdentity), AuthorityRuntimeError> {
    let parent = target
        .parent()
        .ok_or(AuthorityRuntimeError::InvalidPrivatePath)?;
    let staging = parent.join(staging_socket_name(std::process::id()));
    match fs::symlink_metadata(&staging) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket()
                || metadata.file_type().is_symlink()
                || metadata.uid() != current_uid()
            {
                return Err(AuthorityRuntimeError::InvalidPrivateSocket);
            }
            fs::remove_file(&staging).map_err(|_| AuthorityRuntimeError::InvalidPrivateSocket)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(AuthorityRuntimeError::InvalidPrivateSocket),
    }
    let listener = UnixListener::bind(&staging).map_err(|source| AuthorityRuntimeError::Bind {
        path: target.to_owned(),
        source,
    })?;
    let publish = (|| {
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o600))
            .map_err(|_| AuthorityRuntimeError::InvalidPrivateSocket)?;
        let identity = SocketIdentity::capture(&staging)?;
        // Never overwrite a non-socket, symlink, foreign-owned, or non-0600 entry.
        let _ = SocketIdentity::capture_if_present(target)?;
        fs::rename(&staging, target).map_err(|_| AuthorityRuntimeError::InvalidPrivateSocket)?;
        identity.revalidate(target)?;
        Ok(identity)
    })();
    match publish {
        Ok(identity) => Ok((listener, identity)),
        Err(error) => {
            let _ = fs::remove_file(&staging);
            Err(error)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundSockets {
    primary: SocketIdentity,
    legacy: Option<SocketIdentity>,
}

pub(crate) fn bind_owner_only(
    config: &AuthorityRuntimeConfig,
) -> Result<
    (
        impl Stream<Item = Result<UnixStream, io::Error>> + Send + 'static,
        BoundSockets,
    ),
    AuthorityRuntimeError,
> {
    bind_owner_only_for_uid(config, current_uid())
}

pub(crate) fn bind_owner_only_for_uid(
    config: &AuthorityRuntimeConfig,
    uid: u32,
) -> Result<
    (
        impl Stream<Item = Result<UnixStream, io::Error>> + Send + 'static,
        BoundSockets,
    ),
    AuthorityRuntimeError,
> {
    config.prepare_root()?;
    validate_socket_dir(&config.socket_dir)?;
    let socket = config.socket();
    let legacy = config.legacy_socket();
    // The caller holds the singleton lock, so no authority is live at either
    // endpoint. Validate any existing entry before touching anything so an
    // invalid file, symlink, foreign owner, or non-0600 mode fails closed.
    let _ = SocketIdentity::capture_if_present(&socket)?;
    if legacy != socket
        && SocketIdentity::capture_if_present(&legacy)?.is_some()
        && check_socket_path(&legacy).is_err()
    {
        fs::remove_file(&legacy).map_err(|_| AuthorityRuntimeError::InvalidPrivateSocket)?;
    }
    let (listener, primary) = bind_private_socket(&socket)?;
    // A supervisor from before #2735 (v0.3.388's) dials the credential root's
    // own socket, and it keeps serving its VMs after a cw update: listen
    // there too, so they keep their credentials when this cw's authority
    // replaces theirs. A root whose path is too long never had one there.
    let (legacy_listener, legacy_identity) = match (legacy != socket
        && check_socket_path(&legacy).is_ok())
    .then(|| bind_private_socket(&legacy).ok())
    .flatten()
    {
        Some((listener, identity)) => (Some(listener), Some(identity)),
        None => (None, None),
    };
    let accepted = futures::stream::select(
        UnixListenerStream::new(listener),
        futures::StreamExt::flatten(futures::stream::iter(
            legacy_listener.map(UnixListenerStream::new),
        )),
    );
    let incoming = accepted.filter_map(move |result| match result {
        Ok(stream) => match stream.peer_cred() {
            Ok(credential) if credential.uid() == uid => Some(Ok(stream)),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        },
        Err(error) => Some(Err(error)),
    });
    Ok((
        incoming,
        BoundSockets {
            primary,
            legacy: legacy_identity,
        },
    ))
}

pub(crate) async fn connect_owner_only(
    config: &AuthorityRuntimeConfig,
) -> Result<Channel, AuthorityRuntimeError> {
    connect_owner_only_with_timeout(config, REQUEST_TIMEOUT).await
}

pub(crate) async fn connect_owner_only_for_identity_with_timeouts(
    config: &AuthorityRuntimeConfig,
    identity: SocketIdentity,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Channel, AuthorityRuntimeError> {
    config.validate()?;
    connect_with_connector(
        connector_for_identity(config.socket(), identity, connect_timeout),
        connect_timeout,
        request_timeout,
    )
    .await
}

/// A channel whose calls may each run for `timeout`. Control calls use the
/// store-bounded default; repository preparation runs git first and needs
/// longer.
pub(crate) async fn connect_owner_only_with_timeout(
    config: &AuthorityRuntimeConfig,
    timeout: Duration,
) -> Result<Channel, AuthorityRuntimeError> {
    let connector = owner_only_connector(config)?;
    connect_with_connector(connector, CONNECT_TIMEOUT, timeout).await
}

async fn connect_with_connector<C>(
    connector: C,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Channel, AuthorityRuntimeError>
where
    C: tower::Service<
            http::Uri,
            Response = TokioIo<UnixStream>,
            Error = io::Error,
            Future: Send + 'static,
        > + Clone
        + Send
        + 'static,
{
    tokio::time::timeout(
        connect_timeout,
        Endpoint::from_static("http://codewire-local-credential-authority")
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .connect_with_connector(connector),
    )
    .await
    .map_err(|_| AuthorityRuntimeError::TimedOut)?
    .map_err(|_| AuthorityRuntimeError::Connect)
}

pub(crate) fn owner_only_connector(
    config: &AuthorityRuntimeConfig,
) -> Result<
    impl tower::Service<
        http::Uri,
        Response = TokioIo<UnixStream>,
        Error = io::Error,
        Future: Send + 'static,
    > + Clone
    + Send
    + 'static,
    AuthorityRuntimeError,
> {
    config.validate()?;
    let socket = config.socket();
    let identity = SocketIdentity::capture(&socket)?;
    Ok(connector_for_identity(socket, identity, CONNECT_TIMEOUT))
}

fn connector_for_identity(
    socket: PathBuf,
    identity: SocketIdentity,
    connect_timeout: Duration,
) -> impl tower::Service<
    http::Uri,
    Response = TokioIo<UnixStream>,
    Error = io::Error,
    Future: Send + 'static,
> + Clone
+ Send
+ 'static {
    tower::service_fn(move |_| {
        let socket = socket.clone();
        let identity = identity.clone();
        async move {
            let stream = tokio::time::timeout(connect_timeout, UnixStream::connect(&socket))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Unix connect timeout"))??;
            identity
                .revalidate(&socket)
                .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "socket changed"))?;
            if stream.peer_cred()?.uid() != current_uid() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Unix peer user mismatch",
                ));
            }
            Ok::<_, io::Error>(TokioIo::new(stream))
        }
    })
}

pub(crate) fn remove_bound_socket(
    config: &AuthorityRuntimeConfig,
    bound: &BoundSockets,
) -> Result<(), AuthorityRuntimeError> {
    let remove_one = |path: PathBuf, identity: &SocketIdentity| {
        identity.revalidate(&path)?;
        fs::remove_file(path).map_err(|_| AuthorityRuntimeError::InvalidPrivateSocket)
    };
    let primary = remove_one(config.socket(), &bound.primary);
    let legacy = match &bound.legacy {
        Some(identity) => remove_one(config.legacy_socket(), identity),
        None => Ok(()),
    };
    primary.and(legacy)
}

/// A starting authority that cannot use its protected store exits with one
/// of these bases plus the store error's index: 80 when it refused to move
/// values to a newly configured store, 90 when its own store failed while
/// opening (for example a locked keychain). The detached authority has no
/// diagnostic stream, so its starter decodes the reason.
const STORE_SWITCH_EXIT_BASE: i32 = 80;
const STORE_OPEN_EXIT_BASE: i32 = 90;
const STORE_ERRORS: [ProtectedStoreError; 10] = [
    ProtectedStoreError::InvalidEntryId,
    ProtectedStoreError::EmptyValue,
    ProtectedStoreError::ValueTooLarge,
    ProtectedStoreError::AccessDenied,
    ProtectedStoreError::Unavailable,
    ProtectedStoreError::TimedOut,
    ProtectedStoreError::AmbiguousEntry,
    ProtectedStoreError::CorruptEntry,
    ProtectedStoreError::UnsupportedPlatform,
    ProtectedStoreError::KeychainMissing,
];

/// The process exit status for an authority that failed to start.
pub fn authority_exit_code(error: &AuthorityRuntimeError) -> Option<i32> {
    let (base, error) = match error {
        AuthorityRuntimeError::Credential(LocalCredentialError::ProtectedStoreSwitch(error)) => {
            (STORE_SWITCH_EXIT_BASE, error)
        }
        AuthorityRuntimeError::Credential(LocalCredentialError::ProtectedStore(error)) => {
            (STORE_OPEN_EXIT_BASE, error)
        }
        _ => return None,
    };
    STORE_ERRORS
        .iter()
        .position(|candidate| candidate == error)
        .map(|index| base + index as i32)
}

/// The start failure an authority reported through its exit status. Both
/// kinds happen only after it holds the singleton lock, so they are final.
pub(crate) fn store_error_from_exit_status(
    status: std::process::ExitStatus,
) -> Option<LocalCredentialError> {
    let code = status.code()?;
    let (base, wrap): (i32, fn(ProtectedStoreError) -> LocalCredentialError) =
        if code >= STORE_OPEN_EXIT_BASE {
            (STORE_OPEN_EXIT_BASE, LocalCredentialError::ProtectedStore)
        } else {
            (
                STORE_SWITCH_EXIT_BASE,
                LocalCredentialError::ProtectedStoreSwitch,
            )
        };
    let index = usize::try_from(code.checked_sub(base)?).ok()?;
    STORE_ERRORS.get(index).copied().map(wrap)
}

pub(crate) fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[derive(Debug, Error)]
pub enum AuthorityRuntimeError {
    #[error("local credential authority configuration is invalid")]
    InvalidConfiguration,
    #[error("local credential authority private path is invalid")]
    InvalidPrivatePath,
    #[error("local credential authority private socket is invalid")]
    InvalidPrivateSocket,
    #[error(
        "local credential authority root has both {} and {}; refusing to migrate automatically",
        legacy.display(),
        current.display()
    )]
    ConflictingLogDirectory { legacy: PathBuf, current: PathBuf },
    #[error(
        "the local credential authority socket path {} is {length} bytes; the limit is {limit}",
        path.display()
    )]
    SocketPathTooLong {
        path: PathBuf,
        length: usize,
        limit: usize,
    },
    #[error("could not bind the local credential authority socket {}: {source}", path.display())]
    Bind { path: PathBuf, source: io::Error },
    #[error("local credential authority is unsupported on this platform")]
    UnsupportedPlatform,
    #[error("connect to local credential authority failed")]
    Connect,
    #[error("local credential authority did not respond in time")]
    TimedOut,
    #[error("spawn local credential authority failed")]
    Spawn,
    #[error("local credential authority did not become ready")]
    StartTimeout,
    #[error("local credential authority protocol is incompatible")]
    ProtocolMismatch,
    #[error("local credential authority process is not confined")]
    ProcessNotConfined,
    #[error("local credential authority server failed")]
    Serve,
    #[error(transparent)]
    Credential(#[from] LocalCredentialError),
}

#[cfg(test)]
mod exit_status_tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    #[test]
    fn store_start_failures_round_trip_through_the_exit_status() {
        for error in STORE_ERRORS {
            for (failure, codes) in [
                (LocalCredentialError::ProtectedStoreSwitch(error), 80..=89),
                (LocalCredentialError::ProtectedStore(error), 90..=99),
            ] {
                let code = authority_exit_code(&AuthorityRuntimeError::Credential(failure.clone()))
                    .unwrap();
                assert!(codes.contains(&code));
                let status = std::process::ExitStatus::from_raw(code << 8);
                assert_eq!(store_error_from_exit_status(status), Some(failure));
            }
        }
        assert_eq!(authority_exit_code(&AuthorityRuntimeError::Serve), None);
        assert_eq!(
            authority_exit_code(&AuthorityRuntimeError::Credential(
                LocalCredentialError::AlreadyRunning
            )),
            None
        );
        for code in [0, 1, 79, 100] {
            let status = std::process::ExitStatus::from_raw(code << 8);
            assert_eq!(store_error_from_exit_status(status), None);
        }
        // Killed by a signal: no exit code.
        let signaled = std::process::ExitStatus::from_raw(9);
        assert_eq!(store_error_from_exit_status(signaled), None);
    }

    #[test]
    fn every_authority_protocol_after_the_minimum_says_what_it_changed() {
        let protocols: Vec<u32> = AUTHORITY_PROTOCOL_CHANGES
            .iter()
            .map(|(protocol, _)| *protocol)
            .collect();
        let expected: Vec<u32> = (MINIMUM_AUTHORITY_PROTOCOL_VERSION..AUTHORITY_PROTOCOL_VERSION)
            .map(|protocol| protocol + 1)
            .collect();
        assert_eq!(
            protocols, expected,
            "an authority protocol bump needs an AUTHORITY_PROTOCOL_CHANGES row"
        );
    }

    #[test]
    fn every_authority_feature_is_newer_than_the_minimum_and_served_from_its_protocol() {
        for feature in AuthorityFeature::ALL {
            let since = feature.since();
            assert!(
                (MINIMUM_AUTHORITY_PROTOCOL_VERSION + 1..=AUTHORITY_PROTOCOL_VERSION)
                    .contains(&since),
                "{feature:?}"
            );
            assert!(
                AUTHORITY_PROTOCOL_CHANGES
                    .iter()
                    .any(|(protocol, _)| *protocol == since),
                "{feature:?}"
            );
            assert!(!feature.served_by(since - 1), "{feature:?}");
            assert!(feature.served_by(since), "{feature:?}");
            assert!(feature.served_by(AUTHORITY_PROTOCOL_VERSION), "{feature:?}");
        }
    }

    #[test]
    fn staging_socket_name_never_exceeds_authority_socket_file_length() {
        for pid in [0, 1, std::process::id(), u32::MAX] {
            let name = staging_socket_name(pid);
            assert!(
                name.len() <= AUTHORITY_SOCKET_FILE.len(),
                "staging name {name:?} ({} bytes) exceeds {AUTHORITY_SOCKET_FILE:?} ({} bytes)",
                name.len(),
                AUTHORITY_SOCKET_FILE.len()
            );
            assert_ne!(name, AUTHORITY_SOCKET_FILE);
        }
    }
}
