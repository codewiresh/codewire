//! Workspace access served by the bound workspace daemon itself (#2460).
//!
//! The daemon runs the SSH server (with SFTP and SCP) in its own process and
//! reaches its sessions over the in-process transport. Its SSH host key is generated per binding generation,
//! never leaves the VM, and only its public line is recorded with
//! orchestration, write-once, through the Pod-bound binding exchange.

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use codewire_daemon::access::WorkspaceAccessGrant;
use russh::server;
use ssh_key::{LineEnding, PrivateKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::daemon::DaemonSessionClient;
use crate::host_key::generate_ed25519_key;
use crate::scp::DaemonScpRunner;
use crate::session_attach::DaemonSessionAttachRunner;
use crate::sftp::DaemonSftpRunner;
use crate::ssh::{
    DaemonBackedSshRunner, DaemonSessionStart, ForwardDialer, PlatformListeners, SshChannelOutput,
    SshSession, SshSessionInput, SshSessionKey, SshSessionOutput, SshSessionRunner,
    SshSessionRunnerError, WorkspaceSshHandler, workspace_ssh_server_config,
};

const HOST_KEY_PREFIX: &str = "ssh_host_ed25519_g";
const HOST_KEY_MODE: u32 = 0o400;
const STATE_DIRECTORY_MODE: u32 = 0o700;

/// Owner-only host keys under the daemon's state directory, one per binding
/// generation. A daemon restarted in the same Pod reuses its generation's
/// key, so the recorded public key stays valid.
#[derive(Clone, Debug)]
pub struct HostKeyStore {
    directory: PathBuf,
}

impl HostKeyStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    /// This generation's key: reloaded when present, otherwise generated and
    /// written owner-read-only. Keys of other generations are removed.
    pub fn for_generation(&self, generation: u64) -> io::Result<PrivateKey> {
        ensure_private_directory(&self.directory)?;
        let path = self.path(generation);
        let key = match fs::read(&path) {
            Ok(bytes) => {
                let key = PrivateKey::from_openssh(&bytes)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid host key"))?;
                if key.algorithm() != ssh_key::Algorithm::Ed25519 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "host key must be Ed25519",
                    ));
                }
                key
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let key = generate_ed25519_key();
                let encoded = key
                    .to_openssh(LineEnding::LF)
                    .map_err(|_| io::Error::other("encode host key"))?;
                write_owner_only(&path, encoded.as_bytes())?;
                key
            }
            Err(error) => return Err(error),
        };
        self.remove_other_generations(generation)?;
        Ok(key)
    }

    /// Whether any generation's key is stored: a daemon restarted in its
    /// Pod has one, and keeps it.
    pub fn has_any_key(&self) -> bool {
        fs::read_dir(&self.directory).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(HOST_KEY_PREFIX)
            })
        })
    }

    /// Stores `key` as this generation's key unless one is stored already,
    /// so [`Self::for_generation`] returns it (#6790: the key a bind already
    /// recorded).
    pub fn adopt(&self, generation: u64, key: &PendingHostKey) -> io::Result<()> {
        ensure_private_directory(&self.directory)?;
        let path = self.path(generation);
        if path.exists() {
            return Ok(());
        }
        let encoded = key
            .0
            .to_openssh(LineEnding::LF)
            .map_err(|_| io::Error::other("encode host key"))?;
        write_owner_only(&path, encoded.as_bytes())
    }

    /// Removes every stored per-generation SSH host key (`ssh_host_ed25519_g*`)
    /// so a restored hibernate or snapshot fork generates a fresh host key
    /// even when its binding generation equals the source's (#7242).
    pub fn remove_all(&self) -> io::Result<()> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(HOST_KEY_PREFIX) {
                match fs::remove_file(entry.path()) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    fn path(&self, generation: u64) -> PathBuf {
        self.directory
            .join(format!("{HOST_KEY_PREFIX}{generation}"))
    }

    fn remove_other_generations(&self, generation: u64) -> io::Result<()> {
        let keep = format!("{HOST_KEY_PREFIX}{generation}");
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(HOST_KEY_PREFIX) && name != keep {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
}

/// A host key made before the bind, held in memory until the bind that
/// recorded its public half is accepted (#6790). Its `Debug` shows nothing.
pub struct PendingHostKey(PrivateKey);

impl PendingHostKey {
    pub fn generate() -> Self {
        Self(generate_ed25519_key())
    }

    pub fn public_key_line(&self) -> String {
        public_key_line(&self.0)
    }
}

impl std::fmt::Debug for PendingHostKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PendingHostKey")
    }
}

/// The public key line orchestration records: `ssh-ed25519 <base64>`, with
/// no comment.
pub fn public_key_line(key: &PrivateKey) -> String {
    let mut public = key.public_key().clone();
    public.set_comment("");
    public
        .to_openssh()
        .expect("an Ed25519 public key always encodes")
}

/// One UDP peer-relay allocation orchestration made for this daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRelayAllocation {
    pub relay_generation: u32,
    pub server_disco_key: String,
    pub disco_keys: Vec<String>,
    pub lamport_id: u64,
    pub vni: u32,
    pub bind_lifetime_ns: u64,
    pub steady_state_lifetime_ns: u64,
    pub addr_ports: Vec<String>,
}

/// Why a control-plane call failed. Value-blind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ControlPlaneError {
    /// Permanently refused (`failed_precondition`): for example, another
    /// host key is already recorded for this Pod.
    #[error("refused by the control plane")]
    Refused,
    /// Unavailable or rejected for now; try again later.
    #[error("control plane unavailable")]
    Retryable,
}

/// The daemon's Pod-bound exchange with orchestration (the workspace-binding
/// listener on 8087).
#[async_trait]
pub trait AccessControlPlane: Send + Sync + 'static {
    async fn record_host_key(&self, public_key_openssh: &str) -> Result<(), ControlPlaneError>;
    async fn refresh_access(&self) -> Result<WorkspaceAccessGrant, ControlPlaneError>;
    async fn allocate_peer_relay(
        &self,
        disco_keys: [String; 2],
        relay_generation: u32,
    ) -> Result<PeerRelayAllocation, ControlPlaneError>;
}

/// Record the host key, retrying while the control plane is unavailable.
/// A refusal is permanent: another key is recorded for this Pod, so SSH must
/// not be reported ready.
pub async fn record_host_key_until_accepted(
    plane: &dyn AccessControlPlane,
    public_key_openssh: &str,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> Result<(), ControlPlaneError> {
    let mut backoff = initial_backoff;
    loop {
        match plane.record_host_key(public_key_openssh).await {
            Ok(()) => return Ok(()),
            Err(ControlPlaneError::Refused) => return Err(ControlPlaneError::Refused),
            Err(ControlPlaneError::Retryable) => {
                tracing::warn!(
                    retry_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                    "SSH host key not recorded yet; retrying"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

/// The daemon's SSH server configuration: the gateway's policy (transport-
/// authenticated `none` auth; agent, X11 and reverse forwarding refused;
/// local forwarding only where a dialer is set, see
/// [`DaemonSshRunners::with_port_forwarding`]) with this generation's host
/// key.
pub fn daemon_ssh_server_config(host_key: PrivateKey) -> server::Config {
    let mut config = workspace_ssh_server_config();
    config.keys.push(host_key);
    config
}

/// What an SSH session started before access is ready reports, on stderr,
/// with exit status 1.
pub const ACCESS_NOT_READY: &str = "workspace access is not ready: the environment is still \
starting or this Pod's SSH host key was not recorded; try again shortly";

/// Process sessions (exec, shell, PTY) start only once workspace access is
/// ready: this Pod's host key is recorded, so the environment can come up
/// and the platform connects the credential bridge every launch waits for.
/// Before that a session is refused at once with [`ACCESS_NOT_READY`]
/// instead of waiting out a launch that cannot be admitted. SFTP and SCP,
/// which launch no process, are not gated: orchestration's health check
/// uses SFTP.
pub struct AccessGatedSshRunner<R> {
    inner: Arc<R>,
    ready: watch::Receiver<bool>,
}

impl<R> AccessGatedSshRunner<R> {
    pub fn new(inner: Arc<R>, ready: watch::Receiver<bool>) -> Self {
        Self { inner, ready }
    }
}

#[async_trait]
impl<R: SshSessionRunner> SshSessionRunner for AccessGatedSshRunner<R> {
    async fn start_session(
        &self,
        key: SshSessionKey,
        start: DaemonSessionStart,
        output: SshChannelOutput,
    ) -> Result<Box<dyn SshSession>, SshSessionRunnerError> {
        if !*self.ready.borrow() {
            tracing::warn!("refused an SSH session: workspace access is not ready");
            output
                .send(SshSessionOutput::Error(ACCESS_NOT_READY.into()))
                .await?;
            output.send(SshSessionOutput::Exit(1)).await?;
            return Ok(Box::new(RefusedSession));
        }
        self.inner.start_session(key, start, output).await
    }
}

/// A session refused before it started a process: its input goes nowhere.
struct RefusedSession;

#[async_trait]
impl SshSession for RefusedSession {
    async fn send(&mut self, _input: SshSessionInput) -> Result<(), SshSessionRunnerError> {
        Ok(())
    }
}

/// The SSH protocol runners backed by one daemon client.
#[derive(Clone)]
pub struct DaemonSshRunners {
    pub sessions: Arc<AccessGatedSshRunner<DaemonBackedSshRunner<DaemonSessionClient>>>,
    pub sftp: Arc<DaemonSftpRunner<DaemonSessionClient>>,
    pub scp: Arc<DaemonScpRunner<DaemonSessionClient>>,
    /// The workspace's default shell, which runs every exec request's
    /// command line (`<shell> -c <command>`), as sshd does.
    pub exec_shell: String,
    /// Dials local port forwards inside the workload's network namespace,
    /// never to the platform's own listeners there; without one, every
    /// forward is refused with a reason.
    pub forward: Option<(Arc<dyn ForwardDialer>, Arc<PlatformListeners>)>,
    /// Durable session attachment (`session@codewire.sh`, #3827); without
    /// it the subsystem is refused.
    pub session_attach: Option<Arc<DaemonSessionAttachRunner>>,
}

impl DaemonSshRunners {
    /// Runners whose process sessions wait for `access_ready` to be true and
    /// run exec command lines through `exec_shell`.
    pub fn new(
        daemon: DaemonSessionClient,
        access_ready: watch::Receiver<bool>,
        exec_shell: String,
    ) -> Self {
        Self {
            sessions: Arc::new(AccessGatedSshRunner::new(
                Arc::new(DaemonBackedSshRunner::new(daemon.clone())),
                access_ready,
            )),
            sftp: Arc::new(DaemonSftpRunner::new(daemon.clone())),
            scp: Arc::new(DaemonScpRunner::new(daemon)),
            exec_shell,
            forward: None,
            session_attach: None,
        }
    }

    /// Serve attachment to `environment_id`'s durable sessions over SSH,
    /// through `client`, the daemon's own session client (#3827).
    pub fn with_session_attach(
        mut self,
        client: codewire_daemon::client::SessionClient,
        environment_id: impl Into<String>,
    ) -> Self {
        self.session_attach = Some(Arc::new(DaemonSessionAttachRunner::new(
            client,
            environment_id,
        )));
        self
    }

    /// Serve local port forwards (`ssh -L`, `ssh -W`, VS Code Remote-SSH)
    /// through `dialer`, which must reach the workload's own network
    /// namespace, refusing the `platform` listeners there.
    pub fn with_port_forwarding(
        mut self,
        dialer: Arc<dyn ForwardDialer>,
        platform: PlatformListeners,
    ) -> Self {
        self.forward = Some((dialer, Arc::new(platform)));
        self
    }

    /// Serve one SSH connection to completion.
    pub async fn serve_stream<S>(&self, config: Arc<server::Config>, stream: S, peer: &str)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let handler = WorkspaceSshHandler::with_file_protocols(
            self.sessions.clone(),
            Some(self.sftp.clone()),
            Some(self.scp.clone()),
        )
        .with_exec_shell(self.exec_shell.clone());
        let handler = match &self.forward {
            Some((dialer, platform)) => {
                handler.with_port_forwarding(dialer.clone(), platform.clone())
            }
            None => handler,
        };
        let handler = match &self.session_attach {
            Some(attach) => handler.with_session_attach(attach.clone()),
            None => handler,
        };
        let connection = handler.connection_id();
        // Its login is use for idle stop (#3384), not the connection: the
        // handler notes it unless orchestration's own access check logs in.
        tracing::info!(connection, peer, "workspace SSH connection opened");
        match server::run_stream(config, stream, handler).await {
            Ok(session) => match session.await {
                Ok(()) => tracing::info!(connection, peer, "workspace SSH connection closed"),
                Err(error) => tracing::info!(
                    connection,
                    peer,
                    error = %error,
                    "workspace SSH connection ended"
                ),
            },
            Err(error) => {
                tracing::warn!(connection, peer, error = %error, "workspace SSH handshake failed");
            }
        }
    }
}

/// Accept SSH connections from `listener` until shutdown.
pub async fn serve_ssh_listener(
    listener: tokio::net::TcpListener,
    config: Arc<server::Config>,
    runners: DaemonSshRunners,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let _ = stream.set_nodelay(true);
                let config = config.clone();
                let runners = runners.clone();
                tokio::spawn(async move {
                    runners.serve_stream(config, stream, &peer.to_string()).await;
                });
            }
        }
    }
}

/// Accept SSH connections from a root-only Unix domain socket listener until
/// shutdown, admitting only peers whose `SO_PEERCRED` UID is `0` (guest PID 1).
/// Any non-root peer is dropped immediately before SSH handshake (#8544).
#[cfg(unix)]
pub async fn serve_unix_ssh_listener(
    listener: tokio::net::UnixListener,
    config: Arc<server::Config>,
    runners: DaemonSshRunners,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    serve_unix_ssh_listener_for_uid(listener, 0, config, runners, shutdown).await
}

/// Accept SSH connections from a Unix domain socket listener until shutdown,
/// admitting only peers whose `SO_PEERCRED` UID equals `allowed_uid`.
#[cfg(unix)]
pub async fn serve_unix_ssh_listener_for_uid(
    listener: tokio::net::UnixListener,
    allowed_uid: u32,
    config: Arc<server::Config>,
    runners: DaemonSshRunners,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let peer_uid = match stream.peer_cred() {
                    Ok(cred) => cred.uid(),
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "rejected workspace SSH Unix peer: could not read SO_PEERCRED"
                        );
                        continue;
                    }
                };
                if peer_uid != allowed_uid {
                    tracing::warn!(
                        peer_uid,
                        allowed_uid,
                        "rejected unauthorized workspace SSH Unix peer"
                    );
                    continue;
                }
                let config = config.clone();
                let runners = runners.clone();
                let peer = format!("unix:uid={peer_uid}");
                tokio::spawn(async move {
                    runners.serve_stream(config, stream, &peer).await;
                });
            }
        }
    }
}

fn ensure_private_directory(directory: &Path) -> io::Result<()> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() => {
            if metadata.permissions().mode() & 0o777 != STATE_DIRECTORY_MODE {
                fs::set_permissions(directory, fs::Permissions::from_mode(STATE_DIRECTORY_MODE))?;
            }
            Ok(())
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "host key directory is not a directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(directory)?;
            fs::set_permissions(directory, fs::Permissions::from_mode(STATE_DIRECTORY_MODE))
        }
        Err(error) => Err(error),
    }
}

/// Write `bytes` to `path` owner-read-only, atomically.
fn write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(HOST_KEY_MODE))?;
    fs::rename(&temporary, path)
}

#[cfg(test)]
#[path = "daemon_access/tests.rs"]
mod tests;
