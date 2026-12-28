//! Typed host client for the private guest daemon protocol.
//!
//! Callers own transport discovery and authorization. This client owns daemon
//! token attachment, capability negotiation, and private stream framing; it
//! never exposes the token through the public Codewire API.

use std::time::Duration;

pub use codewire_daemon_proto::daemon::v1;
use codewire_daemon_proto::{
    DAEMON_AUTH_TOKEN_HEADER, DAEMON_CAPABILITY_EXEC, DAEMON_CAPABILITY_PTY,
    DAEMON_PROTOCOL_VERSION,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Streaming};

#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    #[error("daemon endpoint is invalid")]
    InvalidEndpoint,
    #[error("daemon credential is invalid")]
    InvalidCredential,
    #[error("connect to environment daemon failed")]
    Connect,
    #[error("environment daemon RPC: {0}")]
    Status(#[from] tonic::Status),
    #[error("environment daemon request stream is closed")]
    RequestClosed,
    #[error("environment daemon returned no {0}")]
    MissingResponse(&'static str),
    #[error("environment daemon is not ready ({state:?}): {message}")]
    NotReady {
        state: v1::DaemonState,
        message: String,
    },
    #[error(
        "environment daemon protocol range {minimum_protocol_version}..={protocol_version} is incompatible"
    )]
    IncompatibleProtocol {
        protocol_version: u32,
        minimum_protocol_version: u32,
    },
    #[error("environment daemon does not support required capability {capability}")]
    MissingCapability { capability: String },
    #[error("environment daemon returned an invalid {0} frame")]
    InvalidFrame(&'static str),
    #[error("environment command failed: {0}")]
    Remote(String),
}

#[derive(Clone)]
pub struct DaemonClient {
    inner: v1::daemon_service_client::DaemonServiceClient<Channel>,
    auth_token: MetadataValue<tonic::metadata::Ascii>,
    platform: v1::platform_managed_service_client::PlatformManagedServiceClient<Channel>,
    preverified_capabilities: Option<v1::GetCapabilitiesResponse>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaemonRunStart {
    pub command: Vec<String>,
    pub working_dir: String,
    pub env: Vec<String>,
    pub user: String,
    pub allocate_tty: bool,
    pub term: String,
    pub columns: i32,
    pub rows: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonRunInput {
    Stdin(Vec<u8>),
    Resize { columns: i32, rows: i32 },
    CloseStdin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonRunOutput {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
}

pub struct DaemonRunSession {
    input: DaemonRunSender,
    output: DaemonRunReceiver,
}

/// The sole owner of a run's request stream; intentionally not `Clone`.
///
/// Dropping this half closes the real request stream without sending
/// [`DaemonRunInput::CloseStdin`]. That EOF requests cancellation, whereas
/// `CloseStdin` is an explicit stdin half-close that permits continued execution.
pub struct DaemonRunSender {
    inner: RunInput,
}

enum RunInput {
    Exec(mpsc::Sender<v1::ExecMessage>),
    Pty(mpsc::Sender<v1::PtyMessage>),
}

/// The owned response stream, retained independently of request cancellation.
///
/// A remote error frame is not transport failure or end-of-stream: callers may
/// continue reading an exit frame and clean EOF. Transport loss cannot prove
/// remote cleanup. Drop the input half before draining EOF after an exit frame.
pub struct DaemonRunReceiver {
    inner: RunOutput,
}

enum RunOutput {
    Exec(Streaming<v1::ExecMessage>),
    Pty(Streaming<v1::PtyMessage>),
}

impl DaemonClient {
    pub fn from_channel(
        channel: Channel,
        daemon_token: impl AsRef<str>,
    ) -> Result<Self, DaemonClientError> {
        let auth_token = Self::parse_auth_token(daemon_token)?;
        Ok(Self {
            inner: v1::daemon_service_client::DaemonServiceClient::new(channel.clone()),
            platform: v1::platform_managed_service_client::PlatformManagedServiceClient::new(
                channel,
            )
            .max_decoding_message_size(codewire_daemon_proto::platform_managed::FRAME_BYTES)
            .max_encoding_message_size(codewire_daemon_proto::platform_managed::REQUEST_BYTES),
            auth_token,
            preverified_capabilities: None,
        })
    }

    /// Attaches recently verified `Ready` capabilities for this exact daemon
    /// channel so [`Self::require_ready`] can skip a redundant `GetCapabilities`
    /// round trip when all required capabilities are already proven (#8009).
    pub fn with_preverified_capabilities(
        mut self,
        capabilities: v1::GetCapabilitiesResponse,
    ) -> Self {
        self.preverified_capabilities = Some(capabilities);
        self
    }

    pub async fn connect(
        endpoint: impl AsRef<str>,
        daemon_token: impl AsRef<str>,
    ) -> Result<Self, DaemonClientError> {
        let endpoint = endpoint.as_ref().trim();
        let channel = Endpoint::from_shared(endpoint.to_string())
            .map_err(|_| DaemonClientError::InvalidEndpoint)?
            .connect_timeout(Duration::from_secs(3))
            .tcp_nodelay(true)
            .initial_stream_window_size(Some(16 * 1024 * 1024))
            .initial_connection_window_size(Some(32 * 1024 * 1024))
            .max_frame_size(Some(256 * 1024))
            .connect()
            .await
            .map_err(|_| DaemonClientError::Connect)?;
        Self::from_channel(channel, daemon_token)
    }

    pub async fn require_ready(
        &self,
        required_capabilities: &[&str],
    ) -> Result<v1::GetCapabilitiesResponse, DaemonClientError> {
        if let Some(cached) = self.preverified_capabilities.as_ref()
            && v1::DaemonState::try_from(cached.state).ok() == Some(v1::DaemonState::Ready)
            && cached.minimum_protocol_version <= DAEMON_PROTOCOL_VERSION
            && cached.protocol_version >= DAEMON_PROTOCOL_VERSION
            && required_capabilities
                .iter()
                .all(|cap| cached.capabilities.iter().any(|value| value == cap))
        {
            return Ok(cached.clone());
        }
        let response = self.get_capabilities(required_capabilities).await?;
        let state =
            v1::DaemonState::try_from(response.state).unwrap_or(v1::DaemonState::Unspecified);
        if state != v1::DaemonState::Ready {
            return Err(DaemonClientError::NotReady {
                state,
                message: response.message,
            });
        }
        if response.minimum_protocol_version > DAEMON_PROTOCOL_VERSION
            || response.protocol_version < DAEMON_PROTOCOL_VERSION
        {
            return Err(DaemonClientError::IncompatibleProtocol {
                protocol_version: response.protocol_version,
                minimum_protocol_version: response.minimum_protocol_version,
            });
        }
        for capability in required_capabilities {
            if !response
                .capabilities
                .iter()
                .any(|value| value == capability)
            {
                return Err(DaemonClientError::MissingCapability {
                    capability: (*capability).to_string(),
                });
            }
        }
        Ok(response)
    }

    pub async fn get_capabilities(
        &self,
        required_capabilities: &[&str],
    ) -> Result<v1::GetCapabilitiesResponse, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .get_capabilities(
                self.authorized(v1::GetCapabilitiesRequest {
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    required_capabilities: required_capabilities
                        .iter()
                        .map(|capability| (*capability).to_string())
                        .collect(),
                }),
            )
            .await?
            .into_inner())
    }

    /// The desktop calls return the daemon's answer and its refusal as they
    /// came, for [`crate::desktop`] to vet: a refusal's message is the
    /// workload's own text.
    pub async fn start_desktop(
        &self,
        wallpaper: &str,
    ) -> Result<Option<v1::Desktop>, tonic::Status> {
        let mut client = self.inner.clone();
        let request = self.authorized(v1::StartDesktopRequest {
            wallpaper: wallpaper.to_owned(),
        });
        Ok(client.start_desktop(request).await?.into_inner().desktop)
    }

    pub async fn get_desktop(&self) -> Result<Option<v1::Desktop>, tonic::Status> {
        let mut client = self.inner.clone();
        let request = self.authorized(v1::GetDesktopRequest {});
        Ok(client.get_desktop(request).await?.into_inner().desktop)
    }

    pub async fn stop_desktop(&self) -> Result<Option<v1::Desktop>, tonic::Status> {
        let mut client = self.inner.clone();
        let request = self.authorized(v1::StopDesktopRequest {});
        Ok(client.stop_desktop(request).await?.into_inner().desktop)
    }

    /// The browser calls return the daemon's answer and its refusal as they
    /// came, for the control plane to vet: a refusal's message is the
    /// workload's own text.
    pub async fn start_browser(
        &self,
        request: v1::StartBrowserRequest,
    ) -> Result<Option<v1::Browser>, tonic::Status> {
        let mut client = self.inner.clone();
        let request = self.authorized(request);
        Ok(client.start_browser(request).await?.into_inner().browser)
    }

    pub async fn get_browser(&self) -> Result<Option<v1::Browser>, tonic::Status> {
        let mut client = self.inner.clone();
        let request = self.authorized(v1::GetBrowserRequest {});
        Ok(client.get_browser(request).await?.into_inner().browser)
    }

    pub async fn stop_browser(&self) -> Result<Option<v1::Browser>, tonic::Status> {
        let mut client = self.inner.clone();
        let request = self.authorized(v1::StopBrowserRequest {});
        Ok(client.stop_browser(request).await?.into_inner().browser)
    }

    pub async fn get_health(&self) -> Result<v1::GetHealthResponse, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .get_health(self.authorized(v1::GetHealthRequest {}))
            .await?
            .into_inner())
    }

    pub async fn start_run(
        &self,
        start: DaemonRunStart,
    ) -> Result<DaemonRunSession, DaemonClientError> {
        self.start_run_inner(start, false).await
    }

    /// Starts a non-PTY command with `CloseStdin` pipelined in the initial
    /// HTTP/2 flight alongside `Start`, saving a round trip for unary `Exec`
    /// calls that never stream stdin (#8009).
    pub async fn start_run_closed_stdin(
        &self,
        start: DaemonRunStart,
    ) -> Result<DaemonRunSession, DaemonClientError> {
        self.start_run_inner(start, true).await
    }

    async fn start_run_inner(
        &self,
        start: DaemonRunStart,
        close_stdin: bool,
    ) -> Result<DaemonRunSession, DaemonClientError> {
        let required = if start.allocate_tty {
            DAEMON_CAPABILITY_PTY
        } else {
            DAEMON_CAPABILITY_EXEC
        };
        self.require_ready(&[required]).await?;
        let mut client = self.inner.clone();
        if start.allocate_tty {
            let (input, rx) = mpsc::channel(32);
            input
                .send(v1::PtyMessage {
                    payload: Some(v1::pty_message::Payload::Start(v1::PtyStartRequest {
                        command: start.command,
                        working_dir: start.working_dir,
                        env: start.env,
                        term: start.term,
                        width: start.columns,
                        height: start.rows,
                        user: start.user,
                    })),
                })
                .await
                .map_err(|_| DaemonClientError::RequestClosed)?;
            let output = client
                .pty_session(self.authorized(ReceiverStream::new(rx)))
                .await?
                .into_inner();
            Ok(DaemonRunSession {
                input: DaemonRunSender {
                    inner: RunInput::Pty(input),
                },
                output: DaemonRunReceiver {
                    inner: RunOutput::Pty(output),
                },
            })
        } else {
            let (input, rx) = mpsc::channel(32);
            input
                .send(v1::ExecMessage {
                    payload: Some(v1::exec_message::Payload::Start(v1::ExecStartRequest {
                        command: start.command,
                        working_dir: start.working_dir,
                        env: start.env,
                        user: start.user,
                    })),
                })
                .await
                .map_err(|_| DaemonClientError::RequestClosed)?;
            if close_stdin {
                input
                    .send(v1::ExecMessage {
                        payload: Some(v1::exec_message::Payload::CloseStdin(())),
                    })
                    .await
                    .map_err(|_| DaemonClientError::RequestClosed)?;
            }
            let output = client
                .exec_session(self.authorized(ReceiverStream::new(rx)))
                .await?
                .into_inner();
            Ok(DaemonRunSession {
                input: DaemonRunSender {
                    inner: RunInput::Exec(input),
                },
                output: DaemonRunReceiver {
                    inner: RunOutput::Exec(output),
                },
            })
        }
    }

    /// Acknowledged input; deliberately no retry after an ambiguous deadline.
    pub async fn send_session_input(
        &self,
        request: v1::SendSessionInputRequest,
    ) -> Result<(), DaemonClientError> {
        use codewire_daemon_proto::{
            DAEMON_CAPABILITY_SESSION_INPUT, SESSION_INPUT_MAX_BYTES, SESSION_INPUT_TIMEOUT,
        };
        if request.data.is_empty() || request.data.len() > SESSION_INPUT_MAX_BYTES {
            return Err(tonic::Status::invalid_argument(
                "session input must contain 1..65536 bytes",
            )
            .into());
        }
        tokio::time::timeout(SESSION_INPUT_TIMEOUT, async {
            self.require_ready(&[DAEMON_CAPABILITY_SESSION_INPUT]).await?;
            let mut client = self.inner.clone();
            let mut request = self.authorized(request);
            request.set_timeout(SESSION_INPUT_TIMEOUT);
            client.send_session_input(request).await?;
            Ok(())
        }).await.map_err(|_| DaemonClientError::Status(tonic::Status::deadline_exceeded(
            "session input acknowledgement timed out; input may have been written; do not retry automatically")))?
    }

    pub async fn list_files(
        &self,
        path: impl Into<String>,
    ) -> Result<Vec<v1::FileMetadata>, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .list(self.authorized(v1::ListRequest { path: path.into() }))
            .await?
            .into_inner()
            .entries)
    }

    pub async fn stat_file(
        &self,
        path: impl Into<String>,
        follow: bool,
    ) -> Result<v1::FileMetadata, DaemonClientError> {
        let mut client = self.inner.clone();
        client
            .stat(self.authorized(v1::StatRequest {
                path: path.into(),
                follow,
            }))
            .await?
            .into_inner()
            .entry
            .ok_or(DaemonClientError::MissingResponse("file metadata"))
    }

    pub async fn open_file(&self, request: v1::OpenFileRequest) -> Result<(), DaemonClientError> {
        let mut client = self.inner.clone();
        client.open_file(self.authorized(request)).await?;
        Ok(())
    }

    pub async fn read_file(&self, request: v1::ReadRequest) -> Result<Vec<u8>, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .read(self.authorized(request))
            .await?
            .into_inner()
            .data)
    }

    pub async fn read_file_stream(
        &self,
        request: v1::ReadRequest,
    ) -> Result<Streaming<v1::ReadResponse>, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .read_stream(self.authorized(request))
            .await?
            .into_inner())
    }

    pub async fn write_file(&self, request: v1::WriteRequest) -> Result<i64, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .write(self.authorized(request))
            .await?
            .into_inner()
            .bytes_written)
    }

    pub async fn mkdir(&self, request: v1::MkdirRequest) -> Result<(), DaemonClientError> {
        let mut client = self.inner.clone();
        client.mkdir(self.authorized(request)).await?;
        Ok(())
    }

    pub async fn remove(&self, request: v1::RemoveRequest) -> Result<(), DaemonClientError> {
        let mut client = self.inner.clone();
        client.remove(self.authorized(request)).await?;
        Ok(())
    }

    pub async fn rename(&self, request: v1::RenameRequest) -> Result<(), DaemonClientError> {
        let mut client = self.inner.clone();
        client.rename(self.authorized(request)).await?;
        Ok(())
    }

    pub async fn set_stat(&self, request: v1::SetStatRequest) -> Result<(), DaemonClientError> {
        let mut client = self.inner.clone();
        client.set_stat(self.authorized(request)).await?;
        Ok(())
    }

    pub async fn readlink(&self, path: impl Into<String>) -> Result<String, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .readlink(self.authorized(v1::ReadlinkRequest { path: path.into() }))
            .await?
            .into_inner()
            .target)
    }

    pub async fn append_mesh_mailbox(
        &self,
        entry: v1::DaemonMeshMailboxEntry,
    ) -> Result<v1::AppendMeshMailboxResponse, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .append_mesh_mailbox(
                self.authorized(v1::AppendMeshMailboxRequest { entry: Some(entry) }),
            )
            .await?
            .into_inner())
    }

    pub async fn read_mesh_mailbox(
        &self,
        request: v1::ReadMeshMailboxRequest,
    ) -> Result<v1::ReadMeshMailboxResponse, DaemonClientError> {
        let mut client = self.inner.clone();
        Ok(client
            .read_mesh_mailbox(self.authorized(request))
            .await?
            .into_inner())
    }

    fn parse_auth_token(
        daemon_token: impl AsRef<str>,
    ) -> Result<MetadataValue<tonic::metadata::Ascii>, DaemonClientError> {
        let daemon_token = daemon_token.as_ref().trim();
        if daemon_token.is_empty() {
            return Err(DaemonClientError::InvalidCredential);
        }
        let mut auth_token = MetadataValue::try_from(daemon_token)
            .map_err(|_| DaemonClientError::InvalidCredential)?;
        auth_token.set_sensitive(true);
        Ok(auth_token)
    }

    fn authorized<T>(&self, value: T) -> Request<T> {
        let mut request = Request::new(value);
        request
            .metadata_mut()
            .insert(DAEMON_AUTH_TOKEN_HEADER, self.auth_token.clone());
        request
    }
}

impl DaemonRunSession {
    /// Split without retaining or cloning either underlying stream owner.
    pub fn into_split(self) -> (DaemonRunSender, DaemonRunReceiver) {
        (self.input, self.output)
    }

    pub async fn send_input(&self, input: DaemonRunInput) -> Result<(), DaemonClientError> {
        self.input.send_input(input).await
    }

    pub async fn next_output(&mut self) -> Result<Option<DaemonRunOutput>, DaemonClientError> {
        self.output.next_output().await
    }
}

impl DaemonRunSender {
    pub async fn send_input(&self, input: DaemonRunInput) -> Result<(), DaemonClientError> {
        match &self.inner {
            RunInput::Exec(tx) => {
                let payload = match input {
                    DaemonRunInput::Stdin(data) => v1::exec_message::Payload::Stdin(data),
                    DaemonRunInput::CloseStdin => v1::exec_message::Payload::CloseStdin(()),
                    DaemonRunInput::Resize { .. } => return Ok(()),
                };
                tx.send(v1::ExecMessage {
                    payload: Some(payload),
                })
                .await
                .map_err(|_| DaemonClientError::RequestClosed)
            }
            RunInput::Pty(tx) => {
                let payload = match input {
                    DaemonRunInput::Stdin(data) => v1::pty_message::Payload::Stdin(data),
                    DaemonRunInput::Resize { columns, rows } => {
                        v1::pty_message::Payload::Resize(v1::ResizeRequest {
                            width: columns,
                            height: rows,
                        })
                    }
                    DaemonRunInput::CloseStdin => v1::pty_message::Payload::CloseStdin(()),
                };
                tx.send(v1::PtyMessage {
                    payload: Some(payload),
                })
                .await
                .map_err(|_| DaemonClientError::RequestClosed)
            }
        }
    }
}

impl DaemonRunReceiver {
    pub async fn next_output(&mut self) -> Result<Option<DaemonRunOutput>, DaemonClientError> {
        match &mut self.inner {
            RunOutput::Exec(output) => {
                let Some(message) = output.message().await? else {
                    return Ok(None);
                };
                match message.payload {
                    Some(v1::exec_message::Payload::Stdout(data)) => {
                        Ok(Some(DaemonRunOutput::Stdout(data)))
                    }
                    Some(v1::exec_message::Payload::Stderr(data)) => {
                        Ok(Some(DaemonRunOutput::Stderr(data)))
                    }
                    Some(v1::exec_message::Payload::Exit(exit)) => {
                        Ok(Some(DaemonRunOutput::Exit(exit.code)))
                    }
                    Some(v1::exec_message::Payload::Error(error)) => {
                        Err(DaemonClientError::Remote(error))
                    }
                    _ => Err(DaemonClientError::InvalidFrame("exec output")),
                }
            }
            RunOutput::Pty(output) => {
                let Some(message) = output.message().await? else {
                    return Ok(None);
                };
                match message.payload {
                    Some(v1::pty_message::Payload::Stdout(data)) => {
                        Ok(Some(DaemonRunOutput::Stdout(data)))
                    }
                    Some(v1::pty_message::Payload::Stderr(data)) => {
                        Ok(Some(DaemonRunOutput::Stderr(data)))
                    }
                    Some(v1::pty_message::Payload::Exit(exit)) => {
                        Ok(Some(DaemonRunOutput::Exit(exit.code)))
                    }
                    Some(v1::pty_message::Payload::Error(error)) => {
                        Err(DaemonClientError::Remote(error))
                    }
                    _ => Err(DaemonClientError::InvalidFrame("PTY output")),
                }
            }
        }
    }
}

#[cfg(test)]
mod split_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use codewire_daemon_proto::{DAEMON_CAPABILITY_EXEC, DAEMON_CAPABILITY_FILES};

    use super::*;
    use crate::test_support::DaemonHarness;

    #[tokio::test]
    async fn typed_client_preserves_exec_frames_and_file_operations() {
        let harness = DaemonHarness::spawn().await;
        let client = harness.client().await;
        client
            .require_ready(&[DAEMON_CAPABILITY_EXEC, DAEMON_CAPABILITY_FILES])
            .await
            .expect("daemon capabilities");
        assert_eq!(
            client.get_health().await.expect("daemon health").state,
            v1::DaemonState::Ready as i32
        );
        let file_path = harness.workspace_root().join("client.bin");
        let file_path = file_path.to_string_lossy().into_owned();
        let workspace = harness.workspace_root().to_string_lossy().into_owned();

        client
            .open_file(v1::OpenFileRequest {
                path: file_path.clone(),
                options: Some(v1::FileOpenOptions {
                    write: true,
                    create: true,
                    truncate: true,
                    exclusive: true,
                    ..Default::default()
                }),
                perm: 0o600,
            })
            .await
            .expect("open file");
        assert_eq!(
            client
                .write_file(v1::WriteRequest {
                    path: file_path.clone(),
                    offset: 0,
                    data: vec![0xff, 0x00, b'x'],
                })
                .await
                .expect("write file"),
            3
        );
        assert_eq!(
            client
                .read_file(v1::ReadRequest {
                    path: file_path.clone(),
                    offset: 0,
                    length: 3,
                })
                .await
                .expect("read file"),
            vec![0xff, 0x00, b'x']
        );
        assert_eq!(
            client
                .stat_file(&file_path, false)
                .await
                .expect("stat file")
                .size,
            3
        );
        assert!(
            client
                .list_files(&workspace)
                .await
                .expect("list workspace")
                .iter()
                .any(|entry| entry.name == "client.bin")
        );

        let mut session = client
            .start_run(DaemonRunStart {
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "read line; printf 'out:%s' \"$line\"; printf '\\377err' >&2; exit 17".into(),
                ],
                working_dir: harness.workspace_root().to_string_lossy().into_owned(),
                env: Vec::new(),
                user: String::new(),
                allocate_tty: false,
                term: String::new(),
                columns: 0,
                rows: 0,
            })
            .await
            .expect("start exec");
        session
            .send_input(DaemonRunInput::Stdin(b"pipe\n".to_vec()))
            .await
            .expect("send stdin");
        session
            .send_input(DaemonRunInput::CloseStdin)
            .await
            .expect("close stdin");

        let (stdout, stderr, exit) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            loop {
                match session.next_output().await.expect("exec output") {
                    Some(DaemonRunOutput::Stdout(data)) => stdout.extend(data),
                    Some(DaemonRunOutput::Stderr(data)) => stderr.extend(data),
                    Some(DaemonRunOutput::Exit(code)) => break (stdout, stderr, code),
                    None => panic!("exec ended without an exit frame"),
                }
            }
        })
        .await
        .expect("exec deadline");
        assert_eq!(stdout, b"out:pipe");
        assert_eq!(stderr, b"\xfferr");
        assert_eq!(exit, 17);

        drop(session);
        let mut session = client
            .start_run(DaemonRunStart {
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "read ready; stty size; printf '%s' \"$TERM\"; exit 23".into(),
                ],
                working_dir: workspace,
                env: Vec::new(),
                user: String::new(),
                allocate_tty: true,
                term: "xterm-256color".into(),
                columns: 80,
                rows: 24,
            })
            .await
            .expect("start PTY");
        session
            .send_input(DaemonRunInput::Resize {
                columns: 111,
                rows: 37,
            })
            .await
            .expect("resize PTY");
        session
            .send_input(DaemonRunInput::Stdin(b"go\n".to_vec()))
            .await
            .expect("release PTY command");

        let (output, exit) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut output = Vec::new();
            loop {
                match session.next_output().await.expect("PTY output") {
                    Some(DaemonRunOutput::Stdout(data)) => output.extend(data),
                    Some(DaemonRunOutput::Stderr(data)) => {
                        panic!("unexpected PTY stderr: {data:?}")
                    }
                    Some(DaemonRunOutput::Exit(code)) => break (output, code),
                    None => panic!("PTY ended without an exit frame"),
                }
            }
        })
        .await
        .expect("PTY deadline");
        let output = String::from_utf8_lossy(&output);
        assert!(output.contains("37 111"), "PTY output = {output:?}");
        assert!(output.contains("xterm-256color"), "PTY output = {output:?}");
        assert_eq!(exit, 23);

        drop(session);
        drop(client);
        harness.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dropping_output_after_stdin_half_close_cancels_the_remote_process() {
        let harness = DaemonHarness::spawn().await;
        let client = harness.client().await;
        let mut session = client
            .start_run(DaemonRunStart {
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "printf '%s\\n' $$; exec sleep 30".into(),
                ],
                working_dir: harness.workspace_root().to_string_lossy().into_owned(),
                env: Vec::new(),
                user: String::new(),
                allocate_tty: false,
                term: String::new(),
                columns: 0,
                rows: 0,
            })
            .await
            .expect("start cancellable exec");
        session
            .send_input(DaemonRunInput::CloseStdin)
            .await
            .expect("half-close cancellable exec");

        let pid = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stdout = Vec::new();
            loop {
                match session.next_output().await.expect("cancellable output") {
                    Some(DaemonRunOutput::Stdout(data)) => {
                        stdout.extend(data);
                        if stdout.contains(&b'\n') {
                            return String::from_utf8(stdout)
                                .expect("ASCII process id")
                                .trim()
                                .parse::<u32>()
                                .expect("numeric process id");
                        }
                    }
                    Some(DaemonRunOutput::Stderr(data)) => {
                        panic!("unexpected cancellable stderr: {data:?}")
                    }
                    Some(DaemonRunOutput::Exit(code)) => {
                        panic!("cancellable process exited early with {code}")
                    }
                    None => panic!("cancellable stream ended before process id"),
                }
            }
        })
        .await
        .expect("cancellable process id deadline");
        let process = std::path::PathBuf::from(format!("/proc/{pid}"));
        assert!(process.exists(), "remote process was never observable");

        drop(session);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while process.exists() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !process.exists(),
            "remote process survived client cancellation"
        );

        drop(client);
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn preverified_capabilities_short_circuit_require_ready_only_when_ready_and_matching() {
        let unreachable = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let ready_caps = v1::GetCapabilitiesResponse {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            minimum_protocol_version: DAEMON_PROTOCOL_VERSION,
            daemon_version: "test".into(),
            capabilities: vec![DAEMON_CAPABILITY_EXEC.into()],
            state: v1::DaemonState::Ready as i32,
            message: String::new(),
            ..Default::default()
        };
        let client = DaemonClient::from_channel(unreachable.clone(), "test-daemon-token")
            .expect("client")
            .with_preverified_capabilities(ready_caps.clone());

        let got = client
            .require_ready(&[DAEMON_CAPABILITY_EXEC])
            .await
            .expect("preverified Ready + matching capability must not hit network");
        assert_eq!(got.state, v1::DaemonState::Ready as i32);

        // Missing capability must not short-circuit (falls through to unreachable endpoint).
        assert!(
            client
                .require_ready(&[DAEMON_CAPABILITY_PTY])
                .await
                .is_err(),
            "missing capability must fall through to live daemon check"
        );

        // Non-Ready cached state must not short-circuit.
        let starting_client = DaemonClient::from_channel(unreachable, "test-daemon-token")
            .expect("client")
            .with_preverified_capabilities(v1::GetCapabilitiesResponse {
                state: v1::DaemonState::Starting as i32,
                ..ready_caps
            });
        assert!(
            starting_client
                .require_ready(&[DAEMON_CAPABILITY_EXEC])
                .await
                .is_err(),
            "non-Ready cached capabilities must fall through to live daemon check"
        );
    }
}

#[path = "platform_managed.rs"]
mod platform_managed;
pub use platform_managed::{PlatformManagedRecordStream, platform_managed_request_fingerprint};
