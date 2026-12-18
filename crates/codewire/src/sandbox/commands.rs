//! Command execution, durable background sessions, and PTY terminal sessions
//! on a [`Sandbox`](crate::Sandbox).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::sandbox::error::{CommandExitError, SandboxError};
use crate::{
    CodewireClient, EnvironmentSession, EnvironmentSessionOutputStream, EnvironmentSessionState,
    ExecRequest, GetSessionRequest, LaunchSessionRequest, ListSessionsRequest, ProtoDuration,
    ReadSessionOutputRequest, RunRequest, RunStart, SendSessionInputRequest, StopSessionRequest,
    StreamExecRequest, Timestamp, run_request, run_response, stream_exec_response,
};

const STDIN_CHUNK_BYTES: usize = 32 * 1024;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(200);
// Give server-enforced Exec/Run timeouts a 5s transport buffer so the server's
// structured DEADLINE_EXCEEDED arrives before the client cancels the HTTP call.
const SERVER_TIMEOUT_BUFFER: Duration = Duration::from_secs(5);

/// Command passed to [`SandboxCommands::run`] or [`SandboxCommands::start`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandInput {
    /// Shell string executed as `["/bin/sh", "-c", cmd]`.
    Shell(String),
    /// Explicit argv vector executed directly without shell interpretation.
    Argv(Vec<String>),
}

impl CommandInput {
    pub(crate) fn normalize(self) -> Result<Vec<String>, SandboxError> {
        match self {
            Self::Shell(cmd) => {
                if cmd.trim().is_empty() {
                    return Err(SandboxError::invalid_argument(
                        "command must be a non-empty string",
                    ));
                }
                Ok(vec!["/bin/sh".into(), "-c".into(), cmd])
            }
            Self::Argv(argv) => {
                let Some(first) = argv.first() else {
                    return Err(SandboxError::invalid_argument(
                        "command must be a non-empty string or argv sequence",
                    ));
                };
                // Only argv[0] must be non-empty; later arguments may
                // legitimately be empty strings (for example `["printf", "%s", ""]`).
                if first.is_empty() {
                    return Err(SandboxError::invalid_argument(
                        "command executable must be a non-empty string",
                    ));
                }
                Ok(argv)
            }
        }
    }
}

impl From<&str> for CommandInput {
    fn from(value: &str) -> Self {
        Self::Shell(value.to_owned())
    }
}

impl From<String> for CommandInput {
    fn from(value: String) -> Self {
        Self::Shell(value)
    }
}

impl From<Vec<String>> for CommandInput {
    fn from(value: Vec<String>) -> Self {
        Self::Argv(value)
    }
}

impl From<&[&str]> for CommandInput {
    fn from(value: &[&str]) -> Self {
        Self::Argv(value.iter().map(|part| (*part).to_owned()).collect())
    }
}

impl<const N: usize> From<[&str; N]> for CommandInput {
    fn from(value: [&str; N]) -> Self {
        Self::Argv(value.into_iter().map(str::to_owned).collect())
    }
}

impl<const N: usize> From<[String; N]> for CommandInput {
    fn from(value: [String; N]) -> Self {
        Self::Argv(value.into_iter().collect())
    }
}

/// Completed output of a command run in a [`Sandbox`](crate::Sandbox).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandResult {
    /// Returns [`SandboxError::CommandExit`] if `exit_code != 0`.
    pub fn check(self, command: Vec<String>) -> Result<Self, SandboxError> {
        if self.exit_code != 0 {
            return Err(SandboxError::CommandExit(Box::new(CommandExitError {
                exit_code: self.exit_code,
                stdout: self.stdout,
                stderr: self.stderr,
                command,
            })));
        }
        Ok(self)
    }
}

type OutputCallback = Box<dyn FnMut(&str) + Send>;

/// Options for [`SandboxCommands::run`] and [`SandboxCommands::start`].
#[derive(Default)]
pub struct CommandRunOptions {
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub timeout: Option<Duration>,
    pub stdin: Option<Vec<u8>>,
    pub user: Option<String>,
    pub check: bool,
    pub on_stdout: Option<OutputCallback>,
    pub on_stderr: Option<OutputCallback>,
}

impl CommandRunOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn envs<K, V>(mut self, vars: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in vars {
            self.env.insert(k.into(), v.into());
        }
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }

    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    pub fn check(mut self, check: bool) -> Self {
        self.check = check;
        self
    }

    pub fn on_stdout(mut self, callback: impl FnMut(&str) + Send + 'static) -> Self {
        self.on_stdout = Some(Box::new(callback));
        self
    }

    pub fn on_stderr(mut self, callback: impl FnMut(&str) + Send + 'static) -> Self {
        self.on_stderr = Some(Box::new(callback));
        self
    }
}

/// Options for [`CommandHandle::wait`].
#[derive(Clone, Debug)]
pub struct CommandWaitOptions {
    pub timeout: Option<Duration>,
    pub poll_interval: Duration,
    pub check: bool,
}

impl Default for CommandWaitOptions {
    fn default() -> Self {
        Self {
            timeout: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            check: false,
        }
    }
}

impl CommandWaitOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    pub fn check(mut self, check: bool) -> Self {
        self.check = check;
        self
    }
}

/// Lifecycle state of a durable session inside a [`Sandbox`](crate::Sandbox).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxSessionState {
    Unspecified,
    Starting,
    Running,
    Stopping,
    Stopped,
    Exited,
    Failed,
    Interrupted,
}

impl SandboxSessionState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Exited | Self::Stopped | Self::Failed | Self::Interrupted
        )
    }

    fn from_proto(value: Option<EnvironmentSessionState>) -> Self {
        match value {
            Some(EnvironmentSessionState::Starting) => Self::Starting,
            Some(EnvironmentSessionState::Running) => Self::Running,
            Some(EnvironmentSessionState::Stopping) => Self::Stopping,
            Some(EnvironmentSessionState::Stopped) => Self::Stopped,
            Some(EnvironmentSessionState::Exited) => Self::Exited,
            Some(EnvironmentSessionState::Failed) => Self::Failed,
            Some(EnvironmentSessionState::Interrupted) => Self::Interrupted,
            _ => Self::Unspecified,
        }
    }
}

/// Snapshot of one durable command or PTY session.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxSession {
    pub session_id: String,
    pub state: SandboxSessionState,
    pub command: Vec<String>,
    pub working_dir: String,
    pub pty: bool,
    pub exit_code: Option<i32>,
    pub output_start_offset: u64,
    pub output_end_offset: u64,
    pub status_message: String,
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
}

impl SandboxSession {
    fn from_proto(session: EnvironmentSession) -> Self {
        Self {
            session_id: session.session_id,
            state: SandboxSessionState::from_proto(session.state.as_known()),
            command: session.command,
            working_dir: session.working_dir,
            pty: session.pty,
            exit_code: session.exit_code,
            output_start_offset: session.output_start_offset,
            output_end_offset: session.output_end_offset,
            status_message: session.status_message,
            name: session.name,
            created_at: session.created_at.into_option(),
            started_at: session.started_at.into_option(),
            finished_at: session.finished_at.into_option(),
        }
    }
}

/// Output stream kind for a durable session chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOutputStream {
    Unspecified,
    Stdout,
    Stderr,
    Pty,
}

impl SessionOutputStream {
    fn from_proto(value: Option<EnvironmentSessionOutputStream>) -> Self {
        match value {
            Some(EnvironmentSessionOutputStream::Stdout) => Self::Stdout,
            Some(EnvironmentSessionOutputStream::Stderr) => Self::Stderr,
            Some(EnvironmentSessionOutputStream::Pty) => Self::Pty,
            _ => Self::Unspecified,
        }
    }
}

/// One retained output slice from a durable session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOutputChunk {
    pub offset: u64,
    pub next_offset: u64,
    pub stream: SessionOutputStream,
    pub data: Vec<u8>,
    pub text: String,
}

/// One page of retained durable session output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOutputPage {
    pub chunks: Vec<SessionOutputChunk>,
    pub next_offset: u64,
    pub eof: bool,
    pub retained_start_offset: u64,
    pub history_gap: bool,
}

/// Options for [`CommandHandle::read_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionOutputOptions {
    pub offset: u64,
    pub limit: u64,
    pub allow_history_gap: bool,
}

/// Handle to a durable command session started via [`SandboxCommands::start`].
pub struct CommandHandle {
    client: CodewireClient,
    org_id: String,
    environment_id: String,
    session_id: String,
    command: Vec<String>,
    cursor: u64,
    on_stdout: Option<OutputCallback>,
    on_stderr: Option<OutputCallback>,
}

impl CommandHandle {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn command(&self) -> &[String] {
        &self.command
    }

    /// Fetch the latest durable session status.
    pub async fn status(&self) -> Result<SandboxSession, SandboxError> {
        let response = self
            .client
            .get_session(GetSessionRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                session_id: self.session_id.clone(),
                ..Default::default()
            })
            .await?;
        let session = response
            .session
            .into_option()
            .ok_or_else(|| SandboxError::internal("session response omitted session"))?;
        Ok(SandboxSession::from_proto(session))
    }

    /// Write bytes or UTF-8 text to the session's stdin.
    pub async fn send_stdin(&self, data: impl AsRef<[u8]>) -> Result<(), SandboxError> {
        let bytes = data.as_ref();
        if bytes.is_empty() {
            return Err(SandboxError::invalid_argument(
                "stdin payload must not be empty",
            ));
        }
        self.client
            .send_session_input(SendSessionInputRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                session_id: self.session_id.clone(),
                data: bytes.to_vec(),
                ..Default::default()
            })
            .await?;
        Ok(())
    }

    /// Read retained output chunks starting from `opts.offset` (default `0`).
    pub async fn read_output(
        &self,
        opts: SessionOutputOptions,
    ) -> Result<SessionOutputPage, SandboxError> {
        let response = self
            .client
            .read_session_output(ReadSessionOutputRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                session_id: self.session_id.clone(),
                offset: opts.offset,
                limit: opts.limit,
                allow_history_gap: opts.allow_history_gap,
                ..Default::default()
            })
            .await?;
        let chunks = response
            .chunks
            .into_iter()
            .map(|chunk| {
                let text = String::from_utf8_lossy(&chunk.data).into_owned();
                SessionOutputChunk {
                    offset: chunk.offset,
                    next_offset: chunk.next_offset,
                    stream: SessionOutputStream::from_proto(chunk.stream.as_known()),
                    data: chunk.data,
                    text,
                }
            })
            .collect();
        Ok(SessionOutputPage {
            chunks,
            next_offset: response.next_offset,
            eof: response.eof,
            retained_start_offset: response.retained_start_offset,
            history_gap: response.history_gap,
        })
    }

    /// Stop the running session.
    pub async fn kill(&self) -> Result<(), SandboxError> {
        self.client
            .stop_session(StopSessionRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                session_id: self.session_id.clone(),
                ..Default::default()
            })
            .await?;
        Ok(())
    }

    /// Poll until the session reaches a terminal state and return its combined
    /// output.
    pub async fn wait(&mut self, opts: CommandWaitOptions) -> Result<CommandResult, SandboxError> {
        validate_optional_timeout(opts.timeout)?;
        let poll_interval = if opts.poll_interval.is_zero() {
            DEFAULT_POLL_INTERVAL
        } else {
            opts.poll_interval
        };
        let deadline = opts.timeout.and_then(|t| Instant::now().checked_add(t));
        let mut stdout = String::new();
        let mut stderr = String::new();

        loop {
            let session = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(SandboxError::timeout(format!(
                            "command session {} did not finish within {:?}",
                            self.session_id,
                            opts.timeout.unwrap_or_default()
                        )));
                    }
                    tokio::time::timeout(remaining, async {
                        self.drain_output(&mut stdout, &mut stderr).await?;
                        self.status().await
                    })
                    .await
                    .map_err(|_| {
                        SandboxError::timeout(format!(
                            "command session {} did not finish within {:?}",
                            self.session_id,
                            opts.timeout.unwrap_or_default()
                        ))
                    })??
                }
                None => {
                    self.drain_output(&mut stdout, &mut stderr).await?;
                    self.status().await?
                }
            };
            if session.state.is_terminal() {
                if let Some(deadline) = deadline {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if !remaining.is_zero()
                        && let Ok(drain_res) = tokio::time::timeout(
                            remaining,
                            self.drain_output(&mut stdout, &mut stderr),
                        )
                        .await
                    {
                        drain_res?;
                    }
                } else {
                    self.drain_output(&mut stdout, &mut stderr).await?;
                }
                let exit_code = session.exit_code.unwrap_or(match session.state {
                    SandboxSessionState::Exited => 0,
                    _ => 1,
                });
                let result = CommandResult {
                    exit_code,
                    stdout,
                    stderr,
                };
                return if opts.check {
                    result.check(self.command.clone())
                } else {
                    Ok(result)
                };
            }
            if let Some(deadline) = deadline {
                let now = Instant::now();
                if now >= deadline {
                    return Err(SandboxError::timeout(format!(
                        "command session {} did not finish within {:?}",
                        self.session_id,
                        opts.timeout.unwrap_or_default()
                    )));
                }
                let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
                tokio::time::sleep(sleep_for).await;
            } else {
                tokio::time::sleep(poll_interval).await;
            }
        }
    }

    async fn drain_output(
        &mut self,
        stdout: &mut String,
        stderr: &mut String,
    ) -> Result<(), SandboxError> {
        loop {
            let page = self
                .read_output(SessionOutputOptions {
                    offset: self.cursor,
                    limit: 0,
                    allow_history_gap: true,
                })
                .await?;
            for chunk in &page.chunks {
                if chunk.stream == SessionOutputStream::Stderr {
                    stderr.push_str(&chunk.text);
                    if let Some(cb) = self.on_stderr.as_mut() {
                        cb(&chunk.text);
                    }
                } else {
                    stdout.push_str(&chunk.text);
                    if let Some(cb) = self.on_stdout.as_mut() {
                        cb(&chunk.text);
                    }
                }
            }
            let advanced = page.next_offset > self.cursor;
            if advanced {
                self.cursor = page.next_offset;
            }
            if !advanced || page.chunks.is_empty() || page.eof {
                return Ok(());
            }
        }
    }
}

/// Command execution namespace on a [`Sandbox`](crate::Sandbox).
#[derive(Clone)]
pub struct SandboxCommands {
    pub(crate) client: CodewireClient,
    pub(crate) org_id: String,
    pub(crate) environment_id: String,
}

/// Cloudflare's proxy aborts silent unary HTTP responses after 100s with
/// HTTP 524; route commands with timeouts above 60s over `StreamExec` instead.
const UNARY_EXEC_MAX_TIMEOUT: Duration = Duration::from_secs(60);

impl SandboxCommands {
    /// Execute a command and wait for it to finish.
    ///
    /// Routes to `ExecService.Run` when `stdin` is supplied, `StreamExec` when
    /// `on_stdout` or `on_stderr` callbacks are registered or `timeout` exceeds
    /// 60 seconds, and unary `Exec` otherwise.
    pub async fn run(
        &self,
        cmd: impl Into<CommandInput>,
        opts: CommandRunOptions,
    ) -> Result<CommandResult, SandboxError> {
        let argv = cmd.into().normalize()?;
        validate_optional_timeout(opts.timeout)?;

        if opts.stdin.is_some() {
            return self.run_with_stdin(argv, opts).await;
        }
        if opts.on_stdout.is_some()
            || opts.on_stderr.is_some()
            || opts.timeout.is_some_and(|t| t > UNARY_EXEC_MAX_TIMEOUT)
        {
            return self.run_streaming(argv, opts).await;
        }
        self.run_unary(argv, opts).await
    }

    /// Launch a durable background command session and return its
    /// [`CommandHandle`] immediately.
    pub async fn start(
        &self,
        cmd: impl Into<CommandInput>,
        opts: CommandRunOptions,
    ) -> Result<CommandHandle, SandboxError> {
        let argv = cmd.into().normalize()?;
        validate_optional_timeout(opts.timeout)?;
        if opts.user.as_deref().is_some_and(|u| !u.is_empty()) {
            return Err(SandboxError::invalid_argument(
                "user is not supported for background sessions",
            ));
        }

        let response = self
            .client
            .launch_session(LaunchSessionRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                command: argv,
                working_dir: opts.cwd.unwrap_or_default(),
                env: opts.env.into_iter().collect(),
                pty: false,
                ..Default::default()
            })
            .await?;
        let session = response
            .session
            .into_option()
            .ok_or_else(|| SandboxError::internal("launch session response omitted session"))?;
        let parsed = SandboxSession::from_proto(session);
        let handle = CommandHandle {
            client: self.client.clone(),
            org_id: self.org_id.clone(),
            environment_id: self.environment_id.clone(),
            session_id: parsed.session_id,
            command: parsed.command,
            cursor: 0,
            on_stdout: opts.on_stdout,
            on_stderr: opts.on_stderr,
        };
        if let Some(stdin) = opts.stdin
            && !stdin.is_empty()
        {
            handle.send_stdin(stdin).await?;
        }
        Ok(handle)
    }

    /// List durable command and terminal sessions in this Sandbox.
    pub async fn list(&self) -> Result<Vec<SandboxSession>, SandboxError> {
        let response = self
            .client
            .list_sessions(ListSessionsRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                ..Default::default()
            })
            .await?;
        Ok(response
            .sessions
            .into_iter()
            .map(SandboxSession::from_proto)
            .collect())
    }

    /// Fetch one durable session handle by ID.
    pub async fn get(&self, session_id: impl Into<String>) -> Result<CommandHandle, SandboxError> {
        let response = self
            .client
            .get_session(GetSessionRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                session_id: session_id.into(),
                ..Default::default()
            })
            .await?;
        let session = response
            .session
            .into_option()
            .ok_or_else(|| SandboxError::internal("session response omitted session"))?;
        let parsed = SandboxSession::from_proto(session);
        Ok(CommandHandle {
            client: self.client.clone(),
            org_id: self.org_id.clone(),
            environment_id: self.environment_id.clone(),
            session_id: parsed.session_id,
            command: parsed.command,
            cursor: 0,
            on_stdout: None,
            on_stderr: None,
        })
    }

    async fn run_unary(
        &self,
        argv: Vec<String>,
        opts: CommandRunOptions,
    ) -> Result<CommandResult, SandboxError> {
        let request = ExecRequest {
            org_id: self.org_id.clone(),
            environment_id: self.environment_id.clone(),
            command: argv.clone(),
            working_dir: opts.cwd.unwrap_or_default(),
            env: opts.env.into_iter().collect(),
            timeout: opts.timeout.map(ProtoDuration::from).into(),
            user: opts.user.unwrap_or_default(),
            ..Default::default()
        };
        let response = if let Some(timeout) = opts.timeout {
            self.client
                .exec_with_transport_timeout(request, timeout.saturating_add(SERVER_TIMEOUT_BUFFER))
                .await?
        } else {
            self.client.exec(request).await?
        };
        let result = CommandResult {
            exit_code: response.exit_code,
            stdout: String::from_utf8_lossy(&response.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&response.stderr).into_owned(),
        };
        if opts.check {
            result.check(argv)
        } else {
            Ok(result)
        }
    }

    async fn run_streaming(
        &self,
        argv: Vec<String>,
        mut opts: CommandRunOptions,
    ) -> Result<CommandResult, SandboxError> {
        let request = StreamExecRequest {
            org_id: self.org_id.clone(),
            environment_id: self.environment_id.clone(),
            command: argv.clone(),
            working_dir: opts.cwd.unwrap_or_default(),
            env: opts.env.into_iter().collect(),
            user: opts.user.unwrap_or_default(),
            timeout: opts.timeout.map(ProtoDuration::from).into(),
            ..Default::default()
        };
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let mut exit_code = 0;

        let transport_timeout = opts
            .timeout
            .map(|timeout| timeout.saturating_add(SERVER_TIMEOUT_BUFFER));
        let fut = self
            .client
            .stream_exec(request, transport_timeout, |message| match message.event {
                Some(stream_exec_response::Event::Stdout(chunk)) => {
                    if let Some(cb) = opts.on_stdout.as_mut() {
                        cb(&String::from_utf8_lossy(&chunk));
                    }
                    stdout_bytes.extend_from_slice(&chunk);
                }
                Some(stream_exec_response::Event::Stderr(chunk)) => {
                    if let Some(cb) = opts.on_stderr.as_mut() {
                        cb(&String::from_utf8_lossy(&chunk));
                    }
                    stderr_bytes.extend_from_slice(&chunk);
                }
                Some(stream_exec_response::Event::ExitCode(code)) => {
                    exit_code = code;
                }
                None => {}
            });

        if let Some(timeout) = transport_timeout {
            tokio::time::timeout(timeout, fut).await.map_err(|_| {
                SandboxError::timeout(format!("command timed out after {timeout:?}"))
            })??;
        } else {
            fut.await?;
        }

        let result = CommandResult {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        };
        if opts.check {
            result.check(argv)
        } else {
            Ok(result)
        }
    }

    async fn run_with_stdin(
        &self,
        argv: Vec<String>,
        mut opts: CommandRunOptions,
    ) -> Result<CommandResult, SandboxError> {
        let stdin_bytes = opts.stdin.take().unwrap_or_default();
        let start = RunStart {
            org_id: self.org_id.clone(),
            environment_id: self.environment_id.clone(),
            command: argv.clone(),
            working_dir: opts.cwd.unwrap_or_default(),
            env: opts.env.into_iter().collect(),
            timeout: opts.timeout.map(ProtoDuration::from).into(),
            allocate_tty: false,
            term: String::new(),
            columns: 0,
            rows: 0,
            user: opts.user.unwrap_or_default(),
            ..Default::default()
        };

        let transport_timeout = opts
            .timeout
            .map(|t| t.saturating_add(SERVER_TIMEOUT_BUFFER));
        let drive = async {
            let mut session = self
                .client
                .run_with_transport_timeout(start, transport_timeout)
                .await?;
            let input = session.input_handle();
            let mut sender = AbortOnDrop::new(tokio::spawn(async move {
                for chunk in stdin_bytes.chunks(STDIN_CHUNK_BYTES) {
                    input
                        .send(RunRequest {
                            input: Some(run_request::Input::Stdin(chunk.to_vec())),
                            ..Default::default()
                        })
                        .await?;
                }
                input
                    .send(RunRequest {
                        input: Some(run_request::Input::CloseStdin(Box::default())),
                        ..Default::default()
                    })
                    .await
            }));

            let mut stdout_bytes = Vec::new();
            let mut stderr_bytes = Vec::new();
            let mut exit_code = 0;
            let mut saw_exit_code = false;
            while let Some(response) = session.next_output().await? {
                match response.event {
                    Some(run_response::Event::Stdout(chunk)) => {
                        if let Some(cb) = opts.on_stdout.as_mut() {
                            cb(&String::from_utf8_lossy(&chunk));
                        }
                        stdout_bytes.extend_from_slice(&chunk);
                    }
                    Some(run_response::Event::Stderr(chunk)) => {
                        if let Some(cb) = opts.on_stderr.as_mut() {
                            cb(&String::from_utf8_lossy(&chunk));
                        }
                        stderr_bytes.extend_from_slice(&chunk);
                    }
                    Some(run_response::Event::ExitCode(code)) => {
                        exit_code = code;
                        saw_exit_code = true;
                    }
                    None => {}
                }
            }
            if saw_exit_code {
                // Process exited cleanly; abort any remaining stdin writes so an
                // early-exit command with a large stdin does not fail or hang.
                sender.abort();
            } else if let Some(handle) = sender.take()
                && let Ok(Err(send_err)) = handle.await
            {
                return Err(SandboxError::from(send_err));
            }
            Ok::<CommandResult, SandboxError>(CommandResult {
                exit_code,
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            })
        };

        let result = if let Some(timeout) = opts.timeout {
            tokio::time::timeout(timeout.saturating_add(SERVER_TIMEOUT_BUFFER), drive)
                .await
                .map_err(|_| {
                    SandboxError::timeout(format!("command timed out after {timeout:?}"))
                })??
        } else {
            drive.await?
        };
        if opts.check {
            result.check(argv)
        } else {
            Ok(result)
        }
    }
}

/// Options for [`SandboxTerminal::open`].
#[derive(Clone, Debug)]
pub struct TerminalOpenOptions {
    pub cols: u32,
    pub rows: u32,
    pub command: Option<CommandInput>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub term: String,
    pub name: Option<String>,
}

impl Default for TerminalOpenOptions {
    fn default() -> Self {
        Self {
            cols: 80,
            rows: 24,
            command: None,
            cwd: None,
            env: BTreeMap::new(),
            term: "xterm-256color".into(),
            name: None,
        }
    }
}

impl TerminalOpenOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn dimensions(mut self, cols: u32, rows: u32) -> Self {
        self.cols = cols;
        self.rows = rows;
        self
    }

    pub fn command(mut self, command: impl Into<CommandInput>) -> Self {
        self.command = Some(command.into());
        self
    }

    pub fn cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn term(mut self, term: impl Into<String>) -> Self {
        self.term = term.into();
        self
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Handle to a durable PTY session opened via [`SandboxTerminal::open`].
pub struct TerminalSession {
    handle: CommandHandle,
    cols: u32,
    rows: u32,
}

impl TerminalSession {
    pub fn session_id(&self) -> &str {
        self.handle.session_id()
    }

    pub fn command(&self) -> &[String] {
        self.handle.command()
    }

    pub fn cols(&self) -> u32 {
        self.cols
    }

    pub fn rows(&self) -> u32 {
        self.rows
    }

    pub async fn status(&self) -> Result<SandboxSession, SandboxError> {
        self.handle.status().await
    }

    pub async fn send_stdin(&self, data: impl AsRef<[u8]>) -> Result<(), SandboxError> {
        self.handle.send_stdin(data).await
    }

    pub async fn read_output(
        &self,
        opts: SessionOutputOptions,
    ) -> Result<SessionOutputPage, SandboxError> {
        self.handle.read_output(opts).await
    }

    pub async fn kill(&self) -> Result<(), SandboxError> {
        self.handle.kill().await
    }

    /// Alias for [`Self::kill`] to close the terminal session.
    pub async fn close(&self) -> Result<(), SandboxError> {
        self.kill().await
    }

    pub async fn wait(&mut self, opts: CommandWaitOptions) -> Result<CommandResult, SandboxError> {
        self.handle.wait(opts).await
    }
}

/// Terminal (PTY) namespace on a [`Sandbox`](crate::Sandbox).
#[derive(Clone)]
pub struct SandboxTerminal {
    pub(crate) client: CodewireClient,
    pub(crate) org_id: String,
    pub(crate) environment_id: String,
}

impl SandboxTerminal {
    /// Open a durable PTY session in this Sandbox.
    pub async fn open(&self, opts: TerminalOpenOptions) -> Result<TerminalSession, SandboxError> {
        if opts.cols == 0 {
            return Err(SandboxError::invalid_argument(
                "cols must be a positive integer",
            ));
        }
        if opts.rows == 0 {
            return Err(SandboxError::invalid_argument(
                "rows must be a positive integer",
            ));
        }
        let command = match opts.command {
            Some(cmd) => cmd.normalize()?,
            None => Vec::new(),
        };
        let term = if opts.term.is_empty() {
            "xterm-256color".into()
        } else {
            opts.term
        };
        let response = self
            .client
            .launch_session(LaunchSessionRequest {
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                command,
                working_dir: opts.cwd.unwrap_or_default(),
                env: opts.env.into_iter().collect(),
                pty: true,
                term,
                columns: opts.cols,
                rows: opts.rows,
                name: opts.name.unwrap_or_default(),
                ..Default::default()
            })
            .await?;
        let session = response
            .session
            .into_option()
            .ok_or_else(|| SandboxError::internal("launch session response omitted session"))?;
        let parsed = SandboxSession::from_proto(session);
        Ok(TerminalSession {
            handle: CommandHandle {
                client: self.client.clone(),
                org_id: self.org_id.clone(),
                environment_id: self.environment_id.clone(),
                session_id: parsed.session_id,
                command: parsed.command,
                cursor: 0,
                on_stdout: None,
                on_stderr: None,
            },
            cols: opts.cols,
            rows: opts.rows,
        })
    }
}

fn validate_optional_timeout(timeout: Option<Duration>) -> Result<(), SandboxError> {
    if let Some(t) = timeout
        && t.is_zero()
    {
        return Err(SandboxError::invalid_argument(
            "timeout must be a positive duration",
        ));
    }
    Ok(())
}

struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn take(&mut self) -> Option<tokio::task::JoinHandle<T>> {
        self.0.take()
    }

    fn abort(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.abort();
    }
}
