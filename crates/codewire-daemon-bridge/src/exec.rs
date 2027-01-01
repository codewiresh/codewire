//! Shared public `ExecService` adapter for the private guest daemon.
//!
//! Platform and local backends own coordinate authorization and daemon
//! discovery. This module owns public validation, timeout behavior, private
//! framing, byte-preserving conversion, backpressure, and half-close behavior.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use buffa_types::Duration;
use codewire_proto::codewire::v1 as proto;
use connectrpc::{InboundStream, RequestContext, ServiceRequest, ServiceResult, ServiceStream};
use futures::StreamExt as _;
use tokio::sync::mpsc;

use crate::client::{
    DaemonClient, DaemonClientError, DaemonRunInput, DaemonRunOutput, DaemonRunSession,
    DaemonRunStart,
};
use crate::drain::Restart;
use crate::session::FieldViolation;

const STREAM_BUFFER: usize = 32;
/// Ending the stream ends the command (the daemon stops its process group),
/// so the client is told to run it again.
const COMMAND_RESTARTED: &str =
    "Codewire restarted the server running this command, which stopped it; run it again";
const DEFAULT_EXEC_TIMEOUT: StdDuration = StdDuration::from_secs(600);
// Emit an empty keepalive frame after this much silence so reverse proxies
// with fixed idle read timeouts (e.g. Cloudflare's 100s origin timeout) do
// not abort silent long-running commands with HTTP 524.
const STREAM_KEEPALIVE_INTERVAL: StdDuration = StdDuration::from_secs(30);
// Keep the base64-expanded ProtoJSON response below Connect's default 4 MiB
// message ceiling as well as keeping the protobuf response bounded.
const MAX_UNARY_EXEC_OUTPUT_BYTES: usize = 3 * 1024 * 1024 - 64 * 1024;

#[async_trait]
pub trait ExecBackend: Clone + Send + Sync + 'static {
    /// Completes when this server reaches `restart` (#4426). `None`, the
    /// default, for a server that never drains, as the local supervisor.
    fn server_restart(
        &self,
        _restart: crate::drain::Restart,
    ) -> Option<crate::drain::RestartSignal> {
        None
    }

    fn authorize(&self, ctx: &RequestContext) -> Result<(), connectrpc::ConnectError>;

    /// Admits a stream to this server's revocation fence (#3586): the end it
    /// takes when the authority that admitted it is lost. `None`, the
    /// default, for a server without one, as the local supervisor.
    async fn admit_stream(
        &self,
        _ctx: &RequestContext,
        _org_id: &str,
        _environment_id: &str,
    ) -> Result<Option<crate::drain::EndSignal>, connectrpc::ConnectError> {
        Ok(None)
    }

    fn validation_error(
        &self,
        violations: Vec<FieldViolation>,
        request_id: Option<&str>,
    ) -> connectrpc::ConnectError;

    fn daemon_error(
        &self,
        error: DaemonClientError,
        request_id: Option<&str>,
    ) -> connectrpc::ConnectError;

    fn timeout_error(&self, request_id: Option<&str>) -> connectrpc::ConnectError;

    fn output_limit_error(&self, request_id: Option<&str>) -> connectrpc::ConnectError;

    fn invalid_daemon_frame(&self, request_id: Option<&str>) -> connectrpc::ConnectError;

    async fn daemon(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<DaemonClient, connectrpc::ConnectError>;

    /// Called once both stream admission (if any) and daemon resolution have
    /// succeeded, so best-effort audit hooks never fire for rejected requests
    /// when `admit_stream` and `daemon` run concurrently.
    fn on_exec_admitted(&self, _ctx: &RequestContext, _org_id: &str, _environment_id: &str) {}

    /// Evicts any pooled daemon transport channels for `environment_id` after a
    /// transport error and returns `true` if a cached channel was removed.
    ///
    /// When `true` on a pre-start failure, the bridge reconnects once and
    /// retries opening the exec stream; mid-stream failures only evict and
    /// never retry a command that has already started.
    fn evict_stale_daemon_channel(&self, _environment_id: &str) -> bool {
        false
    }
}

/// Validates and runs a unary non-interactive command against a resolved
/// [`DaemonClient`], sharing timeout, 3 MiB output cap, closed-stdin
/// pipelining, and mid-stream transport eviction with `ExecService.Exec`.
#[allow(clippy::too_many_arguments)]
pub async fn run_unary_command<B: ExecBackend>(
    backend: &B,
    daemon: DaemonClient,
    environment_id: &str,
    command: Vec<String>,
    working_dir: String,
    env: impl IntoIterator<Item = (String, String)>,
    user: String,
    timeout: StdDuration,
    request_id: Option<&str>,
    reconnect: impl std::future::Future<Output = Result<DaemonClient, connectrpc::ConnectError>>,
) -> Result<proto::ExecResponse, connectrpc::ConnectError> {
    let start = daemon_start(command, working_dir, env, user, false, String::new(), 0, 0);
    let session = match daemon.start_run_closed_stdin(start.clone()).await {
        Ok(session) => session,
        Err(error) if is_retryable_start_transport_error(&error) => {
            if !backend.evict_stale_daemon_channel(environment_id) {
                return Err(backend.daemon_error(error, request_id));
            }
            let fresh = reconnect.await?;
            fresh
                .start_run_closed_stdin(start)
                .await
                .map_err(|retry_err| {
                    if is_retryable_start_transport_error(&retry_err) {
                        let _ = backend.evict_stale_daemon_channel(environment_id);
                    }
                    backend.daemon_error(retry_err, request_id)
                })?
        }
        Err(error) => return Err(backend.daemon_error(error, request_id)),
    };
    collect_unary_exec(backend, environment_id, session, timeout, request_id).await
}

async fn collect_unary_exec<B: ExecBackend>(
    backend: &B,
    environment_id: &str,
    mut session: DaemonRunSession,
    timeout: StdDuration,
    request_id: Option<&str>,
) -> Result<proto::ExecResponse, connectrpc::ConnectError> {
    tokio::time::timeout(timeout, async move {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        loop {
            match session.next_output().await {
                Ok(Some(DaemonRunOutput::Stdout(data))) => {
                    if !extend_unary_output(&mut stdout, &stderr, &data) {
                        return Err(backend.output_limit_error(request_id));
                    }
                }
                Ok(Some(DaemonRunOutput::Stderr(data))) => {
                    if !extend_unary_output(&mut stderr, &stdout, &data) {
                        return Err(backend.output_limit_error(request_id));
                    }
                }
                Ok(Some(DaemonRunOutput::Exit(exit_code))) => {
                    return Ok(proto::ExecResponse {
                        exit_code,
                        stdout,
                        stderr,
                        ..Default::default()
                    });
                }
                Ok(None) => return Err(backend.invalid_daemon_frame(request_id)),
                Err(error) => {
                    if is_retryable_start_transport_error(&error) {
                        let _ = backend.evict_stale_daemon_channel(environment_id);
                    }
                    return Err(backend.daemon_error(error, request_id));
                }
            }
        }
    })
    .await
    .map_err(|_| backend.timeout_error(request_id))?
}

fn is_retryable_start_transport_error(error: &DaemonClientError) -> bool {
    match error {
        DaemonClientError::Connect | DaemonClientError::RequestClosed => true,
        DaemonClientError::Status(status) => {
            matches!(
                status.code(),
                tonic::Code::Unavailable | tonic::Code::Unknown
            )
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_session_with_stale_reconnect<B: ExecBackend>(
    backend: &B,
    ctx: &RequestContext,
    org_id: &str,
    environment_id: &str,
    daemon: DaemonClient,
    start: DaemonRunStart,
    close_stdin: bool,
    request_id: Option<&str>,
) -> Result<DaemonRunSession, connectrpc::ConnectError> {
    let attempt = if close_stdin {
        daemon.start_run_closed_stdin(start.clone()).await
    } else {
        daemon.start_run(start.clone()).await
    };
    match attempt {
        Ok(session) => Ok(session),
        Err(error) if is_retryable_start_transport_error(&error) => {
            if !backend.evict_stale_daemon_channel(environment_id) {
                return Err(backend.daemon_error(error, request_id));
            }
            let fresh = backend.daemon(ctx, org_id, environment_id).await?;
            let retry = if close_stdin {
                fresh.start_run_closed_stdin(start).await
            } else {
                fresh.start_run(start).await
            };
            retry.map_err(|retry_err| {
                if is_retryable_start_transport_error(&retry_err) {
                    let _ = backend.evict_stale_daemon_channel(environment_id);
                }
                backend.daemon_error(retry_err, request_id)
            })
        }
        Err(error) => Err(backend.daemon_error(error, request_id)),
    }
}

/// Validates a non-interactive initial command's `command`, `user`, and
/// `timeout` fields using the exact same rules as `ExecService.Exec`.
pub fn validate_initial_exec_command(
    command: &[String],
    user: &str,
    timeout: Option<Duration>,
    command_path: &'static str,
    user_path: &'static str,
    timeout_path: &'static str,
) -> Result<StdDuration, Vec<FieldViolation>> {
    let mut violations = Vec::new();
    if command.is_empty() {
        violations.push(FieldViolation {
            path: Cow::Borrowed(command_path),
            message: "must not be empty",
        });
    }
    if !user.is_empty() && user != "root" {
        violations.push(FieldViolation {
            path: Cow::Borrowed(user_path),
            message: "must be empty or \"root\"",
        });
    }
    let resolved_timeout = match timeout {
        None => Ok(DEFAULT_EXEC_TIMEOUT),
        Some(duration) => match StdDuration::try_from(duration) {
            Ok(std_dur) if std_dur.is_zero() => Ok(DEFAULT_EXEC_TIMEOUT),
            Ok(std_dur) => Ok(std_dur),
            Err(_) => {
                violations.push(FieldViolation {
                    path: Cow::Borrowed(timeout_path),
                    message: "must be a valid non-negative duration",
                });
                Err(())
            }
        },
    };
    if !violations.is_empty() {
        return Err(violations);
    }
    Ok(resolved_timeout.expect("violations checked above"))
}

#[derive(Clone)]
pub struct ExecBridge<B> {
    backend: B,
}

impl<B> ExecBridge<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }
}

pub fn router<B>(backend: B) -> connectrpc::Router
where
    B: ExecBackend,
{
    connectrpc::Router::new().add_service(Arc::new(ExecBridge::new(backend)))
}

#[allow(refining_impl_trait)]
impl<B> proto::ExecService for ExecBridge<B>
where
    B: ExecBackend,
{
    async fn exec(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ExecRequest>,
    ) -> ServiceResult<proto::ExecResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = request_id(&ctx);
        let request = request.to_owned_message();
        let violations = exec_violations(
            &request.org_id,
            &request.environment_id,
            &request.command,
            &request.user,
            "/org_id",
            "/environment_id",
            "/command",
            "/user",
        );
        if !violations.is_empty() {
            return Err(self.backend.validation_error(violations, request_id));
        }
        let timeout = exec_timeout(request.timeout.into_option())
            .map_err(|violations| self.backend.validation_error(violations, request_id))?;
        let daemon = self
            .backend
            .daemon(&ctx, &request.org_id, &request.environment_id)
            .await?;
        self.backend
            .on_exec_admitted(&ctx, &request.org_id, &request.environment_id);
        let result = run_unary_command(
            &self.backend,
            daemon,
            &request.environment_id,
            request.command,
            request.working_dir,
            request.env,
            request.user,
            timeout,
            request_id,
            self.backend
                .daemon(&ctx, &request.org_id, &request.environment_id),
        )
        .await?;
        connectrpc::Response::ok(result)
    }

    async fn stream_exec(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StreamExecRequest>,
    ) -> ServiceResult<ServiceStream<proto::StreamExecResponse>> {
        self.backend.authorize(&ctx)?;
        let request_id = owned_request_id(&ctx);
        let request = request.to_owned_message();
        let violations = exec_violations(
            &request.org_id,
            &request.environment_id,
            &request.command,
            &request.user,
            "/org_id",
            "/environment_id",
            "/command",
            "/user",
        );
        if !violations.is_empty() {
            return Err(self
                .backend
                .validation_error(violations, request_id.as_deref()));
        }
        let timeout = stream_exec_timeout(request.timeout.into_option()).map_err(|violations| {
            self.backend
                .validation_error(violations, request_id.as_deref())
        })?;
        let (revoked, daemon) = tokio::join!(
            self.backend
                .admit_stream(&ctx, &request.org_id, &request.environment_id),
            self.backend
                .daemon(&ctx, &request.org_id, &request.environment_id),
        );
        let revoked = revoked?;
        let daemon = daemon?;
        self.backend
            .on_exec_admitted(&ctx, &request.org_id, &request.environment_id);
        let session = start_session_with_stale_reconnect(
            &self.backend,
            &ctx,
            &request.org_id,
            &request.environment_id,
            daemon,
            daemon_start(
                request.command,
                request.working_dir,
                request.env,
                request.user,
                false,
                String::new(),
                0,
                0,
            ),
            true,
            request_id.as_deref(),
        )
        .await?;

        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(relay_stream_exec(
            session,
            request.environment_id,
            timeout,
            self.backend.clone(),
            request_id,
            STREAM_KEEPALIVE_INTERVAL,
            tx,
        ));
        connectrpc::Response::stream_ok(crate::drain::end_on(
            receiver_stream(rx),
            crate::drain::restart_end(
                self.backend.server_restart(Restart::Deadline),
                COMMAND_RESTARTED,
            )
            .into_iter()
            .chain(revoked),
        ))
    }

    async fn run(
        &self,
        ctx: RequestContext,
        mut requests: InboundStream<proto::RunRequest>,
    ) -> ServiceResult<ServiceStream<proto::RunResponse>> {
        self.backend.authorize(&ctx)?;
        let request_id = owned_request_id(&ctx);
        let first = requests
            .next()
            .await
            .ok_or_else(|| {
                self.backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/start"),
                        message: "must be the first message",
                    }],
                    request_id.as_deref(),
                )
            })??
            .to_owned_message();
        let start = match first.input {
            Some(proto::run_request::Input::Start(start)) => *start,
            _ => {
                return Err(self.backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/start"),
                        message: "must be the first message",
                    }],
                    request_id.as_deref(),
                ));
            }
        };
        let violations = exec_violations(
            &start.org_id,
            &start.environment_id,
            &start.command,
            &start.user,
            "/start/org_id",
            "/start/environment_id",
            "/start/command",
            "/start/user",
        );
        if !violations.is_empty() {
            return Err(self
                .backend
                .validation_error(violations, request_id.as_deref()));
        }
        let timeout = run_timeout(start.timeout.clone().into_option()).map_err(|violations| {
            self.backend
                .validation_error(violations, request_id.as_deref())
        })?;
        let (revoked, daemon) = tokio::join!(
            self.backend
                .admit_stream(&ctx, &start.org_id, &start.environment_id),
            self.backend
                .daemon(&ctx, &start.org_id, &start.environment_id),
        );
        let revoked = revoked?;
        let daemon = daemon?;
        self.backend
            .on_exec_admitted(&ctx, &start.org_id, &start.environment_id);
        let session = start_session_with_stale_reconnect(
            &self.backend,
            &ctx,
            &start.org_id,
            &start.environment_id,
            daemon,
            daemon_start(
                start.command,
                start.working_dir,
                start.env,
                start.user,
                start.allocate_tty,
                start.term,
                terminal_dimension(start.columns),
                terminal_dimension(start.rows),
            ),
            false,
            request_id.as_deref(),
        )
        .await?;

        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(relay_run(
            requests,
            session,
            start.environment_id,
            timeout,
            self.backend.clone(),
            request_id,
            STREAM_KEEPALIVE_INTERVAL,
            tx,
        ));
        connectrpc::Response::stream_ok(crate::drain::end_on(
            receiver_stream(rx),
            crate::drain::restart_end(
                self.backend.server_restart(Restart::Deadline),
                COMMAND_RESTARTED,
            )
            .into_iter()
            .chain(revoked),
        ))
    }
}

async fn relay_stream_exec<B: ExecBackend>(
    mut session: DaemonRunSession,
    environment_id: String,
    timeout: Option<StdDuration>,
    backend: B,
    request_id: Option<String>,
    keepalive_interval: StdDuration,
    tx: mpsc::Sender<Result<proto::StreamExecResponse, connectrpc::ConnectError>>,
) {
    let mut deadline = timeout.map(|timeout| Box::pin(tokio::time::sleep(timeout)));
    let keepalive = tokio::time::sleep(keepalive_interval);
    tokio::pin!(keepalive);
    loop {
        let output = tokio::select! {
            // Nobody reads the output any more: dropping the daemon session
            // ends the command, as relay_run does.
            () = tx.closed() => return,
            () = &mut keepalive => {
                keepalive
                    .as_mut()
                    .reset(tokio::time::Instant::now() + keepalive_interval);
                if tx.send(Ok(proto::StreamExecResponse::default())).await.is_err() {
                    return;
                }
                continue;
            }
            () = async {
                match deadline.as_mut() {
                    Some(deadline) => deadline.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                // Returning drops `session`, which stops the command process group.
                let _ = tx.send(Err(backend.timeout_error(request_id.as_deref()))).await;
                return;
            }
            output = session.next_output() => output,
        };
        keepalive
            .as_mut()
            .reset(tokio::time::Instant::now() + keepalive_interval);
        let message = match output {
            Ok(Some(output)) => stream_output(output),
            Ok(None) => Err(backend.invalid_daemon_frame(request_id.as_deref())),
            Err(error) => {
                if is_retryable_start_transport_error(&error) {
                    let _ = backend.evict_stale_daemon_channel(&environment_id);
                }
                Err(backend.daemon_error(error, request_id.as_deref()))
            }
        };
        let terminal = matches!(
            &message,
            Ok(proto::StreamExecResponse {
                event: Some(proto::stream_exec_response::Event::ExitCode(_)),
                ..
            })
        ) || message.is_err();
        if tx.send(message).await.is_err() || terminal {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_run<B: ExecBackend>(
    mut requests: InboundStream<proto::RunRequest>,
    mut session: DaemonRunSession,
    environment_id: String,
    timeout: Option<StdDuration>,
    backend: B,
    request_id: Option<String>,
    keepalive_interval: StdDuration,
    tx: mpsc::Sender<Result<proto::RunResponse, connectrpc::ConnectError>>,
) {
    let mut deadline = timeout.map(|timeout| Box::pin(tokio::time::sleep(timeout)));
    let keepalive = tokio::time::sleep(keepalive_interval);
    tokio::pin!(keepalive);
    let mut requests_open = true;
    loop {
        tokio::select! {
            // Nobody reads the output any more: the client went away, which a
            // half-close of its requests cannot show. Dropping the daemon
            // session without CloseStdin ends the command, as it would have
            // the first time the command wrote anything.
            () = tx.closed() => return,
            () = &mut keepalive => {
                keepalive
                    .as_mut()
                    .reset(tokio::time::Instant::now() + keepalive_interval);
                if tx.send(Ok(proto::RunResponse::default())).await.is_err() {
                    return;
                }
            }
            _ = async {
                match deadline.as_mut() {
                    Some(deadline) => deadline.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let _ = tx.send(Err(backend.timeout_error(request_id.as_deref()))).await;
                return;
            }
            request = requests.next(), if requests_open => {
                let input = match request {
                    Some(Ok(request)) => match run_input(request.to_owned_message()) {
                        Ok(input) => input,
                        Err(violations) => {
                            let error = backend.validation_error(violations, request_id.as_deref());
                            let _ = tx.send(Err(error)).await;
                            return;
                        }
                    },
                    Some(Err(error)) => {
                        let _ = tx.send(Err(error)).await;
                        return;
                    }
                    None => {
                        requests_open = false;
                        if let Err(error) = session.send_input(DaemonRunInput::CloseStdin).await {
                            if is_retryable_start_transport_error(&error) {
                                let _ = backend.evict_stale_daemon_channel(&environment_id);
                            }
                            let error = backend.daemon_error(error, request_id.as_deref());
                            let _ = tx.send(Err(error)).await;
                            return;
                        }
                        continue;
                    }
                };
                if let Err(error) = session.send_input(input).await {
                    if is_retryable_start_transport_error(&error) {
                        let _ = backend.evict_stale_daemon_channel(&environment_id);
                    }
                    let error = backend.daemon_error(error, request_id.as_deref());
                    let _ = tx.send(Err(error)).await;
                    return;
                }
            }
            output = session.next_output() => {
                keepalive
                    .as_mut()
                    .reset(tokio::time::Instant::now() + keepalive_interval);
                let message = match output {
                    Ok(Some(output)) => run_output(output),
                    Ok(None) => Err(backend.invalid_daemon_frame(request_id.as_deref())),
                    Err(error) => {
                        if is_retryable_start_transport_error(&error) {
                            let _ = backend.evict_stale_daemon_channel(&environment_id);
                        }
                        Err(backend.daemon_error(error, request_id.as_deref()))
                    }
                };
                let exit = matches!(
                    &message,
                    Ok(proto::RunResponse {
                        event: Some(proto::run_response::Event::ExitCode(_)),
                        ..
                    })
                );
                let terminal = exit || message.is_err();
                if tx.send(message).await.is_err() || terminal && !exit {
                    return;
                }
                if exit {
                    while requests_open {
                        match requests.next().await {
                            Some(Ok(_)) => {}
                            Some(Err(_)) | None => requests_open = false,
                        }
                    }
                    return;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn daemon_start(
    command: Vec<String>,
    working_dir: String,
    env: impl IntoIterator<Item = (String, String)>,
    user: String,
    allocate_tty: bool,
    term: String,
    columns: i32,
    rows: i32,
) -> DaemonRunStart {
    DaemonRunStart {
        command,
        working_dir,
        env: env
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect(),
        user,
        allocate_tty,
        term,
        columns,
        rows,
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_violations(
    org_id: &str,
    environment_id: &str,
    command: &[String],
    user: &str,
    org_path: &'static str,
    environment_path: &'static str,
    command_path: &'static str,
    user_path: &'static str,
) -> Vec<FieldViolation> {
    let mut violations = Vec::new();
    if org_id.trim().is_empty() {
        violations.push(FieldViolation {
            path: Cow::Borrowed(org_path),
            message: "must not be empty",
        });
    }
    if environment_id.trim().is_empty() {
        violations.push(FieldViolation {
            path: Cow::Borrowed(environment_path),
            message: "must not be empty",
        });
    }
    if command.is_empty() {
        violations.push(FieldViolation {
            path: Cow::Borrowed(command_path),
            message: "must not be empty",
        });
    }
    if !user.is_empty() && user != "root" {
        violations.push(FieldViolation {
            path: Cow::Borrowed(user_path),
            message: "must be empty or \"root\"",
        });
    }
    violations
}

fn exec_timeout(timeout: Option<Duration>) -> Result<StdDuration, Vec<FieldViolation>> {
    let Some(timeout) = timeout else {
        return Ok(DEFAULT_EXEC_TIMEOUT);
    };
    let timeout = StdDuration::try_from(timeout).map_err(|_| {
        vec![FieldViolation {
            path: Cow::Borrowed("/timeout"),
            message: "must be a valid non-negative duration",
        }]
    })?;
    Ok(if timeout.is_zero() {
        DEFAULT_EXEC_TIMEOUT
    } else {
        timeout
    })
}

fn stream_exec_timeout(
    timeout: Option<Duration>,
) -> Result<Option<StdDuration>, Vec<FieldViolation>> {
    let Some(timeout) = timeout else {
        return Ok(None);
    };
    let timeout = StdDuration::try_from(timeout).map_err(|_| {
        vec![FieldViolation {
            path: Cow::Borrowed("/timeout"),
            message: "must be a valid non-negative duration",
        }]
    })?;
    Ok((!timeout.is_zero()).then_some(timeout))
}

fn run_timeout(timeout: Option<Duration>) -> Result<Option<StdDuration>, Vec<FieldViolation>> {
    let Some(timeout) = timeout else {
        return Ok(None);
    };
    let timeout = StdDuration::try_from(timeout).map_err(|_| {
        vec![FieldViolation {
            path: Cow::Borrowed("/start/timeout"),
            message: "must be a valid non-negative duration",
        }]
    })?;
    Ok((!timeout.is_zero()).then_some(timeout))
}

fn run_input(request: proto::RunRequest) -> Result<DaemonRunInput, Vec<FieldViolation>> {
    match request.input {
        Some(proto::run_request::Input::Stdin(data)) => Ok(DaemonRunInput::Stdin(data)),
        Some(proto::run_request::Input::Resize(resize)) => Ok(DaemonRunInput::Resize {
            columns: terminal_dimension(resize.columns),
            rows: terminal_dimension(resize.rows),
        }),
        Some(proto::run_request::Input::CloseStdin(_)) => Ok(DaemonRunInput::CloseStdin),
        Some(proto::run_request::Input::Start(_)) => Err(vec![FieldViolation {
            path: Cow::Borrowed("/start"),
            message: "may only be sent once",
        }]),
        None => Err(vec![FieldViolation {
            path: Cow::Borrowed("/input"),
            message: "is required",
        }]),
    }
}

fn extend_unary_output(target: &mut Vec<u8>, other: &[u8], data: &[u8]) -> bool {
    let Some(total) = target
        .len()
        .checked_add(other.len())
        .and_then(|total| total.checked_add(data.len()))
    else {
        return false;
    };
    if total > MAX_UNARY_EXEC_OUTPUT_BYTES {
        return false;
    }
    target.extend_from_slice(data);
    true
}

fn stream_output(
    output: DaemonRunOutput,
) -> Result<proto::StreamExecResponse, connectrpc::ConnectError> {
    use proto::stream_exec_response::Event;
    let event = match output {
        DaemonRunOutput::Stdout(data) => Event::Stdout(data),
        DaemonRunOutput::Stderr(data) => Event::Stderr(data),
        DaemonRunOutput::Exit(code) => Event::ExitCode(code),
    };
    Ok(proto::StreamExecResponse {
        event: Some(event),
        ..Default::default()
    })
}

fn run_output(output: DaemonRunOutput) -> Result<proto::RunResponse, connectrpc::ConnectError> {
    use proto::run_response::Event;
    let event = match output {
        DaemonRunOutput::Stdout(data) => Event::Stdout(data),
        DaemonRunOutput::Stderr(data) => Event::Stderr(data),
        DaemonRunOutput::Exit(code) => Event::ExitCode(code),
    };
    Ok(proto::RunResponse {
        event: Some(event),
        ..Default::default()
    })
}

fn terminal_dimension(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn request_id(ctx: &RequestContext) -> Option<&str> {
    ctx.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
}

fn owned_request_id(ctx: &RequestContext) -> Option<String> {
    request_id(ctx).map(str::to_owned)
}

fn receiver_stream<T: Send + 'static>(
    rx: mpsc::Receiver<Result<T, connectrpc::ConnectError>>,
) -> impl futures::Stream<Item = Result<T, connectrpc::ConnectError>> + Send + 'static {
    futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::test_support::DaemonHarness;
    use buffa::{HasMessageView as _, Message as _};

    #[derive(Clone)]
    struct TestBackend {
        daemon: DaemonClient,
        deny_authorization: bool,
        /// When set, streams are admitted to a fence this revokes.
        revoke: Option<std::sync::Arc<tokio::sync::Notify>>,
    }

    #[async_trait::async_trait]
    impl ExecBackend for TestBackend {
        fn authorize(&self, _ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
            if self.deny_authorization {
                Err(connectrpc::ConnectError::unauthenticated(
                    "test authorization required",
                ))
            } else {
                Ok(())
            }
        }

        fn validation_error(
            &self,
            _violations: Vec<FieldViolation>,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            connectrpc::ConnectError::invalid_argument("invalid test request")
        }

        fn daemon_error(
            &self,
            _error: DaemonClientError,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            connectrpc::ConnectError::internal("test daemon request failed")
        }

        fn timeout_error(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::deadline_exceeded("test command timed out")
        }

        fn output_limit_error(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::resource_exhausted("test command output limit exceeded")
        }

        fn invalid_daemon_frame(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::internal("invalid test daemon frame")
        }

        async fn daemon(
            &self,
            _ctx: &RequestContext,
            _org_id: &str,
            _environment_id: &str,
        ) -> Result<DaemonClient, connectrpc::ConnectError> {
            Ok(self.daemon.clone())
        }

        async fn admit_stream(
            &self,
            _ctx: &RequestContext,
            _org_id: &str,
            _environment_id: &str,
        ) -> Result<Option<crate::drain::EndSignal>, connectrpc::ConnectError> {
            Ok(self
                .revoke
                .clone()
                .map(|revoke| -> crate::drain::EndSignal {
                    Box::pin(async move {
                        revoke.notified().await;
                        connectrpc::ConnectError::permission_denied("access revoked")
                    })
                }))
        }
    }

    #[test]
    fn validation_paths_match_public_messages() {
        assert_eq!(
            exec_violations(
                "",
                "",
                &[],
                "",
                "/org_id",
                "/environment_id",
                "/command",
                "/user",
            ),
            vec![
                FieldViolation {
                    path: Cow::Borrowed("/org_id"),
                    message: "must not be empty",
                },
                FieldViolation {
                    path: Cow::Borrowed("/environment_id"),
                    message: "must not be empty",
                },
                FieldViolation {
                    path: Cow::Borrowed("/command"),
                    message: "must not be empty",
                },
            ]
        );
    }

    #[test]
    fn output_conversion_preserves_binary_bytes_and_exit() {
        use proto::run_response::Event;
        assert_eq!(
            run_output(DaemonRunOutput::Stdout(vec![0xff, 0x00]))
                .expect("stdout")
                .event,
            Some(Event::Stdout(vec![0xff, 0x00]))
        );
        assert_eq!(
            run_output(DaemonRunOutput::Exit(23)).expect("exit").event,
            Some(Event::ExitCode(23))
        );
    }

    #[test]
    fn unary_output_is_bounded_below_the_default_connect_message_limit() {
        let mut stdout = vec![0; MAX_UNARY_EXEC_OUTPUT_BYTES - 2];
        let stderr = vec![1];
        assert!(extend_unary_output(&mut stdout, &stderr, &[2]));
        assert!(!extend_unary_output(&mut stdout, &stderr, &[3]));
        assert_eq!(stdout.len(), MAX_UNARY_EXEC_OUTPUT_BYTES - 1);
    }

    #[test]
    fn every_generated_exec_route_is_owned_by_the_bridge() {
        let expected = [
            proto::EXEC_SERVICE_EXEC_SPEC,
            proto::EXEC_SERVICE_STREAM_EXEC_SPEC,
            proto::EXEC_SERVICE_RUN_SPEC,
        ]
        .into_iter()
        .map(|spec| spec.method().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            crate::test_support::public_service_methods("ExecService"),
            expected
        );
        assert_eq!(expected.len(), 3);
    }

    #[tokio::test]
    async fn authorization_precedes_exec_validation() {
        let harness = DaemonHarness::spawn().await;
        let bridge = ExecBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: true,
            revoke: None,
        });
        let message = proto::ExecRequest::default();
        let body = bytes::Bytes::from(message.encode_to_vec());
        let view = proto::ExecRequest::decode_view(&body).expect("decode exec view");
        let error = proto::ExecService::exec(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        .expect_err("unauthorized empty exec must fail at authorization");
        assert_eq!(error.code, connectrpc::ErrorCode::Unauthenticated);
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn run_half_close_closes_stdin_and_drains_remote_output() {
        let harness = DaemonHarness::spawn().await;
        let bridge = ExecBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            revoke: None,
        });
        let requests = [
            proto::RunRequest {
                input: Some(proto::run_request::Input::Start(Box::new(
                    proto::RunStart {
                        org_id: "local".into(),
                        environment_id: "environment".into(),
                        command: vec![
                            "/bin/sh".into(),
                            "-c".into(),
                            "cat; printf done >&2; exit 19".into(),
                        ],
                        working_dir: harness.workspace_root().to_string_lossy().into_owned(),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
            proto::RunRequest {
                input: Some(proto::run_request::Input::Stdin(b"half-close".to_vec())),
                ..Default::default()
            },
        ]
        .map(|request| Ok(connectrpc::StreamMessage::from_message(&request)));
        let response = proto::ExecService::run(
            &bridge,
            RequestContext::default(),
            Box::pin(futures::stream::iter(requests)),
        )
        .await
        .expect("open public run stream");
        let mut responses = response.body;

        let (stdout, stderr, exit) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            loop {
                match responses.next().await.expect("terminal run response") {
                    Ok(response) => match response.event {
                        Some(proto::run_response::Event::Stdout(data)) => stdout.extend(data),
                        Some(proto::run_response::Event::Stderr(data)) => stderr.extend(data),
                        Some(proto::run_response::Event::ExitCode(code)) => {
                            break (stdout, stderr, code);
                        }
                        None => panic!("empty run response"),
                    },
                    Err(error) => panic!("run response failed: {error:?}"),
                }
            }
        })
        .await
        .expect("run half-close deadline");
        assert_eq!(stdout, b"half-close");
        assert_eq!(stderr, b"done");
        assert_eq!(exit, 19);

        drop(responses);
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn run_ends_a_quiet_command_when_its_client_goes_away() {
        let harness = DaemonHarness::spawn().await;
        let bridge = ExecBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            revoke: None,
        });
        let pid_file = harness.workspace_root().join("quiet.pid");
        let requests = [proto::RunRequest {
            input: Some(proto::run_request::Input::Start(Box::new(
                proto::RunStart {
                    org_id: "local".into(),
                    environment_id: "environment".into(),
                    command: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "echo $$ > quiet.pid; exec sleep 300".into(),
                    ],
                    working_dir: harness.workspace_root().to_string_lossy().into_owned(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }]
        .map(|request| Ok(connectrpc::StreamMessage::from_message(&request)));
        // The requests end at once, as a client's half-close would; the
        // command writes nothing, so only the closed output can tell.
        let response = proto::ExecService::run(
            &bridge,
            RequestContext::default(),
            Box::pin(futures::stream::iter(requests)),
        )
        .await
        .expect("open public run stream");
        let pid = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Ok(pid) = std::fs::read_to_string(&pid_file)
                    && let Ok(pid) = pid.trim().parse::<u32>()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the command started");
        let alive = |pid: u32| {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|status| status.success())
        };
        assert!(alive(pid));
        drop(response);
        tokio::time::timeout(Duration::from_secs(30), async {
            while alive(pid) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the quiet command ended after its client went away");
        harness.shutdown().await;
    }

    /// A stream admitted to a fence ends with `permission_denied` when its
    /// admission is revoked, and ending it stops the command (#3586).
    #[tokio::test]
    async fn stream_exec_ends_and_stops_its_command_when_its_admission_is_revoked() {
        let harness = DaemonHarness::spawn().await;
        let revoke = std::sync::Arc::new(tokio::sync::Notify::new());
        let bridge = ExecBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            revoke: Some(revoke.clone()),
        });
        let pid_file = harness.workspace_root().join("revoked.pid");
        let message = proto::StreamExecRequest {
            org_id: "local".into(),
            environment_id: "environment".into(),
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $$ > revoked.pid; exec sleep 300".into(),
            ],
            working_dir: harness.workspace_root().to_string_lossy().into_owned(),
            ..Default::default()
        };
        let body = bytes::Bytes::from(message.encode_to_vec());
        let view = proto::StreamExecRequest::decode_view(&body).expect("decode stream exec view");
        let mut stream = proto::ExecService::stream_exec(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        .expect("open public stream exec")
        .body;
        let pid = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Ok(pid) = std::fs::read_to_string(&pid_file)
                    && let Ok(pid) = pid.trim().parse::<u32>()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the command started");
        let alive = |pid: u32| {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|status| status.success())
        };
        assert!(alive(pid));

        revoke.notify_one();
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match stream.next().await {
                    Some(Ok(_)) => continue,
                    Some(Err(error)) => break Some(error),
                    None => break None,
                }
            }
        })
        .await
        .expect("the stream ended")
        .expect("with an error");
        assert_eq!(ended.code, connectrpc::ErrorCode::PermissionDenied);
        assert_eq!(ended.message.as_deref(), Some("access revoked"));
        assert!(stream.next().await.is_none());
        tokio::time::timeout(Duration::from_secs(30), async {
            while alive(pid) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the command stopped when its stream was revoked");
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn stream_exec_emits_keepalives_during_silence_and_completes() {
        let harness = DaemonHarness::spawn().await;
        let backend = TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            revoke: None,
        };
        let session = backend
            .daemon
            .start_run(daemon_start(
                vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "sleep 0.25; printf ok".into(),
                ],
                harness.workspace_root().to_string_lossy().into_owned(),
                std::iter::empty(),
                String::new(),
                false,
                String::new(),
                0,
                0,
            ))
            .await
            .expect("start quiet command");
        session
            .send_input(DaemonRunInput::CloseStdin)
            .await
            .expect("close stdin");

        let (tx, mut rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(relay_stream_exec(
            session,
            "env-keepalive".to_owned(),
            None,
            backend,
            None,
            Duration::from_millis(50),
            tx,
        ));

        let (keepalives, stdout, exit_code) =
            tokio::time::timeout(Duration::from_secs(10), async {
                let mut keepalives = 0usize;
                let mut stdout = Vec::new();
                let mut exit_code = None;
                while let Some(item) = rx.recv().await {
                    let response = item.expect("stream frame");
                    match response.event {
                        None => keepalives += 1,
                        Some(proto::stream_exec_response::Event::Stdout(data)) => {
                            stdout.extend_from_slice(&data);
                        }
                        Some(proto::stream_exec_response::Event::Stderr(_)) => {}
                        Some(proto::stream_exec_response::Event::ExitCode(code)) => {
                            exit_code = Some(code);
                        }
                    }
                }
                (keepalives, stdout, exit_code)
            })
            .await
            .expect("quiet stream finished");

        assert!(
            keepalives >= 1,
            "expected at least one silence keepalive frame, got {keepalives}"
        );
        assert_eq!(stdout, b"ok");
        assert_eq!(exit_code, Some(0));
        harness.shutdown().await;
    }

    #[test]
    fn exec_violations_accepts_empty_and_root_and_rejects_other_users() {
        assert!(
            exec_violations(
                "org",
                "env",
                &["id".into()],
                "",
                "/org_id",
                "/environment_id",
                "/command",
                "/user",
            )
            .is_empty()
        );
        assert!(
            exec_violations(
                "org",
                "env",
                &["id".into()],
                "root",
                "/org_id",
                "/environment_id",
                "/command",
                "/user",
            )
            .is_empty()
        );
        let violations = exec_violations(
            "org",
            "env",
            &["id".into()],
            "nobody",
            "/org_id",
            "/environment_id",
            "/command",
            "/user",
        );
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].path, "/user");
    }

    #[test]
    fn stream_exec_timeout_handles_none_zero_positive_and_negative() {
        assert_eq!(stream_exec_timeout(None).unwrap(), None);
        assert_eq!(
            stream_exec_timeout(Some(buffa_types::Duration {
                seconds: 0,
                nanos: 0,
                ..Default::default()
            }))
            .unwrap(),
            None
        );
        assert_eq!(
            stream_exec_timeout(Some(buffa_types::Duration {
                seconds: 5,
                nanos: 500_000_000,
                ..Default::default()
            }))
            .unwrap(),
            Some(Duration::from_millis(5_500))
        );
        let violations = stream_exec_timeout(Some(buffa_types::Duration {
            seconds: -1,
            nanos: 0,
            ..Default::default()
        }))
        .unwrap_err();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].path, "/timeout");
    }

    #[tokio::test]
    async fn stream_exec_enforces_server_timeout_and_returns_deadline_exceeded() {
        let harness = DaemonHarness::spawn().await;
        let backend = TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            revoke: None,
        };
        let bridge = ExecBridge::new(backend);
        let message = proto::StreamExecRequest {
            org_id: "org-1".into(),
            environment_id: "env-1".into(),
            command: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
            working_dir: harness.workspace_root().to_string_lossy().into_owned(),
            timeout: Some(buffa_types::Duration {
                seconds: 0,
                nanos: 200_000_000,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        let body = bytes::Bytes::from(buffa::Message::encode_to_vec(&message));
        let view = proto::StreamExecRequest::decode_view(&body).expect("decode stream exec view");
        let mut stream = proto::ExecService::stream_exec(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        .expect("stream exec started")
        .body;

        let err = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(item) = stream.next().await {
                if let Err(err) = item {
                    return err;
                }
            }
            panic!("stream ended without timeout error");
        })
        .await
        .expect("server timeout fired");
        assert_eq!(err.code, connectrpc::ErrorCode::DeadlineExceeded);
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn stream_exec_rejects_negative_timeout() {
        let harness = DaemonHarness::spawn().await;
        let backend = TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            revoke: None,
        };
        let bridge = ExecBridge::new(backend);
        let message = proto::StreamExecRequest {
            org_id: "org-1".into(),
            environment_id: "env-1".into(),
            command: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            timeout: Some(buffa_types::Duration {
                seconds: -5,
                nanos: 0,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        let body = bytes::Bytes::from(buffa::Message::encode_to_vec(&message));
        let view = proto::StreamExecRequest::decode_view(&body).expect("decode stream exec view");
        let err = match proto::ExecService::stream_exec(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        {
            Ok(_) => panic!("expected invalid_argument for negative timeout"),
            Err(err) => err,
        };
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        harness.shutdown().await;
    }

    #[derive(Clone)]
    struct ConcurrentExecBackend {
        daemon: DaemonClient,
        barrier: Arc<tokio::sync::Barrier>,
        admit_err: Option<connectrpc::ErrorCode>,
        daemon_err: Option<connectrpc::ErrorCode>,
        admitted_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl ExecBackend for ConcurrentExecBackend {
        fn authorize(&self, _ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
            Ok(())
        }

        async fn admit_stream(
            &self,
            _ctx: &RequestContext,
            _org_id: &str,
            _environment_id: &str,
        ) -> Result<Option<crate::drain::EndSignal>, connectrpc::ConnectError> {
            self.barrier.wait().await;
            if let Some(code) = self.admit_err {
                return Err(connectrpc::ConnectError::new(code, "access revoked"));
            }
            Ok(None)
        }

        fn validation_error(
            &self,
            _violations: Vec<FieldViolation>,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            connectrpc::ConnectError::invalid_argument("invalid")
        }

        fn daemon_error(
            &self,
            error: DaemonClientError,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            connectrpc::ConnectError::internal(format!("{error:?}"))
        }

        fn timeout_error(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::deadline_exceeded("timeout")
        }

        fn output_limit_error(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::resource_exhausted("output limit")
        }

        fn invalid_daemon_frame(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::internal("invalid frame")
        }

        async fn daemon(
            &self,
            _ctx: &RequestContext,
            _org_id: &str,
            _environment_id: &str,
        ) -> Result<DaemonClient, connectrpc::ConnectError> {
            self.barrier.wait().await;
            if let Some(code) = self.daemon_err {
                return Err(connectrpc::ConnectError::new(code, "daemon unavailable"));
            }
            Ok(self.daemon.clone())
        }

        fn on_exec_admitted(&self, _ctx: &RequestContext, _org_id: &str, _environment_id: &str) {
            self.admitted_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn stream_exec_runs_admit_stream_and_daemon_concurrently() {
        let harness = DaemonHarness::spawn().await;
        let admitted_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let backend = ConcurrentExecBackend {
            daemon: harness.client().await,
            barrier: Arc::new(tokio::sync::Barrier::new(2)),
            admit_err: None,
            daemon_err: None,
            admitted_calls: Arc::clone(&admitted_calls),
        };
        let bridge = ExecBridge::new(backend);
        let message = proto::StreamExecRequest {
            org_id: "org-1".into(),
            environment_id: "env-1".into(),
            command: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            ..Default::default()
        };
        let body = bytes::Bytes::from(buffa::Message::encode_to_vec(&message));
        let view = proto::StreamExecRequest::decode_view(&body).expect("decode stream exec view");
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            proto::ExecService::stream_exec(
                &bridge,
                RequestContext::default(),
                ServiceRequest::from_parts(&view, &body),
            ),
        )
        .await
        .expect("admit_stream and daemon must run concurrently")
        .expect("stream exec started")
        .body;

        let mut exit_code = None;
        while let Some(item) = stream.next().await {
            if let proto::StreamExecResponse {
                event: Some(proto::stream_exec_response::Event::ExitCode(code)),
                ..
            } = item.expect("stream frame")
            {
                exit_code = Some(code);
            }
        }
        assert_eq!(exit_code, Some(0));
        assert_eq!(
            admitted_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "on_exec_admitted must fire once after both admission and daemon succeed"
        );
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn stream_exec_preserves_admit_error_precedence_and_skips_on_exec_admitted() {
        let harness = DaemonHarness::spawn().await;
        let admitted_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let backend = ConcurrentExecBackend {
            daemon: harness.client().await,
            barrier: Arc::new(tokio::sync::Barrier::new(2)),
            admit_err: Some(connectrpc::ErrorCode::Unauthenticated),
            daemon_err: Some(connectrpc::ErrorCode::Unavailable),
            admitted_calls: Arc::clone(&admitted_calls),
        };
        let bridge = ExecBridge::new(backend);
        let message = proto::StreamExecRequest {
            org_id: "org-1".into(),
            environment_id: "env-1".into(),
            command: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            ..Default::default()
        };
        let body = bytes::Bytes::from(buffa::Message::encode_to_vec(&message));
        let view = proto::StreamExecRequest::decode_view(&body).expect("decode stream exec view");
        let err = match tokio::time::timeout(
            Duration::from_secs(5),
            proto::ExecService::stream_exec(
                &bridge,
                RequestContext::default(),
                ServiceRequest::from_parts(&view, &body),
            ),
        )
        .await
        .expect("admit_stream and daemon must run concurrently")
        {
            Ok(_) => panic!("expected unauthenticated error from admit_stream"),
            Err(err) => err,
        };
        assert_eq!(err.code, connectrpc::ErrorCode::Unauthenticated);
        assert_eq!(
            admitted_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "on_exec_admitted must not fire when admit_stream rejects"
        );
        harness.shutdown().await;
    }

    #[derive(Clone)]
    struct ReconnectingBackend {
        daemons: Arc<std::sync::Mutex<std::collections::VecDeque<DaemonClient>>>,
        evict_returns: bool,
        daemon_calls: Arc<std::sync::atomic::AtomicUsize>,
        evict_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ExecBackend for ReconnectingBackend {
        fn authorize(&self, _ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
            Ok(())
        }

        fn validation_error(
            &self,
            _violations: Vec<FieldViolation>,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            connectrpc::ConnectError::invalid_argument("invalid")
        }

        fn daemon_error(
            &self,
            error: DaemonClientError,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            match error {
                DaemonClientError::Status(status)
                    if matches!(
                        status.code(),
                        tonic::Code::Unavailable | tonic::Code::Unknown
                    ) =>
                {
                    connectrpc::ConnectError::unavailable("transport lost")
                }
                DaemonClientError::Connect | DaemonClientError::RequestClosed => {
                    connectrpc::ConnectError::unavailable("transport lost")
                }
                _ => connectrpc::ConnectError::internal("daemon error"),
            }
        }

        fn timeout_error(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::deadline_exceeded("timeout")
        }

        fn output_limit_error(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::resource_exhausted("output limit")
        }

        fn invalid_daemon_frame(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::internal("invalid frame")
        }

        async fn daemon(
            &self,
            _ctx: &RequestContext,
            _org_id: &str,
            _environment_id: &str,
        ) -> Result<DaemonClient, connectrpc::ConnectError> {
            self.daemon_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self
                .daemons
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
                .expect("queued daemon client"))
        }

        fn evict_stale_daemon_channel(&self, _environment_id: &str) -> bool {
            self.evict_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.evict_returns
        }
    }

    #[tokio::test]
    async fn exec_reconnects_once_when_stale_pooled_channel_is_evicted_and_skips_when_unpooled() {
        let stale_harness = DaemonHarness::spawn().await;
        let stale_client = stale_harness.client().await;
        // Pre-verify capabilities so start_run_closed_stdin goes straight to
        // ExecSession on the dead transport, matching pooled metal-v2 exec.
        let caps = stale_client.require_ready(&[]).await.expect("initial caps");
        let stale_client = stale_client.with_preverified_capabilities(caps);
        stale_harness.shutdown().await;

        let fresh_harness = DaemonHarness::spawn().await;
        let fresh_client = fresh_harness.client().await;

        // 1. Pooled channel evicted (evict_returns = true): reconnects once and succeeds.
        let daemon_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let evict_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let backend = ReconnectingBackend {
            daemons: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
                stale_client.clone(),
                fresh_client,
            ]))),
            evict_returns: true,
            daemon_calls: Arc::clone(&daemon_calls),
            evict_calls: Arc::clone(&evict_calls),
        };
        let bridge = ExecBridge::new(backend);
        let req = proto::ExecRequest {
            org_id: "org-1".into(),
            environment_id: "env-reconnect".into(),
            command: vec!["/bin/sh".into(), "-c".into(), "printf reconnected".into()],
            ..Default::default()
        };
        let body = bytes::Bytes::from(buffa::Message::encode_to_vec(&req));
        let view = proto::ExecRequest::decode_view(&body).expect("decode exec view");
        let resp = proto::ExecService::exec(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        .expect("exec must succeed after single stale-channel reconnect");
        assert_eq!(resp.body.exit_code, 0);
        assert_eq!(resp.body.stdout, b"reconnected");
        assert_eq!(daemon_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(evict_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 2. Unpooled channel (evict_returns = false): never retries.
        let daemon_calls_unpooled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let evict_calls_unpooled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let unpooled_backend = ReconnectingBackend {
            daemons: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
                stale_client,
            ]))),
            evict_returns: false,
            daemon_calls: Arc::clone(&daemon_calls_unpooled),
            evict_calls: Arc::clone(&evict_calls_unpooled),
        };
        let unpooled_bridge = ExecBridge::new(unpooled_backend);
        let err = proto::ExecService::exec(
            &unpooled_bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        .expect_err("unpooled dead channel must fail without retry");
        assert_eq!(err.code, connectrpc::ErrorCode::Unavailable);
        assert_eq!(
            daemon_calls_unpooled.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            evict_calls_unpooled.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        fresh_harness.shutdown().await;
    }
}
