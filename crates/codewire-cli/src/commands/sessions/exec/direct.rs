//! Direct 1-RTT `ExecService.StreamExec` and full-duplex `ExecService.Run`
//! paths for cloud `cw exec` (#8109, #8838).
//!
//! Avoids cold WireGuard/DERP/SSH KEX setup for standard non-confidential cloud
//! sandboxes:
//! - Non-interactive commands without piped stdin use `ExecService.StreamExec`.
//! - Interactive (`-t`) or piped-stdin commands use full-duplex `ExecService.Run`
//!   over pooled `orchestration -> cw-metal-worker -> vsock -> cw-daemon` when
//!   targeting an HTTP/2-capable endpoint (direct `http://` or explicit
//!   `CW_EXEC_DIRECT_RUN=1`).
//!
//! Preserves server-side authorization (fail-closed), stdout/stderr streaming,
//! stdin forwarding + explicit `CloseStdin`, PTY resize, exit codes, Ctrl-C
//! cancellation, and seamless tailnet WireGuard SSH fallback for confidential
//! SEV-SNP sandboxes (#8399), transport-override env vars, and legacy servers.

use std::collections::BTreeMap;
use std::future::Future;

use codewire_client::ErrorCode;
use codewire_proto::codewire::v1::{
    RunRequest, RunResize, RunResponse, StreamExecRequest, run_request, run_response,
    stream_exec_response,
};

use super::ExecArgs;

/// Outcome of attempting direct `ExecService.StreamExec` or `ExecService.Run`.
pub(super) enum DirectExecOutcome {
    /// Command completed (or was interrupted by Ctrl-C -> 130).
    Executed(i32),
    /// Authorization or authentication failed; caller must fail closed.
    AuthDenied(anyhow::Error),
    /// Environment is not running; caller should wake (if hibernated) or
    /// explain state without dialing tailnet.
    NotRunning(anyhow::Error),
    /// Output was already emitted or the stream broke mid-command; never retry.
    StreamBroken(anyhow::Error),
    /// Pre-output failure eligible for full target resolution or tailnet
    /// fallback (e.g. confidential SEV-SNP control-plane refusal, legacy server,
    /// or stale cached target), carrying any stdin bytes read before fallback
    /// and whether the process-wide `TerminalInput` reader was touched.
    Fallback {
        replay_stdin: Vec<u8>,
        stdin_touched: bool,
    },
}

/// Whether this `cw exec` invocation is eligible for direct 1-RTT
/// `ExecService.StreamExec` (non-TTY, no piped stdin).
pub(super) fn enabled(args: &ExecArgs) -> bool {
    enabled_with(args.tty, stdin_has_piped_input(), &crate::config::OsEnv)
}

/// Whether this `cw exec` invocation is eligible for direct full-duplex
/// `ExecService.Run` (including `-t` TTY and piped stdin) on standard cloud
/// sandboxes (#8838).
///
/// Public `https://` edges behind Cloudflare currently route `ExecService` over
/// HTTP/1.1 (`connect-fallback`), which buffers bidirectional request bodies.
/// Full-duplex `ExecService.Run` is therefore enabled automatically on direct
/// `http://` (h2c/local/kind) endpoints and opt-in via `CW_EXEC_DIRECT_RUN=1`
/// on `https://` until `ExecService` is promoted to `codewire-orchestration-grpc`.
pub(super) fn enabled_run(server_url: &str) -> bool {
    enabled_run_with(server_url, &crate::config::OsEnv)
}

pub(super) fn enabled_for_cache() -> bool {
    direct_env_allowed(&crate::config::OsEnv)
}

fn direct_env_allowed(env: &impl crate::config::Env) -> bool {
    if env.var("CW_DERP_ONLY").is_some()
        || env.var("CW_TAILNET_SUPPRESS_PEER_DIRECT_UDP").is_some()
        || env
            .var("CW_TAILNET_EXPECTED_TRANSPORT")
            .is_some_and(|value| !value.is_empty())
    {
        return false;
    }
    match env.var("CW_EXEC_DIRECT") {
        Some(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        None => true,
    }
}

fn enabled_with(tty: bool, stdin_piped: bool, env: &impl crate::config::Env) -> bool {
    if tty || stdin_piped {
        return false;
    }
    direct_env_allowed(env)
}

fn enabled_run_with(server_url: &str, env: &impl crate::config::Env) -> bool {
    if !direct_env_allowed(env) {
        return false;
    }
    match env.var("CW_EXEC_DIRECT_RUN") {
        Some(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "on" | "yes"
        ),
        None => server_url.starts_with("http://"),
    }
}

/// Returns true when stdin may carry data that must be forwarded to the remote
/// command (pipe, socket, or non-empty regular file). `/dev/null`, terminals
/// without `-t`, and empty files return false.
#[cfg(unix)]
fn stdin_has_piped_input() -> bool {
    use rustix::fs::{FileType, fstat};
    let stdin = std::io::stdin();
    let Ok(stat) = fstat(&stdin) else {
        return true;
    };
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Fifo | FileType::Socket => true,
        FileType::RegularFile => stat.st_size > 0,
        FileType::CharacterDevice => false,
        _ => true,
    }
}

#[cfg(not(unix))]
fn stdin_has_piped_input() -> bool {
    use std::io::IsTerminal as _;
    !std::io::stdin().is_terminal()
}

trait CloudRunTransport {
    async fn send(&self, request: RunRequest) -> Result<(), codewire_client::ClientError>;
    async fn next_output(&mut self) -> Result<Option<RunResponse>, codewire_client::ClientError>;
}

impl CloudRunTransport for codewire_client::RunSession {
    async fn send(&self, request: RunRequest) -> Result<(), codewire_client::ClientError> {
        codewire_client::RunSession::send(self, request).await
    }

    async fn next_output(&mut self) -> Result<Option<RunResponse>, codewire_client::ClientError> {
        codewire_client::RunSession::next_output(self).await
    }
}

/// Runs a cloud command (including `-t` TTY or piped stdin) over full-duplex
/// `ExecService.Run` (#8838), preserving fail-closed auth and seamless tailnet
/// WireGuard SSH fallback (including pre-output stdin replay) when refused on
/// confidential SEV-SNP sandboxes or unsupported proxies.
pub(super) async fn try_run_exec(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
    args: &ExecArgs,
    env: &BTreeMap<String, String>,
) -> DirectExecOutcome {
    let mut start = match super::run_start(args, env.clone(), "") {
        Ok(start) => start,
        Err(error) => return DirectExecOutcome::StreamBroken(error),
    };
    start.org_id = org_id.to_owned();
    start.environment_id = environment_id.to_owned();
    let session = match client.run(start).await {
        Ok(session) => session,
        Err(error) => return classify_pre_output_error(error, Vec::new(), false),
    };

    let background = super::stdin_is_background_terminal();
    let raw_tty = args.tty && !background && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let _raw = match raw_tty.then(super::RawModeGuard::enable).transpose() {
        Ok(guard) => guard,
        Err(error) => return DirectExecOutcome::StreamBroken(error),
    };
    let mut stdin = crate::terminal_attach::terminal_input().await;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    drive_cloud_run_with_io(
        session,
        &mut *stdin,
        &mut stdout,
        &mut stderr,
        args.tty,
        raw_tty,
        background,
        interrupt,
    )
    .await
}

const MAX_PRE_OUTPUT_STDIN_REPLAY_BYTES: usize = 64 * 1024;

#[allow(clippy::too_many_arguments)]
async fn drive_cloud_run_with_io(
    mut session: impl CloudRunTransport,
    stdin: &mut impl super::InputSource,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
    allocate_tty: bool,
    raw_tty: bool,
    background: bool,
    interrupt: impl Future<Output = ()>,
) -> DirectExecOutcome {
    let mut buffer = [0_u8; 8192];
    let mut stdin_open = !background;
    let mut stdin_touched = false;
    let mut wrote_output = false;
    let mut replay_stdin = Vec::new();
    let mut replay_overflow = false;

    if background
        && !allocate_tty
        && let Err(error) = session
            .send(RunRequest {
                input: Some(run_request::Input::CloseStdin(Box::default())),
                ..Default::default()
            })
            .await
    {
        return classify_pre_output_error(error, Vec::new(), false);
    }
    let mut window = crate::terminal_attach::WindowSizeWatch::new(raw_tty);
    tokio::pin!(interrupt);

    loop {
        if stdin_open {
            stdin_touched = true;
        }
        tokio::select! {
            read = stdin.read(&mut buffer), if stdin_open => match read {
                Ok(0) | Err(_) => {
                    stdin_open = false;
                    if !allocate_tty
                        && let Err(error) = session
                            .send(RunRequest {
                                input: Some(run_request::Input::CloseStdin(Box::default())),
                                ..Default::default()
                            })
                            .await
                    {
                        if wrote_output || replay_overflow {
                            return DirectExecOutcome::StreamBroken(
                                super::attach_exec_disconnect_guidance(
                                    crate::commands::platform_commands::display_client_error(error),
                                ),
                            );
                        }
                        return classify_pre_output_error(error, replay_stdin, stdin_touched);
                    }
                }
                Ok(n) => {
                    let chunk = &buffer[..n];
                    if !wrote_output && !replay_overflow {
                        if replay_stdin.len().saturating_add(chunk.len())
                            <= MAX_PRE_OUTPUT_STDIN_REPLAY_BYTES
                        {
                            replay_stdin.extend_from_slice(chunk);
                        } else {
                            replay_overflow = true;
                            replay_stdin.clear();
                        }
                    }
                    if let Err(error) = session
                        .send(RunRequest {
                            input: Some(run_request::Input::Stdin(chunk.to_vec())),
                            ..Default::default()
                        })
                        .await
                    {
                        if wrote_output || replay_overflow {
                            return DirectExecOutcome::StreamBroken(
                                super::attach_exec_disconnect_guidance(
                                    crate::commands::platform_commands::display_client_error(error),
                                ),
                            );
                        }
                        return classify_pre_output_error(error, replay_stdin, stdin_touched);
                    }
                }
            },
            Some((columns, rows)) = window.changed(), if raw_tty => {
                if let Err(error) = session
                    .send(RunRequest {
                        input: Some(run_request::Input::Resize(Box::new(RunResize {
                            columns: u32::from(columns),
                            rows: u32::from(rows),
                            ..Default::default()
                        }))),
                        ..Default::default()
                    })
                    .await
                {
                    if wrote_output || replay_overflow {
                        return DirectExecOutcome::StreamBroken(
                            crate::commands::platform_commands::display_client_error(error),
                        );
                    }
                    return classify_pre_output_error(error, replay_stdin, stdin_touched);
                }
            }
            () = &mut interrupt, if !raw_tty => return DirectExecOutcome::Executed(130),
            output = session.next_output() => match output {
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::Stdout(bytes)),
                    ..
                })) => {
                    wrote_output = true;
                    replay_stdin.clear();
                    if let Err(err) = stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
                        return DirectExecOutcome::StreamBroken(err.into());
                    }
                }
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::Stderr(bytes)),
                    ..
                })) => {
                    wrote_output = true;
                    replay_stdin.clear();
                    if let Err(err) = stderr.write_all(&bytes).and_then(|()| stderr.flush()) {
                        return DirectExecOutcome::StreamBroken(err.into());
                    }
                }
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::ExitCode(code)),
                    ..
                })) => return DirectExecOutcome::Executed(code),
                // Empty keepalive frame emitted every 30 s for silent commands.
                Ok(Some(RunResponse { event: None, .. })) => continue,
                Ok(None) => {
                    return DirectExecOutcome::StreamBroken(super::exec_disconnect_error());
                }
                Err(error) if wrote_output || replay_overflow => {
                    return DirectExecOutcome::StreamBroken(
                        super::attach_exec_disconnect_guidance(
                            crate::commands::platform_commands::display_client_error(error),
                        ),
                    );
                }
                Err(error) => return classify_pre_output_error(error, replay_stdin, stdin_touched),
            }
        }
    }
}

/// Runs a non-interactive cloud command over `ExecService.StreamExec`.
pub(super) async fn try_stream_exec(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
    args: &ExecArgs,
    env: &BTreeMap<String, String>,
) -> DirectExecOutcome {
    let request = StreamExecRequest {
        org_id: org_id.to_owned(),
        environment_id: environment_id.to_owned(),
        command: args.command.clone(),
        working_dir: args.workdir.clone().unwrap_or_default(),
        env: env
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        ..Default::default()
    };
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    try_stream_exec_with_io(client, request, &mut stdout, &mut stderr, interrupt).await
}

async fn try_stream_exec_with_io(
    client: &codewire_client::CodewireClient,
    request: StreamExecRequest,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
    interrupt: impl Future<Output = ()>,
) -> DirectExecOutcome {
    let mut wrote_output = false;
    let mut exit_code: Option<i32> = None;
    let mut io_error: Option<std::io::Error> = None;

    let stream_result = {
        let stream_fut = client.stream_exec(request, None, |message| {
            if io_error.is_some() {
                return;
            }
            match message.event {
                Some(stream_exec_response::Event::Stdout(bytes)) => {
                    wrote_output = true;
                    if let Err(err) = stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
                        io_error = Some(err);
                    }
                }
                Some(stream_exec_response::Event::Stderr(bytes)) => {
                    wrote_output = true;
                    if let Err(err) = stderr.write_all(&bytes).and_then(|()| stderr.flush()) {
                        io_error = Some(err);
                    }
                }
                Some(stream_exec_response::Event::ExitCode(code)) => {
                    exit_code = Some(code);
                }
                None => {}
            }
        });
        tokio::pin!(stream_fut);
        tokio::pin!(interrupt);
        tokio::select! {
            result = &mut stream_fut => Some(result),
            () = &mut interrupt => None,
        }
    };

    let Some(result) = stream_result else {
        return DirectExecOutcome::Executed(130);
    };

    if let Some(err) = io_error {
        return DirectExecOutcome::StreamBroken(err.into());
    }

    match result {
        Ok(()) => match exit_code {
            Some(code) => DirectExecOutcome::Executed(code),
            None => DirectExecOutcome::StreamBroken(super::exec_disconnect_error()),
        },
        Err(error) if wrote_output => {
            DirectExecOutcome::StreamBroken(super::attach_exec_disconnect_guidance(
                crate::commands::platform_commands::display_client_error(error),
            ))
        }
        Err(error) => classify_pre_output_error(error, Vec::new(), false),
    }
}

fn classify_pre_output_error(
    error: codewire_client::ClientError,
    replay_stdin: Vec<u8>,
    stdin_touched: bool,
) -> DirectExecOutcome {
    match error.code() {
        ErrorCode::Unauthenticated | ErrorCode::PermissionDenied => DirectExecOutcome::AuthDenied(
            crate::commands::platform_commands::display_client_error(error),
        ),
        ErrorCode::FailedPrecondition if is_not_running_precondition(&error) => {
            DirectExecOutcome::NotRunning(crate::commands::platform_commands::display_client_error(
                error,
            ))
        }
        _ => DirectExecOutcome::Fallback {
            replay_stdin,
            stdin_touched,
        },
    }
}

fn is_not_running_precondition(error: &codewire_client::ClientError) -> bool {
    let lower = error.message().to_ascii_lowercase();
    lower.contains("must be running")
        || lower.contains("not running")
        || lower.contains("hibernat")
        || lower.contains("stopped")
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as _;
    use codewire_proto::codewire::v1::StreamExecResponse;
    use std::collections::VecDeque;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn connect_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(0u8); // uncompressed message
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn connect_end_stream() -> Vec<u8> {
        let payload = b"{}";
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(0x02u8); // end-of-stream envelope
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn test_client(uri: String) -> codewire_client::CodewireClient {
        let platform = crate::config::ResolvedPlatformConfig::static_token(
            uri,
            "synthetic-direct-exec-token",
            true,
            Some("org_test".to_owned()),
        );
        crate::commands::codewire_client(&platform).unwrap()
    }

    struct FakeInput {
        chunks: VecDeque<Vec<u8>>,
    }

    impl super::super::InputSource for FakeInput {
        async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match self.chunks.pop_front() {
                Some(chunk) => {
                    let n = chunk.len().min(buffer.len());
                    buffer[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.chunks.push_front(chunk[n..].to_vec());
                    }
                    Ok(n)
                }
                None => Ok(0),
            }
        }
    }

    struct FakeCloudRun {
        sent: std::sync::Arc<std::sync::Mutex<Vec<RunRequest>>>,
        outputs: VecDeque<Result<Option<RunResponse>, codewire_client::ClientError>>,
        delay_output_until_sent: usize,
    }

    impl CloudRunTransport for FakeCloudRun {
        async fn send(&self, request: RunRequest) -> Result<(), codewire_client::ClientError> {
            self.sent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(request);
            Ok(())
        }

        async fn next_output(
            &mut self,
        ) -> Result<Option<RunResponse>, codewire_client::ClientError> {
            while self
                .sent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                < self.delay_output_until_sent
            {
                tokio::task::yield_now().await;
            }
            self.outputs.pop_front().unwrap_or(Ok(None))
        }
    }

    #[test]
    fn enabled_respects_tty_stdin_and_env_overrides() {
        let empty = crate::config::MapEnv::default();
        assert!(enabled_with(false, false, &empty));
        assert!(!enabled_with(true, false, &empty));
        assert!(!enabled_with(false, true, &empty));

        let disabled = crate::config::MapEnv::new([("CW_EXEC_DIRECT", "0")]);
        assert!(!enabled_with(false, false, &disabled));

        let derp_only = crate::config::MapEnv::new([("CW_DERP_ONLY", "1")]);
        assert!(!enabled_with(false, false, &derp_only));

        let expected_transport =
            crate::config::MapEnv::new([("CW_TAILNET_EXPECTED_TRANSPORT", "direct")]);
        assert!(!enabled_with(false, false, &expected_transport));
    }

    #[test]
    fn enabled_run_gates_on_http_or_explicit_flag_and_respects_direct_overrides() {
        let empty = crate::config::MapEnv::default();
        assert!(enabled_run_with("http://127.0.0.1:8084", &empty));
        assert!(!enabled_run_with("https://codewire.example", &empty));

        let opt_in = crate::config::MapEnv::new([("CW_EXEC_DIRECT_RUN", "1")]);
        assert!(enabled_run_with("https://codewire.example", &opt_in));

        let opt_out = crate::config::MapEnv::new([("CW_EXEC_DIRECT_RUN", "0")]);
        assert!(!enabled_run_with("http://127.0.0.1:8084", &opt_out));

        let direct_off =
            crate::config::MapEnv::new([("CW_EXEC_DIRECT", "0"), ("CW_EXEC_DIRECT_RUN", "1")]);
        assert!(!enabled_run_with("http://127.0.0.1:8084", &direct_off));
    }

    #[tokio::test]
    async fn cloud_run_forwards_stdin_ignores_keepalive_and_returns_exit_code() {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let transport = FakeCloudRun {
            sent: std::sync::Arc::clone(&sent),
            outputs: VecDeque::from([
                Ok(Some(RunResponse::default())), // 30 s keepalive frame
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::Stdout(b"out\n".to_vec())),
                    ..Default::default()
                })),
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::Stderr(b"err\n".to_vec())),
                    ..Default::default()
                })),
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::ExitCode(7)),
                    ..Default::default()
                })),
            ]),
            delay_output_until_sent: 2, // wait for stdin + CloseStdin
        };
        let mut stdin = FakeInput {
            chunks: VecDeque::from([b"payload\n".to_vec()]),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let outcome = drive_cloud_run_with_io(
            transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
            false,
            false,
            false,
            std::future::pending(),
        )
        .await;

        assert!(matches!(outcome, DirectExecOutcome::Executed(7)));
        assert_eq!(stdout, b"out\n");
        assert_eq!(stderr, b"err\n");
        let recorded = sent.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(matches!(
            recorded[0].input,
            Some(run_request::Input::Stdin(ref b)) if b == b"payload\n"
        ));
        assert!(matches!(
            recorded[1].input,
            Some(run_request::Input::CloseStdin(_))
        ));
    }

    #[tokio::test]
    async fn cloud_run_confidential_precondition_falls_back_with_replayed_stdin() {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let transport = FakeCloudRun {
            sent: std::sync::Arc::clone(&sent),
            outputs: VecDeque::from([Err(codewire_client::ClientError::new(
                ErrorCode::FailedPrecondition,
                "direct control-plane exec is disabled for confidential sandboxes; use guest-terminated WireGuard SSH",
            ))]),
            delay_output_until_sent: 1,
        };
        let mut stdin = FakeInput {
            chunks: VecDeque::from([b"secret-stdin-payload\n".to_vec()]),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let outcome = drive_cloud_run_with_io(
            transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
            false,
            false,
            false,
            std::future::pending(),
        )
        .await;

        match outcome {
            DirectExecOutcome::Fallback {
                replay_stdin,
                stdin_touched,
            } => {
                assert!(stdin_touched);
                assert_eq!(replay_stdin, b"secret-stdin-payload\n");
            }
            _ => panic!("expected Fallback with preserved pre-output stdin"),
        }
    }

    #[tokio::test]
    async fn cloud_run_fails_closed_when_pre_output_stdin_exceeds_replay_buffer() {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let oversized = vec![b'x'; MAX_PRE_OUTPUT_STDIN_REPLAY_BYTES + 16];
        let transport = FakeCloudRun {
            sent: std::sync::Arc::clone(&sent),
            outputs: VecDeque::from([Err(codewire_client::ClientError::new(
                ErrorCode::FailedPrecondition,
                "direct control-plane exec is disabled for confidential sandboxes",
            ))]),
            delay_output_until_sent: 9, // >64 KiB read in 8 KiB chunks
        };
        let mut stdin = FakeInput {
            chunks: VecDeque::from([oversized]),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let outcome = drive_cloud_run_with_io(
            transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
            false,
            false,
            false,
            std::future::pending(),
        )
        .await;

        assert!(
            matches!(outcome, DirectExecOutcome::StreamBroken(_)),
            "must never silently lose stdin bytes beyond the 64 KiB replay cap"
        );
    }

    #[tokio::test]
    async fn stream_exec_streams_stdout_stderr_ignores_keepalive_and_returns_exit_code() {
        let server = MockServer::start().await;
        let mut body = Vec::new();
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse {
                event: Some(stream_exec_response::Event::Stdout(b"hello ".to_vec())),
                ..Default::default()
            }
            .encode_to_vec(),
        ));
        // Empty keepalive frame must be ignored.
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse::default().encode_to_vec(),
        ));
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse {
                event: Some(stream_exec_response::Event::Stderr(b"warn\n".to_vec())),
                ..Default::default()
            }
            .encode_to_vec(),
        ));
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse {
                event: Some(stream_exec_response::Event::Stdout(b"world\n".to_vec())),
                ..Default::default()
            }
            .encode_to_vec(),
        ));
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse {
                event: Some(stream_exec_response::Event::ExitCode(42)),
                ..Default::default()
            }
            .encode_to_vec(),
        ));
        body.extend_from_slice(&connect_end_stream());

        Mock::given(method("POST"))
            .and(path("/codewire.v1.ExecService/StreamExec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/connect+proto")
                    .set_body_bytes(body),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let request = StreamExecRequest {
            org_id: "org_test".into(),
            environment_id: "11111111-2222-3333-4444-555555555555".into(),
            command: vec!["sh".into(), "-c".into(), "echo hi".into()],
            ..Default::default()
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let outcome = try_stream_exec_with_io(
            &client,
            request,
            &mut stdout,
            &mut stderr,
            std::future::pending(),
        )
        .await;

        assert!(matches!(outcome, DirectExecOutcome::Executed(42)));
        assert_eq!(stdout, b"hello world\n");
        assert_eq!(stderr, b"warn\n");
    }

    #[test]
    fn error_classification_fails_closed_on_auth_and_falls_back_on_internal() {
        let denied = codewire_client::ClientError::new(
            ErrorCode::PermissionDenied,
            "caller does not have exec permission",
        );
        assert!(matches!(
            classify_pre_output_error(denied, Vec::new(), false),
            DirectExecOutcome::AuthDenied(_)
        ));

        let unauth = codewire_client::ClientError::new(ErrorCode::Unauthenticated, "expired token");
        assert!(matches!(
            classify_pre_output_error(unauth, Vec::new(), false),
            DirectExecOutcome::AuthDenied(_)
        ));

        let stopped = codewire_client::ClientError::new(
            ErrorCode::FailedPrecondition,
            "environment must be running",
        );
        assert!(matches!(
            classify_pre_output_error(stopped, Vec::new(), false),
            DirectExecOutcome::NotRunning(_)
        ));

        let confidential_refusal = codewire_client::ClientError::new(
            ErrorCode::FailedPrecondition,
            "direct control-plane exec is disabled for confidential sandboxes; use guest-terminated WireGuard SSH",
        );
        assert!(matches!(
            classify_pre_output_error(confidential_refusal, b"hi".to_vec(), true),
            DirectExecOutcome::Fallback {
                replay_stdin,
                stdin_touched: true
            } if replay_stdin == b"hi"
        ));

        let confidential_internal =
            codewire_client::ClientError::new(ErrorCode::Internal, "environment command failed");
        assert!(matches!(
            classify_pre_output_error(confidential_internal, Vec::new(), false),
            DirectExecOutcome::Fallback { .. }
        ));

        let legacy = codewire_client::ClientError::new(ErrorCode::Unimplemented, "not implemented");
        assert!(matches!(
            classify_pre_output_error(legacy, Vec::new(), false),
            DirectExecOutcome::Fallback { .. }
        ));
    }

    #[tokio::test]
    async fn stream_exec_returns_130_on_ctrl_c_interrupt() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.ExecService/StreamExec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_secs(10))
                    .insert_header("content-type", "application/connect+proto"),
            )
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let request = StreamExecRequest {
            org_id: "org_test".into(),
            environment_id: "11111111-2222-3333-4444-555555555555".into(),
            command: vec!["sleep".into(), "60".into()],
            ..Default::default()
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let outcome = try_stream_exec_with_io(
            &client,
            request,
            &mut stdout,
            &mut stderr,
            std::future::ready(()),
        )
        .await;

        assert!(matches!(outcome, DirectExecOutcome::Executed(130)));
    }

    #[tokio::test]
    async fn stream_exec_does_not_fallback_after_partial_output() {
        let server = MockServer::start().await;
        let mut body = Vec::new();
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse {
                event: Some(stream_exec_response::Event::Stdout(b"partial\n".to_vec())),
                ..Default::default()
            }
            .encode_to_vec(),
        ));
        // End stream with an error envelope after partial stdout was emitted.
        let err_payload = br#"{"error":{"code":"unavailable","message":"transport lost"}}"#;
        body.push(0x02u8);
        body.extend_from_slice(&(err_payload.len() as u32).to_be_bytes());
        body.extend_from_slice(err_payload);

        Mock::given(method("POST"))
            .and(path("/codewire.v1.ExecService/StreamExec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/connect+proto")
                    .set_body_bytes(body),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let request = StreamExecRequest {
            org_id: "org_test".into(),
            environment_id: "11111111-2222-3333-4444-555555555555".into(),
            command: vec!["echo".into(), "partial".into()],
            ..Default::default()
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let outcome = try_stream_exec_with_io(
            &client,
            request,
            &mut stdout,
            &mut stderr,
            std::future::pending(),
        )
        .await;

        assert_eq!(stdout, b"partial\n");
        let DirectExecOutcome::StreamBroken(error) = outcome else {
            panic!("expected StreamBroken after partial output");
        };
        assert_eq!(
            crate::error_report::next_step(&error).as_deref(),
            Some(super::super::EXEC_DISCONNECT_NEXT_STEP)
        );
    }

    #[tokio::test]
    async fn cloud_run_and_stream_exec_eof_without_exit_carry_durable_session_guidance() {
        // Direct ExecService.Run EOF before exit code.
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let transport = FakeCloudRun {
            sent,
            outputs: VecDeque::from([
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::Stdout(b"started\n".to_vec())),
                    ..Default::default()
                })),
                Ok(None),
            ]),
            delay_output_until_sent: 0,
        };
        let mut stdin = FakeInput {
            chunks: VecDeque::new(),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let run_outcome = drive_cloud_run_with_io(
            transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
            false,
            false,
            false,
            std::future::pending(),
        )
        .await;
        let DirectExecOutcome::StreamBroken(run_err) = run_outcome else {
            panic!("expected StreamBroken on EOF without exit code");
        };
        assert!(
            crate::error_report::sentence(&run_err).contains("cannot reconnect"),
            "{run_err:#}"
        );
        assert_eq!(
            crate::error_report::next_step(&run_err).as_deref(),
            Some(super::super::EXEC_DISCONNECT_NEXT_STEP)
        );

        // Direct ExecService.StreamExec clean EOF without exit code.
        let server = MockServer::start().await;
        let mut body = Vec::new();
        body.extend_from_slice(&connect_frame(
            &StreamExecResponse {
                event: Some(stream_exec_response::Event::Stdout(b"halfway\n".to_vec())),
                ..Default::default()
            }
            .encode_to_vec(),
        ));
        body.extend_from_slice(&connect_end_stream());
        Mock::given(method("POST"))
            .and(path("/codewire.v1.ExecService/StreamExec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/connect+proto")
                    .set_body_bytes(body),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let request = StreamExecRequest {
            org_id: "org_test".into(),
            environment_id: "11111111-2222-3333-4444-555555555555".into(),
            command: vec!["echo".into(), "halfway".into()],
            ..Default::default()
        };
        let mut stream_out = Vec::new();
        let mut stream_err = Vec::new();
        let stream_outcome = try_stream_exec_with_io(
            &client,
            request,
            &mut stream_out,
            &mut stream_err,
            std::future::pending(),
        )
        .await;
        let DirectExecOutcome::StreamBroken(err) = stream_outcome else {
            panic!("expected StreamBroken on StreamExec EOF without exit code");
        };
        assert_eq!(stream_out, b"halfway\n");
        assert!(
            crate::error_report::sentence(&err).contains("automatic replay is unsafe"),
            "{err:#}"
        );
        assert_eq!(
            crate::error_report::next_step(&err).as_deref(),
            Some(super::super::EXEC_DISCONNECT_NEXT_STEP)
        );
    }
}
