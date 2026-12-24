//! Direct 1-RTT `ExecService.StreamExec` path for non-interactive cloud
//! `cw exec` (#8109).
//!
//! Avoids cold WireGuard/DERP/SSH KEX setup for non-interactive commands that
//! neither request a PTY nor forward piped stdin, while preserving server-side
//! authorization (fail-closed), stdout/stderr streaming, exit codes, Ctrl-C
//! cancellation, and tailnet SSH fallback for TTY, piped stdin, confidential
//! sandboxes, and legacy servers.

use std::collections::BTreeMap;
use std::future::Future;

use codewire_client::ErrorCode;
use codewire_proto::codewire::v1::{StreamExecRequest, stream_exec_response};

use super::ExecArgs;

/// Outcome of attempting direct `ExecService.StreamExec`.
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
    /// fallback (e.g. confidential control-plane restriction, legacy server,
    /// or stale cached target).
    Fallback,
}

/// Whether this `cw exec` invocation is eligible for direct 1-RTT
/// `ExecService.StreamExec`.
pub(super) fn enabled(args: &ExecArgs) -> bool {
    enabled_with(args.tty, stdin_has_piped_input(), &crate::config::OsEnv)
}

pub(super) fn enabled_for_cache() -> bool {
    enabled_with(false, false, &crate::config::OsEnv)
}

fn enabled_with(tty: bool, stdin_piped: bool, env: &impl crate::config::Env) -> bool {
    if tty || stdin_piped {
        return false;
    }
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
            None => DirectExecOutcome::StreamBroken(anyhow::anyhow!(
                "the connection to the environment ended before the command did; its outcome is unknown"
            )),
        },
        Err(error) if wrote_output => DirectExecOutcome::StreamBroken(
            crate::commands::platform_commands::display_client_error(error),
        ),
        Err(error) => classify_pre_output_error(error),
    }
}

fn classify_pre_output_error(error: codewire_client::ClientError) -> DirectExecOutcome {
    match error.code() {
        ErrorCode::Unauthenticated | ErrorCode::PermissionDenied => DirectExecOutcome::AuthDenied(
            crate::commands::platform_commands::display_client_error(error),
        ),
        ErrorCode::FailedPrecondition if is_not_running_precondition(&error) => {
            DirectExecOutcome::NotRunning(crate::commands::platform_commands::display_client_error(
                error,
            ))
        }
        _ => DirectExecOutcome::Fallback,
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
            classify_pre_output_error(denied),
            DirectExecOutcome::AuthDenied(_)
        ));

        let unauth = codewire_client::ClientError::new(ErrorCode::Unauthenticated, "expired token");
        assert!(matches!(
            classify_pre_output_error(unauth),
            DirectExecOutcome::AuthDenied(_)
        ));

        let stopped = codewire_client::ClientError::new(
            ErrorCode::FailedPrecondition,
            "environment must be running",
        );
        assert!(matches!(
            classify_pre_output_error(stopped),
            DirectExecOutcome::NotRunning(_)
        ));

        let confidential_internal =
            codewire_client::ClientError::new(ErrorCode::Internal, "environment command failed");
        assert!(matches!(
            classify_pre_output_error(confidential_internal),
            DirectExecOutcome::Fallback
        ));

        let legacy = codewire_client::ClientError::new(ErrorCode::Unimplemented, "not implemented");
        assert!(matches!(
            classify_pre_output_error(legacy),
            DirectExecOutcome::Fallback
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
        assert!(matches!(outcome, DirectExecOutcome::StreamBroken(_)));
    }
}
