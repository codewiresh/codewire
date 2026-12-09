//! Command execution and durable background session tools.

use std::collections::HashMap;

use codewire::{
    CodewireClient, EnumValue, EnvironmentSession, EnvironmentSessionOutputStream,
    EnvironmentSessionState, ExecRequest, LaunchSessionRequest, ListSessionsRequest, ProtoDuration,
    ReadSessionOutputRequest, SendSessionInputRequest, StopSessionRequest,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::ToolCallResult;
use crate::tools::{ToolExecError, resolve_org_id, truncate_utf8};

/// Maximum stdout or stderr bytes returned per `exec_command` call.
pub const MAX_EXEC_OUTPUT_BYTES: usize = 64 * 1024;
/// Default command timeout in seconds.
const DEFAULT_EXEC_TIMEOUT_SECS: i64 = 60;
/// Maximum command timeout in seconds.
const MAX_EXEC_TIMEOUT_SECS: i64 = 300;
/// Maximum bytes returned per `read_session_output` call.
const MAX_SESSION_READ_BYTES: u64 = 64 * 1024;
/// Maximum bytes written per `send_session_input` call.
const MAX_SESSION_INPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExecCommandArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Shell command string (executed via `sh -lc <command>`) or use `argv` for direct exec.
    pub command: Option<String>,
    /// Direct argv array (e.g. `["python3", "-c", "print(1)"]`). Takes precedence over `command`.
    pub argv: Option<Vec<String>>,
    /// Working directory inside the Sandbox (e.g. `/workspace`).
    pub working_dir: Option<String>,
    /// Additional environment variables for this command.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Timeout in seconds (default: 60, max: 300).
    pub timeout_seconds: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LaunchSessionArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Optional unique session name (1..64 ASCII alphanumeric/._-).
    pub name: Option<String>,
    /// Shell command string (executed via `sh -lc <command>`).
    pub command: Option<String>,
    /// Direct argv array. Takes precedence over `command`.
    pub argv: Option<Vec<String>>,
    /// Working directory inside the Sandbox.
    pub working_dir: Option<String>,
    /// Additional environment variables for the session.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Allocate a PTY (default: false).
    #[serde(default)]
    pub pty: bool,
    /// PTY columns (when pty is true, default: 120).
    pub columns: Option<u32>,
    /// PTY rows (when pty is true, default: 36).
    pub rows: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListSessionsArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadSessionOutputArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Session ID returned by `launch_session` or `list_sessions`.
    pub session_id: String,
    /// Absolute byte offset to start reading from (default: 0).
    #[serde(default)]
    pub offset: u64,
    /// Maximum bytes to read (default: 16384, max: 65536).
    pub limit: Option<u64>,
    /// Allow partial replay if earlier output aged out of retention (default: true).
    #[serde(default = "default_true")]
    pub allow_history_gap: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendSessionInputArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Session ID.
    pub session_id: String,
    /// UTF-8 input to write to stdin/PTY (include `\n` to press Enter).
    pub input: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct StopSessionArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Session ID to stop.
    pub session_id: String,
}

pub async fn exec_command(
    client: &CodewireClient,
    args: ExecCommandArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let command = resolve_command(args.command, args.argv)?;
    let timeout_secs = args
        .timeout_seconds
        .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
        .clamp(1, MAX_EXEC_TIMEOUT_SECS);

    let resp = client
        .exec(ExecRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            command,
            working_dir: args.working_dir.unwrap_or_default(),
            env: args.env.into_iter().collect(),
            timeout: Some(ProtoDuration {
                seconds: timeout_secs,
                nanos: 0,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .await?;

    let (stdout, stdout_truncated, stdout_bytes) =
        truncate_utf8(&resp.stdout, MAX_EXEC_OUTPUT_BYTES);
    let (stderr, stderr_truncated, stderr_bytes) =
        truncate_utf8(&resp.stderr, MAX_EXEC_OUTPUT_BYTES);

    let summary = format!(
        "Command exited with code {} in sandbox {}.",
        resp.exit_code, args.sandbox_id
    );
    Ok(ToolCallResult::ok(
        summary,
        json!({
            "sandbox_id": args.sandbox_id,
            "exit_code": resp.exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_bytes": stdout_bytes,
            "stderr_bytes": stderr_bytes,
            "truncated": stdout_truncated || stderr_truncated,
        }),
    ))
}

pub async fn launch_session(
    client: &CodewireClient,
    args: LaunchSessionArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let command = resolve_command(args.command, args.argv)?;
    let resp = client
        .launch_session(LaunchSessionRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            command,
            working_dir: args.working_dir.unwrap_or_default(),
            env: args.env.into_iter().collect(),
            pty: args.pty,
            term: if args.pty {
                "xterm-256color".into()
            } else {
                String::new()
            },
            columns: args.columns.unwrap_or(120),
            rows: args.rows.unwrap_or(36),
            name: args.name.unwrap_or_default(),
            ..Default::default()
        })
        .await?;

    let session = resp
        .session
        .into_option()
        .ok_or_else(|| ToolExecError::UserFacing("server returned no session".into()))?;
    Ok(ToolCallResult::ok(
        format!(
            "Launched session {} in sandbox {}.",
            session.session_id, args.sandbox_id
        ),
        serialize_session(&session),
    ))
}

pub async fn list_sessions(
    client: &CodewireClient,
    args: ListSessionsArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let resp = client
        .list_sessions(ListSessionsRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            ..Default::default()
        })
        .await?;
    let sessions: Vec<Value> = resp.sessions.iter().map(serialize_session).collect();
    let count = sessions.len();
    Ok(ToolCallResult::ok(
        format!("Found {count} session(s) in sandbox {}.", args.sandbox_id),
        json!({
            "sandbox_id": args.sandbox_id,
            "sessions": sessions,
        }),
    ))
}

pub async fn read_session_output(
    client: &CodewireClient,
    args: ReadSessionOutputArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let limit = args
        .limit
        .unwrap_or(16 * 1024)
        .clamp(1, MAX_SESSION_READ_BYTES);
    let resp = client
        .read_session_output(ReadSessionOutputRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            session_id: args.session_id.clone(),
            offset: args.offset,
            limit,
            allow_history_gap: args.allow_history_gap,
            ..Default::default()
        })
        .await?;

    let mut combined = String::new();
    let mut chunks = Vec::with_capacity(resp.chunks.len());
    for chunk in &resp.chunks {
        let text = String::from_utf8_lossy(&chunk.data).into_owned();
        combined.push_str(&text);
        chunks.push(json!({
            "offset": chunk.offset,
            "next_offset": chunk.next_offset,
            "stream": stream_label(chunk.stream),
            "text": text,
        }));
    }

    Ok(ToolCallResult::ok(
        format!(
            "Read {} chunk(s) from session {} (next_offset: {}, eof: {}).",
            chunks.len(),
            args.session_id,
            resp.next_offset,
            resp.eof
        ),
        json!({
            "sandbox_id": args.sandbox_id,
            "session_id": args.session_id,
            "output": combined,
            "chunks": chunks,
            "next_offset": resp.next_offset,
            "eof": resp.eof,
            "retained_start_offset": resp.retained_start_offset,
            "history_gap": resp.history_gap,
        }),
    ))
}

pub async fn send_session_input(
    client: &CodewireClient,
    args: SendSessionInputArgs,
) -> Result<ToolCallResult, ToolExecError> {
    if args.input.is_empty() {
        return Err(ToolExecError::UserFacing("input must not be empty".into()));
    }
    if args.input.len() > MAX_SESSION_INPUT_BYTES {
        return Err(ToolExecError::UserFacing(
            "input exceeds maximum size (64 KiB)".into(),
        ));
    }
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let bytes_sent = args.input.len();
    client
        .send_session_input(SendSessionInputRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            session_id: args.session_id.clone(),
            data: args.input.into_bytes(),
            ..Default::default()
        })
        .await?;
    Ok(ToolCallResult::ok(
        format!("Sent {bytes_sent} byte(s) to session {}.", args.session_id),
        json!({
            "sandbox_id": args.sandbox_id,
            "session_id": args.session_id,
            "bytes_sent": bytes_sent,
        }),
    ))
}

pub async fn stop_session(
    client: &CodewireClient,
    args: StopSessionArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let resp = client
        .stop_session(StopSessionRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            session_id: args.session_id.clone(),
            ..Default::default()
        })
        .await?;
    match resp.session.into_option() {
        Some(session) => Ok(ToolCallResult::ok(
            format!("Stopped session {}.", session.session_id),
            serialize_session(&session),
        )),
        None => Ok(ToolCallResult::ok(
            format!("Stopped session {}.", args.session_id),
            json!({
                "sandbox_id": args.sandbox_id,
                "session_id": args.session_id,
                "stopped": true,
            }),
        )),
    }
}

fn resolve_command(
    command: Option<String>,
    argv: Option<Vec<String>>,
) -> Result<Vec<String>, ToolExecError> {
    if let Some(argv) = argv
        && !argv.is_empty()
    {
        return Ok(argv);
    }
    if let Some(cmd) = command
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Ok(vec!["sh".into(), "-lc".into(), cmd]);
    }
    Err(ToolExecError::UserFacing(
        "provide either `command` (shell string) or non-empty `argv`".into(),
    ))
}

fn session_state_label(state: EnumValue<EnvironmentSessionState>) -> &'static str {
    match state.as_known() {
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_STARTING) => "starting",
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_RUNNING) => "running",
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_STOPPING) => "stopping",
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_STOPPED) => "stopped",
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_EXITED) => "exited",
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_FAILED) => "failed",
        Some(EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_INTERRUPTED) => "interrupted",
        _ => "unknown",
    }
}

fn stream_label(stream: EnumValue<EnvironmentSessionOutputStream>) -> &'static str {
    match stream.as_known() {
        Some(EnvironmentSessionOutputStream::ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT) => "stdout",
        Some(EnvironmentSessionOutputStream::ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR) => "stderr",
        Some(EnvironmentSessionOutputStream::ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY) => "pty",
        _ => "unknown",
    }
}

fn serialize_session(s: &EnvironmentSession) -> Value {
    json!({
        "session_id": s.session_id,
        "name": (!s.name.is_empty()).then_some(&s.name),
        "state": session_state_label(s.state),
        "command": s.command,
        "working_dir": s.working_dir,
        "pty": s.pty,
        "exit_code": s.exit_code,
        "output_start_offset": s.output_start_offset,
        "output_end_offset": s.output_end_offset,
        "status_message": (!s.status_message.is_empty()).then_some(&s.status_message),
    })
}
