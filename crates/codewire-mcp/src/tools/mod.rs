//! MCP tool registry, shared helpers, and dispatch to Codewire Connect-RPC.

pub mod exec;
pub mod files;
pub mod ops;
pub mod sandbox;

use std::time::Duration;

use codewire::{
    ClientConfig, ClientError, CodewireClient, ListOrganizationsRequest, StaticTokenProvider,
};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::McpConfig;
use crate::protocol::{ToolAnnotations, ToolCallResult, ToolDefinition};

/// Default timeout for unary SDK calls from MCP tools.
const MCP_CLIENT_TIMEOUT: Duration = Duration::from_secs(120);

/// Dispatch-level errors (JSON-RPC or HTTP 401 rather than in-tool `isError`).
#[derive(Debug, thiserror::Error)]
pub enum ToolDispatchError {
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("unknown tool: {0}")]
    UnknownTool(String),
    #[error("invalid tool parameters: {0}")]
    InvalidParams(String),
}

/// Complete catalog of all 19 hosted Codewire MCP tools.
pub fn tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "list_organizations",
            description: "List Codewire organizations accessible to the caller. Use this if your account belongs to multiple organizations and you need an organization_id.",
            input_schema: schema_for::<sandbox::ListOrganizationsArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "create_sandbox",
            description: "Create a new cloud Sandbox (optionally from a preset, image, or snapshot fork) and wait until it is running.",
            input_schema: schema_for::<sandbox::CreateSandboxArgs>(),
            annotations: Some(ToolAnnotations::MUTATING),
        },
        ToolDefinition {
            name: "list_sandboxes",
            description: "List cloud Sandboxes in the organization, optionally filtered by state or labels.",
            input_schema: schema_for::<sandbox::ListSandboxesArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "get_sandbox",
            description: "Get detailed status, resources, preview ports, and daemon health for a cloud Sandbox.",
            input_schema: schema_for::<sandbox::GetSandboxArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "control_sandbox",
            description: "Change the lifecycle state of a cloud Sandbox: start, stop, suspend, resume, or hibernate.",
            input_schema: schema_for::<sandbox::ControlSandboxArgs>(),
            annotations: Some(ToolAnnotations::IDEMPOTENT_MUTATING),
        },
        ToolDefinition {
            name: "delete_sandbox",
            description: "Permanently delete a cloud Sandbox and its workspace disk.",
            input_schema: schema_for::<sandbox::DeleteSandboxArgs>(),
            annotations: Some(ToolAnnotations::DESTRUCTIVE),
        },
        ToolDefinition {
            name: "exec_command",
            description: "Run a non-interactive command inside a running cloud Sandbox and return exit_code, stdout, and stderr (safely truncated to 64 KiB per stream).",
            input_schema: schema_for::<exec::ExecCommandArgs>(),
            annotations: Some(ToolAnnotations::MUTATING),
        },
        ToolDefinition {
            name: "launch_session",
            description: "Launch a durable background command or PTY session inside a running cloud Sandbox (outlives individual tool calls).",
            input_schema: schema_for::<exec::LaunchSessionArgs>(),
            annotations: Some(ToolAnnotations::MUTATING),
        },
        ToolDefinition {
            name: "list_sessions",
            description: "List durable background sessions inside a running cloud Sandbox.",
            input_schema: schema_for::<exec::ListSessionsArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "read_session_output",
            description: "Read retained output from a durable background session starting at a byte offset (bounded to 64 KiB per call).",
            input_schema: schema_for::<exec::ReadSessionOutputArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "send_session_input",
            description: "Write UTF-8 input (e.g. a command followed by \\n) to a running durable session's stdin or PTY.",
            input_schema: schema_for::<exec::SendSessionInputArgs>(),
            annotations: Some(ToolAnnotations::MUTATING),
        },
        ToolDefinition {
            name: "stop_session",
            description: "Stop a durable background session and every process it started.",
            input_schema: schema_for::<exec::StopSessionArgs>(),
            annotations: Some(ToolAnnotations::IDEMPOTENT_MUTATING),
        },
        ToolDefinition {
            name: "read_file",
            description: "Read a file from a running cloud Sandbox (UTF-8 text or base64, bounded to 256 KiB with optional byte offset/limit).",
            input_schema: schema_for::<files::ReadFileArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "write_file",
            description: "Write one or more files into a running cloud Sandbox atomically, creating missing parent directories (max 1 MiB total).",
            input_schema: schema_for::<files::WriteFileArgs>(),
            annotations: Some(ToolAnnotations::IDEMPOTENT_MUTATING),
        },
        ToolDefinition {
            name: "list_files",
            description: "List files and directories inside a running cloud Sandbox.",
            input_schema: schema_for::<files::ListFilesArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "create_snapshot",
            description: "Capture a reusable disk snapshot of a stopped cloud Sandbox. Fork from it later with create_sandbox(source_snapshot_id).",
            input_schema: schema_for::<ops::CreateSnapshotArgs>(),
            annotations: Some(ToolAnnotations::MUTATING),
        },
        ToolDefinition {
            name: "list_snapshots",
            description: "List saved disk snapshots in the organization.",
            input_schema: schema_for::<ops::ListSnapshotsArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
        ToolDefinition {
            name: "expose_port",
            description: "Idempotently expose a TCP port on a cloud Sandbox and return its HTTPS preview_url.",
            input_schema: schema_for::<ops::ExposePortArgs>(),
            annotations: Some(ToolAnnotations::IDEMPOTENT_MUTATING),
        },
        ToolDefinition {
            name: "get_sandbox_logs",
            description: "Read bounded recent lifecycle and setup logs for a cloud Sandbox (default 100 lines, max 500).",
            input_schema: schema_for::<ops::GetSandboxLogsArgs>(),
            annotations: Some(ToolAnnotations::READ_ONLY),
        },
    ]
}

/// Validate the caller's bearer token against upstream orchestration's auth
/// layer (`ConnectAuthLayer`) so expired, revoked, or malformed tokens receive
/// HTTP 401 + `WWW-Authenticate` even on metadata/handshake methods.
pub async fn verify_bearer(cfg: &McpConfig, bearer_token: &str) -> Result<(), ToolDispatchError> {
    let client = build_client(cfg, bearer_token)?;
    match client
        .list_organizations(ListOrganizationsRequest::default())
        .await
    {
        Ok(_) => Ok(()),
        Err(err) if err.code() == codewire::ErrorCode::Unauthenticated => {
            Err(ToolDispatchError::Unauthenticated)
        }
        Err(err) => Err(ToolDispatchError::InvalidParams(redact_bearer(
            err.message().to_string(),
            bearer_token,
        ))),
    }
}

/// Dispatch an MCP `tools/call` invocation.
pub async fn call_tool(
    cfg: &McpConfig,
    bearer_token: &str,
    name: &str,
    arguments: Value,
) -> Result<ToolCallResult, ToolDispatchError> {
    let client = build_client(cfg, bearer_token)?;
    let result = match name {
        "list_organizations" => {
            let _: sandbox::ListOrganizationsArgs = parse_args(arguments)?;
            sandbox::list_organizations(&client).await
        }
        "create_sandbox" => {
            let args: sandbox::CreateSandboxArgs = parse_args(arguments)?;
            sandbox::create_sandbox(&client, args).await
        }
        "list_sandboxes" => {
            let args: sandbox::ListSandboxesArgs = parse_args(arguments)?;
            sandbox::list_sandboxes(&client, args).await
        }
        "get_sandbox" => {
            let args: sandbox::GetSandboxArgs = parse_args(arguments)?;
            sandbox::get_sandbox(&client, args).await
        }
        "control_sandbox" => {
            let args: sandbox::ControlSandboxArgs = parse_args(arguments)?;
            sandbox::control_sandbox(&client, args).await
        }
        "delete_sandbox" => {
            let args: sandbox::DeleteSandboxArgs = parse_args(arguments)?;
            sandbox::delete_sandbox(&client, args).await
        }
        "exec_command" => {
            let args: exec::ExecCommandArgs = parse_args(arguments)?;
            exec::exec_command(&client, args).await
        }
        "launch_session" => {
            let args: exec::LaunchSessionArgs = parse_args(arguments)?;
            exec::launch_session(&client, args).await
        }
        "list_sessions" => {
            let args: exec::ListSessionsArgs = parse_args(arguments)?;
            exec::list_sessions(&client, args).await
        }
        "read_session_output" => {
            let args: exec::ReadSessionOutputArgs = parse_args(arguments)?;
            exec::read_session_output(&client, args).await
        }
        "send_session_input" => {
            let args: exec::SendSessionInputArgs = parse_args(arguments)?;
            exec::send_session_input(&client, args).await
        }
        "stop_session" => {
            let args: exec::StopSessionArgs = parse_args(arguments)?;
            exec::stop_session(&client, args).await
        }
        "read_file" => {
            let args: files::ReadFileArgs = parse_args(arguments)?;
            files::read_file(&client, args).await
        }
        "write_file" => {
            let args: files::WriteFileArgs = parse_args(arguments)?;
            files::write_file(&client, args).await
        }
        "list_files" => {
            let args: files::ListFilesArgs = parse_args(arguments)?;
            files::list_files(&client, args).await
        }
        "create_snapshot" => {
            let args: ops::CreateSnapshotArgs = parse_args(arguments)?;
            ops::create_snapshot(&client, args).await
        }
        "list_snapshots" => {
            let args: ops::ListSnapshotsArgs = parse_args(arguments)?;
            ops::list_snapshots(&client, args).await
        }
        "expose_port" => {
            let args: ops::ExposePortArgs = parse_args(arguments)?;
            ops::expose_port(&client, args).await
        }
        "get_sandbox_logs" => {
            let args: ops::GetSandboxLogsArgs = parse_args(arguments)?;
            ops::get_sandbox_logs(&client, args).await
        }
        other => return Err(ToolDispatchError::UnknownTool(other.to_string())),
    };

    match result {
        Ok(tool_result) => Ok(tool_result),
        Err(ToolExecError::Unauthenticated) => Err(ToolDispatchError::Unauthenticated),
        Err(ToolExecError::UserFacing(msg)) => {
            Ok(ToolCallResult::error(redact_bearer(msg, bearer_token)))
        }
    }
}

/// Internal error returned by individual tool handlers.
#[derive(Debug)]
pub enum ToolExecError {
    Unauthenticated,
    UserFacing(String),
}

impl From<ClientError> for ToolExecError {
    fn from(err: ClientError) -> Self {
        if err.code() == codewire::ErrorCode::Unauthenticated {
            Self::Unauthenticated
        } else {
            Self::UserFacing(err.message().to_string())
        }
    }
}

fn redact_bearer(message: String, bearer_token: &str) -> String {
    let trimmed = bearer_token.trim();
    if !trimmed.is_empty() && message.contains(trimmed) {
        message.replace(trimmed, "[REDACTED]")
    } else {
        message
    }
}

fn build_client(cfg: &McpConfig, bearer_token: &str) -> Result<CodewireClient, ToolDispatchError> {
    let client_cfg = ClientConfig::new(&cfg.upstream_api_url)
        .map_err(|e| {
            ToolDispatchError::InvalidParams(redact_bearer(e.message().to_string(), bearer_token))
        })?
        .with_unary_timeout(MCP_CLIENT_TIMEOUT);
    let token_provider =
        StaticTokenProvider::new(bearer_token).map_err(|_| ToolDispatchError::Unauthenticated)?;
    CodewireClient::new(client_cfg, token_provider).map_err(|e| {
        ToolDispatchError::InvalidParams(redact_bearer(e.message().to_string(), bearer_token))
    })
}

fn parse_args<T: DeserializeOwned>(value: Value) -> Result<T, ToolDispatchError> {
    serde_json::from_value(value).map_err(|e| ToolDispatchError::InvalidParams(e.to_string()))
}

fn schema_for<T: JsonSchema>() -> Value {
    let settings = schemars::generate::SchemaSettings::draft07().with(|s| {
        s.inline_subschemas = true;
        s.meta_schema = None;
    });
    let generator = settings.into_generator();
    let mut val = serde_json::to_value(generator.into_root_schema_for::<T>())
        .unwrap_or_else(|_| json!({ "type": "object", "properties": {} }));
    normalize_mcp_schema(&mut val, true);
    val
}

fn normalize_mcp_schema(val: &mut Value, is_root: bool) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    obj.remove("$schema");
    obj.remove("$defs");
    obj.remove("definitions");

    for union_key in ["anyOf", "oneOf"] {
        let collapsed = obj
            .get(union_key)
            .and_then(Value::as_array)
            .and_then(|variants| {
                let non_null: Vec<&Value> = variants
                    .iter()
                    .filter(|v| v.get("type").and_then(Value::as_str) != Some("null"))
                    .collect();
                if non_null.len() == 1 && non_null.len() < variants.len() {
                    non_null[0].as_object().cloned()
                } else {
                    None
                }
            });
        if let Some(inner) = collapsed {
            obj.remove(union_key);
            for (k, v) in inner {
                obj.entry(k).or_insert(v);
            }
        }
    }

    if let Some(Value::Array(types)) = obj.get_mut("type") {
        types.retain(|t| t.as_str() != Some("null"));
        if types.len() == 1 {
            let single = types.swap_remove(0);
            obj.insert("type".into(), single);
        }
    }

    if let Some(Value::Object(props)) = obj.get_mut("properties") {
        for prop_schema in props.values_mut() {
            normalize_mcp_schema(prop_schema, false);
        }
    }
    if let Some(items) = obj.get_mut("items") {
        match items {
            Value::Object(_) => normalize_mcp_schema(items, false),
            Value::Array(arr) => {
                for item in arr {
                    normalize_mcp_schema(item, false);
                }
            }
            _ => {}
        }
    }
    if let Some(additional) = obj.get_mut("additionalProperties")
        && additional.is_object()
    {
        normalize_mcp_schema(additional, false);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(arr)) = obj.get_mut(key) {
            for item in arr {
                normalize_mcp_schema(item, false);
            }
        }
    }

    if is_root {
        obj.insert("type".into(), Value::String("object".into()));
        obj.entry("properties")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
}

/// Resolve the target `org_id`.
///
/// - If `explicit` is provided, return it directly.
/// - Otherwise list the caller's organizations: if there is exactly one (which
///   is always true for a `cw_` org-scoped API key and for single-org users),
///   auto-select it.
/// - If multiple organizations exist, return a clear actionable error listing
///   them so the agent can pass `organization_id`.
pub async fn resolve_org_id(
    client: &CodewireClient,
    explicit: Option<&str>,
) -> Result<String, ToolExecError> {
    if let Some(id) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_string());
    }
    let resp = client
        .list_organizations(ListOrganizationsRequest::default())
        .await?;
    match resp.organizations.as_slice() {
        [] => Err(ToolExecError::UserFacing(
            "no organizations found for this credential".into(),
        )),
        [only] => Ok(only.organization.id.clone()),
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|o| format!("{} ({})", o.organization.id, o.organization.name))
                .collect();
            Err(ToolExecError::UserFacing(format!(
                "multiple organizations available; specify organization_id: {}",
                list.join(", ")
            )))
        }
    }
}

/// Safely truncate arbitrary bytes to at most `max_bytes` on a valid UTF-8
/// character boundary, returning `(text, truncated, total_bytes)`.
pub fn truncate_utf8(bytes: &[u8], max_bytes: usize) -> (String, bool, usize) {
    let total = bytes.len();
    if total <= max_bytes {
        return (String::from_utf8_lossy(bytes).into_owned(), false, total);
    }
    let slice = &bytes[..max_bytes];
    let safe_len = match std::str::from_utf8(slice) {
        Ok(valid) => return (valid.to_owned(), true, total),
        Err(err) if err.error_len().is_none() => err.valid_up_to(),
        Err(_) => {
            let tail_start = max_bytes.saturating_sub(3);
            match std::str::from_utf8(&slice[tail_start..]) {
                Err(tail_err) if tail_err.error_len().is_none() => {
                    tail_start + tail_err.valid_up_to()
                }
                _ => max_bytes,
            }
        }
    };
    let text = String::from_utf8_lossy(&slice[..safe_len]).into_owned();
    (text, true, total)
}
