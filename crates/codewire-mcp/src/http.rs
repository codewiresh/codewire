//! Streamable HTTP transport and RFC 9728 discovery routes for `/mcp`.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};

use crate::McpConfig;
use crate::protocol::{
    JsonRpcIncoming, JsonRpcResponse, MAX_BATCH_SIZE, MCP_PROTOCOL_VERSION,
    ProtectedResourceMetadata, SERVER_NAME, SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS,
    is_supported_protocol_version, negotiate_protocol_version, rpc_error,
};
use crate::tools::{self, ToolDispatchError};

/// Maximum JSON-RPC request body accepted on `POST /mcp` (2 MiB, covering
/// bounded `write_file` payloads plus JSON overhead).
const MAX_MCP_BODY_BYTES: usize = 2 * 1024 * 1024;

pub fn router(config: Arc<McpConfig>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route("/.well-known/mcp/server-card.json", get(mcp_server_card))
        .route(
            "/mcp",
            post(handle_post).get(handle_get).delete(handle_delete),
        )
        .with_state(config)
}

/// Public read-only MCP Server Card (`/.well-known/mcp/server-card.json`)
/// describing server identity, transport, authentication requirements, and
/// static tool schemas without relaxing Bearer auth on `POST /mcp`.
pub fn server_card_document(public_origin: &str) -> Value {
    let origin = public_origin.trim_end_matches('/');
    json!({
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
            "title": "Codewire Hosted MCP Server",
            "description": "Manage isolated Codewire cloud microVM sandboxes, run commands and durable sessions, read/write files, capture snapshots, expose preview ports, and read logs."
        },
        "transport": {
            "type": "streamable-http",
            "endpoint": format!("{origin}/mcp"),
            "supportedProtocolVersions": SUPPORTED_PROTOCOL_VERSIONS,
            "defaultProtocolVersion": MCP_PROTOCOL_VERSION
        },
        "authentication": {
            "required": true,
            "type": "oauth2",
            "bearerMethodsSupported": ["header"],
            "scopesSupported": ["codewire.api"],
            "protectedResourceMetadata": format!("{origin}/.well-known/oauth-protected-resource/mcp"),
            "authorizationServerMetadata": format!("{origin}/.well-known/oauth-authorization-server"),
            "apiKeyFormat": "cw_..."
        },
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false }
        },
        "tools": tools::tool_definitions(),
        "resources": [
            {
                "uri": "codewire://organizations",
                "name": "Codewire Organizations",
                "description": "Organizations accessible to the caller's credential.",
                "mimeType": "application/json"
            },
            {
                "uri": "codewire://sandboxes",
                "name": "Codewire Sandboxes",
                "description": "List of Sandboxes in the caller's default organization.",
                "mimeType": "application/json"
            }
        ],
        "documentation": format!("{origin}/docs/reference/mcp")
    })
}

async fn mcp_server_card(State(cfg): State<Arc<McpConfig>>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(server_card_document(&cfg.public_origin)),
    )
        .into_response()
}

async fn protected_resource_metadata(State(cfg): State<Arc<McpConfig>>) -> Response {
    let origin = cfg.public_origin.trim_end_matches('/').to_string();
    let doc = ProtectedResourceMetadata {
        resource: cfg.resource_url(),
        authorization_servers: vec![origin.clone()],
        scopes_supported: vec!["codewire.api".into()],
        bearer_methods_supported: vec!["header".into()],
        resource_name: Some("Codewire Hosted MCP Server".into()),
        resource_documentation: Some(format!("{origin}/docs/reference/mcp")),
    };
    Json(doc).into_response()
}

async fn handle_get(State(cfg): State<Arc<McpConfig>>) -> Response {
    let origin = cfg.public_origin.trim_end_matches('/');
    no_store(
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "POST, DELETE")],
            Json(json!({
                "code": "method_not_allowed",
                "error": "method_not_allowed",
                "message": "GET /mcp is not supported; this MCP server uses stateless Streamable HTTP over POST.",
                "hint": format!("Send JSON-RPC 2.0 requests via POST {origin}/mcp with Authorization: Bearer <token>, or inspect {origin}/.well-known/mcp/server-card.json and {origin}/docs/reference/mcp.")
            })),
        )
            .into_response(),
    )
}

async fn handle_delete() -> Response {
    no_store(StatusCode::NO_CONTENT.into_response())
}

async fn handle_post(
    State(cfg): State<Arc<McpConfig>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Strictly require `Authorization: Bearer <token>`; browser session cookies
    // are intentionally ignored per `docs/dev/AUTH-POLICY.md`.
    let Some(token) = extract_bearer(&headers) else {
        return unauthorized_challenge(&cfg);
    };

    let header_version = match parse_protocol_version_header(&headers) {
        Ok(v) => v,
        Err(bad) => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                rpc_error::INVALID_REQUEST,
                format!("unsupported MCP-Protocol-Version header: {bad}"),
            );
            return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
    };

    if body.len() > MAX_MCP_BODY_BYTES {
        let resp = JsonRpcResponse::err(
            Value::Null,
            rpc_error::INVALID_REQUEST,
            "request body exceeds maximum MCP size (2 MiB)",
        );
        return no_store((StatusCode::PAYLOAD_TOO_LARGE, Json(resp)).into_response());
    }

    let raw_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                rpc_error::PARSE_ERROR,
                "invalid JSON-RPC 2.0 request payload",
            );
            return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
    };

    let (is_batch, items) = match raw_json {
        Value::Object(obj) => (false, vec![Value::Object(obj)]),
        Value::Array(arr) if arr.is_empty() => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                rpc_error::INVALID_REQUEST,
                "JSON-RPC batch array must not be empty",
            );
            return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
        Value::Array(arr) if arr.len() > MAX_BATCH_SIZE => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                rpc_error::INVALID_REQUEST,
                format!("JSON-RPC batch exceeds maximum size ({MAX_BATCH_SIZE})"),
            );
            return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
        Value::Array(arr) => (true, arr),
        _ => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                rpc_error::INVALID_REQUEST,
                "JSON-RPC payload must be an object or non-empty array",
            );
            return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
    };

    let mut state = RequestExecState {
        bearer_verified: false,
        active_version: header_version.unwrap_or(MCP_PROTOCOL_VERSION),
    };
    let mut responses = Vec::with_capacity(items.len());

    for item in items {
        match process_single_item(&cfg, token, item, is_batch, &mut state).await {
            Ok(Some(rpc_resp)) => responses.push(rpc_resp),
            Ok(None) => {}
            Err(ItemAbort::Unauthenticated) => return unauthorized_challenge(&cfg),
            Err(ItemAbort::HttpError(status, rpc_resp)) => {
                return no_store((status, Json(*rpc_resp)).into_response());
            }
        }
    }

    if responses.is_empty() {
        return no_store(StatusCode::ACCEPTED.into_response());
    }

    let mut resp = if is_batch {
        Json(responses).into_response()
    } else {
        Json(responses.swap_remove(0)).into_response()
    };
    resp.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static(state.active_version),
    );
    no_store(resp)
}

struct RequestExecState {
    bearer_verified: bool,
    active_version: &'static str,
}

enum ItemAbort {
    Unauthenticated,
    HttpError(StatusCode, Box<JsonRpcResponse>),
}

async fn process_single_item(
    cfg: &McpConfig,
    bearer_token: &str,
    item: Value,
    is_batch: bool,
    state: &mut RequestExecState,
) -> Result<Option<JsonRpcResponse>, ItemAbort> {
    let incoming: JsonRpcIncoming = match serde_json::from_value(item) {
        Ok(m) => m,
        Err(_) => {
            let err = JsonRpcResponse::err(
                Value::Null,
                rpc_error::INVALID_REQUEST,
                "invalid JSON-RPC 2.0 message object",
            );
            return if is_batch {
                Ok(Some(err))
            } else {
                Err(ItemAbort::HttpError(StatusCode::BAD_REQUEST, Box::new(err)))
            };
        }
    };

    if incoming.jsonrpc != "2.0" {
        let err = JsonRpcResponse::err(
            incoming.id.unwrap_or(Value::Null),
            rpc_error::INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
        );
        return if is_batch {
            Ok(Some(err))
        } else {
            Err(ItemAbort::HttpError(StatusCode::BAD_REQUEST, Box::new(err)))
        };
    }

    let Some(method) = incoming.method else {
        // Client JSON-RPC response (`result` or `error` without `method`):
        // accepted with 202 and no response body per Streamable HTTP MCP.
        if incoming.result.is_some() || incoming.error.is_some() {
            ensure_bearer_verified(cfg, bearer_token, state).await?;
            return Ok(None);
        }
        let err = JsonRpcResponse::err(
            incoming.id.unwrap_or(Value::Null),
            rpc_error::INVALID_REQUEST,
            "JSON-RPC message requires \"method\"",
        );
        return if is_batch {
            Ok(Some(err))
        } else {
            Err(ItemAbort::HttpError(StatusCode::BAD_REQUEST, Box::new(err)))
        };
    };

    // Notifications (no `id`) receive 202 Accepted with no body after verifying
    // the bearer token against upstream orchestration.
    let Some(id) = incoming.id else {
        ensure_bearer_verified(cfg, bearer_token, state).await?;
        return Ok(None);
    };

    match dispatch_method(cfg, bearer_token, &method, incoming.params, state).await {
        Ok(result) => Ok(Some(JsonRpcResponse::ok(id, result))),
        Err(DispatchFailure::Unauthenticated) => Err(ItemAbort::Unauthenticated),
        Err(DispatchFailure::Rpc { code, message }) => {
            Ok(Some(JsonRpcResponse::err(id, code, message)))
        }
    }
}

async fn ensure_bearer_verified(
    cfg: &McpConfig,
    bearer_token: &str,
    state: &mut RequestExecState,
) -> Result<(), ItemAbort> {
    if state.bearer_verified {
        return Ok(());
    }
    match tools::verify_bearer(cfg, bearer_token).await {
        Ok(()) => {
            state.bearer_verified = true;
            Ok(())
        }
        Err(ToolDispatchError::Unauthenticated) => Err(ItemAbort::Unauthenticated),
        Err(ToolDispatchError::InvalidParams(msg)) | Err(ToolDispatchError::UnknownTool(msg)) => {
            Err(ItemAbort::HttpError(
                StatusCode::BAD_GATEWAY,
                Box::new(JsonRpcResponse::err(
                    Value::Null,
                    rpc_error::INTERNAL_ERROR,
                    msg,
                )),
            ))
        }
    }
}

enum DispatchFailure {
    Unauthenticated,
    Rpc { code: i64, message: String },
}

async fn dispatch_method(
    cfg: &McpConfig,
    bearer_token: &str,
    method: &str,
    params: Option<Value>,
    state: &mut RequestExecState,
) -> Result<Value, DispatchFailure> {
    match method {
        "initialize" => {
            verify_or_fail(cfg, bearer_token, state).await?;
            let requested_version = params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let version = negotiate_protocol_version(requested_version);
            state.active_version = version;
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                },
                "instructions": "Control Codewire cloud Sandboxes: create/list/get/start/stop/suspend/resume/hibernate/delete sandboxes, run commands, manage durable background sessions, read/write/list files, capture snapshots, expose preview ports, and read logs. Pass organization_id only if your account belongs to multiple organizations (cw_ API keys are auto-scoped)."
            }))
        }
        "ping" => {
            verify_or_fail(cfg, bearer_token, state).await?;
            Ok(json!({}))
        }
        "tools/list" => {
            verify_or_fail(cfg, bearer_token, state).await?;
            Ok(json!({ "tools": tools::tool_definitions() }))
        }
        "tools/call" => dispatch_tool_call(cfg, bearer_token, params, state).await,
        "resources/list" => {
            verify_or_fail(cfg, bearer_token, state).await?;
            Ok(json!({
                "resources": [
                    {
                        "uri": "codewire://organizations",
                        "name": "Codewire Organizations",
                        "description": "Organizations accessible to the caller's credential.",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "codewire://sandboxes",
                        "name": "Codewire Sandboxes",
                        "description": "List of Sandboxes in the caller's default organization.",
                        "mimeType": "application/json"
                    }
                ]
            }))
        }
        "resources/templates/list" => {
            verify_or_fail(cfg, bearer_token, state).await?;
            Ok(json!({
                "resourceTemplates": [
                    {
                        "uriTemplate": "codewire://sandboxes/{sandbox_id}",
                        "name": "Codewire Sandbox Details",
                        "description": "Detailed status, resources, preview ports, and daemon health for a specific Sandbox.",
                        "mimeType": "application/json"
                    }
                ]
            }))
        }
        "resources/read" => dispatch_resource_read(cfg, bearer_token, params, state).await,
        "prompts/list" => {
            verify_or_fail(cfg, bearer_token, state).await?;
            Ok(json!({ "prompts": [] }))
        }
        other => Err(DispatchFailure::Rpc {
            code: rpc_error::METHOD_NOT_FOUND,
            message: format!("unsupported MCP method: {other}"),
        }),
    }
}

async fn dispatch_tool_call(
    cfg: &McpConfig,
    bearer_token: &str,
    params: Option<Value>,
    state: &mut RequestExecState,
) -> Result<Value, DispatchFailure> {
    let params = params.ok_or_else(|| DispatchFailure::Rpc {
        code: rpc_error::INVALID_PARAMS,
        message: "tools/call requires params".into(),
    })?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| DispatchFailure::Rpc {
            code: rpc_error::INVALID_PARAMS,
            message: "tools/call requires string field \"name\"".into(),
        })?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    match tools::call_tool(cfg, bearer_token, name, arguments).await {
        Ok(tool_result) => {
            state.bearer_verified = true;
            serde_json::to_value(tool_result).map_err(|_| DispatchFailure::Rpc {
                code: rpc_error::INTERNAL_ERROR,
                message: "failed to serialize tool result".into(),
            })
        }
        Err(ToolDispatchError::Unauthenticated) => Err(DispatchFailure::Unauthenticated),
        Err(ToolDispatchError::UnknownTool(tool)) => Err(DispatchFailure::Rpc {
            code: rpc_error::METHOD_NOT_FOUND,
            message: format!("unknown tool: {tool}"),
        }),
        Err(ToolDispatchError::InvalidParams(msg)) => Err(DispatchFailure::Rpc {
            code: rpc_error::INVALID_PARAMS,
            message: msg,
        }),
    }
}

async fn dispatch_resource_read(
    cfg: &McpConfig,
    bearer_token: &str,
    params: Option<Value>,
    state: &mut RequestExecState,
) -> Result<Value, DispatchFailure> {
    let uri = params
        .as_ref()
        .and_then(|p| p.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| DispatchFailure::Rpc {
            code: rpc_error::INVALID_PARAMS,
            message: "resources/read requires string field \"uri\"".into(),
        })?;

    let (tool_name, args) = if uri == "codewire://organizations" {
        ("list_organizations", json!({}))
    } else if uri == "codewire://sandboxes" {
        ("list_sandboxes", json!({}))
    } else if let Some(sandbox_id) = uri
        .strip_prefix("codewire://sandboxes/")
        .filter(|id| !id.is_empty() && !id.contains('/'))
    {
        ("get_sandbox", json!({ "sandbox_id": sandbox_id }))
    } else {
        return Err(DispatchFailure::Rpc {
            code: rpc_error::INVALID_PARAMS,
            message: format!("unknown resource URI: {uri}"),
        });
    };

    match tools::call_tool(cfg, bearer_token, tool_name, args).await {
        Ok(res) => {
            state.bearer_verified = true;
            if res.is_error {
                let msg = res
                    .content
                    .first()
                    .map(|c| c.text.clone())
                    .unwrap_or_else(|| "resource read failed".into());
                return Err(DispatchFailure::Rpc {
                    code: rpc_error::INVALID_PARAMS,
                    message: msg,
                });
            }
            let text = res
                .structured_content
                .and_then(|v| serde_json::to_string_pretty(&v).ok())
                .unwrap_or_else(|| "{}".into());
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text
                }]
            }))
        }
        Err(ToolDispatchError::Unauthenticated) => Err(DispatchFailure::Unauthenticated),
        Err(other) => Err(DispatchFailure::Rpc {
            code: rpc_error::INTERNAL_ERROR,
            message: other.to_string(),
        }),
    }
}

async fn verify_or_fail(
    cfg: &McpConfig,
    bearer_token: &str,
    state: &mut RequestExecState,
) -> Result<(), DispatchFailure> {
    if state.bearer_verified {
        return Ok(());
    }
    match tools::verify_bearer(cfg, bearer_token).await {
        Ok(()) => {
            state.bearer_verified = true;
            Ok(())
        }
        Err(ToolDispatchError::Unauthenticated) => Err(DispatchFailure::Unauthenticated),
        Err(ToolDispatchError::InvalidParams(message))
        | Err(ToolDispatchError::UnknownTool(message)) => Err(DispatchFailure::Rpc {
            code: rpc_error::INTERNAL_ERROR,
            message,
        }),
    }
}

fn parse_protocol_version_header(headers: &HeaderMap) -> Result<Option<&'static str>, String> {
    let Some(raw) = headers.get("mcp-protocol-version") else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|_| "<non-ascii>".to_string())?.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if !is_supported_protocol_version(text) {
        return Err(text.to_string());
    }
    Ok(SUPPORTED_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|&v| v == text))
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

fn unauthorized_challenge(cfg: &McpConfig) -> Response {
    let origin = cfg.public_origin.trim_end_matches('/');
    let challenge = format!(
        "Bearer resource_metadata=\"{}\", scope=\"codewire.api\"",
        cfg.resource_metadata_url()
    );
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "error_description": "Authorization: Bearer token required",
            "code": "unauthenticated",
            "message": "Authorization: Bearer token required",
            "hint": format!("Authenticate via OAuth 2.1 ({}) or pass an organization API key (Authorization: Bearer cw_...). See {origin}/docs/reference/mcp.", cfg.resource_metadata_url())
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    no_store(resp)
}

fn no_store(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.remove("cloudflare-cdn-cache-control");
    headers.remove("cdn-cache-control");
    headers.remove("surrogate-control");
    headers.remove(header::ETAG);
    headers.remove(header::LAST_MODIFIED);
    resp
}
