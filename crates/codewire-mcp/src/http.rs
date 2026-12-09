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
    JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION, ProtectedResourceMetadata, SERVER_NAME,
    SERVER_VERSION, negotiate_protocol_version, rpc_error,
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
        .route(
            "/mcp",
            post(handle_post).get(handle_get).delete(handle_delete),
        )
        .with_state(config)
}

async fn protected_resource_metadata(State(cfg): State<Arc<McpConfig>>) -> Response {
    let origin = cfg.public_origin.trim_end_matches('/').to_string();
    let doc = ProtectedResourceMetadata {
        resource: cfg.resource_url(),
        authorization_servers: vec![origin],
        scopes_supported: vec!["codewire.api".into()],
        bearer_methods_supported: vec!["header".into()],
    };
    Json(doc).into_response()
}

async fn handle_get() -> Response {
    no_store(
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "POST, DELETE")],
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

    if body.len() > MAX_MCP_BODY_BYTES {
        let resp = JsonRpcResponse::err(
            Value::Null,
            rpc_error::INVALID_REQUEST,
            "request body exceeds maximum MCP size (2 MiB)",
        );
        return no_store((StatusCode::PAYLOAD_TOO_LARGE, Json(resp)).into_response());
    }

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            let resp = JsonRpcResponse::err(
                Value::Null,
                rpc_error::PARSE_ERROR,
                "invalid JSON-RPC 2.0 request payload",
            );
            return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
    };

    if req.jsonrpc != "2.0" {
        let resp = JsonRpcResponse::err(
            req.id.unwrap_or(Value::Null),
            rpc_error::INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
        );
        return no_store((StatusCode::BAD_REQUEST, Json(resp)).into_response());
    }

    // Notifications (no `id`) receive 202 Accepted with no body per Streamable HTTP MCP,
    // after verifying the bearer token against upstream orchestration so expired
    // credentials trigger a 401 + WWW-Authenticate reconnect challenge.
    let Some(id) = req.id else {
        return match tools::verify_bearer(&cfg, token).await {
            Ok(()) => no_store(StatusCode::ACCEPTED.into_response()),
            Err(ToolDispatchError::Unauthenticated) => unauthorized_challenge(&cfg),
            Err(ToolDispatchError::InvalidParams(msg))
            | Err(ToolDispatchError::UnknownTool(msg)) => no_store(
                (
                    StatusCode::BAD_GATEWAY,
                    Json(JsonRpcResponse::err(
                        Value::Null,
                        rpc_error::INTERNAL_ERROR,
                        msg,
                    )),
                )
                    .into_response(),
            ),
        };
    };

    match dispatch_method(&cfg, token, &req.method, req.params).await {
        Ok(result) => {
            let mut resp = Json(JsonRpcResponse::ok(id, result)).into_response();
            resp.headers_mut().insert(
                "mcp-protocol-version",
                HeaderValue::from_static(MCP_PROTOCOL_VERSION),
            );
            no_store(resp)
        }
        Err(DispatchFailure::Unauthenticated) => unauthorized_challenge(&cfg),
        Err(DispatchFailure::Rpc { code, message }) => {
            no_store(Json(JsonRpcResponse::err(id, code, message)).into_response())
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
) -> Result<Value, DispatchFailure> {
    match method {
        "initialize" => {
            verify_or_fail(cfg, bearer_token).await?;
            let requested_version = params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let version = negotiate_protocol_version(requested_version);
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
            verify_or_fail(cfg, bearer_token).await?;
            Ok(json!({}))
        }
        "tools/list" => {
            verify_or_fail(cfg, bearer_token).await?;
            Ok(json!({ "tools": tools::tool_definitions() }))
        }
        "tools/call" => {
            let params = params.ok_or_else(|| DispatchFailure::Rpc {
                code: rpc_error::INVALID_PARAMS,
                message: "tools/call requires params".into(),
            })?;
            let name =
                params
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
        "resources/list" => {
            verify_or_fail(cfg, bearer_token).await?;
            Ok(json!({
                "resources": [
                    {
                        "uri": "codewire://sandboxes",
                        "name": "Codewire Sandboxes",
                        "description": "List of Sandboxes in the caller's default organization.",
                        "mimeType": "application/json"
                    }
                ]
            }))
        }
        "resources/read" => {
            let uri = params
                .as_ref()
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .ok_or_else(|| DispatchFailure::Rpc {
                    code: rpc_error::INVALID_PARAMS,
                    message: "resources/read requires string field \"uri\"".into(),
                })?;
            if uri == "codewire://sandboxes" {
                match tools::call_tool(
                    cfg,
                    bearer_token,
                    "list_sandboxes",
                    Value::Object(serde_json::Map::new()),
                )
                .await
                {
                    Ok(res) => {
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
                    Err(ToolDispatchError::Unauthenticated) => {
                        Err(DispatchFailure::Unauthenticated)
                    }
                    Err(other) => Err(DispatchFailure::Rpc {
                        code: rpc_error::INTERNAL_ERROR,
                        message: other.to_string(),
                    }),
                }
            } else {
                Err(DispatchFailure::Rpc {
                    code: rpc_error::INVALID_PARAMS,
                    message: format!("unknown resource URI: {uri}"),
                })
            }
        }
        other => Err(DispatchFailure::Rpc {
            code: rpc_error::METHOD_NOT_FOUND,
            message: format!("unsupported MCP method: {other}"),
        }),
    }
}

async fn verify_or_fail(cfg: &McpConfig, bearer_token: &str) -> Result<(), DispatchFailure> {
    match tools::verify_bearer(cfg, bearer_token).await {
        Ok(()) => Ok(()),
        Err(ToolDispatchError::Unauthenticated) => Err(DispatchFailure::Unauthenticated),
        Err(ToolDispatchError::InvalidParams(message))
        | Err(ToolDispatchError::UnknownTool(message)) => Err(DispatchFailure::Rpc {
            code: rpc_error::INTERNAL_ERROR,
            message,
        }),
    }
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
    let challenge = format!(
        "Bearer resource_metadata=\"{}\", scope=\"codewire.api\"",
        cfg.resource_metadata_url()
    );
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "error_description": "Authorization: Bearer token required"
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
