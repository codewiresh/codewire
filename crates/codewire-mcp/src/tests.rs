//! Tests for the hosted Streamable HTTP MCP server (`docs/journeys/mcp.md`).

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use wiremock::matchers::{header as wire_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::{McpConfig, router};

fn test_config(upstream: &str) -> McpConfig {
    McpConfig {
        public_origin: "https://codewire.sh".into(),
        upstream_api_url: upstream.into(),
    }
}

async fn body_json(body: Body) -> Value {
    let bytes = body
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid JSON response")
}

#[tokio::test]
async fn protected_resource_metadata_matches_rfc_9728() {
    let app = router(test_config("http://127.0.0.1:8084"));
    for uri in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp.into_body()).await;
        assert_eq!(json["resource"], "https://codewire.sh/mcp");
        assert_eq!(
            json["authorization_servers"],
            json!(["https://codewire.sh"])
        );
        assert_eq!(json["scopes_supported"], json!(["codewire.api"]));
        assert_eq!(json["bearer_methods_supported"], json!(["header"]));
        assert_eq!(json["resource_name"], "Codewire Hosted MCP Server");
        assert_eq!(
            json["resource_documentation"],
            "https://codewire.sh/docs/reference/mcp"
        );
    }

    let card_resp = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/mcp/server-card.json")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(card_resp.status(), StatusCode::OK);
    let card = body_json(card_resp.into_body()).await;
    assert_eq!(card["authentication"]["required"], true);
    assert_eq!(card["transport"]["endpoint"], "https://codewire.sh/mcp");
    assert_eq!(card["tools"].as_array().unwrap().len(), 19);
}

#[tokio::test]
async fn unauthenticated_and_cookie_only_requests_are_refused_with_challenge() {
    let app = router(test_config("http://127.0.0.1:8084"));
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();

    // Missing Authorization header
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(init_payload.clone()))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    let www = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .expect("WWW-Authenticate header");
    assert!(www.contains(
        "resource_metadata=\"https://codewire.sh/.well-known/oauth-protected-resource/mcp\""
    ));

    // Browser session cookie alone must be ignored (never accepted on /mcp)
    let cookie_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    header::COOKIE,
                    "codewire.session_token=browser-cookie-value",
                )
                .body(Body::from(init_payload))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(cookie_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn initialize_tools_list_and_streamable_http_verbs() {
    use buffa::Message;
    use codewire::ListOrganizationsResponse;

    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .and(wire_header("authorization", "Bearer cw_test_key"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(ListOrganizationsResponse::default().encode_to_vec()),
        )
        .mount(&mock)
        .await;

    let app = router(test_config(&mock.uri()));

    // GET /mcp -> 405
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // DELETE /mcp -> 204
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/mcp")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    // initialize
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_test_key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": { "protocolVersion": "2025-11-25" }
                    })
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(init_resp.status(), StatusCode::OK);
    assert_eq!(
        init_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    let init_json = body_json(init_resp.into_body()).await;
    assert_eq!(init_json["result"]["serverInfo"]["name"], "codewire");
    assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

    // tools/list returns all 19 sandbox + session + file + ops tools
    let list_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_test_key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list"
                    })
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp.into_body()).await;
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 19);
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    for expected in [
        "list_organizations",
        "create_sandbox",
        "list_sandboxes",
        "get_sandbox",
        "control_sandbox",
        "delete_sandbox",
        "exec_command",
        "launch_session",
        "list_sessions",
        "read_session_output",
        "send_session_input",
        "stop_session",
        "read_file",
        "write_file",
        "list_files",
        "create_snapshot",
        "list_snapshots",
        "expose_port",
        "get_sandbox_logs",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    let list_sandboxes_tool = tools
        .iter()
        .find(|t| t["name"] == "list_sandboxes")
        .expect("list_sandboxes tool");
    let props = list_sandboxes_tool["inputSchema"]["properties"]
        .as_object()
        .expect("list_sandboxes properties");
    assert!(props.contains_key("labels"));
    assert!(props.contains_key("include_destroyed"));
    assert!(!props.contains_key("state"));
    assert!(
        !list_sandboxes_tool["description"]
            .as_str()
            .expect("description")
            .contains("by state"),
        "list_sandboxes description should not advertise unsupported state filter"
    );
}

#[tokio::test]
async fn list_organizations_forwards_bearer_to_upstream_connect_rpc() {
    use buffa::Message;
    use codewire::{ListOrganizationsResponse, Organization, OrganizationMembership};

    let mock = MockServer::start().await;
    let body = ListOrganizationsResponse {
        organizations: vec![OrganizationMembership {
            organization: Some(Organization {
                id: "org_123".into(),
                name: "Acme".into(),
                slug: "acme".into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }],
        ..Default::default()
    }
    .encode_to_vec();

    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .and(wire_header("authorization", "Bearer cw_synthetic_token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(body),
        )
        .mount(&mock)
        .await;

    let app = router(test_config(&mock.uri()));
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_synthetic_token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "list_organizations",
                            "arguments": {}
                        }
                    })
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp.into_body()).await;
    assert_eq!(
        json["result"]["structuredContent"]["organizations"][0]["id"],
        "org_123"
    );
}

#[tokio::test]
async fn expired_or_invalid_bearer_is_refused_with_401_on_handshake_and_notifications() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "code": "unauthenticated",
                    "message": "token expired"
                })),
        )
        .mount(&mock)
        .await;

    let app = router(test_config(&mock.uri()));
    for payload in [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, "Bearer expired_token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .expect("build request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "payload={payload}");
        let www = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .expect("WWW-Authenticate header");
        assert!(www.contains(
            "resource_metadata=\"https://codewire.sh/.well-known/oauth-protected-resource/mcp\""
        ));
    }
}

#[test]
fn truncate_utf8_respects_bound_and_char_boundaries() {
    let big = vec![b'a'; 100];
    let (text, truncated, total) = crate::tools::truncate_utf8(&big, 32);
    assert!(truncated);
    assert_eq!(total, 100);
    assert_eq!(text.len(), 32);

    // 4-byte emoji `🦀` (bytes 30..34) cut at max_bytes = 32 must not emit U+FFFD.
    let mut emoji_buf = b"012345678901234567890123456789".to_vec(); // 30 bytes
    emoji_buf.extend_from_slice("🦀tail".as_bytes());
    let (emoji_text, emoji_trunc, emoji_total) = crate::tools::truncate_utf8(&emoji_buf, 32);
    assert!(emoji_trunc);
    assert_eq!(emoji_total, 38);
    assert_eq!(emoji_text, "012345678901234567890123456789");
    assert!(!emoji_text.contains('\u{fffd}'));

    // 2-byte UTF-8 `é` (bytes 5..7) cut at max_bytes = 6.
    let accented = "helloéworld".as_bytes();
    let (acc_text, acc_trunc, _) = crate::tools::truncate_utf8(accented, 6);
    assert!(acc_trunc);
    assert_eq!(acc_text, "hello");
    assert!(!acc_text.contains('\u{fffd}'));
}

fn assert_clean_mcp_schema(node: &Value, tool_name: &str, is_root: bool) {
    let obj = node
        .as_object()
        .unwrap_or_else(|| panic!("tool {tool_name} schema node must be an object: {node}"));
    for forbidden in ["$schema", "$ref", "$defs", "definitions"] {
        assert!(
            !obj.contains_key(forbidden),
            "tool {tool_name} schema contains forbidden key {forbidden}: {node}"
        );
    }
    if let Some(ty) = obj.get("type") {
        assert!(
            ty.is_string(),
            "tool {tool_name} schema has non-string type {ty}: {node}"
        );
    }
    if is_root {
        assert_eq!(
            obj.get("type").and_then(Value::as_str),
            Some("object"),
            "tool {tool_name} root schema must have type=object"
        );
        assert!(
            obj.get("properties").is_some_and(Value::is_object),
            "tool {tool_name} root schema must have properties object: {node}"
        );
    }
    if let Some(Value::Object(props)) = obj.get("properties") {
        for sub in props.values() {
            assert_clean_mcp_schema(sub, tool_name, false);
        }
    }
    if let Some(items) = obj.get("items")
        && items.is_object()
    {
        assert_clean_mcp_schema(items, tool_name, false);
    }
    if let Some(additional) = obj.get("additionalProperties")
        && additional.is_object()
    {
        assert_clean_mcp_schema(additional, tool_name, false);
    }
}

#[test]
fn all_19_tool_schemas_are_self_contained_draft07_objects() {
    let defs = crate::tools::tool_definitions();
    assert_eq!(defs.len(), 19);
    for def in &defs {
        assert_clean_mcp_schema(&def.input_schema, def.name, true);
    }
}

#[tokio::test]
async fn protocol_version_negotiation_batching_and_client_responses() {
    use buffa::Message;
    use codewire::ListOrganizationsResponse;

    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .and(wire_header("authorization", "Bearer cw_batch_key"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(ListOrganizationsResponse::default().encode_to_vec()),
        )
        // Batch of 4 items below should verify bearer only ONCE!
        .expect(3)
        .mount(&mock)
        .await;

    let app = router(test_config(&mock.uri()));

    // 1. Unsupported MCP-Protocol-Version header -> 400 Bad Request (0 upstream calls)
    let bad_ver = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_batch_key")
                .header("mcp-protocol-version", "1999-01-01")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

    // 2. Empty batch `[]` -> 400 Bad Request (-32600)
    let empty_batch = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_batch_key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("[]"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(empty_batch.status(), StatusCode::BAD_REQUEST);
    let empty_json = body_json(empty_batch.into_body()).await;
    assert_eq!(empty_json["error"]["code"], -32600);

    // 3. Negotiating 2025-06-18 echoes mcp-protocol-version: 2025-06-18 (upstream call #1)
    let neg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_batch_key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "initialize",
                        "params": { "protocolVersion": "2025-06-18" }
                    })
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(neg_resp.status(), StatusCode::OK);
    assert_eq!(
        neg_resp
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok()),
        Some("2025-06-18")
    );
    let neg_json = body_json(neg_resp.into_body()).await;
    assert_eq!(neg_json["result"]["protocolVersion"], "2025-06-18");

    // 4. Client JSON-RPC response -> 202 Accepted with empty body (upstream call #2)
    let client_reply = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_batch_key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "jsonrpc": "2.0", "id": 99, "result": {} }).to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(client_reply.status(), StatusCode::ACCEPTED);

    // 5. Batch mixing notification + ping + resources/templates/list + prompts/list
    // verifies bearer only ONCE (upstream call #3) and returns 3 responses!
    let batch_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer cw_batch_key")
                .header("mcp-protocol-version", "2025-03-26")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!([
                        { "jsonrpc": "2.0", "method": "notifications/initialized" },
                        { "jsonrpc": "2.0", "id": 21, "method": "ping" },
                        { "jsonrpc": "2.0", "id": 22, "method": "resources/templates/list" },
                        { "jsonrpc": "2.0", "id": 23, "method": "prompts/list" }
                    ])
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(batch_resp.status(), StatusCode::OK);
    assert_eq!(
        batch_resp
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok()),
        Some("2025-03-26")
    );
    let batch_json = body_json(batch_resp.into_body()).await;
    let arr = batch_json.as_array().expect("batch response array");
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["id"], 21);
    assert_eq!(arr[1]["id"], 22);
    assert_eq!(
        arr[1]["result"]["resourceTemplates"][0]["uriTemplate"],
        "codewire://sandboxes/{sandbox_id}"
    );
    assert_eq!(arr[2]["id"], 23);
    assert_eq!(arr[2]["result"]["prompts"], json!([]));
}

#[tokio::test]
async fn multi_org_disambiguation_permission_denial_and_secret_redaction() {
    use buffa::Message;
    use codewire::{ListOrganizationsResponse, Organization, OrganizationMembership};

    let mock = MockServer::start().await;
    let two_orgs = ListOrganizationsResponse {
        organizations: vec![
            OrganizationMembership {
                organization: Some(Organization {
                    id: "org_a".into(),
                    name: "Alpha".into(),
                    slug: "alpha".into(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
            OrganizationMembership {
                organization: Some(Organization {
                    id: "org_b".into(),
                    name: "Beta".into(),
                    slug: "beta".into(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }
    .encode_to_vec();

    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(two_orgs),
        )
        .mount(&mock)
        .await;

    let secret_token = "cw_super_secret_token_never_leak_998877";
    Mock::given(method("POST"))
        .and(path("/codewire.v1.EnvironmentService/DeleteEnvironment"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "code": "permission_denied",
                    "message": format!("API key {secret_token} lacks environments:write permission")
                })),
        )
        .mount(&mock)
        .await;

    let app = router(test_config(&mock.uri()));

    // 1. Omitting organization_id on a multi-org account returns actionable isError: true
    let ambig = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {secret_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "list_sandboxes",
                            "arguments": {}
                        }
                    })
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(ambig.status(), StatusCode::OK);
    let ambig_json = body_json(ambig.into_body()).await;
    assert_eq!(ambig_json["result"]["isError"], true);
    let ambig_msg = ambig_json["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(ambig_msg.contains("multiple organizations available"));
    assert!(ambig_msg.contains("org_a (Alpha)"));
    assert!(ambig_msg.contains("org_b (Beta)"));

    // 2. Permission refusal surfaces as isError: true and scrubs any bearer token
    let denied = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {secret_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "delete_sandbox",
                            "arguments": {
                                "organization_id": "org_a",
                                "sandbox_id": "env_1"
                            }
                        }
                    })
                    .to_string(),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(denied.status(), StatusCode::OK);
    let denied_raw = serde_json::to_string(&body_json(denied.into_body()).await).expect("json");
    assert!(
        !denied_raw.contains(secret_token),
        "bearer token leaked in error response: {denied_raw}"
    );
    assert!(denied_raw.contains("environments:write"));
    assert!(denied_raw.contains("[REDACTED]"));
}

#[test]
fn create_sandbox_populates_project_spec_for_plain_image_preset_and_snapshot() {
    use crate::tools::sandbox::{CreateSandboxArgs, build_create_environment_request};

    // 1. Plain create defaults to canonical workspace image with schema v1 and /workspace.
    let plain = build_create_environment_request(
        "org_1".into(),
        CreateSandboxArgs {
            organization_id: None,
            name: Some("plain".into()),
            preset_id: None,
            image: None,
            source_snapshot_id: None,
            ttl_seconds: Some(3600),
            labels: Default::default(),
            wait_ready: true,
            wait_timeout_seconds: None,
        },
    );
    let plain_spec = plain.project_spec.as_option().expect("project_spec set");
    assert_eq!(plain_spec.schema_version, 1);
    assert_eq!(plain_spec.working_directory, "/workspace");
    assert_eq!(plain_spec.image, codewire_workspace_image::PUBLIC_IMAGE);
    assert!(plain.preset_id.is_none());
    assert!(plain.source_snapshot_id.is_empty());

    // 2. Explicit image overrides the default workspace image and is trimmed.
    let custom = build_create_environment_request(
        "org_1".into(),
        CreateSandboxArgs {
            organization_id: None,
            name: None,
            preset_id: None,
            image: Some("  ghcr.io/example/custom:1  ".into()),
            source_snapshot_id: None,
            ttl_seconds: None,
            labels: Default::default(),
            wait_ready: true,
            wait_timeout_seconds: None,
        },
    );
    let custom_spec = custom.project_spec.as_option().expect("project_spec set");
    assert_eq!(custom_spec.schema_version, 1);
    assert_eq!(custom_spec.working_directory, "/workspace");
    assert_eq!(custom_spec.image, "ghcr.io/example/custom:1");

    // 3. Preset create keeps project_spec.image empty so preset image is inherited.
    let preset = build_create_environment_request(
        "org_1".into(),
        CreateSandboxArgs {
            organization_id: None,
            name: None,
            preset_id: Some("preset_rust".into()),
            image: None,
            source_snapshot_id: None,
            ttl_seconds: None,
            labels: Default::default(),
            wait_ready: true,
            wait_timeout_seconds: None,
        },
    );
    let preset_spec = preset.project_spec.as_option().expect("project_spec set");
    assert_eq!(preset.preset_id.as_deref(), Some("preset_rust"));
    assert_eq!(preset_spec.schema_version, 1);
    assert_eq!(preset_spec.working_directory, "/workspace");
    assert!(preset_spec.image.is_empty());

    // 4. Snapshot fork keeps project_spec.image empty so snapshot image is inherited.
    let fork = build_create_environment_request(
        "org_1".into(),
        CreateSandboxArgs {
            organization_id: None,
            name: None,
            preset_id: None,
            image: None,
            source_snapshot_id: Some("snap_123".into()),
            ttl_seconds: None,
            labels: Default::default(),
            wait_ready: true,
            wait_timeout_seconds: None,
        },
    );
    let fork_spec = fork.project_spec.as_option().expect("project_spec set");
    assert_eq!(fork.source_snapshot_id, "snap_123");
    assert_eq!(fork_spec.schema_version, 1);
    assert_eq!(fork_spec.working_directory, "/workspace");
    assert!(fork_spec.image.is_empty());

    // 5. Whitespace-only selectors normalize to None and fall back to default image.
    let blank = build_create_environment_request(
        "org_1".into(),
        CreateSandboxArgs {
            organization_id: None,
            name: None,
            preset_id: Some("   ".into()),
            image: Some("  ".into()),
            source_snapshot_id: Some("\t".into()),
            ttl_seconds: None,
            labels: Default::default(),
            wait_ready: true,
            wait_timeout_seconds: None,
        },
    );
    let blank_spec = blank.project_spec.as_option().expect("project_spec set");
    assert!(blank.preset_id.is_none());
    assert!(blank.source_snapshot_id.is_empty());
    assert_eq!(blank_spec.image, codewire_workspace_image::PUBLIC_IMAGE);
}
