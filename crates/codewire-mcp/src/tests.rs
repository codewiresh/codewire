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
    }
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
fn truncate_utf8_respects_bound() {
    let big = vec![b'a'; 100];
    let (text, truncated, total) = crate::tools::truncate_utf8(&big, 32);
    assert!(truncated);
    assert_eq!(total, 100);
    assert_eq!(text.len(), 32);
}
