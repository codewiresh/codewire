//! HTTP BFF regression tests for Agent Chat thread history hydration (#7077):
//! verifies `GET /{slug}/{environment_id}/_fragments/agents/{session_id}`
//! returns flat `MessageRecord` objects carrying user text messages and image
//! attachments whether the daemon `Current` response includes full records or
//! summary-only entries resolved via `get_message` envelopes.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::to_bytes,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse as _,
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    EnvironmentAgentKind, EnvironmentAgentRecordKind, EnvironmentAgentScope,
    EnvironmentAgentSupport, EnvironmentCwRuntimeIncarnation, GetEnvironmentAgentInfoResponse,
    ListEnvironmentsResponse, ListOrganizationsResponse, Organization, OrganizationMembership,
    ReadEnvironmentAgentRequest, ReadEnvironmentAgentResponse,
};
use serde_json::{Value, json};

use super::{is_complete_message_record, unwrap_message_record};
use crate::routes::agent_attachments::ATTACHMENT_DIR;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ACTOR: &str = "11111111111140008000000000000001";
const ORG: &str = "6bf8d155e84c4fc5b479b17022fe41dd";
const ENV_ID: &str = "00000000-0000-4000-8000-000000000001";
const DRIVER_ID: &str = "22222222-2222-4222-8222-222222222222";
const SESSION_ID: &str = "session-22222222-2222-4222-8222-222222222222";
const MSG_IMAGE_ONLY: &str = "33333333-3333-4333-8333-333333333333";
const MSG_TEXT_AND_IMAGE: &str = "44444444-4444-4444-8444-444444444444";
const MSG_TEXT_ONLY: &str = "55555555-5555-4555-8555-555555555555";
const ATT_1_ID: &str = "66666666-6666-4666-8666-666666666666";
const ATT_2_ID: &str = "77777777-7777-4777-8777-777777777777";
const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct TestServer {
    origin: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(router: Router) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    TestServer { origin, task }
}

fn config(upstream: &str) -> crate::Config {
    crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: ORIGIN.into(),
        api_origin: upstream.parse().unwrap(),
        credential_origin: upstream.parse().unwrap(),
        identity_origin_string: upstream.into(),
        browser_api_origin: ORIGIN.into(),
        billing_origin: upstream.parse().unwrap(),
        docs_root: std::path::PathBuf::new(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    }
}

fn session_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={CSRF}")
            .parse()
            .unwrap(),
    );
    headers
}

fn sample_scope() -> EnvironmentAgentScope {
    EnvironmentAgentScope {
        incarnation: Some(EnvironmentCwRuntimeIncarnation {
            org_id: ORG.into(),
            environment_id: ENV_ID.into(),
            environment_generation: 1,
            pod_uid: "88888888-8888-4888-8888-888888888888".into(),
            claim_uid: "99999999-9999-4999-8999-999999999999".into(),
            sandbox_uid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            binding_generation: 1,
            projection_selection_sha256: Some("ab".repeat(32)),
            ..Default::default()
        })
        .into(),
        support_image_sha256: vec![0xaa; 32],
        support_image_size: 1024,
        ..Default::default()
    }
}

fn sample_records() -> Vec<Value> {
    vec![
        json!({
            "version": 1,
            "id": MSG_IMAGE_ONLY,
            "driver_id": DRIVER_ID,
            "target_session_id": SESSION_ID,
            "action": "prompt",
            "text": "",
            "attachments": [{
                "path": format!("{ATTACHMENT_DIR}/{ATT_1_ID}.png"),
                "media_type": "image/png",
                "name": "screen.png"
            }],
            "state": "completed",
            "result": "I can see the red pixel.",
            "error": null
        }),
        json!({
            "version": 1,
            "id": MSG_TEXT_AND_IMAGE,
            "driver_id": DRIVER_ID,
            "target_session_id": SESSION_ID,
            "action": "message",
            "text": "Compare with this screenshot",
            "attachments": [{
                "path": format!("{ATTACHMENT_DIR}/{ATT_2_ID}.png"),
                "media_type": "image/png",
                "name": "followup.png"
            }],
            "state": "completed",
            "result": "Both images match.",
            "error": null
        }),
        json!({
            "version": 1,
            "id": MSG_TEXT_ONLY,
            "driver_id": DRIVER_ID,
            "target_session_id": SESSION_ID,
            "action": "message",
            "text": "Thanks, summarize next steps",
            "state": "completed",
            "result": "Ship the fix.",
            "error": null
        }),
    ]
}

async fn mock_agent_upstream(
    current_returns_full_records: bool,
    agent_chat: bool,
) -> (TestServer, Arc<Mutex<Vec<String>>>) {
    let read_kinds: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = read_kinds.clone();
    let records = sample_records();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let recorded = recorded.clone();
        let records = records.clone();
        async move {
            let path = request.uri().path().to_owned();
            if path == "/api/auth/get-session" {
                return Json(json!({
                    "user": {
                        "id": ACTOR,
                        "email": "agent@example.test",
                        "two_factor_enabled": true,
                        "cloud_activated": true
                    }
                }))
                .into_response();
            }
            let body = to_bytes(request.into_body(), 1024 * 1024).await.unwrap();
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG.into(),
                            name: "Synthetic Org".into(),
                            slug: "synthetic".into(),
                            agent_chat,
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListEnvironments") {
                ListEnvironmentsResponse::default().encode_to_vec()
            } else if path.ends_with("/GetEnvironmentAgentInfo") {
                GetEnvironmentAgentInfoResponse {
                    scope: Some(sample_scope()).into(),
                    agents: vec![EnvironmentAgentSupport {
                        agent: EnvironmentAgentKind::Claude.into(),
                        provider_sha256: vec![0xbb; 32],
                        provider_size: 1024,
                        provider_version: "2.1.332".into(),
                        proxy_only_qualified: true,
                        steer: false,
                        interrupt: true,
                        attachments: true,
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ReadEnvironmentAgent") {
                let req = ReadEnvironmentAgentRequest::decode_from_slice(&body).unwrap();
                let kind = req.kind.as_known().unwrap();
                let payload = match kind {
                    EnvironmentAgentRecordKind::Current => {
                        recorded.lock().unwrap().push("current".into());
                        let list: Vec<Value> = if current_returns_full_records {
                            records.clone()
                        } else {
                            records
                                .iter()
                                .map(|item| json!({ "id": item["id"] }))
                                .collect()
                        };
                        json!({
                            "config": { "agent": "claude", "model": "claude-sonnet-5-5" },
                            "messages": list,
                            "session": { "session_id": SESSION_ID, "state": "running" }
                        })
                    }
                    EnvironmentAgentRecordKind::Message => {
                        recorded
                            .lock()
                            .unwrap()
                            .push(format!("message:{}", req.message_id));
                        let found = records
                            .iter()
                            .find(|item| item["id"].as_str() == Some(req.message_id.as_str()))
                            .cloned()
                            .unwrap();
                        // Exact wire shape returned by daemon platform_read -> get_message.
                        json!({
                            "record": found,
                            "session": { "session_id": SESSION_ID, "state": "running" }
                        })
                    }
                    _ => return StatusCode::BAD_REQUEST.into_response(),
                };
                ReadEnvironmentAgentResponse {
                    scope: Some(sample_scope()).into(),
                    session_id: SESSION_ID.into(),
                    driver_id: DRIVER_ID.into(),
                    launch_generation: 1,
                    kind: req.kind,
                    message_id: req.message_id,
                    record_json: serde_json::to_vec(&payload).unwrap(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            ([(header::CONTENT_TYPE, "application/proto")], bytes).into_response()
        }
    }));
    (serve(router).await, read_kinds)
}

fn assert_flat_thread_messages(body: &Value) {
    let messages = body["messages"]
        .as_array()
        .expect("messages array in thread response");
    assert_eq!(messages.len(), 3);
    for msg in messages {
        assert!(
            msg.get("record").is_none(),
            "BFF must return flat MessageRecord items, not daemon envelopes: {msg}"
        );
    }

    assert_eq!(messages[0]["id"], MSG_IMAGE_ONLY);
    assert_eq!(messages[0]["text"], "");
    assert_eq!(
        messages[0]["attachments"][0]["path"],
        format!("{ATTACHMENT_DIR}/{ATT_1_ID}.png")
    );
    assert_eq!(messages[0]["attachments"][0]["media_type"], "image/png");
    assert_eq!(messages[0]["attachments"][0]["name"], "screen.png");
    assert_eq!(messages[0]["state"], "completed");
    assert_eq!(messages[0]["result"], "I can see the red pixel.");

    assert_eq!(messages[1]["id"], MSG_TEXT_AND_IMAGE);
    assert_eq!(messages[1]["text"], "Compare with this screenshot");
    assert_eq!(
        messages[1]["attachments"][0]["path"],
        format!("{ATTACHMENT_DIR}/{ATT_2_ID}.png")
    );
    assert_eq!(messages[1]["attachments"][0]["name"], "followup.png");
    assert_eq!(messages[1]["result"], "Both images match.");

    assert_eq!(messages[2]["id"], MSG_TEXT_ONLY);
    assert_eq!(messages[2]["text"], "Thanks, summarize next steps");
    assert_eq!(messages[2]["result"], "Ship the fix.");
}

async fn get_agent_thread(upstream_origin: &str) -> Value {
    let dashboard = serve(crate::app(config(upstream_origin))).await;
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
        .get(format!(
            "{}/synthetic/{ENV_ID}/_fragments/agents/{SESSION_ID}?driver_id={DRIVER_ID}&launch_generation=1",
            dashboard.origin
        ))
        .headers(session_headers())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn agent_thread_read_returns_persisted_user_messages_and_attachments_from_status() {
    let (upstream, read_kinds) = mock_agent_upstream(true, true).await;
    let body = get_agent_thread(&upstream.origin).await;
    assert_flat_thread_messages(&body);
    // Complete records from Current require no N+1 per-message RPCs.
    assert_eq!(*read_kinds.lock().unwrap(), vec!["current".to_owned()]);
}

#[tokio::test]
async fn agent_thread_read_unwraps_daemon_get_message_envelopes_when_status_returns_summaries() {
    let (upstream, read_kinds) = mock_agent_upstream(false, true).await;
    let body = get_agent_thread(&upstream.origin).await;
    assert_flat_thread_messages(&body);
    let mut kinds = read_kinds.lock().unwrap().clone();
    assert_eq!(kinds.first().map(String::as_str), Some("current"));
    let mut message_reads = kinds.split_off(1);
    message_reads.sort();
    let mut expected = vec![
        format!("message:{MSG_IMAGE_ONLY}"),
        format!("message:{MSG_TEXT_AND_IMAGE}"),
        format!("message:{MSG_TEXT_ONLY}"),
    ];
    expected.sort();
    assert_eq!(message_reads, expected);
}

#[tokio::test]
async fn agent_thread_read_fails_closed_with_403_when_organization_disables_agent_chat() {
    let (upstream, read_kinds) = mock_agent_upstream(true, false).await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
        .get(format!(
            "{}/synthetic/{ENV_ID}/_fragments/agents/{SESSION_ID}?driver_id={DRIVER_ID}&launch_generation=1",
            dashboard.origin
        ))
        .headers(session_headers())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "agent-chat-disabled");
    assert!(read_kinds.lock().unwrap().is_empty());
}

#[test]
fn unwrap_message_record_extracts_daemon_envelope_and_detects_complete_records() {
    let envelope = json!({
        "record": {
            "id": MSG_TEXT_ONLY,
            "text": "hello",
            "state": "completed",
            "attachments": []
        },
        "session": { "session_id": SESSION_ID }
    });
    let unwrapped = unwrap_message_record(envelope).expect("unwrapped record");
    assert_eq!(unwrapped["id"], MSG_TEXT_ONLY);
    assert_eq!(unwrapped["text"], "hello");
    assert!(unwrapped.get("session").is_none());
    assert!(is_complete_message_record(&unwrapped));

    let summary = json!({ "id": MSG_TEXT_ONLY, "state": "completed" });
    assert!(!is_complete_message_record(&summary));
    assert!(unwrap_message_record(json!({ "session": {} })).is_none());
}
