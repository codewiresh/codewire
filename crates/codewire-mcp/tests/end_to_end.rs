//! End-to-end integration test driving all 19 hosted Codewire MCP tools and
//! MCP resources (`docs/journeys/mcp.md`) over Streamable HTTP against a
//! stateful Connect-RPC upstream.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use buffa::Message;
use codewire::{
    CreateEnvironmentRequest, CreateEnvironmentResponse, CreatePortRequest, CreatePortResponse,
    CreateSnapshotRequest, CreateSnapshotResponse, DeleteEnvironmentRequest,
    DeleteEnvironmentResponse, DownloadFileRequest, DownloadFileResponse, EnumValue, Environment,
    EnvironmentDaemonState, EnvironmentDaemonStatus, EnvironmentLog, EnvironmentSession,
    EnvironmentSessionOutputChunk, EnvironmentSessionOutputStream, EnvironmentSessionState,
    EnvironmentState, ExecRequest, ExecResponse, FileEntry, GetEnvironmentDaemonStatusResponse,
    GetEnvironmentRequest, GetEnvironmentResponse, GetSnapshotRequest, GetSnapshotResponse,
    LaunchSessionRequest, LaunchSessionResponse, ListEnvironmentsRequest, ListEnvironmentsResponse,
    ListFilesRequest, ListFilesResponse, ListOrganizationsResponse, ListPortsResponse,
    ListSessionsResponse, ListSnapshotsResponse, Organization, OrganizationMembership, Port,
    ReadSessionOutputRequest, ReadSessionOutputResponse, SendSessionInputRequest,
    SendSessionInputResponse, Snapshot, SnapshotState, StartEnvironmentResponse, StatFileRequest,
    StatFileResponse, StopEnvironmentResponse, StopSessionRequest, StopSessionResponse,
    StreamLogsResponse, WriteFilesRequest, WriteFilesResponse,
};
use codewire_mcp::{McpConfig, router};
use codewire_proto::codewire::v1::{
    UploadFileResponse, download_file_response, stream_logs_response,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const BEARER: &str = "Bearer cw_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const RAW_TOKEN: &str = "cw_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Default)]
struct FakeUpstreamState {
    sandbox: Option<Environment>,
    create_requests: Vec<CreateEnvironmentRequest>,
    get_polls: usize,
    files: HashMap<String, Vec<u8>>,
    sessions: HashMap<String, (EnvironmentSession, Vec<u8>)>,
    ports: Vec<Port>,
    snapshots: HashMap<String, (Snapshot, usize)>,
}

fn proto_ok<M: Message>(msg: M) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/proto")],
        msg.encode_to_vec(),
    )
        .into_response()
}

fn connect_stream_ok<M: Message>(messages: Vec<M>) -> Response {
    let mut body = Vec::new();
    for msg in messages {
        let payload = msg.encode_to_vec();
        body.push(0);
        let len = u32::try_from(payload.len()).unwrap();
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(&payload);
    }
    body.push(0x02);
    body.extend_from_slice(&2_u32.to_be_bytes());
    body.extend_from_slice(b"{}");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/connect+proto")],
        body,
    )
        .into_response()
}

fn decode_connect_stream_req<M: Message>(body: &[u8]) -> M {
    assert!(
        body.len() >= 5,
        "connect stream frame requires 5-byte header"
    );
    let len = usize::try_from(u32::from_be_bytes(body[1..5].try_into().unwrap())).unwrap();
    M::decode_from_slice(&body[5..5 + len]).unwrap()
}

fn unauthorized_if_missing(headers: &HeaderMap) -> Option<Response> {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(BEARER)
    {
        None
    } else {
        Some(
            (
                StatusCode::UNAUTHORIZED,
                [(header::CONTENT_TYPE, "application/json")],
                r#"{"code":"unauthenticated","message":"invalid token"}"#,
            )
                .into_response(),
        )
    }
}

fn fake_connect_router(state: Arc<Mutex<FakeUpstreamState>>) -> Router {
    Router::new()
        .route(
            "/codewire.v1.OrganizationService/ListOrganizations",
            post(|headers: HeaderMap| async move {
                if let Some(r) = unauthorized_if_missing(&headers) {
                    return r;
                }
                proto_ok(ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: "org_e2e".into(),
                            name: "Codewire E2E".into(),
                            slug: "codewire-e2e".into(),
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                })
            }),
        )
        .route(
            "/codewire.v1.EnvironmentService/CreateEnvironment",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = CreateEnvironmentRequest::decode_from_slice(&body).unwrap();
                    let Some(spec) = req.project_spec.as_option() else {
                        return (
                            StatusCode::BAD_REQUEST,
                            [(header::CONTENT_TYPE, "application/json")],
                            r#"{"code":"invalid_argument","message":"project_spec is required"}"#,
                        )
                            .into_response();
                    };
                    if spec.schema_version != 1 {
                        return (
                            StatusCode::BAD_REQUEST,
                            [(header::CONTENT_TYPE, "application/json")],
                            r#"{"code":"invalid_argument","message":"unsupported project_spec schema_version"}"#,
                        )
                            .into_response();
                    }
                    if spec.working_directory != "/workspace"
                        && !spec.working_directory.starts_with("/workspace/")
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            [(header::CONTENT_TYPE, "application/json")],
                            r#"{"code":"invalid_argument","message":"working_directory must be below /workspace"}"#,
                        )
                            .into_response();
                    }
                    let has_preset = req.preset_id.as_deref().is_some_and(|s| !s.is_empty())
                        || !spec.preset.is_empty();
                    let has_source = !spec.image.is_empty()
                        || has_preset
                        || !req.source_snapshot_id.is_empty();
                    if !has_source {
                        return (
                            StatusCode::BAD_REQUEST,
                            [(header::CONTENT_TYPE, "application/json")],
                            r#"{"code":"invalid_argument","message":"project_spec must select a preset, image, or repository"}"#,
                        )
                            .into_response();
                    }
                    let id = if req.source_snapshot_id.is_empty() {
                        "sbx_1".to_string()
                    } else {
                        format!("sbx_fork_{}", req.source_snapshot_id)
                    };
                    let env = Environment {
                        id,
                        org_id: req.org_id.clone(),
                        name: req.name.clone().unwrap_or_else(|| "mcp-sandbox".into()),
                        // Start in CREATING so create_sandbox exercises wait_ready polling!
                        state: EnumValue::Known(EnvironmentState::ENVIRONMENT_STATE_CREATING),
                        cpu_millicores: 2000,
                        memory_mb: 4096,
                        disk_gb: 20,
                        labels: req.labels.clone(),
                        ..Default::default()
                    };
                    let mut guard = st.lock().unwrap();
                    guard.create_requests.push(req);
                    guard.sandbox = Some(env.clone());
                    guard.get_polls = 0;
                    proto_ok(CreateEnvironmentResponse {
                        environment: Some(env).into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentService/GetEnvironment",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = GetEnvironmentRequest::decode_from_slice(&body).unwrap();
                    let mut guard = st.lock().unwrap();
                    guard.get_polls += 1;
                    let mut env = guard.sandbox.clone().unwrap();
                    assert_eq!(env.org_id, req.org_id);
                    if matches!(
                        env.state.as_known(),
                        Some(EnvironmentState::ENVIRONMENT_STATE_CREATING)
                    ) {
                        env.state = EnumValue::Known(EnvironmentState::ENVIRONMENT_STATE_RUNNING);
                        guard.sandbox = Some(env.clone());
                    }
                    env.ports = guard.ports.clone();
                    proto_ok(GetEnvironmentResponse {
                        environment: Some(env).into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus",
            post(|headers: HeaderMap| async move {
                if let Some(r) = unauthorized_if_missing(&headers) {
                    return r;
                }
                proto_ok(GetEnvironmentDaemonStatusResponse {
                    status: Some(EnvironmentDaemonStatus {
                        state: EnumValue::Known(
                            EnvironmentDaemonState::ENVIRONMENT_DAEMON_STATE_READY,
                        ),
                        daemon_version: "0.4.81".into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                })
            }),
        )
        .route(
            "/codewire.v1.EnvironmentService/ListEnvironments",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = ListEnvironmentsRequest::decode_from_slice(&body).unwrap();
                    let guard = st.lock().unwrap();
                    let envs: Vec<Environment> = guard
                        .sandbox
                        .iter()
                        .filter(|e| {
                            req.labels
                                .iter()
                                .all(|(k, v)| e.labels.get(k) == Some(v))
                        })
                        .cloned()
                        .collect();
                    proto_ok(ListEnvironmentsResponse {
                        environments: envs,
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentService/StopEnvironment",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>, headers: HeaderMap| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    if let Some(env) = st.lock().unwrap().sandbox.as_mut() {
                        env.state = EnumValue::Known(EnvironmentState::ENVIRONMENT_STATE_STOPPED);
                    }
                    proto_ok(StopEnvironmentResponse {
                        status: "stopped".into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentService/StartEnvironment",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>, headers: HeaderMap| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    if let Some(env) = st.lock().unwrap().sandbox.as_mut() {
                        env.state = EnumValue::Known(EnvironmentState::ENVIRONMENT_STATE_RUNNING);
                    }
                    proto_ok(StartEnvironmentResponse {
                        status: "running".into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentService/DeleteEnvironment",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = DeleteEnvironmentRequest::decode_from_slice(&body).unwrap();
                    let mut guard = st.lock().unwrap();
                    if guard.sandbox.as_ref().is_some_and(|e| e.id == req.environment_id) {
                        guard.sandbox = None;
                    }
                    proto_ok(DeleteEnvironmentResponse::default())
                },
            ),
        )
        .route(
            "/codewire.v1.ExecService/Exec",
            post(|headers: HeaderMap, body: Bytes| async move {
                if let Some(r) = unauthorized_if_missing(&headers) {
                    return r;
                }
                let req = ExecRequest::decode_from_slice(&body).unwrap();
                let joined = req.command.join(" ");
                if joined.contains("big-output") {
                    let mut big = vec![b'x'; 65_534];
                    // Place a 4-byte emoji right across the 65536 boundary!
                    big.extend_from_slice("🦀overflow".as_bytes());
                    proto_ok(ExecResponse {
                        exit_code: 0,
                        stdout: big,
                        stderr: Vec::new(),
                        ..Default::default()
                    })
                } else {
                    proto_ok(ExecResponse {
                        exit_code: 0,
                        stdout: format!("ran:{joined}\n").into_bytes(),
                        stderr: Vec::new(),
                        ..Default::default()
                    })
                }
            }),
        )
        .route(
            "/codewire.v1.EnvironmentSessionService/LaunchSession",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = LaunchSessionRequest::decode_from_slice(&body).unwrap();
                    let sess = EnvironmentSession {
                        session_id: "sess_1".into(),
                        name: req.name,
                        state: EnumValue::Known(
                            EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_RUNNING,
                        ),
                        command: req.command,
                        working_dir: req.working_dir,
                        pty: req.pty,
                        ..Default::default()
                    };
                    st.lock()
                        .unwrap()
                        .sessions
                        .insert("sess_1".into(), (sess.clone(), b"ready\n".to_vec()));
                    proto_ok(LaunchSessionResponse {
                        session: Some(sess).into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentSessionService/ListSessions",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>, headers: HeaderMap| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let sessions = st
                        .lock()
                        .unwrap()
                        .sessions
                        .values()
                        .map(|(s, _)| s.clone())
                        .collect();
                    proto_ok(ListSessionsResponse {
                        sessions,
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentSessionService/SendSessionInput",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = SendSessionInputRequest::decode_from_slice(&body).unwrap();
                    if let Some((_, buf)) = st.lock().unwrap().sessions.get_mut(&req.session_id) {
                        buf.extend_from_slice(&req.data);
                    }
                    proto_ok(SendSessionInputResponse::default())
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentSessionService/ReadSessionOutput",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = ReadSessionOutputRequest::decode_from_slice(&body).unwrap();
                    let guard = st.lock().unwrap();
                    let (_, data) = guard.sessions.get(&req.session_id).unwrap();
                    let start = usize::try_from(req.offset).unwrap().min(data.len());
                    let slice = data[start..].to_vec();
                    let next_offset = u64::try_from(data.len()).unwrap();
                    proto_ok(ReadSessionOutputResponse {
                        chunks: vec![EnvironmentSessionOutputChunk {
                            offset: req.offset,
                            next_offset,
                            stream: EnumValue::Known(
                                EnvironmentSessionOutputStream::ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT,
                            ),
                            data: slice,
                            ..Default::default()
                        }],
                        next_offset,
                        eof: false,
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentSessionService/StopSession",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = StopSessionRequest::decode_from_slice(&body).unwrap();
                    let mut guard = st.lock().unwrap();
                    let session = guard.sessions.get_mut(&req.session_id).map(|(s, _)| {
                        s.state = EnumValue::Known(
                            EnvironmentSessionState::ENVIRONMENT_SESSION_STATE_STOPPED,
                        );
                        s.clone()
                    });
                    proto_ok(StopSessionResponse {
                        session: session.into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.FileService/WriteFiles",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = WriteFilesRequest::decode_from_slice(&body).unwrap();
                    let mut guard = st.lock().unwrap();
                    let mut written = Vec::new();
                    for f in req.files {
                        let size = i64::try_from(f.content.len()).unwrap();
                        guard.files.insert(f.path.clone(), f.content);
                        written.push(UploadFileResponse {
                            path: f.path,
                            size,
                            ..Default::default()
                        });
                    }
                    proto_ok(WriteFilesResponse {
                        files: written,
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.FileService/ListFiles",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = ListFilesRequest::decode_from_slice(&body).unwrap();
                    let prefix = format!("{}/", req.path.trim_end_matches('/'));
                    let guard = st.lock().unwrap();
                    let entries: Vec<FileEntry> = guard
                        .files
                        .iter()
                        .filter_map(|(p, data)| {
                            let rel = p.strip_prefix(&prefix)?;
                            (!rel.contains('/')).then(|| FileEntry {
                                name: rel.to_string(),
                                size: i64::try_from(data.len()).unwrap(),
                                is_dir: false,
                                mode: 0o644,
                                ..Default::default()
                            })
                        })
                        .collect();
                    proto_ok(ListFilesResponse {
                        entries,
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.FileService/StatFile",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = StatFileRequest::decode_from_slice(&body).unwrap();
                    if req.path == "/workspace/mcp-demo" {
                        return proto_ok(StatFileResponse {
                            entry: Some(FileEntry {
                                name: "mcp-demo".into(),
                                is_dir: true,
                                mode: 0o755,
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        });
                    }
                    let guard = st.lock().unwrap();
                    let bytes = guard.files.get(&req.path).unwrap();
                    proto_ok(StatFileResponse {
                        entry: Some(FileEntry {
                            name: req.path,
                            size: i64::try_from(bytes.len()).unwrap(),
                            is_dir: false,
                            mode: 0o644,
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.FileService/DownloadFile",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req: DownloadFileRequest = decode_connect_stream_req(&body);
                    let bytes = st.lock().unwrap().files.get(&req.path).cloned().unwrap();
                    // Split across two stream chunks to prove multi-chunk offset/limit slicing!
                    let mid = bytes.len() / 2;
                    let chunks = vec![
                        DownloadFileResponse {
                            payload: Some(download_file_response::Payload::Chunk(
                                bytes[..mid].to_vec(),
                            )),
                            ..Default::default()
                        },
                        DownloadFileResponse {
                            payload: Some(download_file_response::Payload::Chunk(
                                bytes[mid..].to_vec(),
                            )),
                            ..Default::default()
                        },
                    ];
                    connect_stream_ok(chunks)
                },
            ),
        )
        .route(
            "/codewire.v1.PortService/ListPorts",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>, headers: HeaderMap| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let ports = st.lock().unwrap().ports.clone();
                    proto_ok(ListPortsResponse {
                        ports,
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.PortService/CreatePort",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = CreatePortRequest::decode_from_slice(&body).unwrap();
                    let port = Port {
                        id: format!("port_{}", req.port),
                        port: req.port,
                        label: req.label,
                        preview_url: Some(format!(
                            "https://{}-sbx-1.cwpreview.test",
                            req.port
                        )),
                        ..Default::default()
                    };
                    st.lock().unwrap().ports.push(port.clone());
                    proto_ok(CreatePortResponse {
                        port: Some(port).into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.EnvironmentService/StreamLogs",
            post(|headers: HeaderMap| async move {
                if let Some(r) = unauthorized_if_missing(&headers) {
                    return r;
                }
                let events: Vec<StreamLogsResponse> = (1..=4)
                    .map(|i| StreamLogsResponse {
                        event: Some(stream_logs_response::Event::Log(Box::new(EnvironmentLog {
                            id: format!("log_{i}"),
                            phase: "setup".into(),
                            status: "ok".into(),
                            message: format!("step {i}"),
                            ..Default::default()
                        }))),
                        ..Default::default()
                    })
                    .collect();
                connect_stream_ok(events)
            }),
        )
        .route(
            "/codewire.v1.SnapshotService/CreateSnapshot",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = CreateSnapshotRequest::decode_from_slice(&body).unwrap();
                    let snap = Snapshot {
                        id: "snap_1".into(),
                        org_id: req.org_id,
                        name: req.name,
                        source_environment_id: req.environment_id,
                        // Start in CAPTURING so create_snapshot exercises GetSnapshot polling!
                        state: EnumValue::Known(SnapshotState::SNAPSHOT_STATE_CAPTURING),
                        size_bytes: Some(1_048_576),
                        ..Default::default()
                    };
                    st.lock()
                        .unwrap()
                        .snapshots
                        .insert("snap_1".into(), (snap.clone(), 0));
                    proto_ok(CreateSnapshotResponse {
                        snapshot: Some(snap).into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.SnapshotService/GetSnapshot",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let req = GetSnapshotRequest::decode_from_slice(&body).unwrap();
                    let mut guard = st.lock().unwrap();
                    let (snap, polls) = guard.snapshots.get_mut(&req.snapshot_id).unwrap();
                    *polls += 1;
                    snap.state = EnumValue::Known(SnapshotState::SNAPSHOT_STATE_READY);
                    proto_ok(GetSnapshotResponse {
                        snapshot: Some(snap.clone()).into(),
                        ..Default::default()
                    })
                },
            ),
        )
        .route(
            "/codewire.v1.SnapshotService/ListSnapshots",
            post(
                |State(st): State<Arc<Mutex<FakeUpstreamState>>>, headers: HeaderMap| async move {
                    if let Some(r) = unauthorized_if_missing(&headers) {
                        return r;
                    }
                    let snapshots = st
                        .lock()
                        .unwrap()
                        .snapshots
                        .values()
                        .map(|(s, _)| s.clone())
                        .collect();
                    proto_ok(ListSnapshotsResponse {
                        snapshots,
                        ..Default::default()
                    })
                },
            ),
        )
        .with_state(state)
}

async fn mcp_call(app: &Router, id: i64, method: &str, params: Value) -> Value {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {RAW_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": method,
                        "params": params,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn tool_call(app: &Router, id: i64, name: &str, arguments: Value) -> Value {
    mcp_call(
        app,
        id,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
    .await
}

#[tokio::test]
async fn full_mcp_journey_lifecycle_exec_files_sessions_ports_logs_snapshots_and_resources() {
    let state = Arc::new(Mutex::new(FakeUpstreamState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream_router = fake_connect_router(Arc::clone(&state));
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream_router).await.unwrap();
    });

    let app = router(McpConfig {
        public_origin: "https://codewire.sh".into(),
        upstream_api_url: format!("http://{addr}"),
    });

    // 1. Sandbox lifecycle: create (with wait_ready polling CREATING -> RUNNING)
    let created = tool_call(
        &app,
        1,
        "create_sandbox",
        json!({
            "name": "mcp-e2e",
            "labels": { "suite": "mcp" },
            "wait_ready": true
        }),
    )
    .await;
    assert_eq!(
        created["result"]["structuredContent"]["sandbox_id"],
        "sbx_1"
    );
    assert_eq!(created["result"]["structuredContent"]["state"], "running");

    // get_sandbox enriches clean snake_case daemon state ("ready", not EnumValue debug!)
    let got = tool_call(&app, 2, "get_sandbox", json!({ "sandbox_id": "sbx_1" })).await;
    assert_eq!(
        got["result"]["structuredContent"]["daemon"]["state"],
        "ready"
    );
    assert_eq!(
        got["result"]["structuredContent"]["daemon"]["daemon_version"],
        "0.4.81"
    );

    // list_sandboxes with matching and non-matching label filters
    let listed = tool_call(
        &app,
        3,
        "list_sandboxes",
        json!({ "labels": { "suite": "mcp" } }),
    )
    .await;
    assert_eq!(
        listed["result"]["structuredContent"]["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let listed_miss = tool_call(
        &app,
        4,
        "list_sandboxes",
        json!({ "labels": { "suite": "other" } }),
    )
    .await;
    assert_eq!(
        listed_miss["result"]["structuredContent"]["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // MCP resources/list and resources/read for organizations, sandboxes, and single sandbox URI template
    let res_list = mcp_call(&app, 5, "resources/list", json!({})).await;
    assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 2);
    let org_res = mcp_call(
        &app,
        6,
        "resources/read",
        json!({ "uri": "codewire://organizations" }),
    )
    .await;
    assert!(
        org_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("org_e2e")
    );
    let sbx_res = mcp_call(
        &app,
        7,
        "resources/read",
        json!({ "uri": "codewire://sandboxes/sbx_1" }),
    )
    .await;
    assert!(
        sbx_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"ready\"")
    );

    // 2. Files: write_file (single + base64 batch), list_files, read_file (slice + dir rejection)
    let wrote = tool_call(
        &app,
        8,
        "write_file",
        json!({
            "sandbox_id": "sbx_1",
            "path": "/workspace/mcp-demo/hello.txt",
            "content": "Hello, Codewire MCP!"
        }),
    )
    .await;
    assert_eq!(wrote["result"]["structuredContent"]["files"][0]["size"], 20);

    let batch_wrote = tool_call(
        &app,
        9,
        "write_file",
        json!({
            "sandbox_id": "sbx_1",
            "files": [{
                "path": "/workspace/mcp-demo/bin.dat",
                "content": "AAECAw==",
                "base64": true
            }]
        }),
    )
    .await;
    assert_eq!(
        batch_wrote["result"]["structuredContent"]["files"][0]["size"],
        4
    );

    let files = tool_call(
        &app,
        10,
        "list_files",
        json!({ "sandbox_id": "sbx_1", "path": "/workspace/mcp-demo" }),
    )
    .await;
    assert_eq!(
        files["result"]["structuredContent"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Multi-chunk offset + limit read
    let slice_read = tool_call(
        &app,
        11,
        "read_file",
        json!({
            "sandbox_id": "sbx_1",
            "path": "/workspace/mcp-demo/hello.txt",
            "offset": 7,
            "limit": 8
        }),
    )
    .await;
    assert_eq!(
        slice_read["result"]["structuredContent"]["content"],
        "Codewire"
    );
    assert_eq!(slice_read["result"]["structuredContent"]["truncated"], true);

    // Directory read is refused cleanly as isError: true
    let dir_read = tool_call(
        &app,
        12,
        "read_file",
        json!({ "sandbox_id": "sbx_1", "path": "/workspace/mcp-demo" }),
    )
    .await;
    assert_eq!(dir_read["result"]["isError"], true);

    // 3. Exec: normal command + >64 KiB multi-byte UTF-8 truncation
    let exec_ok = tool_call(
        &app,
        13,
        "exec_command",
        json!({ "sandbox_id": "sbx_1", "command": "echo hi" }),
    )
    .await;
    assert_eq!(exec_ok["result"]["structuredContent"]["exit_code"], 0);
    assert_eq!(
        exec_ok["result"]["structuredContent"]["stdout"],
        "ran:sh -lc echo hi\n"
    );

    let exec_big = tool_call(
        &app,
        14,
        "exec_command",
        json!({ "sandbox_id": "sbx_1", "argv": ["big-output"] }),
    )
    .await;
    assert_eq!(exec_big["result"]["structuredContent"]["truncated"], true);
    let big_out = exec_big["result"]["structuredContent"]["stdout"]
        .as_str()
        .unwrap();
    assert_eq!(big_out.len(), 65_534);
    assert!(!big_out.contains('\u{fffd}'));

    // 4. Durable background sessions
    let launched = tool_call(
        &app,
        15,
        "launch_session",
        json!({ "sandbox_id": "sbx_1", "name": "dev", "command": "cat" }),
    )
    .await;
    assert_eq!(
        launched["result"]["structuredContent"]["session_id"],
        "sess_1"
    );
    let sess_list = tool_call(&app, 16, "list_sessions", json!({ "sandbox_id": "sbx_1" })).await;
    assert_eq!(
        sess_list["result"]["structuredContent"]["sessions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let sent = tool_call(
        &app,
        17,
        "send_session_input",
        json!({ "sandbox_id": "sbx_1", "session_id": "sess_1", "input": "ping\n" }),
    )
    .await;
    assert_eq!(sent["result"]["structuredContent"]["bytes_sent"], 5);
    let out = tool_call(
        &app,
        18,
        "read_session_output",
        json!({ "sandbox_id": "sbx_1", "session_id": "sess_1", "offset": 0 }),
    )
    .await;
    assert_eq!(
        out["result"]["structuredContent"]["output"],
        "ready\nping\n"
    );
    let stopped_sess = tool_call(
        &app,
        19,
        "stop_session",
        json!({ "sandbox_id": "sbx_1", "session_id": "sess_1" }),
    )
    .await;
    assert_eq!(
        stopped_sess["result"]["structuredContent"]["state"],
        "stopped"
    );

    // 5. Preview ports (idempotent reuse) and bounded logs
    let port1 = tool_call(
        &app,
        20,
        "expose_port",
        json!({ "sandbox_id": "sbx_1", "port": 8080, "label": "web" }),
    )
    .await;
    assert_eq!(port1["result"]["structuredContent"]["reused"], false);
    assert_eq!(
        port1["result"]["structuredContent"]["preview_url"],
        "https://8080-sbx-1.cwpreview.test"
    );
    let port2 = tool_call(
        &app,
        21,
        "expose_port",
        json!({ "sandbox_id": "sbx_1", "port": 8080 }),
    )
    .await;
    assert_eq!(port2["result"]["structuredContent"]["reused"], true);
    assert_eq!(
        port2["result"]["structuredContent"]["preview_url"],
        "https://8080-sbx-1.cwpreview.test"
    );

    let logs = tool_call(
        &app,
        22,
        "get_sandbox_logs",
        json!({ "sandbox_id": "sbx_1", "max_lines": 2 }),
    )
    .await;
    assert_eq!(logs["result"]["structuredContent"]["truncated"], true);
    let log_arr = logs["result"]["structuredContent"]["logs"]
        .as_array()
        .unwrap();
    assert_eq!(log_arr.len(), 2);
    assert_eq!(log_arr[0]["id"], "log_3");
    assert_eq!(log_arr[1]["id"], "log_4");

    // 6. Control stop + snapshot capture (polling CAPTURING -> READY) + list_snapshots + fork + delete
    let ctrl_stop = tool_call(
        &app,
        23,
        "control_sandbox",
        json!({ "sandbox_id": "sbx_1", "action": "stop", "wait_ready": true }),
    )
    .await;
    assert_eq!(ctrl_stop["result"]["structuredContent"]["action"], "stop");
    assert_eq!(ctrl_stop["result"]["structuredContent"]["state"], "stopped");

    let snap = tool_call(
        &app,
        24,
        "create_snapshot",
        json!({ "sandbox_id": "sbx_1", "name": "clean-base" }),
    )
    .await;
    assert_eq!(snap["result"]["structuredContent"]["snapshot_id"], "snap_1");
    assert_eq!(snap["result"]["structuredContent"]["state"], "ready");

    let snaps = tool_call(&app, 25, "list_snapshots", json!({})).await;
    assert_eq!(
        snaps["result"]["structuredContent"]["snapshots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let forked = tool_call(
        &app,
        26,
        "create_sandbox",
        json!({ "source_snapshot_id": "snap_1", "wait_ready": true }),
    )
    .await;
    assert_eq!(
        forked["result"]["structuredContent"]["sandbox_id"],
        "sbx_fork_snap_1"
    );
    assert_eq!(forked["result"]["structuredContent"]["state"], "running");

    let deleted = tool_call(
        &app,
        27,
        "delete_sandbox",
        json!({ "sandbox_id": "sbx_fork_snap_1" }),
    )
    .await;
    assert_eq!(deleted["result"]["structuredContent"]["deleted"], true);

    // Verify wire CreateEnvironmentRequests carried valid project_spec for both
    // plain create (canonical workspace image) and snapshot fork (empty image so
    // orchestration inherits the snapshot's image).
    let recorded = state.lock().unwrap();
    assert_eq!(recorded.create_requests.len(), 2);
    let plain_spec = recorded.create_requests[0]
        .project_spec
        .as_option()
        .unwrap();
    assert_eq!(plain_spec.schema_version, 1);
    assert_eq!(plain_spec.working_directory, "/workspace");
    assert_eq!(plain_spec.image, codewire_workspace_image::PUBLIC_IMAGE);
    let fork_spec = recorded.create_requests[1]
        .project_spec
        .as_option()
        .unwrap();
    assert_eq!(fork_spec.schema_version, 1);
    assert_eq!(fork_spec.working_directory, "/workspace");
    assert!(fork_spec.image.is_empty());
    assert_eq!(recorded.create_requests[1].source_snapshot_id, "snap_1");

    server.abort();
}
