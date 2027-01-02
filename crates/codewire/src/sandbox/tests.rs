use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use buffa::Message as _;
use connectrpc::{ConnectError, ErrorCode, ErrorDetail};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::*;
use crate::{
    ClientConfig, CreateAndExecRequest, CreateAndExecResponse, CreateEnvironmentResponse,
    CreatePortResponse, CreateSnapshotResponse, DeleteEnvironmentResponse, DeletePortResponse,
    DownloadFileResponse, Environment, EnvironmentSession, EnvironmentSessionOutputChunk,
    EnvironmentSessionOutputStream, EnvironmentSessionState, EnvironmentState, ExecRequest,
    ExecResponse, ExtendEnvironmentTtlResponse, FileEntry, GetEnvironmentRequest,
    GetEnvironmentResponse, GetSessionResponse, LaunchSessionRequest, LaunchSessionResponse,
    ListEnvironmentsResponse, ListFilesResponse, ListPortsResponse, ListSessionsResponse,
    MkdirRequest, MkdirResponse, Port, PortAccess, ProtoDuration, ReadSessionOutputRequest,
    ReadSessionOutputResponse, RemoveRequest, RemoveResponse, SendSessionInputRequest,
    SendSessionInputResponse, Snapshot, SnapshotLiveCheckpoint, SnapshotState,
    StartEnvironmentResponse, StatFileRequest, StatFileResponse, StaticTokenProvider,
    StopEnvironmentResponse, StopSessionResponse, StreamExecRequest, StreamExecResponse,
    UpdateEnvironmentLabelsResponse, UploadFileResponse, WriteFilesRequest, WriteFilesResponse,
    download_file_response, stream_exec_response,
};

const CREATE_ENV_PATH: &str = "/codewire.v1.EnvironmentService/CreateEnvironment";
const CREATE_AND_EXEC_PATH: &str = "/codewire.v1.EnvironmentService/CreateAndExec";
const GET_ENV_PATH: &str = "/codewire.v1.EnvironmentService/GetEnvironment";
const LIST_ENV_PATH: &str = "/codewire.v1.EnvironmentService/ListEnvironments";
const START_ENV_PATH: &str = "/codewire.v1.EnvironmentService/StartEnvironment";
const STOP_ENV_PATH: &str = "/codewire.v1.EnvironmentService/StopEnvironment";
const DELETE_ENV_PATH: &str = "/codewire.v1.EnvironmentService/DeleteEnvironment";
const EXTEND_TTL_PATH: &str = "/codewire.v1.EnvironmentService/ExtendEnvironmentTtl";
const UPDATE_LABELS_PATH: &str = "/codewire.v1.EnvironmentService/UpdateEnvironmentLabels";
const CREATE_SNAPSHOT_PATH: &str = "/codewire.v1.SnapshotService/CreateSnapshot";
const EXEC_PATH: &str = "/codewire.v1.ExecService/Exec";
const STREAM_EXEC_PATH: &str = "/codewire.v1.ExecService/StreamExec";
const LAUNCH_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/LaunchSession";
const LIST_SESSIONS_PATH: &str = "/codewire.v1.EnvironmentSessionService/ListSessions";
const GET_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/GetSession";
const STOP_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/StopSession";
const SEND_INPUT_PATH: &str = "/codewire.v1.EnvironmentSessionService/SendSessionInput";
const READ_OUTPUT_PATH: &str = "/codewire.v1.EnvironmentSessionService/ReadSessionOutput";
const DOWNLOAD_FILE_PATH: &str = "/codewire.v1.FileService/DownloadFile";
const UPLOAD_FILE_PATH: &str = "/codewire.v1.FileService/UploadFile";
const WRITE_FILES_PATH: &str = "/codewire.v1.FileService/WriteFiles";
const MKDIR_PATH: &str = "/codewire.v1.FileService/Mkdir";
const REMOVE_PATH: &str = "/codewire.v1.FileService/Remove";
const LIST_FILES_PATH: &str = "/codewire.v1.FileService/ListFiles";
const STAT_FILE_PATH: &str = "/codewire.v1.FileService/StatFile";
const LIST_PORTS_PATH: &str = "/codewire.v1.PortService/ListPorts";
const CREATE_PORT_PATH: &str = "/codewire.v1.PortService/CreatePort";
const DELETE_PORT_PATH: &str = "/codewire.v1.PortService/DeletePort";

fn test_codewire(server: &MockServer) -> Codewire {
    let client = CodewireClient::new(
        ClientConfig::new(server.uri()).expect("server URL"),
        StaticTokenProvider::new("cw_test_key").expect("token"),
    )
    .expect("client");
    Codewire::new(client, "org_test").expect("codewire")
}

fn unary(message: &impl buffa::Message) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/proto")
        .set_body_bytes(message.encode_to_vec())
}

fn stream<M: buffa::Message>(messages: &[M]) -> ResponseTemplate {
    let mut body = Vec::new();
    for message in messages {
        let payload = message.encode_to_vec();
        body.push(0);
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(&payload);
    }
    body.push(0x02);
    body.extend_from_slice(&2_u32.to_be_bytes());
    body.extend_from_slice(b"{}");
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/connect+proto")
        .set_body_bytes(body)
}

fn connect_error(error: ConnectError) -> ResponseTemplate {
    ResponseTemplate::new(error.http_status().as_u16())
        .insert_header("content-type", "application/json")
        .set_body_bytes(error.to_json())
}

fn error_with_info(error: ConnectError, reason: &str, request_id: &str) -> ConnectError {
    let metadata = if request_id.is_empty() {
        Default::default()
    } else {
        [("request_id".into(), request_id.into())]
            .into_iter()
            .collect()
    };
    error.with_detail(ErrorDetail::from_message(
        "google.rpc.ErrorInfo",
        &codewire_proto::google::rpc::ErrorInfo {
            reason: reason.into(),
            metadata,
            ..Default::default()
        },
    ))
}

fn env_msg(id: &str, state: EnvironmentState, labels: &[(&str, &str)]) -> Environment {
    Environment {
        id: id.into(),
        org_id: "org_test".into(),
        name: "sb-demo".into(),
        state: state.into(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..Default::default()
    }
}

fn get_env_resp(id: &str, state: EnvironmentState) -> GetEnvironmentResponse {
    GetEnvironmentResponse {
        environment: env_msg(id, state, &[("env", "dev")]).into(),
        poll_interval: ProtoDuration::from(Duration::from_millis(5)).into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn typed_errors_map_status_reason_and_request_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(|req: &Request| {
            let decoded = GetEnvironmentRequest::decode_from_slice(&req.body).unwrap();
            match decoded.environment_id.as_str() {
                "missing" => connect_error(error_with_info(
                    ConnectError::not_found("sandbox missing"),
                    "ENVIRONMENT_NOT_FOUND",
                    "req-404",
                )),
                "denied" => connect_error(error_with_info(
                    ConnectError::permission_denied("forbidden"),
                    "FORBIDDEN",
                    "req-403",
                )),
                "slow" => connect_error(error_with_info(
                    ConnectError::deadline_exceeded("timed out"),
                    "TIMEOUT",
                    "req-504",
                )),
                _ => connect_error(ConnectError::internal("boom")),
            }
        })
        .mount(&server)
        .await;

    let cw = test_codewire(&server);

    let err = cw.sandboxes().get("missing").await.err().unwrap();
    assert!(err.is_not_found());
    assert_eq!(err.status_code(), 404);
    assert_eq!(err.reason(), Some("ENVIRONMENT_NOT_FOUND"));
    assert_eq!(err.request_id(), Some("req-404"));
    assert!(err.client_error().unwrap().is_not_found());

    let err = cw.sandboxes().get("denied").await.err().unwrap();
    assert!(err.is_permission_denied());
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.request_id(), Some("req-403"));
    assert!(err.client_error().unwrap().is_permission_denied());

    let err = cw.sandboxes().get("slow").await.err().unwrap();
    assert!(err.is_timeout());
    assert_eq!(err.status_code(), 504);
    assert_eq!(err.request_id(), Some("req-504"));
    assert!(err.client_error().unwrap().is_timeout());
}

#[tokio::test]
async fn create_lifecycle_snapshot_and_validation() {
    let server = MockServer::start().await;
    let create_req_slot: Arc<Mutex<Option<CreateEnvironmentRequest>>> = Arc::new(Mutex::new(None));
    let create_req_capture = Arc::clone(&create_req_slot);
    Mock::given(method("POST"))
        .and(path(CREATE_ENV_PATH))
        .respond_with(move |req: &Request| {
            let decoded = CreateEnvironmentRequest::decode_from_slice(&req.body).unwrap();
            *create_req_capture.lock().unwrap() = Some(decoded);
            unary(&CreateEnvironmentResponse {
                environment: env_msg("sb_1", EnvironmentState::Starting, &[("env", "dev")]).into(),
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let polls_clone = Arc::clone(&polls);
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(move |_req: &Request| {
            let n = polls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let state = if n >= 1 {
                EnvironmentState::Running
            } else {
                EnvironmentState::Starting
            };
            unary(&get_env_resp("sb_1", state))
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(LIST_ENV_PATH))
        .respond_with(unary(&ListEnvironmentsResponse {
            environments: vec![env_msg(
                "sb_1",
                EnvironmentState::Running,
                &[("env", "dev")],
            )],
            ..Default::default()
        }))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(EXTEND_TTL_PATH))
        .respond_with(|req: &Request| {
            let decoded = ExtendEnvironmentTtlRequest::decode_from_slice(&req.body).unwrap();
            assert_eq!(decoded.additional_seconds, 300);
            unary(&ExtendEnvironmentTtlResponse::default())
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(CREATE_SNAPSHOT_PATH))
        .respond_with(|req: &Request| {
            let decoded = CreateSnapshotRequest::decode_from_slice(&req.body).unwrap();
            assert!(decoded.name.starts_with("snap-"));
            unary(&CreateSnapshotResponse {
                snapshot: Snapshot {
                    id: "snap_1".into(),
                    org_id: decoded.org_id,
                    name: decoded.name,
                    source_environment_id: decoded.environment_id,
                    state: SnapshotState::Ready.into(),
                    size_bytes: Some(2048),
                    has_live_checkpoint: true,
                    live_checkpoint: SnapshotLiveCheckpoint {
                        memory_bytes: 512 * 1024 * 1024,
                        vcpu_count: 2,
                        memory_mib: 4096,
                        disk_gib: 60,
                        restorable_live: true,
                        live_restore_unavailable_reason: String::new(),
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(UPDATE_LABELS_PATH))
        .respond_with(unary(&UpdateEnvironmentLabelsResponse {
            labels: [("env".into(), "staging".into())].into_iter().collect(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(STOP_ENV_PATH))
        .respond_with(unary(&StopEnvironmentResponse::default()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(START_ENV_PATH))
        .respond_with(unary(&StartEnvironmentResponse::default()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(DELETE_ENV_PATH))
        .respond_with(unary(&DeleteEnvironmentResponse::default()))
        .expect(1)
        .mount(&server)
        .await;

    let cw = test_codewire(&server);

    // Validation failures before network
    let bad_preset = cw
        .sandboxes()
        .create(SandboxCreateOptions::new().preset("a").preset_id("b"))
        .await
        .err()
        .unwrap();
    assert_eq!(bad_preset.code(), Some(ErrorCode::InvalidArgument));

    let bad_cpu = cw
        .sandboxes()
        .create(SandboxCreateOptions::new().resources(SandboxResources {
            cpu: Some(1.0),
            cpu_millicores: Some(1000),
            ..Default::default()
        }))
        .await
        .err()
        .unwrap();
    assert_eq!(bad_cpu.code(), Some(ErrorCode::InvalidArgument));

    let mut sb = cw
        .sandboxes()
        .create(
            SandboxCreateOptions::new()
                .image("python:3.12-slim")
                .name("demo")
                .env("FOO", "bar")
                .timeout(600)
                .resources(SandboxResources {
                    cpu: Some(1.5),
                    memory_mb: Some(4096),
                    disk_gb: Some(30),
                    ..Default::default()
                })
                .label("env", "dev")
                .network_policy("restricted")
                .snapshot("snap_base"),
        )
        .await
        .expect("create");
    assert_eq!(sb.id(), "sb_1");
    assert_eq!(sb.state(), Some(EnvironmentState::Running));

    let captured = create_req_slot.lock().unwrap().clone().unwrap();
    let spec = captured.project_spec.as_option().unwrap();
    assert_eq!(spec.image, "python:3.12-slim");
    assert_eq!(spec.working_directory, "/workspace");
    assert_eq!(
        spec.resources.as_option().unwrap().cpu_millicores,
        Some(1500)
    );
    assert_eq!(spec.resources.as_option().unwrap().memory_mib, Some(4096));
    assert_eq!(spec.resources.as_option().unwrap().disk_gib, Some(30));
    assert_eq!(captured.ttl_seconds, Some(600));
    assert_eq!(captured.network_policy, "restricted");
    assert_eq!(captured.source_snapshot_id, "snap_base");

    let listed = cw
        .sandboxes()
        .list(SandboxListOptions::new().label("env", "dev"))
        .await
        .expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id(), "sb_1");

    sb.set_timeout(300).await.expect("set_timeout");
    assert!(sb.set_timeout(0).await.is_err());

    let snap = sb.snapshot(None).await.expect("snapshot");
    assert_eq!(snap.id, "snap_1");
    assert_eq!(snap.state, SandboxSnapshotState::Ready);
    assert!(snap.has_live_checkpoint);
    assert_eq!(
        snap.live_checkpoint,
        Some(SandboxSnapshotLiveCheckpoint {
            memory_bytes: 512 * 1024 * 1024,
            vcpu_count: 2,
            memory_mib: 4096,
            disk_gib: 60,
            restorable_live: true,
            live_restore_unavailable_reason: String::new(),
        })
    );

    let updated = sb
        .update_labels(
            BTreeMap::from([("env".into(), "staging".into())]),
            vec![],
            false,
        )
        .await
        .expect("update_labels");
    assert_eq!(updated.get("env").map(String::as_str), Some("staging"));
    assert_eq!(sb.labels().get("env").map(String::as_str), Some("staging"));

    sb.refresh().await.expect("refresh");
    sb.stop().await.expect("stop");
    sb.start().await.expect("start");
    sb.delete().await.expect("delete");
}

#[tokio::test]
async fn create_wait_timeout_returns_typed_timeout_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(CREATE_ENV_PATH))
        .respond_with(unary(&CreateEnvironmentResponse {
            environment: env_msg("sb_slow", EnvironmentState::Starting, &[]).into(),
            ..Default::default()
        }))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_slow", EnvironmentState::Starting)))
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let err = cw
        .sandboxes()
        .create(SandboxCreateOptions::new().wait_timeout(Duration::from_millis(25)))
        .await
        .err()
        .unwrap();
    assert!(err.is_timeout());
    assert_eq!(err.status_code(), 504);
}

#[tokio::test]
async fn commands_unary_streaming_empty_argv_and_check_exit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_cmd", EnvironmentState::Running)))
        .mount(&server)
        .await;

    let seen_execs: Arc<Mutex<Vec<ExecRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_capture = Arc::clone(&seen_execs);
    Mock::given(method("POST"))
        .and(path(EXEC_PATH))
        .respond_with(move |req: &Request| {
            let decoded = ExecRequest::decode_from_slice(&req.body).unwrap();
            let is_false = decoded.command == ["false"];
            seen_capture.lock().unwrap().push(decoded);
            if is_false {
                unary(&ExecResponse {
                    exit_code: 3,
                    stdout: Vec::new(),
                    stderr: b"bad status\n".to_vec(),
                    ..Default::default()
                })
            } else {
                unary(&ExecResponse {
                    exit_code: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                    ..Default::default()
                })
            }
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(STREAM_EXEC_PATH))
        .respond_with(|req: &Request| {
            let payload = &req.body[5..];
            let decoded = StreamExecRequest::decode_from_slice(payload).unwrap();
            if decoded.command.first().map(String::as_str) == Some("sleep") {
                assert!(
                    decoded.timeout.as_option().is_some(),
                    "StreamExecRequest must carry server-side timeout"
                );
                return connect_error(ConnectError::deadline_exceeded("command timed out"));
            }
            stream(&[
                StreamExecResponse {
                    event: Some(stream_exec_response::Event::Stdout(b"out1 ".to_vec())),
                    ..Default::default()
                },
                StreamExecResponse {
                    event: Some(stream_exec_response::Event::Stderr(b"err1".to_vec())),
                    ..Default::default()
                },
                StreamExecResponse {
                    event: Some(stream_exec_response::Event::Stdout(b"out2".to_vec())),
                    ..Default::default()
                },
                StreamExecResponse {
                    event: Some(stream_exec_response::Event::ExitCode(0)),
                    ..Default::default()
                },
            ])
        })
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let sb = cw.sandboxes().get("sb_cmd").await.expect("get");

    // Shell command + cwd + env + timeout
    let res = sb
        .commands()
        .run(
            "echo hi",
            CommandRunOptions::new()
                .cwd("/workspace/app")
                .env("A", "1")
                .timeout(Duration::from_secs(10)),
        )
        .await
        .expect("shell run");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "ok\n");

    // Empty argv[1..] must be preserved; empty argv[0] or blank shell rejected
    sb.commands()
        .run(["printf", "%s", ""], CommandRunOptions::new())
        .await
        .expect("empty arg preserved");
    sb.commands()
        .run(
            "mkdir -p /logs/agent",
            CommandRunOptions::new().user("root"),
        )
        .await
        .expect("root exec");
    {
        let recorded = seen_execs.lock().unwrap();
        assert_eq!(recorded[0].command, ["/bin/sh", "-c", "echo hi"]);
        assert_eq!(recorded[0].working_dir, "/workspace/app");
        assert_eq!(recorded[0].user, "");
        assert_eq!(recorded[1].command, ["printf", "%s", ""]);
        assert_eq!(recorded[2].user, "root");
    }
    assert!(
        sb.commands()
            .start("sleep 1", CommandRunOptions::new().user("root"))
            .await
            .is_err()
    );
    assert!(
        sb.commands()
            .run(["", "x"], CommandRunOptions::new())
            .await
            .is_err()
    );
    assert!(
        sb.commands()
            .run("   ", CommandRunOptions::new())
            .await
            .is_err()
    );

    // Checked non-zero exit returns SandboxError::CommandExit
    let exit_err = sb
        .commands()
        .run(["false"], CommandRunOptions::new().check(true))
        .await
        .err()
        .unwrap();
    assert!(exit_err.is_command_exit());
    assert_eq!(exit_err.reason(), Some("COMMAND_EXIT_NON_ZERO"));
    let details = exit_err.as_command_exit().unwrap();
    assert_eq!(details.exit_code, 3);
    assert_eq!(details.stderr, "bad status\n");
    assert_eq!(details.command, ["false"]);

    // Streaming callbacks + streaming timeout propagation
    let out_chunks = Arc::new(Mutex::new(Vec::<String>::new()));
    let err_chunks = Arc::new(Mutex::new(Vec::<String>::new()));
    let oc = Arc::clone(&out_chunks);
    let ec = Arc::clone(&err_chunks);
    let res = sb
        .commands()
        .run(
            "stream",
            CommandRunOptions::new()
                .on_stdout(move |c| oc.lock().unwrap().push(c.to_owned()))
                .on_stderr(move |c| ec.lock().unwrap().push(c.to_owned())),
        )
        .await
        .expect("streaming");
    assert_eq!(res.stdout, "out1 out2");
    assert_eq!(res.stderr, "err1");
    assert_eq!(*out_chunks.lock().unwrap(), ["out1 ", "out2"]);
    assert_eq!(*err_chunks.lock().unwrap(), ["err1"]);

    let stream_timeout = sb
        .commands()
        .run(
            ["sleep", "5"],
            CommandRunOptions::new()
                .timeout(Duration::from_millis(30))
                .on_stdout(|_| {}),
        )
        .await
        .err()
        .unwrap();
    assert!(stream_timeout.is_timeout());
}

#[tokio::test]
async fn background_sessions_and_terminal_open_close() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_sess", EnvironmentState::Running)))
        .mount(&server)
        .await;

    let stdin_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stdin_cap = Arc::clone(&stdin_buf);
    let pty_req = Arc::new(Mutex::new(None::<LaunchSessionRequest>));
    let pty_cap = Arc::clone(&pty_req);

    Mock::given(method("POST"))
        .and(path(LAUNCH_SESSION_PATH))
        .respond_with(move |req: &Request| {
            let decoded = LaunchSessionRequest::decode_from_slice(&req.body).unwrap();
            if decoded.pty {
                *pty_cap.lock().unwrap() = Some(decoded.clone());
            }
            unary(&LaunchSessionResponse {
                session: EnvironmentSession {
                    session_id: "sess_1".into(),
                    state: EnvironmentSessionState::Running.into(),
                    command: decoded.command,
                    pty: decoded.pty,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let polls_clone = Arc::clone(&polls);
    Mock::given(method("POST"))
        .and(path(GET_SESSION_PATH))
        .respond_with(move |_req: &Request| {
            let n = polls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (state, exit_code) = if n >= 1 {
                (EnvironmentSessionState::Exited, Some(0))
            } else {
                (EnvironmentSessionState::Running, None)
            };
            unary(&GetSessionResponse {
                session: EnvironmentSession {
                    session_id: "sess_1".into(),
                    state: state.into(),
                    command: vec!["/bin/sh".into(), "-c".into(), "worker".into()],
                    exit_code,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(LIST_SESSIONS_PATH))
        .respond_with(unary(&ListSessionsResponse {
            sessions: vec![EnvironmentSession {
                session_id: "sess_1".into(),
                state: EnvironmentSessionState::Running.into(),
                ..Default::default()
            }],
            ..Default::default()
        }))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(SEND_INPUT_PATH))
        .respond_with(move |req: &Request| {
            let decoded = SendSessionInputRequest::decode_from_slice(&req.body).unwrap();
            stdin_cap.lock().unwrap().extend_from_slice(&decoded.data);
            unary(&SendSessionInputResponse::default())
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(READ_OUTPUT_PATH))
        .respond_with(|req: &Request| {
            let decoded = ReadSessionOutputRequest::decode_from_slice(&req.body).unwrap();
            if decoded.offset == 0 {
                unary(&ReadSessionOutputResponse {
                    chunks: vec![
                        EnvironmentSessionOutputChunk {
                            offset: 0,
                            next_offset: 5,
                            stream: EnvironmentSessionOutputStream::Stdout.into(),
                            data: b"hello".to_vec(),
                            ..Default::default()
                        },
                        EnvironmentSessionOutputChunk {
                            offset: 5,
                            next_offset: 9,
                            stream: EnvironmentSessionOutputStream::Stderr.into(),
                            data: b"warn".to_vec(),
                            ..Default::default()
                        },
                    ],
                    next_offset: 9,
                    eof: true,
                    ..Default::default()
                })
            } else {
                unary(&ReadSessionOutputResponse {
                    next_offset: decoded.offset,
                    eof: true,
                    ..Default::default()
                })
            }
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(STOP_SESSION_PATH))
        .respond_with(unary(&StopSessionResponse::default()))
        .expect(1)
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let sb = cw.sandboxes().get("sb_sess").await.expect("get");

    let out_seen = Arc::new(Mutex::new(String::new()));
    let os = Arc::clone(&out_seen);
    let mut handle = sb
        .commands()
        .start(
            "worker",
            CommandRunOptions::new()
                .stdin(b"init\n".to_vec())
                .on_stdout(move |chunk| os.lock().unwrap().push_str(chunk)),
        )
        .await
        .expect("start");
    assert_eq!(handle.session_id(), "sess_1");
    handle.send_stdin("more\n").await.expect("send_stdin");
    assert!(handle.send_stdin("").await.is_err());

    let res = handle
        .wait(
            CommandWaitOptions::new()
                .poll_interval(Duration::from_millis(5))
                .check(true),
        )
        .await
        .expect("wait");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "hello");
    assert_eq!(res.stderr, "warn");
    assert_eq!(*out_seen.lock().unwrap(), "hello");
    assert_eq!(&*stdin_buf.lock().unwrap(), b"init\nmore\n");

    let sessions = sb.commands().list().await.expect("list sessions");
    assert_eq!(sessions.len(), 1);

    let term = sb
        .terminal()
        .open(TerminalOpenOptions::new().dimensions(120, 40).name("dev"))
        .await
        .expect("open terminal");
    assert_eq!(term.cols(), 120);
    assert_eq!(term.rows(), 40);
    let launched = pty_req.lock().unwrap().clone().unwrap();
    assert!(launched.pty);
    assert_eq!(launched.columns, 120);
    assert_eq!(launched.rows, 40);
    assert_eq!(launched.term, "xterm-256color");
    term.close().await.expect("close terminal");
}

struct PortMockState {
    ports: Mutex<Vec<Port>>,
    creates: Mutex<Vec<CreatePortRequest>>,
}

impl PortMockState {
    fn handle(&self, req: &Request) -> ResponseTemplate {
        if req.url.path() == LIST_PORTS_PATH {
            let ports = self.ports.lock().unwrap().clone();
            return unary(&ListPortsResponse {
                ports,
                ..Default::default()
            });
        }
        let decoded = CreatePortRequest::decode_from_slice(&req.body).unwrap();
        self.creates.lock().unwrap().push(decoded.clone());
        let access = match decoded.access.as_known() {
            Some(PortAccess::Unspecified) | None => PortAccess::Creator,
            Some(other) => other,
        };
        let port = Port {
            id: "port_1".into(),
            environment_id: decoded.environment_id,
            port: decoded.port,
            label: decoded.label,
            access: access.into(),
            preview_url: Some("https://8080.preview.example.test".into()),
            ..Default::default()
        };
        self.ports.lock().unwrap().push(port.clone());
        unary(&CreatePortResponse {
            port: port.into(),
            ..Default::default()
        })
    }
}

#[tokio::test]
async fn files_and_ports_with_access_mismatch_conflict() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_fp", EnvironmentState::Running)))
        .mount(&server)
        .await;

    let exec_cmds = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let exec_cap = Arc::clone(&exec_cmds);
    Mock::given(method("POST"))
        .and(path(EXEC_PATH))
        .respond_with(move |req: &Request| {
            let decoded = ExecRequest::decode_from_slice(&req.body).unwrap();
            exec_cap.lock().unwrap().push(decoded.command);
            unary(&ExecResponse::default())
        })
        .mount(&server)
        .await;

    let mkdir_calls: Arc<Mutex<Vec<MkdirRequest>>> = Arc::default();
    let mkdir_calls_mock = mkdir_calls.clone();
    Mock::given(method("POST"))
        .and(path(MKDIR_PATH))
        .respond_with(move |req: &Request| {
            let decoded = MkdirRequest::decode_from_slice(&req.body).unwrap();
            let p = decoded.path.clone();
            mkdir_calls_mock.lock().unwrap().push(decoded);
            unary(&MkdirResponse {
                path: p,
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    let remove_calls: Arc<Mutex<Vec<RemoveRequest>>> = Arc::default();
    let remove_calls_mock = remove_calls.clone();
    Mock::given(method("POST"))
        .and(path(REMOVE_PATH))
        .respond_with(move |req: &Request| {
            let decoded = RemoveRequest::decode_from_slice(&req.body).unwrap();
            remove_calls_mock.lock().unwrap().push(decoded);
            unary(&RemoveResponse::default())
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(WRITE_FILES_PATH))
        .respond_with(|req: &Request| {
            let decoded = WriteFilesRequest::decode_from_slice(&req.body).unwrap();
            let files = decoded
                .files
                .into_iter()
                .map(|f| UploadFileResponse {
                    path: f.path,
                    size: f.content.len() as i64,
                    ..Default::default()
                })
                .collect();
            unary(&WriteFilesResponse {
                files,
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(UPLOAD_FILE_PATH))
        .respond_with(stream(&[UploadFileResponse {
            path: "/workspace/large.bin".into(),
            size: (16 * 1024 * 1024 + 1) as i64,
            ..Default::default()
        }]))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(DOWNLOAD_FILE_PATH))
        .respond_with(stream(&[
            DownloadFileResponse {
                payload: Some(download_file_response::Payload::Info(Box::new(FileEntry {
                    name: "a.txt".into(),
                    size: 5,
                    ..Default::default()
                }))),
                ..Default::default()
            },
            DownloadFileResponse {
                payload: Some(download_file_response::Payload::Chunk(b"hello".to_vec())),
                ..Default::default()
            },
        ]))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(STAT_FILE_PATH))
        .respond_with(|req: &Request| {
            let decoded = StatFileRequest::decode_from_slice(&req.body).unwrap();
            if decoded.path == "/missing" {
                return connect_error(error_with_info(
                    ConnectError::not_found("missing"),
                    "FILE_NOT_FOUND",
                    "req-file",
                ));
            }
            unary(&StatFileResponse {
                entry: FileEntry {
                    name: "a.txt".into(),
                    size: 5,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(LIST_FILES_PATH))
        .respond_with(unary(&ListFilesResponse {
            entries: vec![FileEntry {
                name: "a.txt".into(),
                size: 5,
                ..Default::default()
            }],
            ..Default::default()
        }))
        .mount(&server)
        .await;

    let port_state = Arc::new(PortMockState {
        ports: Mutex::new(Vec::new()),
        creates: Mutex::new(Vec::new()),
    });
    let ps_list = Arc::clone(&port_state);
    Mock::given(method("POST"))
        .and(path(LIST_PORTS_PATH))
        .respond_with(move |req: &Request| ps_list.handle(req))
        .mount(&server)
        .await;
    let ps_create = Arc::clone(&port_state);
    Mock::given(method("POST"))
        .and(path(CREATE_PORT_PATH))
        .respond_with(move |req: &Request| ps_create.handle(req))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(DELETE_PORT_PATH))
        .respond_with(unary(&DeletePortResponse::default()))
        .expect(1)
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let sb = cw.sandboxes().get("sb_fp").await.expect("get");

    // Files
    sb.files().write("/workspace/a.txt", "hello").await.unwrap();
    sb.files()
        .write_many([("/workspace/b.txt", b"world".to_vec())])
        .await
        .unwrap();
    let large = vec![b'x'; 16 * 1024 * 1024 + 1];
    sb.files()
        .write("/workspace/large.bin", large)
        .await
        .unwrap();
    assert_eq!(sb.files().read("/workspace/a.txt").await.unwrap(), "hello");
    assert!(sb.files().exists("/workspace/a.txt").await.unwrap());
    assert!(!sb.files().exists("/missing").await.unwrap());
    assert_eq!(sb.files().list(None).await.unwrap().len(), 1);
    assert_eq!(sb.files().stat("/workspace/a.txt").await.unwrap().size, 5);

    sb.files().make_dir("/workspace/dir").await.unwrap();
    sb.files()
        .rename("/workspace/a.txt", "/workspace/a2.txt")
        .await
        .unwrap();
    sb.files()
        .remove("/workspace/a2.txt", FileRemoveOptions { recursive: false })
        .await
        .unwrap();
    sb.files()
        .remove("/workspace/dir", FileRemoveOptions::default())
        .await
        .unwrap();
    assert_eq!(
        *exec_cmds.lock().unwrap(),
        vec![vec!["mv", "--", "/workspace/a.txt", "/workspace/a2.txt"]]
    );
    {
        let mkdir_seen = mkdir_calls.lock().unwrap();
        assert_eq!(mkdir_seen.len(), 1);
        assert_eq!(mkdir_seen[0].path, "/workspace/dir");
        assert!(mkdir_seen[0].parents);
        let remove_seen = remove_calls.lock().unwrap();
        assert_eq!(remove_seen.len(), 2);
        assert_eq!(remove_seen[0].path, "/workspace/a2.txt");
        assert!(!remove_seen[0].recursive);
        assert!(remove_seen[0].force);
        assert_eq!(remove_seen[1].path, "/workspace/dir");
        assert!(remove_seen[1].recursive);
        assert!(remove_seen[1].force);
    }

    // Ports: expose once, reuse matching access, reject mismatched access with 409
    let url1 = sb.ports().url(8080, PortUrlOptions::new()).await.unwrap();
    assert_eq!(url1, "https://8080.preview.example.test");
    let url2 = sb
        .ports()
        .url(8080, PortUrlOptions::new().access(PortAccess::Creator))
        .await
        .unwrap();
    assert_eq!(url2, url1);
    assert_eq!(port_state.creates.lock().unwrap().len(), 1);

    let conflict = sb
        .ports()
        .url(8080, PortUrlOptions::new().access(PortAccess::Public))
        .await
        .err()
        .unwrap();
    assert_eq!(conflict.status_code(), 409);

    assert!(sb.ports().url(0, PortUrlOptions::new()).await.is_err());
    sb.ports().delete("port_1").await.unwrap();
}

#[tokio::test]
async fn wait_timeout_wait_check_exit_and_edge_validations() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_edge", EnvironmentState::Running)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(GET_SESSION_PATH))
        .respond_with(|req: &Request| {
            let decoded = crate::GetSessionRequest::decode_from_slice(&req.body).unwrap();
            let (state, exit_code) = if decoded.session_id == "sess_fail" {
                (EnvironmentSessionState::Exited, Some(7))
            } else {
                (EnvironmentSessionState::Running, None)
            };
            unary(&GetSessionResponse {
                session: EnvironmentSession {
                    session_id: decoded.session_id,
                    state: state.into(),
                    command: vec!["run".into(), "".into()],
                    exit_code,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(READ_OUTPUT_PATH))
        .respond_with(unary(&ReadSessionOutputResponse {
            next_offset: 0,
            eof: true,
            ..Default::default()
        }))
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let sb = cw.sandboxes().get("sb_edge").await.unwrap();

    // Background session wait timeout -> SandboxError::Timeout
    let mut stuck = sb.commands().get("sess_stuck").await.unwrap();
    let timeout_err = stuck
        .wait(
            CommandWaitOptions::new()
                .timeout(Duration::from_millis(25))
                .poll_interval(Duration::from_millis(5)),
        )
        .await
        .err()
        .unwrap();
    assert!(timeout_err.is_timeout());

    // Background session wait non-zero with check=true -> SandboxError::CommandExit
    let mut failed = sb.commands().get("sess_fail").await.unwrap();
    let exit_err = failed
        .wait(
            CommandWaitOptions::new()
                .poll_interval(Duration::from_millis(5))
                .check(true),
        )
        .await
        .err()
        .unwrap();
    assert!(exit_err.is_command_exit());
    assert_eq!(exit_err.as_command_exit().unwrap().exit_code, 7);
    assert_eq!(exit_err.as_command_exit().unwrap().command, ["run", ""]);

    // Terminal dimension validation
    assert!(
        sb.terminal()
            .open(TerminalOpenOptions::new().dimensions(0, 24))
            .await
            .is_err()
    );
    assert!(
        sb.terminal()
            .open(TerminalOpenOptions::new().dimensions(80, 0))
            .await
            .is_err()
    );

    // File empty-path validation
    assert!(sb.files().read("   ").await.is_err());
    assert!(sb.files().write("", "x").await.is_err());
    assert!(sb.files().make_dir("").await.is_err());
    assert!(sb.files().rename("", "/b").await.is_err());
    assert!(sb.files().rename("/a", "").await.is_err());

    // Resource validation
    for bad in [
        SandboxResources {
            cpu: Some(f64::NAN),
            ..Default::default()
        },
        SandboxResources {
            cpu: Some(-1.0),
            ..Default::default()
        },
        SandboxResources {
            memory_mb: Some(1024),
            memory_mib: Some(1024),
            ..Default::default()
        },
        SandboxResources {
            disk_gb: Some(10),
            disk_gib: Some(10),
            ..Default::default()
        },
    ] {
        assert!(
            cw.sandboxes()
                .create(SandboxCreateOptions::new().resources(bad))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn streaming_exec_does_not_inherit_unary_timeout() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_stream", EnvironmentState::Running)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(STREAM_EXEC_PATH))
        .respond_with(
            stream(&[
                StreamExecResponse {
                    event: Some(stream_exec_response::Event::Stdout(b"slow-ok".to_vec())),
                    ..Default::default()
                },
                StreamExecResponse {
                    event: Some(stream_exec_response::Event::ExitCode(0)),
                    ..Default::default()
                },
            ])
            .set_delay(Duration::from_millis(180)),
        )
        .mount(&server)
        .await;

    let client = CodewireClient::new(
        ClientConfig::new(server.uri())
            .expect("server URL")
            .with_unary_timeout(Duration::from_millis(80)),
        StaticTokenProvider::new("cw_test_key").expect("token"),
    )
    .expect("client");
    let cw = Codewire::new(client, "org_test").expect("codewire");
    let sb = cw.sandboxes().get("sb_stream").await.expect("get");

    let res = sb
        .commands()
        .run("slow", CommandRunOptions::new().on_stdout(|_| {}))
        .await
        .expect("streaming exec should ignore 80ms unary timeout");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "slow-ok");
}

#[tokio::test]
async fn long_timeout_routes_to_stream_exec_and_ignores_keepalive() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_long", EnvironmentState::Running)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(STREAM_EXEC_PATH))
        .respond_with(stream(&[
            StreamExecResponse {
                event: None,
                ..Default::default()
            },
            StreamExecResponse {
                event: Some(stream_exec_response::Event::Stdout(b"done\n".to_vec())),
                ..Default::default()
            },
            StreamExecResponse {
                event: Some(stream_exec_response::Event::ExitCode(0)),
                ..Default::default()
            },
        ]))
        .expect(1)
        .mount(&server)
        .await;

    let client = CodewireClient::new(
        ClientConfig::new(server.uri()).expect("server URL"),
        StaticTokenProvider::new("cw_test_key").expect("token"),
    )
    .expect("client");
    let cw = Codewire::new(client, "org_test").expect("codewire");
    let sb = cw.sandboxes().get("sb_long").await.expect("get");

    let res = sb
        .commands()
        .run(
            "long-task",
            CommandRunOptions::new().timeout(Duration::from_secs(120)),
        )
        .await
        .expect("long timeout command should route over StreamExec");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "done\n");
}

#[tokio::test]
async fn wait_zero_timeout_max_duration_cursor_guard_and_error_source() {
    use std::error::Error as _;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp("sb_wait", EnvironmentState::Running)))
        .mount(&server)
        .await;

    let status_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let status_cap = Arc::clone(&status_calls);
    Mock::given(method("POST"))
        .and(path(GET_SESSION_PATH))
        .respond_with(move |_req: &Request| {
            let n = status_cap.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (state, exit_code) = if n >= 2 {
                (EnvironmentSessionState::Exited, Some(2))
            } else {
                (EnvironmentSessionState::Running, None)
            };
            unary(&GetSessionResponse {
                session: EnvironmentSession {
                    session_id: "sess_cursor".into(),
                    state: state.into(),
                    command: vec!["job".into()],
                    exit_code,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    let offsets_seen = Arc::new(Mutex::new(Vec::<u64>::new()));
    let offsets_cap = Arc::clone(&offsets_seen);
    let read_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let read_cap = Arc::clone(&read_calls);
    Mock::given(method("POST"))
        .and(path(READ_OUTPUT_PATH))
        .respond_with(move |req: &Request| {
            let decoded = ReadSessionOutputRequest::decode_from_slice(&req.body).unwrap();
            offsets_cap.lock().unwrap().push(decoded.offset);
            let call = read_cap.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                unary(&ReadSessionOutputResponse {
                    chunks: vec![EnvironmentSessionOutputChunk {
                        offset: 0,
                        next_offset: 5,
                        stream: EnvironmentSessionOutputStream::Stdout.into(),
                        data: b"first".to_vec(),
                        ..Default::default()
                    }],
                    next_offset: 5,
                    eof: true,
                    ..Default::default()
                })
            } else {
                // Return next_offset=0 on an empty page; cursor must stay at 5.
                unary(&ReadSessionOutputResponse {
                    next_offset: 0,
                    eof: true,
                    ..Default::default()
                })
            }
        })
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let sb = cw.sandboxes().get("sb_wait").await.unwrap();
    let mut handle = sb.commands().get("sess_cursor").await.unwrap();

    // Zero timeout must fail with InvalidArgument, not Timeout.
    let zero_err = handle
        .wait(CommandWaitOptions::new().timeout(Duration::ZERO))
        .await
        .err()
        .unwrap();
    assert_eq!(zero_err.code(), Some(ErrorCode::InvalidArgument));
    assert!(!zero_err.is_timeout());

    // Duration::MAX must not overflow Instant::now() + t; also checks cursor guard & #[source].
    let err = handle
        .wait(
            CommandWaitOptions::new()
                .timeout(Duration::MAX)
                .poll_interval(Duration::from_millis(5))
                .check(true),
        )
        .await
        .err()
        .unwrap();
    assert!(err.is_command_exit());
    let source = err
        .source()
        .expect("CommandExit variant must expose #[source]");
    assert_eq!(source.to_string(), "command exited with status 2: first");

    let seen = offsets_seen.lock().unwrap().clone();
    assert!(seen.len() >= 3, "expected multiple polls, got {seen:?}");
    assert_eq!(seen[0], 0);
    assert!(
        seen[1..].iter().all(|&offset| offset == 5),
        "cursor must never rewind on next_offset=0 page: {seen:?}"
    );
}

#[tokio::test]
async fn sandbox_create_skips_get_environment_when_already_running() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(CREATE_ENV_PATH))
        .respond_with(unary(&CreateEnvironmentResponse {
            environment: Some(env_msg("sb_instant", EnvironmentState::Running, &[])).into(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(GET_ENV_PATH))
        .respond_with(unary(&get_env_resp(
            "sb_instant",
            EnvironmentState::Running,
        )))
        .expect(0)
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let sb = cw
        .sandboxes()
        .create(SandboxCreateOptions::new().image("workspace"))
        .await
        .expect("create already-running sandbox");
    assert_eq!(sb.id(), "sb_instant");
    assert_eq!(sb.state(), Some(EnvironmentState::Running));
}

#[tokio::test]
async fn sandbox_create_and_exec_fast_path_fallback_and_confidential_refusal() {
    // 1. Happy single-RTT CreateAndExec path (RPC deadline includes wait_timeout + command timeout + 5s buffer).
    let server = MockServer::start().await;
    let seen_req = Arc::new(Mutex::new(None::<CreateAndExecRequest>));
    let seen_timeouts = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_req_clone = Arc::clone(&seen_req);
    let seen_timeouts_clone = Arc::clone(&seen_timeouts);
    Mock::given(method("POST"))
        .and(path(CREATE_AND_EXEC_PATH))
        .respond_with(move |req: &Request| {
            let decoded = CreateAndExecRequest::decode_from_slice(&req.body)
                .expect("decode CreateAndExecRequest");
            *seen_req_clone.lock().unwrap() = Some(decoded);
            let timeout_hdr = req
                .headers
                .get("connect-timeout-ms")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            seen_timeouts_clone.lock().unwrap().push(timeout_hdr);
            unary(&CreateAndExecResponse {
                create: Some(CreateEnvironmentResponse {
                    environment: Some(env_msg("sb_cae_1", EnvironmentState::Running, &[])).into(),
                    ..Default::default()
                })
                .into(),
                exec: Some(ExecResponse {
                    exit_code: 0,
                    stdout: b"cae-ok\n".to_vec(),
                    stderr: Vec::new(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            })
        })
        .expect(3)
        .mount(&server)
        .await;

    let cw = test_codewire(&server);
    let streamed = Arc::new(Mutex::new(String::new()));
    let streamed_clone = Arc::clone(&streamed);
    let outcome = cw
        .sandboxes()
        .create_and_exec(
            "echo cae-ok",
            SandboxCreateOptions::new().image("python:3.12-slim"),
            CommandRunOptions::new()
                .cwd("/workspace/app")
                .env("GREETING", "hi")
                .timeout(Duration::from_secs(20))
                .user("root")
                .on_stdout(move |chunk| streamed_clone.lock().unwrap().push_str(chunk)),
        )
        .await
        .expect("create_and_exec happy path");
    assert_eq!(outcome.sandbox.id(), "sb_cae_1");
    assert_eq!(outcome.result.exit_code, 0);
    assert_eq!(outcome.result.stdout, "cae-ok\n");
    assert_eq!(*streamed.lock().unwrap(), "cae-ok\n");

    let req = seen_req.lock().unwrap().clone().expect("seen request");
    let cmd = req.initial_command.into_option().expect("initial_command");
    assert_eq!(cmd.command, vec!["/bin/sh", "-c", "echo cae-ok"]);
    assert_eq!(cmd.working_dir, "/workspace/app");
    assert_eq!(cmd.env.get("GREETING").map(String::as_str), Some("hi"));
    assert_eq!(cmd.user, "root");
    assert_eq!(
        Duration::try_from(cmd.timeout.into_option().unwrap()).unwrap(),
        Duration::from_secs(20)
    );

    // Custom wait_timeout + explicit command timeout -> 60s + 20s + 5s = 85s.
    cw.sandboxes()
        .create_and_exec(
            "echo custom-wait",
            SandboxCreateOptions::new()
                .image("alpine")
                .wait_timeout(Duration::from_secs(60)),
            CommandRunOptions::new().timeout(Duration::from_secs(20)),
        )
        .await
        .expect("create_and_exec custom wait_timeout");

    // Omitted command timeout -> default wait_timeout (300s) + default exec timeout (600s) + 5s = 905s.
    cw.sandboxes()
        .create_and_exec(
            "echo default-timeouts",
            SandboxCreateOptions::new().image("alpine"),
            CommandRunOptions::new(),
        )
        .await
        .expect("create_and_exec default timeouts");

    assert_eq!(
        *seen_timeouts.lock().unwrap(),
        vec![
            Some("325000".to_owned()),
            Some("85000".to_owned()),
            Some("905000".to_owned()),
        ]
    );

    // 2. Older server UNIMPLEMENTED cleanly falls back to CreateEnvironment + Exec.
    let fallback_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(CREATE_AND_EXEC_PATH))
        .respond_with(connect_error(ConnectError::unimplemented(
            "CreateAndExec is not implemented",
        )))
        .expect(1)
        .mount(&fallback_server)
        .await;
    Mock::given(method("POST"))
        .and(path(CREATE_ENV_PATH))
        .respond_with(unary(&CreateEnvironmentResponse {
            environment: Some(env_msg("sb_fallback", EnvironmentState::Running, &[])).into(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&fallback_server)
        .await;
    Mock::given(method("POST"))
        .and(path(EXEC_PATH))
        .respond_with(unary(&ExecResponse {
            exit_code: 0,
            stdout: b"fallback-ok".to_vec(),
            stderr: Vec::new(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&fallback_server)
        .await;

    let fallback_cw = test_codewire(&fallback_server);
    let fallback = fallback_cw
        .sandboxes()
        .create_and_exec(
            ["uname", "-a"],
            SandboxCreateOptions::new().image("alpine"),
            CommandRunOptions::new().user("root"),
        )
        .await
        .expect("create_and_exec fallback");
    assert_eq!(fallback.sandbox.id(), "sb_fallback");
    assert_eq!(fallback.result.stdout, "fallback-ok");

    // 3. Confidential refusal (FailedPrecondition) fails closed without falling back.
    let conf_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(CREATE_AND_EXEC_PATH))
        .respond_with(connect_error(ConnectError::failed_precondition(
            "control-plane exec is disabled for confidential sandboxes",
        )))
        .expect(1)
        .mount(&conf_server)
        .await;
    Mock::given(method("POST"))
        .and(path(CREATE_ENV_PATH))
        .respond_with(unary(&CreateEnvironmentResponse::default()))
        .expect(0)
        .mount(&conf_server)
        .await;

    let conf_cw = test_codewire(&conf_server);
    let err = conf_cw
        .sandboxes()
        .create_and_exec(
            "echo no",
            SandboxCreateOptions {
                isolation_tier: Some(IsolationTier::Confidential),
                ..SandboxCreateOptions::new()
            },
            CommandRunOptions::new(),
        )
        .await
        .err()
        .expect("confidential refusal must fail");
    assert_eq!(err.code(), Some(ErrorCode::FailedPrecondition));

    // 4. Stdin and empty command fail before transport.
    let stdin_err = conf_cw
        .sandboxes()
        .create_and_exec(
            "cat",
            SandboxCreateOptions::new(),
            CommandRunOptions::new().stdin(b"hello".to_vec()),
        )
        .await
        .err()
        .expect("stdin rejected");
    assert_eq!(stdin_err.code(), Some(ErrorCode::InvalidArgument));
}
