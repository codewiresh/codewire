use buffa::Message as _;
use buffa_types::google::protobuf::Duration as ProtoDuration;
use wiremock::matchers::{body_bytes, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::{
    AccessProfile, ClientConfig, CreateEnvironmentResponse, DownloadFileResponse, FileEntry,
    GetAccessProfileRequest, GetAccessProfileResponse, GetEnvironmentResponse, MkdirResponse,
    ProjectSpec, RemoveResponse, StatFileResponse, UploadFilePartResponse, UploadFileResponse,
    WriteFilesResponse, get_access_profile_request,
};

const CREATE_ENVIRONMENT_PATH: &str = "/codewire.v1.EnvironmentService/CreateEnvironment";
const GET_ENVIRONMENT_PATH: &str = "/codewire.v1.EnvironmentService/GetEnvironment";
const GET_ACCESS_PROFILE_PATH: &str = "/codewire.v1.AccessProfileService/GetAccessProfile";
const EXEC_PATH: &str = "/codewire.v1.ExecService/Exec";
const DOWNLOAD_FILE_PATH: &str = "/codewire.v1.FileService/DownloadFile";
const UPLOAD_FILE_PATH: &str = "/codewire.v1.FileService/UploadFile";
const STAT_FILE_PATH: &str = "/codewire.v1.FileService/StatFile";
const WRITE_FILES_PATH: &str = "/codewire.v1.FileService/WriteFiles";

fn map_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    }
}

fn codewire(server: &MockServer) -> Codewire {
    Codewire::from_options_with_env(
        &CodewireOptions::new()
            .api_key("test-key")
            .organization_id("org_test")
            .client_config(ClientConfig::new(server.uri()).expect("server URL")),
        map_env(&[]),
    )
    .expect("client")
}

fn user_token_codewire(server: &MockServer) -> Codewire {
    Codewire::from_options_with_env(
        &CodewireOptions::new()
            .jwt_token("test-user-token")
            .organization_id("org_test")
            .client_config(ClientConfig::new(server.uri()).expect("server URL")),
        map_env(&[]),
    )
    .expect("user-token client")
}

fn unary(message: &impl buffa::Message) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/proto")
        .set_body_bytes(message.encode_to_vec())
}

/// A Connect server stream: each message enveloped, then the end-of-stream frame.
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

fn environment(state: EnvironmentState) -> GetEnvironmentResponse {
    GetEnvironmentResponse {
        environment: Environment {
            id: "env_test".into(),
            org_id: "org_test".into(),
            state: state.into(),
            ..Default::default()
        }
        .into(),
        poll_interval: ProtoDuration::from(Duration::from_millis(1)).into(),
        ..Default::default()
    }
}

#[test]
fn settings_follow_auth_policy_precedence_warnings_and_redaction() {
    // Neither credential set refuses and names both variables.
    let missing = settings::resolve_settings(&CodewireOptions::new(), map_env(&[]))
        .expect_err("no credentials");
    assert_eq!(missing.code(), ErrorCode::Unauthenticated);
    assert!(
        missing.to_string().contains(CODEWIRE_API_KEY_ENV),
        "{missing}"
    );
    assert!(
        missing.to_string().contains(CODEWIRE_JWT_TOKEN_ENV),
        "{missing}"
    );

    // User token with no organization refuses naming CODEWIRE_ORGANIZATION_ID.
    let no_org = settings::resolve_settings(
        &CodewireOptions::new(),
        map_env(&[(CODEWIRE_JWT_TOKEN_ENV, "tok-secret")]),
    )
    .expect_err("user token needs org");
    assert_eq!(no_org.code(), ErrorCode::InvalidArgument);
    assert!(
        no_org.to_string().contains(CODEWIRE_ORGANIZATION_ID_ENV),
        "{no_org}"
    );
    assert!(!no_org.to_string().contains("tok-secret"));

    // User token with CODEWIRE_ORGANIZATION_ID and CODEWIRE_ORG_ID alias.
    let from_org_id = settings::resolve_settings(
        &CodewireOptions::new(),
        map_env(&[
            (CODEWIRE_JWT_TOKEN_ENV, "tok-secret"),
            (CODEWIRE_ORG_ID_ENV, "org_alias"),
        ]),
    )
    .expect("org alias");
    assert_eq!(from_org_id.credential, CredentialKind::UserToken);
    assert_eq!(from_org_id.organization_id, "org_alias");
    assert!(from_org_id.warnings.is_empty());

    let canonical_wins = settings::resolve_settings(
        &CodewireOptions::new(),
        map_env(&[
            (CODEWIRE_JWT_TOKEN_ENV, "tok-secret"),
            (CODEWIRE_ORGANIZATION_ID_ENV, "org_canonical"),
            (CODEWIRE_ORG_ID_ENV, "org_alias"),
        ]),
    )
    .expect("canonical org");
    assert_eq!(canonical_wins.organization_id, "org_canonical");

    // Key and token in the same source: API key wins.
    let same_source = settings::resolve_settings(
        &CodewireOptions::new(),
        map_env(&[
            (CODEWIRE_API_KEY_ENV, "cw_secret"),
            (CODEWIRE_JWT_TOKEN_ENV, "tok-secret"),
            (CODEWIRE_ORGANIZATION_ID_ENV, "org_1"),
        ]),
    )
    .expect("same source");
    assert_eq!(same_source.credential, CredentialKind::ApiKey);
    assert_eq!(same_source.bearer, "cw_secret");
    assert!(same_source.warnings.is_empty());

    // Token in code beats API key in environment; ignored key and org fallback are warned without values.
    let code_token = CodewireOptions::new().jwt_token("tok-code-secret");
    let resolved = settings::resolve_settings(
        &code_token,
        map_env(&[
            (CODEWIRE_API_KEY_ENV, "cw_env_secret"),
            (CODEWIRE_ORGANIZATION_ID_ENV, "org_env"),
            (crate::CODEWIRE_SERVER_URL_ENV, "https://selfhosted.example"),
        ]),
    )
    .expect("code token beats env key");
    assert_eq!(resolved.credential, CredentialKind::UserToken);
    assert_eq!(resolved.bearer, "tok-code-secret");
    assert_eq!(resolved.organization_id, "org_env");
    assert_eq!(
        resolved.config.server_url().as_str(),
        "https://selfhosted.example/"
    );
    assert_eq!(resolved.warnings.len(), 2);
    assert!(resolved.warnings[0].contains(CODEWIRE_API_KEY_ENV));
    assert!(resolved.warnings[1].contains(CODEWIRE_ORGANIZATION_ID_ENV));
    for warning in &resolved.warnings {
        assert!(!warning.contains("cw_env_secret"));
        assert!(!warning.contains("tok-code-secret"));
    }

    // Identical credential kind and value in code and environment emits no warning.
    let identical_key = settings::resolve_settings(
        &CodewireOptions::new().api_key("cw_same_secret"),
        map_env(&[(CODEWIRE_API_KEY_ENV, "cw_same_secret")]),
    )
    .expect("identical key");
    assert_eq!(identical_key.credential, CredentialKind::ApiKey);
    assert_eq!(identical_key.bearer, "cw_same_secret");
    assert!(
        identical_key.warnings.is_empty(),
        "unexpected warnings for identical key: {:?}",
        identical_key.warnings
    );

    let differing_key = settings::resolve_settings(
        &CodewireOptions::new().api_key("cw_code_secret"),
        map_env(&[(CODEWIRE_API_KEY_ENV, "cw_env_secret")]),
    )
    .expect("differing key");
    assert_eq!(differing_key.bearer, "cw_code_secret");
    assert_eq!(
        differing_key.warnings,
        vec![
            "codewire: ignored CODEWIRE_API_KEY in the environment: the credential comes from code"
        ]
    );

    let identical_token = settings::resolve_settings(
        &CodewireOptions::new()
            .jwt_token("tok-same-secret")
            .organization_id("org_code"),
        map_env(&[
            (CODEWIRE_JWT_TOKEN_ENV, "tok-same-secret"),
            (CODEWIRE_ORGANIZATION_ID_ENV, "org_code"),
        ]),
    )
    .expect("identical token");
    assert_eq!(identical_token.credential, CredentialKind::UserToken);
    assert_eq!(identical_token.bearer, "tok-same-secret");
    assert!(
        identical_token.warnings.is_empty(),
        "unexpected warnings for identical token: {:?}",
        identical_token.warnings
    );

    // Same raw value under a different credential kind still warns without leaking the value.
    let different_kind = settings::resolve_settings(
        &CodewireOptions::new()
            .jwt_token("shared-raw-secret")
            .organization_id("org_code"),
        map_env(&[(CODEWIRE_API_KEY_ENV, "shared-raw-secret")]),
    )
    .expect("different credential kind");
    assert_eq!(
        different_kind.warnings,
        vec![
            "codewire: ignored CODEWIRE_API_KEY in the environment: the credential comes from code"
        ]
    );

    // Debug never leaks secrets.
    let debug_options = format!("{code_token:?}");
    assert!(
        !debug_options.contains("tok-code-secret"),
        "{debug_options}"
    );
    let debug_resolved = format!("{resolved:?}");
    assert!(
        !debug_resolved.contains("tok-code-secret"),
        "{debug_resolved}"
    );
}

#[tokio::test]
async fn api_key_without_org_refuses_org_calls_before_sending() {
    let server = MockServer::start().await;
    let client = Codewire::from_options_with_env(
        &CodewireOptions::new()
            .api_key("cw_secret")
            .client_config(ClientConfig::new(server.uri()).expect("server URL")),
        map_env(&[]),
    )
    .expect("api key client without org");
    assert_eq!(client.credential_kind(), Some(CredentialKind::ApiKey));
    assert_eq!(client.org_id(), "");
    assert!(!format!("{client:?}").contains("cw_secret"));

    let err = client
        .create_environment(CreateEnvironmentRequest::default())
        .await
        .err()
        .expect("missing org refuses");
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(
        err.to_string().contains(CODEWIRE_ORGANIZATION_ID_ENV),
        "{err}"
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty(),
        "no request sent when organization is missing"
    );
}

#[tokio::test]
async fn create_environment_with_profile_resolves_revision_and_refuses_invalid_callers() {
    let server = MockServer::start().await;

    // 1. API key is refused before any request and names user token.
    let api_err = codewire(&server)
        .create_environment_with_profile(CreateEnvironmentRequest::default(), "work", true)
        .await
        .err()
        .expect("api key refused");
    assert_eq!(api_err.code(), ErrorCode::PermissionDenied);
    assert!(
        api_err.to_string().contains(CODEWIRE_JWT_TOKEN_ENV),
        "{api_err}"
    );
    assert!(api_err.to_string().contains("cw auth token"), "{api_err}");

    // 2. Missing confirmation is refused before any request.
    let unconfirmed = user_token_codewire(&server)
        .create_environment_with_profile(CreateEnvironmentRequest::default(), "work", false)
        .await
        .err()
        .expect("confirmation required");
    assert_eq!(unconfirmed.code(), ErrorCode::FailedPrecondition);
    assert!(
        unconfirmed
            .to_string()
            .contains("confirm_personal_credentials"),
        "{unconfirmed}"
    );

    // 3. local: placement is refused before any request.
    let local_err = user_token_codewire(&server)
        .create_environment_with_profile(CreateEnvironmentRequest::default(), "local:work", true)
        .await
        .err()
        .expect("local refused");
    assert_eq!(local_err.code(), ErrorCode::InvalidArgument);

    // 4. Conflicting profile and expected_profile_revision is refused before any request.
    let conflict = user_token_codewire(&server)
        .create_environment_with_profile(
            CreateEnvironmentRequest {
                expected_profile_revision: Some(2),
                ..Default::default()
            },
            "work",
            true,
        )
        .await
        .err()
        .expect("conflict refused");
    assert_eq!(conflict.code(), ErrorCode::InvalidArgument);
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty(),
        "all refusals happen before any request"
    );

    // 5. User token with confirmation resolves the profile revision and pins platform:id:<id>.
    let expected_get = GetAccessProfileRequest {
        selector: Some(get_access_profile_request::Selector::Name("work".into())),
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(GET_ACCESS_PROFILE_PATH))
        .and(header("authorization", "Bearer test-user-token"))
        .and(body_bytes(expected_get.encode_to_vec()))
        .respond_with(unary(&GetAccessProfileResponse {
            access_profile: AccessProfile {
                id: "11111111-1111-1111-1111-111111111111".into(),
                name: "work".into(),
                revision: 7,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;

    let expected_create = CreateEnvironmentRequest {
        org_id: "org_test".into(),
        name: Some("agent".into()),
        project_spec: ProjectSpec {
            schema_version: 1,
            image: "workspace".into(),
            credentials: ProjectCredentialBinding {
                profile: "platform:id:11111111-1111-1111-1111-111111111111".into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into(),
        expected_profile_revision: Some(7),
        confirm_personal_credentials: true,
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(CREATE_ENVIRONMENT_PATH))
        .and(header("authorization", "Bearer test-user-token"))
        .and(body_bytes(expected_create.encode_to_vec()))
        .respond_with(unary(&CreateEnvironmentResponse {
            environment: Environment {
                id: "env_bound".into(),
                org_id: "org_test".into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;

    let handle = user_token_codewire(&server)
        .create_environment_with_profile(
            CreateEnvironmentRequest {
                name: Some("agent".into()),
                project_spec: ProjectSpec {
                    schema_version: 1,
                    image: "workspace".into(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            },
            "work",
            true,
        )
        .await
        .expect("bound create");
    assert_eq!(handle.id(), "env_bound");
}

#[tokio::test]
async fn create_fills_the_organization_and_returns_a_handle() {
    let server = MockServer::start().await;
    let expected = CreateEnvironmentRequest {
        org_id: "org_test".into(),
        name: Some("sdk".into()),
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(CREATE_ENVIRONMENT_PATH))
        .and(header("authorization", "Bearer test-key"))
        .and(body_bytes(expected.encode_to_vec()))
        .respond_with(unary(&CreateEnvironmentResponse {
            environment: Environment {
                id: "env_test".into(),
                org_id: "org_test".into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;

    let handle = codewire(&server)
        .create_environment(CreateEnvironmentRequest {
            name: Some("sdk".into()),
            ..Default::default()
        })
        .await
        .expect("create");
    assert_eq!(handle.id(), "env_test");
}

#[tokio::test]
async fn wait_ready_polls_until_running() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Starting)))
        .up_to_n_times(2)
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .expect(1)
        .mount(&server)
        .await;

    let mut handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    let ready = handle.wait_ready().await.expect("ready");
    assert_eq!(ready.state.as_known(), Some(EnvironmentState::Running));
}

#[tokio::test]
async fn wait_ready_stops_at_a_failed_environment_with_its_reason() {
    let server = MockServer::start().await;
    let mut failed = environment(EnvironmentState::Error);
    if let Some(environment) = failed.environment.as_option_mut() {
        environment.error_reason = "no capacity in the region".into();
    }
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&failed))
        .mount(&server)
        .await;

    let mut handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    let error = handle.wait_ready().await.expect_err("failed");
    assert_eq!(error.code(), ErrorCode::FailedPrecondition);
    assert!(
        error.to_string().contains("no capacity in the region"),
        "{error}"
    );
}

#[tokio::test]
async fn exec_fills_both_ids() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .mount(&server)
        .await;
    let expected = ExecRequest {
        org_id: "org_test".into(),
        environment_id: "env_test".into(),
        command: vec!["uname".into(), "-a".into()],
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(EXEC_PATH))
        .and(body_bytes(expected.encode_to_vec()))
        .respond_with(unary(&ExecResponse {
            stdout: b"Linux\n".to_vec(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;

    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    let output = handle
        .exec(ExecRequest {
            command: vec!["uname".into(), "-a".into()],
            ..Default::default()
        })
        .await
        .expect("exec");
    assert_eq!(output.stdout, b"Linux\n");
}

fn info(size: i64) -> DownloadFileResponse {
    DownloadFileResponse {
        payload: Some(download_file_response::Payload::Info(Box::new(FileEntry {
            size,
            ..Default::default()
        }))),
        ..Default::default()
    }
}

fn chunk(data: &[u8]) -> DownloadFileResponse {
    DownloadFileResponse {
        payload: Some(download_file_response::Payload::Chunk(data.to_vec())),
        ..Default::default()
    }
}

/// Serves `frames` as the download of /workspace/greeting.txt, and returns
/// the result of downloading it.
async fn download(frames: &[DownloadFileResponse]) -> Result<Vec<u8>, ClientError> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(DOWNLOAD_FILE_PATH))
        .respond_with(stream(frames))
        .expect(1)
        .mount(&server)
        .await;
    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    handle.download("/workspace/greeting.txt").await
}

#[tokio::test]
async fn download_joins_the_chunks_after_the_file_info() {
    let contents = download(&[info(12), chunk(b"hello, "), chunk(b"world")])
        .await
        .expect("download");
    assert_eq!(contents, b"hello, world");
}

#[tokio::test]
async fn a_download_shorter_than_its_size_is_data_loss() {
    let error = download(&[info(20), chunk(b"hello, "), chunk(b"world")])
        .await
        .expect_err("short");
    assert_eq!(error.code(), ErrorCode::DataLoss);
    assert!(error.to_string().contains("12 of 20 bytes"), "{error}");
}

#[tokio::test]
async fn a_download_longer_than_its_size_is_data_loss() {
    let error = download(&[info(5), chunk(b"hello, "), chunk(b"world")])
        .await
        .expect_err("long");
    assert_eq!(error.code(), ErrorCode::DataLoss);
    assert!(
        error.to_string().contains("more than the 5 bytes"),
        "{error}"
    );
}

#[tokio::test]
async fn a_download_without_file_information_is_refused() {
    let error = download(&[chunk(b"hello")]).await.expect_err("no info");
    assert_eq!(error.code(), ErrorCode::Internal);
    let error = download(&[]).await.expect_err("empty");
    assert_eq!(error.code(), ErrorCode::Internal);
}

/// The messages in a Connect stream body, after its envelopes.
fn frames(mut body: &[u8]) -> Vec<UploadFileRequest> {
    let mut messages = Vec::new();
    while body.len() >= 5 {
        let length = u32::from_be_bytes(body[1..5].try_into().expect("length")) as usize;
        let (frame, rest) = body[5..].split_at(length);
        if body[0] & 0x02 == 0 {
            messages.push(UploadFileRequest::decode(&mut &frame[..]).expect("upload frame"));
        }
        body = rest;
    }
    messages
}

#[tokio::test]
async fn upload_sends_the_header_then_the_contents_in_chunks() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(UPLOAD_FILE_PATH))
        .respond_with(stream(&[UploadFileResponse::default()]))
        .expect(1)
        .mount(&server)
        .await;

    let contents: Vec<u8> = (0..UPLOAD_CHUNK + 10).map(|byte| byte as u8).collect();
    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    handle
        .upload("/workspace/data.bin", contents.clone())
        .await
        .expect("upload");

    let requests = server.received_requests().await.expect("recorded");
    let upload = requests
        .iter()
        .find(|request| request.url.path() == UPLOAD_FILE_PATH)
        .expect("upload request");
    let sent = frames(&upload.body);
    let Some(upload_file_request::Payload::Header(header)) = &sent[0].payload else {
        panic!("the first frame is not the header: {:?}", sent[0]);
    };
    assert_eq!(
        (
            header.org_id.as_str(),
            header.environment_id.as_str(),
            header.path.as_str()
        ),
        ("org_test", "env_test", "/workspace/data.bin")
    );
    let chunks: Vec<&[u8]> = sent[1..]
        .iter()
        .map(|frame| match &frame.payload {
            Some(upload_file_request::Payload::Chunk(chunk)) => chunk.as_slice(),
            other => panic!("not a chunk: {other:?}"),
        })
        .collect();
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), UPLOAD_CHUNK);
    assert_eq!(chunks.concat(), contents);
}

/// A Connect unary error as the platform renders it.
fn connect_error(error: connectrpc::ConnectError) -> ResponseTemplate {
    ResponseTemplate::new(error.http_status().as_u16())
        .insert_header("content-type", "application/json")
        .set_body_bytes(error.to_json())
}

/// A `not_found` whose ErrorInfo names `reason`, or with no ErrorInfo.
fn not_found_with_reason(message: &str, reason: Option<&str>) -> connectrpc::ConnectError {
    let error = connectrpc::ConnectError::not_found(message);
    match reason {
        Some(reason) => error.with_detail(connectrpc::ErrorDetail::from_message(
            "google.rpc.ErrorInfo",
            &codewire_proto::google::rpc::ErrorInfo {
                reason: reason.into(),
                ..Default::default()
            },
        )),
        None => error,
    }
}

/// Answers StatFile for env_test in org_test: `/workspace/f.txt` is a
/// 5-byte file, `/workspace/missing` is a missing file, `no-org` and
/// `other-reason` are not found for another cause, anything else is refused.
async fn stat_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .mount(&server)
        .await;
    let request = |file: &str| StatFileRequest {
        org_id: "org_test".into(),
        environment_id: "env_test".into(),
        path: file.into(),
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(STAT_FILE_PATH))
        .and(body_bytes(request("/workspace/f.txt").encode_to_vec()))
        .respond_with(unary(&StatFileResponse {
            entry: FileEntry {
                name: "f.txt".into(),
                size: 5,
                mode: 0o100644,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }))
        .mount(&server)
        .await;
    for (file, error) in [
        (
            "/workspace/missing",
            not_found_with_reason("file not found", Some("FILE_NOT_FOUND")),
        ),
        (
            "/workspace/no-org",
            not_found_with_reason("organization not found", None),
        ),
        (
            "/workspace/other-reason",
            not_found_with_reason("environment not found", Some("ENVIRONMENT_NOT_FOUND")),
        ),
    ] {
        Mock::given(method("POST"))
            .and(path(STAT_FILE_PATH))
            .and(body_bytes(request(file).encode_to_vec()))
            .respond_with(connect_error(error))
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path(STAT_FILE_PATH))
        .respond_with(connect_error(connectrpc::ConnectError::invalid_argument(
            "file path is invalid or denied",
        )))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn stat_file_fills_both_ids_and_returns_the_entry() {
    let server = stat_server().await;
    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    let entry = handle.stat_file("/workspace/f.txt").await.expect("stat");
    assert_eq!(
        (entry.name.as_str(), entry.size, entry.mode),
        ("f.txt", 5, 0o100644)
    );
    let missing = handle
        .stat_file("/workspace/missing")
        .await
        .expect_err("missing");
    assert_eq!(missing.code(), ErrorCode::NotFound);
    assert_eq!(missing.reason(), Some("FILE_NOT_FOUND"));
}

#[tokio::test]
async fn file_exists_is_false_only_for_a_missing_file() {
    let server = stat_server().await;
    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    assert!(
        handle
            .file_exists("/workspace/f.txt")
            .await
            .expect("exists")
    );
    assert!(
        !handle
            .file_exists("/workspace/missing")
            .await
            .expect("missing")
    );
    for (file, code) in [
        ("/etc/passwd", ErrorCode::InvalidArgument),
        ("/workspace/no-org", ErrorCode::NotFound),
        ("/workspace/other-reason", ErrorCode::NotFound),
    ] {
        let refused = handle
            .file_exists(file)
            .await
            .expect_err("only a missing file is false");
        assert_eq!(refused.code(), code, "{file}");
    }
}

#[tokio::test]
async fn write_files_sends_every_file_in_one_call_and_returns_them_in_order() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .mount(&server)
        .await;
    let files = [
        ("/workspace/proj/a.txt", b"alpha".to_vec()),
        ("/workspace/proj/src/b.txt", b"bravo!".to_vec()),
        ("/workspace/f.txt", Vec::new()),
    ];
    let request = WriteFilesRequest {
        org_id: "org_test".into(),
        environment_id: "env_test".into(),
        files: files
            .iter()
            .map(|(path, content)| WriteFile {
                path: (*path).into(),
                content: content.clone(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let written = files
        .iter()
        .map(|(path, content)| UploadFileResponse {
            path: (*path).into(),
            size: i64::try_from(content.len()).unwrap(),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    Mock::given(method("POST"))
        .and(path(WRITE_FILES_PATH))
        .and(body_bytes(request.encode_to_vec()))
        .respond_with(unary(&WriteFilesResponse {
            files: written.clone(),
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(WRITE_FILES_PATH))
        .respond_with(connect_error(connectrpc::ConnectError::invalid_argument(
            "validation failed",
        )))
        .mount(&server)
        .await;
    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");

    assert_eq!(handle.write_files(files).await.expect("write"), written);
    // A batch the server refuses reaches the caller as one refused call.
    let many = (0..1001).map(|index| (format!("/workspace/{index}.txt"), Vec::new()));
    let refused = handle.write_files(many).await.expect_err("refused");
    assert_eq!(refused.code(), ErrorCode::InvalidArgument);
    let calls = server
        .received_requests()
        .await
        .expect("recorded")
        .into_iter()
        .filter(|request| request.url.path() == WRITE_FILES_PATH)
        .map(|request| WriteFilesRequest::decode(&mut request.body.as_slice()).expect("decode"))
        .map(|request| request.files.len())
        .collect::<Vec<_>>();
    assert_eq!(calls, [3, 1001]);
}

#[tokio::test]
async fn mkdir_remove_and_multipart_upload_use_typed_rpcs() {
    use std::sync::{Arc, Mutex};

    const MKDIR_PATH: &str = "/codewire.v1.FileService/Mkdir";
    const REMOVE_PATH: &str = "/codewire.v1.FileService/Remove";
    const UPLOAD_PART_PATH: &str = "/codewire.v1.FileService/UploadFilePart";

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(GET_ENVIRONMENT_PATH))
        .respond_with(unary(&environment(EnvironmentState::Running)))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(MKDIR_PATH))
        .respond_with(|req: &wiremock::Request| {
            let decoded = MkdirRequest::decode(&mut req.body.as_slice()).expect("decode mkdir");
            unary(&MkdirResponse {
                path: decoded.path,
                ..Default::default()
            })
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(REMOVE_PATH))
        .respond_with(unary(&RemoveResponse::default()))
        .mount(&server)
        .await;

    struct RecordedPart {
        offset: i64,
        finish: bool,
        bytes: Vec<u8>,
    }
    let parts_seen: Arc<Mutex<Vec<RecordedPart>>> = Arc::default();
    let parts_mock = Arc::clone(&parts_seen);
    Mock::given(method("POST"))
        .and(path(UPLOAD_PART_PATH))
        .respond_with(move |req: &wiremock::Request| {
            let mut cursor = req.body.as_slice();
            let mut header = None;
            let mut bytes = Vec::new();
            while cursor.len() >= 5 {
                let len = u32::from_be_bytes([cursor[1], cursor[2], cursor[3], cursor[4]]) as usize;
                let frame = &cursor[5..5 + len];
                cursor = &cursor[5 + len..];
                let msg = UploadFilePartRequest::decode(&mut &*frame).expect("decode part frame");
                match msg.payload {
                    Some(upload_file_part_request::Payload::Header(h)) => header = Some(*h),
                    Some(upload_file_part_request::Payload::Chunk(c)) => {
                        bytes.extend_from_slice(&c)
                    }
                    None => {}
                }
            }
            let h = header.expect("part header");
            let total = h.offset + i64::try_from(bytes.len()).unwrap();
            parts_mock.lock().unwrap().push(RecordedPart {
                offset: h.offset,
                finish: h.finish,
                bytes,
            });
            stream(&[UploadFilePartResponse {
                path: h.path,
                upload_id: h.upload_id,
                size: total,
                finished: h.finish,
                ..Default::default()
            }])
        })
        .mount(&server)
        .await;

    let handle = codewire(&server)
        .environment("env_test")
        .await
        .expect("get");
    assert_eq!(
        handle.mkdir("/tmp/nested/dir", true, 0o750).await.unwrap(),
        "/tmp/nested/dir"
    );
    handle.remove("/tmp/nested", true, true).await.unwrap();

    assert_eq!(UPLOAD_PART_BYTES, 64 * 1024 * 1024);
    let payload: Vec<u8> = (0..2600).map(|i| ((i * 17 + 9) & 0xff) as u8).collect();
    handle
        .upload_with_part_bytes("/tmp/big.bin".into(), Bytes::from(payload.clone()), 1024)
        .await
        .expect("multipart upload");
    let parts = parts_seen.lock().unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].offset, 0);
    assert!(!parts[0].finish);
    assert_eq!(parts[1].offset, 1024);
    assert!(!parts[1].finish);
    assert_eq!(parts[2].offset, 2048);
    assert!(parts[2].finish);
    let reassembled: Vec<u8> = parts.iter().flat_map(|p| p.bytes.iter().copied()).collect();
    assert_eq!(reassembled, payload);
}
