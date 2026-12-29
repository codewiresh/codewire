use std::time::Duration;

use buffa::Message as _;
use codewire_proto::codewire::v1::{
    CopyFileCompleted, CopyFilePhase, CopyFileProgress, CopyFileRequest, CopyFileResponse,
    copy_file_response,
};
use futures::stream;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::environment_client::EnvironmentClient;
use crate::output::{Capabilities, OutputMode, TerminalFacts};

fn piped_caps() -> Capabilities {
    let facts = TerminalFacts {
        stdin_tty: false,
        stdout_tty: false,
        stderr_tty: false,
        columns: Some(80),
        rows: None,
    };
    Capabilities::detect(OutputMode::Text, &facts, &crate::config::MapEnv::default())
}

fn connect_envelope(message: &impl buffa::Message) -> Vec<u8> {
    let payload = message.encode_to_vec();
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0); // uncompressed data frame
    frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn connect_end_stream() -> Vec<u8> {
    let body = b"{}";
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(0x02); // end-stream frame
    frame.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

#[tokio::test]
async fn consume_copy_stream_renders_plain_progress_and_verifies_matching_digests() {
    let digest = "a".repeat(64);
    let frames = vec![
        Ok::<CopyFileResponse, anyhow::Error>(CopyFileResponse {
            payload: Some(copy_file_response::Payload::Progress(Box::new(
                CopyFileProgress {
                    bytes_transferred: 0,
                    total_bytes: 160 * 1024 * 1024,
                    phase: CopyFilePhase::COPY_FILE_PHASE_TRANSFERRING.into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
        Ok(CopyFileResponse {
            payload: Some(copy_file_response::Payload::Progress(Box::new(
                CopyFileProgress {
                    bytes_transferred: 80 * 1024 * 1024,
                    total_bytes: 160 * 1024 * 1024,
                    phase: CopyFilePhase::COPY_FILE_PHASE_TRANSFERRING.into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
        Ok(CopyFileResponse {
            payload: Some(copy_file_response::Payload::Progress(Box::new(
                CopyFileProgress {
                    bytes_transferred: 160 * 1024 * 1024,
                    total_bytes: 160 * 1024 * 1024,
                    phase: CopyFilePhase::COPY_FILE_PHASE_VERIFYING.into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
        Ok(CopyFileResponse {
            payload: Some(copy_file_response::Payload::Completed(Box::new(
                CopyFileCompleted {
                    source_path: "/workspace/big.bin".into(),
                    dest_path: "/workspace/big.bin".into(),
                    bytes_transferred: 160 * 1024 * 1024,
                    source_sha256: digest.clone(),
                    dest_sha256: digest.clone(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
    ];

    let mut progress_buf = Vec::new();
    let result = consume_copy_stream(
        "src:/workspace/big.bin",
        "dst:/workspace/big.bin",
        stream::iter(frames),
        &mut progress_buf,
        &piped_caps(),
    )
    .await
    .expect("direct copy succeeds");

    assert_eq!(result.bytes_transferred, 160 * 1024 * 1024);
    assert_eq!(result.source_sha256, digest);
    assert_eq!(result.dest_sha256, digest);

    let stderr_text = String::from_utf8(progress_buf).expect("utf-8 stderr");
    assert!(
        !stderr_text.contains('\x1b'),
        "piped progress must contain no ANSI escapes: {stderr_text:?}"
    );
    assert!(stderr_text.contains("Copying src:/workspace/big.bin -> dst:/workspace/big.bin"));
    assert!(stderr_text.contains("Verifying SHA-256 on both endpoints"));
    assert!(stderr_text.contains("SHA-256 match"));

    let stdout_text = format_direct_copy_text("src", "dst", &result);
    assert!(stdout_text.contains(&format!("source sha256: {digest}")));
    assert!(stdout_text.contains(&format!("dest   sha256: {digest}")));
}

#[tokio::test]
async fn consume_copy_stream_rejects_mismatched_digests() {
    let frames = vec![Ok::<CopyFileResponse, anyhow::Error>(CopyFileResponse {
        payload: Some(copy_file_response::Payload::Completed(Box::new(
            CopyFileCompleted {
                source_path: "/workspace/a.bin".into(),
                dest_path: "/workspace/b.bin".into(),
                bytes_transferred: 128,
                source_sha256: "a".repeat(64),
                dest_sha256: "b".repeat(64),
                ..Default::default()
            },
        ))),
        ..Default::default()
    })];

    let mut progress_buf = Vec::new();
    let err = consume_copy_stream(
        "src:/workspace/a.bin",
        "dst:/workspace/b.bin",
        stream::iter(frames),
        &mut progress_buf,
        &piped_caps(),
    )
    .await
    .expect_err("mismatch must fail");
    assert!(err.to_string().contains("SHA-256 mismatch"));
}

#[tokio::test]
async fn copy_environment_file_uses_copy_file_rpc_with_zero_payload_hops() {
    let server = MockServer::start().await;
    let digest = "0123456789abcdef".repeat(4);

    let mut body = Vec::new();
    body.extend_from_slice(&connect_envelope(&CopyFileResponse {
        payload: Some(copy_file_response::Payload::Progress(Box::new(
            CopyFileProgress {
                bytes_transferred: 1024,
                total_bytes: 1024,
                phase: CopyFilePhase::COPY_FILE_PHASE_VERIFYING.into(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }));
    body.extend_from_slice(&connect_envelope(&CopyFileResponse {
        payload: Some(copy_file_response::Payload::Completed(Box::new(
            CopyFileCompleted {
                source_path: "/workspace/out.tar".into(),
                dest_path: "/workspace/in.tar".into(),
                bytes_transferred: 1024,
                source_sha256: digest.clone(),
                dest_sha256: digest.clone(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }));
    body.extend_from_slice(&connect_end_stream());

    Mock::given(method("POST"))
        .and(path("/codewire.v1.FileService/CopyFile"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/connect+proto")
                .set_body_bytes(body),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Ensure neither DownloadFile nor UploadFile is ever called.
    Mock::given(method("POST"))
        .and(path("/codewire.v1.FileService/DownloadFile"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codewire.v1.FileService/UploadFile"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let config = codewire_client::ClientConfig::new(server.uri())
        .expect("config")
        .with_user_agent("cw-test/1")
        .expect("ua");
    let client = codewire_client::CodewireClient::with_http(
        config,
        codewire_client::StaticTokenProvider::new("test-token").expect("token"),
        reqwest::Client::new(),
    )
    .expect("client");
    let env_client = EnvironmentClient::from_client(client);

    let responses = env_client
        .copy_environment_file(
            "org-1",
            "env-src",
            "/workspace/out.tar",
            "env-dst",
            "/workspace/in.tar",
        )
        .await
        .expect("copy_environment_file");

    let mut progress_buf = Vec::new();
    let result = consume_copy_stream(
        "env-src:/workspace/out.tar",
        "env-dst:/workspace/in.tar",
        responses,
        &mut progress_buf,
        &piped_caps(),
    )
    .await
    .expect("stream completes");
    assert_eq!(result.bytes_transferred, 1024);
    assert_eq!(result.source_sha256, digest);
    assert_eq!(result.dest_sha256, digest);

    let received = server.received_requests().await.expect("requests");
    assert_eq!(received.len(), 1);
    let raw = &received[0].body;
    let frame_len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
    let decoded = CopyFileRequest::decode_from_slice(&raw[5..5 + frame_len]).expect("decode");
    assert_eq!(decoded.org_id, "org-1");
    assert_eq!(decoded.source_environment_id, "env-src");
    assert_eq!(decoded.source_path, "/workspace/out.tar");
    assert_eq!(decoded.dest_environment_id, "env-dst");
    assert_eq!(decoded.dest_path, "/workspace/in.tar");
}

#[test]
fn format_progress_detail_formats_sizes_and_percentages() {
    let detail =
        format_progress_detail(50 * 1024 * 1024, 200 * 1024 * 1024, Duration::from_secs(2));
    assert!(detail.contains("50.0 MiB / 200.0 MiB (25%)"));
    assert!(detail.contains("25.0 MiB/s"));
    assert_eq!(format_progress_detail(0, 0, Duration::from_secs(1)), "0 B");
}
