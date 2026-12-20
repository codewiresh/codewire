//! Tests for native ArtifactService methods on `CodewireClient` and `Artifacts`.

use buffa::Message as _;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::*;
use crate::{ArtifactRenderKind, ClientConfig, StaticTokenProvider};

fn proto_response<M: buffa::Message>(message: &M) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/proto")
        .set_body_bytes(message.encode_to_vec())
}

fn stream_response<M: buffa::Message>(messages: &[M]) -> ResponseTemplate {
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

fn sdk_for(server: &MockServer) -> Codewire {
    let client = CodewireClient::with_http(
        ClientConfig::new(server.uri()).expect("server URL"),
        StaticTokenProvider::new("test-token").expect("token"),
        reqwest::Client::new(),
    )
    .expect("client");
    Codewire::new(client, "org_test").expect("codewire")
}

fn sample_summary(id: &str, visibility: ArtifactVisibility) -> ArtifactSummary {
    ArtifactSummary {
        id: id.into(),
        org_id: "org_test".into(),
        title: "Report".into(),
        visibility: visibility.into(),
        latest_version: 2,
        latest_filename: "report.md".into(),
        latest_content_type: "text/markdown".into(),
        latest_render_kind: ArtifactRenderKind::ARTIFACT_RENDER_KIND_MARKDOWN.into(),
        latest_size_bytes: 11,
        ..Default::default()
    }
}

fn sample_version(id: &str, sha256: &str, size_bytes: i64) -> ArtifactVersionInfo {
    ArtifactVersionInfo {
        id: "ver_1".into(),
        artifact_id: id.into(),
        version_number: 2,
        filename: "report.md".into(),
        content_type: "text/markdown".into(),
        render_kind: ArtifactRenderKind::ARTIFACT_RENDER_KIND_MARKDOWN.into(),
        size_bytes,
        sha256: sha256.into(),
        viewer_path: format!("/a/{id}/2"),
        ..Default::default()
    }
}

#[tokio::test]
async fn list_get_visibility_send_and_delete_round_trip() {
    let server = MockServer::start().await;
    let summary = sample_summary("art_1", ArtifactVisibility::ARTIFACT_VISIBILITY_PRIVATE);
    let version = sample_version("art_1", &hex_sha256(b"hello world"), 11);

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/ListArtifacts"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with({
            let summary = summary.clone();
            move |req: &Request| {
                let decoded = ListArtifactsRequest::decode_from_slice(&req.body).expect("decode");
                assert_eq!(decoded.org_id, "org_test");
                assert_eq!(decoded.source_environment_id, "env_1");
                assert_eq!(decoded.limit, 10);
                proto_response(&ListArtifactsResponse {
                    artifacts: vec![summary.clone()],
                    ..Default::default()
                })
            }
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/GetArtifactVersion"))
        .respond_with({
            let summary = summary.clone();
            let version = version.clone();
            move |req: &Request| {
                let decoded =
                    GetArtifactVersionRequest::decode_from_slice(&req.body).expect("decode");
                assert_eq!(decoded.artifact_id, "art_1");
                assert_eq!(decoded.version_number, 2);
                proto_response(&GetArtifactVersionResponse {
                    artifact: Some(summary.clone()).into(),
                    version: Some(version.clone()).into(),
                    versions: vec![version.clone()],
                    can_share: true,
                    org_name: "Acme".into(),
                    org_slug: "acme".into(),
                    ..Default::default()
                })
            }
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/codewire.v1.ArtifactService/UpdateArtifactVisibility",
        ))
        .respond_with(move |req: &Request| {
            let decoded =
                UpdateArtifactVisibilityRequest::decode_from_slice(&req.body).expect("decode");
            assert_eq!(decoded.artifact_id, "art_1");
            assert_eq!(
                decoded.visibility.as_known(),
                Some(ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS)
            );
            proto_response(&UpdateArtifactVisibilityResponse {
                artifact: Some(sample_summary(
                    "art_1",
                    ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS,
                ))
                .into(),
                ..Default::default()
            })
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/SendArtifactToSandbox"))
        .respond_with(move |req: &Request| {
            let decoded =
                SendArtifactToSandboxRequest::decode_from_slice(&req.body).expect("decode");
            assert_eq!(decoded.artifact_id, "art_1");
            assert_eq!(decoded.version_number, 2);
            assert_eq!(decoded.target_environment_id, "env_dest");
            assert_eq!(decoded.destination_path, "/workspace/out.md");
            proto_response(&SendArtifactToSandboxResponse {
                target_environment_id: "env_dest".into(),
                destination_path: "/workspace/out.md".into(),
                bytes_written: 11,
                sha256: hex_sha256(b"hello world"),
                ..Default::default()
            })
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/DeleteArtifact"))
        .respond_with(move |req: &Request| {
            let decoded = DeleteArtifactRequest::decode_from_slice(&req.body).expect("decode");
            assert_eq!(decoded.artifact_id, "art_1");
            proto_response(&DeleteArtifactResponse::default())
        })
        .expect(1)
        .mount(&server)
        .await;

    let artifacts = sdk_for(&server).artifacts();

    let list = artifacts
        .list(ListArtifactsOptions {
            source_environment_id: Some("env_1".into()),
            limit: Some(10),
            ..Default::default()
        })
        .await
        .expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "art_1");

    let detail = artifacts.get("art_1", Some(2)).await.expect("get");
    assert!(detail.can_share);
    assert_eq!(detail.org_slug, "acme");
    assert_eq!(detail.versions.len(), 1);

    let updated = artifacts
        .update_visibility("art_1", ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS)
        .await
        .expect("update visibility");
    assert_eq!(
        updated.visibility.as_known(),
        Some(ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS)
    );

    let sent = artifacts
        .send_to_sandbox(
            "art_1",
            "env_dest",
            SendArtifactToSandboxOptions {
                version_number: Some(2),
                destination_path: Some("/workspace/out.md".into()),
            },
        )
        .await
        .expect("send to sandbox");
    assert_eq!(sent.bytes_written, 11);
    assert_eq!(sent.destination_path, "/workspace/out.md");

    artifacts.delete("art_1").await.expect("delete");
}

#[tokio::test]
async fn upload_chunks_data_and_verifies_sha256() {
    let server = MockServer::start().await;
    let payload = b"0123456789abcdef";
    let expected_sha = hex_sha256(payload);

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/BeginArtifactUpload"))
        .respond_with(move |req: &Request| {
            let decoded = BeginArtifactUploadRequest::decode_from_slice(&req.body).expect("decode");
            assert_eq!(decoded.org_id, "org_test");
            assert_eq!(decoded.filename, "data.bin");
            assert_eq!(decoded.title, "Binary Data");
            assert_eq!(decoded.expected_size_bytes, 16);
            assert_eq!(decoded.publisher_label, "rust-sdk");
            proto_response(&BeginArtifactUploadResponse {
                upload_id: "upl_1".into(),
                artifact_id: "art_new".into(),
                version_number: 1,
                max_chunk_bytes: 6,
                ..Default::default()
            })
        })
        .expect(1)
        .mount(&server)
        .await;

    struct ChunkCollector(std::sync::Mutex<Vec<(i64, Vec<u8>)>>);
    impl Respond for ChunkCollector {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let decoded = UploadArtifactChunkRequest::decode_from_slice(&req.body).expect("decode");
            assert_eq!(decoded.upload_id, "upl_1");
            let mut guard = self.0.lock().expect("lock");
            let end = decoded.offset + decoded.data.len() as i64;
            guard.push((decoded.offset, decoded.data));
            proto_response(&UploadArtifactChunkResponse {
                upload_id: "upl_1".into(),
                bytes_received: end,
                ..Default::default()
            })
        }
    }

    let chunks = std::sync::Arc::new(ChunkCollector(std::sync::Mutex::new(Vec::new())));
    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/UploadArtifactChunk"))
        .respond_with({
            let chunks = std::sync::Arc::clone(&chunks);
            move |req: &Request| chunks.respond(req)
        })
        .expect(3)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/CompleteArtifactUpload"))
        .respond_with({
            let expected_sha = expected_sha.clone();
            move |req: &Request| {
                let decoded =
                    CompleteArtifactUploadRequest::decode_from_slice(&req.body).expect("decode");
                assert_eq!(decoded.upload_id, "upl_1");
                assert_eq!(decoded.expected_sha256, expected_sha);
                proto_response(&CompleteArtifactUploadResponse {
                    artifact: Some(sample_summary(
                        "art_new",
                        ArtifactVisibility::ARTIFACT_VISIBILITY_PRIVATE,
                    ))
                    .into(),
                    version: Some(sample_version("art_new", &expected_sha, 16)).into(),
                    viewer_path: "/a/art_new/1".into(),
                    viewer_url: "https://codewire.sh/a/art_new/1".into(),
                    ..Default::default()
                })
            }
        })
        .expect(1)
        .mount(&server)
        .await;

    let completed = sdk_for(&server)
        .artifacts()
        .upload(
            "data.bin",
            payload,
            UploadArtifactOptions {
                title: Some("Binary Data".into()),
                publisher_label: Some("rust-sdk".into()),
                ..Default::default()
            },
        )
        .await
        .expect("upload");

    assert_eq!(completed.viewer_path, "/a/art_new/1");
    assert_eq!(completed.viewer_url, "https://codewire.sh/a/art_new/1");
    let recorded = chunks.0.lock().expect("lock");
    assert_eq!(
        *recorded,
        vec![
            (0, b"012345".to_vec()),
            (6, b"6789ab".to_vec()),
            (12, b"cdef".to_vec()),
        ]
    );
}

#[tokio::test]
async fn upload_aborts_when_chunk_fails() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/BeginArtifactUpload"))
        .respond_with(proto_response(&BeginArtifactUploadResponse {
            upload_id: "upl_fail".into(),
            artifact_id: "art_fail".into(),
            version_number: 1,
            max_chunk_bytes: 4,
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/UploadArtifactChunk"))
        .respond_with(
            ResponseTemplate::new(500)
                .insert_header("content-type", "application/json")
                .set_body_string(r#"{"code":"internal","message":"storage unavailable"}"#),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/AbortArtifactUpload"))
        .respond_with(move |req: &Request| {
            let decoded = AbortArtifactUploadRequest::decode_from_slice(&req.body).expect("decode");
            assert_eq!(decoded.upload_id, "upl_fail");
            proto_response(&AbortArtifactUploadResponse::default())
        })
        .expect(1)
        .mount(&server)
        .await;

    let err = sdk_for(&server)
        .artifacts()
        .upload("fail.txt", b"abcdef", UploadArtifactOptions::default())
        .await
        .expect_err("chunk failure should error");
    assert_eq!(err.code(), ErrorCode::Internal);
}

#[tokio::test]
async fn download_and_download_stream_verify_sha256() {
    let server = MockServer::start().await;
    let payload = b"hello artifact stream";
    let sha = hex_sha256(payload);

    let frames = vec![
        DownloadArtifactVersionResponse {
            payload: Some(download_artifact_version_response::Payload::Info(Box::new(
                sample_version("art_1", &sha, payload.len() as i64),
            ))),
            ..Default::default()
        },
        DownloadArtifactVersionResponse {
            payload: Some(download_artifact_version_response::Payload::Chunk(
                b"hello ".to_vec(),
            )),
            ..Default::default()
        },
        DownloadArtifactVersionResponse {
            payload: Some(download_artifact_version_response::Payload::Chunk(
                b"artifact stream".to_vec(),
            )),
            ..Default::default()
        },
    ];

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/DownloadArtifactVersion"))
        .respond_with(stream_response(&frames))
        .expect(2)
        .mount(&server)
        .await;

    let artifacts = sdk_for(&server).artifacts();

    let downloaded = artifacts.download("art_1", None).await.expect("download");
    assert_eq!(downloaded.version.filename, "report.md");
    assert_eq!(downloaded.data.as_ref(), payload);

    let mut stream = artifacts
        .download_stream("art_1", Some(2))
        .await
        .expect("download stream");
    assert_eq!(stream.version().sha256, sha);
    let mut chunks = Vec::new();
    while let Some(chunk) = stream.try_next().await.expect("chunk") {
        chunks.push(chunk);
    }
    assert_eq!(chunks.len(), 2);
}

#[tokio::test]
async fn download_rejects_sha256_mismatch() {
    let server = MockServer::start().await;
    let frames = vec![
        DownloadArtifactVersionResponse {
            payload: Some(download_artifact_version_response::Payload::Info(Box::new(
                sample_version("art_1", "00000000000000000000000000000000", 5),
            ))),
            ..Default::default()
        },
        DownloadArtifactVersionResponse {
            payload: Some(download_artifact_version_response::Payload::Chunk(
                b"hello".to_vec(),
            )),
            ..Default::default()
        },
    ];

    Mock::given(method("POST"))
        .and(path("/codewire.v1.ArtifactService/DownloadArtifactVersion"))
        .respond_with(stream_response(&frames))
        .expect(1)
        .mount(&server)
        .await;

    let err = sdk_for(&server)
        .artifacts()
        .download("art_1", None)
        .await
        .expect_err("mismatch should fail");
    assert_eq!(err.code(), ErrorCode::DataLoss);
}
