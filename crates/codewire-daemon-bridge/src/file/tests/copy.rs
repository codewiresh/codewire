//! Direct sandbox-to-sandbox file copy (`FileService.CopyFile`, #9013) tests.

use std::collections::HashMap;

use async_trait::async_trait;
use buffa::{HasMessageView as _, Message as _};
use sha2::{Digest as _, Sha256};

use super::*;
use crate::test_support::{FileRpc, FileRpcGate, FileRpcGatePoint};

#[derive(Clone)]
struct TwoEnvBackend {
    daemons: HashMap<(String, String), DaemonClient>,
    deny_authorization: bool,
}

#[async_trait]
impl FileBackend for TwoEnvBackend {
    fn authorize(&self, _ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
        if self.deny_authorization {
            return Err(connectrpc::ConnectError::new(
                connectrpc::ErrorCode::Unauthenticated,
                "authentication required",
            ));
        }
        Ok(())
    }

    fn validation_error(
        &self,
        violations: Vec<FieldViolation>,
        _request_id: Option<&str>,
    ) -> connectrpc::ConnectError {
        let message = violations
            .into_iter()
            .map(|v| format!("{}: {}", v.path, v.message))
            .collect::<Vec<_>>()
            .join("; ");
        connectrpc::ConnectError::invalid_argument(message)
    }

    fn daemon_error(
        &self,
        error: DaemonClientError,
        _request_id: Option<&str>,
    ) -> connectrpc::ConnectError {
        match error {
            DaemonClientError::Status(status) => match status.code() {
                tonic::Code::NotFound => connectrpc::ConnectError::not_found(status.message()),
                tonic::Code::InvalidArgument | tonic::Code::PermissionDenied => {
                    connectrpc::ConnectError::invalid_argument(status.message())
                }
                _ => connectrpc::ConnectError::internal(status.message()),
            },
            other => connectrpc::ConnectError::internal(other.to_string()),
        }
    }

    fn invalid_file_type(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
        connectrpc::ConnectError::invalid_argument("path is not a regular file")
    }

    async fn daemon(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<DaemonClient, connectrpc::ConnectError> {
        self.daemons
            .get(&(org_id.to_owned(), environment_id.to_owned()))
            .cloned()
            .ok_or_else(|| {
                connectrpc::ConnectError::new(
                    connectrpc::ErrorCode::PermissionDenied,
                    "environment not authorized in this organization",
                )
            })
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

async fn call_copy_file<B: FileBackend>(
    bridge: &FileBridge<B>,
    request: proto::CopyFileRequest,
) -> ServiceResult<ServiceStream<proto::CopyFileResponse>> {
    let body = bytes::Bytes::from(request.encode_to_vec());
    let view = proto::CopyFileRequest::decode_view(&body).expect("decode copy view");
    proto::FileService::copy_file(
        bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
}

#[tokio::test]
async fn direct_copy_streams_between_two_daemons_with_matching_dual_sha256() {
    let src_harness = DaemonHarness::spawn().await;
    let dst_harness = DaemonHarness::spawn().await;

    let mut daemons = HashMap::new();
    daemons.insert(
        ("org-1".to_owned(), "env-src".to_owned()),
        src_harness.client().await,
    );
    daemons.insert(
        ("org-1".to_owned(), "env-dst".to_owned()),
        dst_harness.client().await,
    );
    let bridge = FileBridge::new(TwoEnvBackend {
        daemons,
        deny_authorization: false,
    });

    // Multi-megabyte payload spanning multiple read/write batches.
    let payload: Vec<u8> = (0..(3 * 1024 * 1024 + 13_579))
        .map(|i| ((i * 73 + 19) % 251) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);

    let src_file = src_harness.workspace_root().join("artifact.bin");
    let dst_file = dst_harness.workspace_root().join("nested/artifact.bin");
    std::fs::write(&src_file, &payload).expect("write source file");

    let response = call_copy_file(
        &bridge,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_environment_id: "env-dst".into(),
            dest_path: dst_file.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .expect("copy_file stream starts");
    assert_eq!(response.compress, Some(false));

    let mut frames = response.body;
    let mut saw_transferring = false;
    let mut saw_verifying = false;
    let mut completed = None;

    while let Some(frame) = frames.next().await {
        match frame.expect("copy frame ok").payload {
            Some(proto::copy_file_response::Payload::Progress(p)) => {
                assert_eq!(p.total_bytes, i64::try_from(payload.len()).unwrap());
                match p.phase.as_known() {
                    Some(proto::CopyFilePhase::COPY_FILE_PHASE_TRANSFERRING) => {
                        saw_transferring = true;
                    }
                    Some(proto::CopyFilePhase::COPY_FILE_PHASE_VERIFYING) => {
                        saw_verifying = true;
                    }
                    other => panic!("unexpected phase: {other:?}"),
                }
            }
            Some(proto::copy_file_response::Payload::Completed(c)) => {
                assert!(completed.is_none(), "only one Completed frame");
                completed = Some(c);
            }
            None => panic!("empty CopyFileResponse payload"),
        }
    }

    assert!(saw_transferring, "expected TRANSFERRING progress frame");
    assert!(saw_verifying, "expected VERIFYING progress frame");
    let completed = completed.expect("expected Completed frame");
    assert_eq!(
        completed.bytes_transferred,
        i64::try_from(payload.len()).unwrap()
    );
    assert_eq!(completed.source_sha256, expected_sha);
    assert_eq!(completed.dest_sha256, expected_sha);

    let copied = std::fs::read(&dst_file).expect("read copied file");
    assert_eq!(copied, payload);

    // No staging residue left beside the destination.
    let dst_parent = dst_file.parent().unwrap();
    for entry in std::fs::read_dir(dst_parent).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(UPLOAD_STAGING_PREFIX),
            "staging residue left behind: {name}"
        );
    }

    src_harness.shutdown().await;
    dst_harness.shutdown().await;
}

#[tokio::test]
async fn direct_copy_handles_zero_byte_file() {
    let src_harness = DaemonHarness::spawn().await;
    let dst_harness = DaemonHarness::spawn().await;

    let mut daemons = HashMap::new();
    daemons.insert(
        ("org-1".to_owned(), "env-src".to_owned()),
        src_harness.client().await,
    );
    daemons.insert(
        ("org-1".to_owned(), "env-dst".to_owned()),
        dst_harness.client().await,
    );
    let bridge = FileBridge::new(TwoEnvBackend {
        daemons,
        deny_authorization: false,
    });

    let src_file = src_harness.workspace_root().join("empty.bin");
    let dst_file = dst_harness.workspace_root().join("empty.bin");
    std::fs::write(&src_file, b"").expect("write empty file");

    let mut frames = call_copy_file(
        &bridge,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_environment_id: "env-dst".into(),
            dest_path: dst_file.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .expect("copy empty file")
    .body;

    let mut completed = None;
    while let Some(frame) = frames.next().await {
        if let Some(proto::copy_file_response::Payload::Completed(c)) = frame.expect("ok").payload {
            completed = Some(c);
        }
    }
    let completed = completed.expect("completed");
    let empty_sha = sha256_hex(b"");
    assert_eq!(completed.bytes_transferred, 0);
    assert_eq!(completed.source_sha256, empty_sha);
    assert_eq!(completed.dest_sha256, empty_sha);
    assert_eq!(std::fs::read(&dst_file).unwrap(), b"");

    src_harness.shutdown().await;
    dst_harness.shutdown().await;
}

#[tokio::test]
async fn direct_copy_rejects_same_file_and_cross_org_and_directory() {
    let src_harness = DaemonHarness::spawn().await;
    let mut daemons = HashMap::new();
    daemons.insert(
        ("org-1".to_owned(), "env-src".to_owned()),
        src_harness.client().await,
    );
    let bridge = FileBridge::new(TwoEnvBackend {
        daemons,
        deny_authorization: false,
    });

    // Same environment + same path is rejected.
    let same_err = call_copy_file(
        &bridge,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: "/workspace/a.txt".into(),
            dest_environment_id: "env-src".into(),
            dest_path: "/workspace/a.txt".into(),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("same-file rejected");
    assert_eq!(same_err.code, connectrpc::ErrorCode::InvalidArgument);

    // Unauthorized / cross-org destination is rejected.
    let cross_org_err = call_copy_file(
        &bridge,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: "/workspace/a.txt".into(),
            dest_environment_id: "env-other-org".into(),
            dest_path: "/workspace/a.txt".into(),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("cross-org rejected");
    assert_eq!(cross_org_err.code, connectrpc::ErrorCode::PermissionDenied);

    // Directory source returns IS_DIRECTORY.
    let dir = src_harness.workspace_root().join("subdir");
    std::fs::create_dir(&dir).unwrap();
    let mut daemons2 = HashMap::new();
    daemons2.insert(
        ("org-1".to_owned(), "env-src".to_owned()),
        src_harness.client().await,
    );
    daemons2.insert(
        ("org-1".to_owned(), "env-dst".to_owned()),
        src_harness.client().await,
    );
    let bridge2 = FileBridge::new(TwoEnvBackend {
        daemons: daemons2,
        deny_authorization: false,
    });
    let dir_err = call_copy_file(
        &bridge2,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: dir.to_string_lossy().into_owned(),
            dest_environment_id: "env-dst".into(),
            dest_path: src_harness
                .workspace_root()
                .join("out.bin")
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("directory rejected");
    assert_eq!(dir_err.code, connectrpc::ErrorCode::InvalidArgument);
    let expected_detail = connectrpc::ErrorDetail::from_message(
        "google.rpc.ErrorInfo",
        &codewire_proto::google::rpc::ErrorInfo {
            reason: IS_DIRECTORY_REASON.into(),
            domain: ERROR_INFO_DOMAIN.into(),
            ..Default::default()
        },
    );
    assert!(
        dir_err
            .details
            .iter()
            .any(|d| d.type_url == expected_detail.type_url && d.value == expected_detail.value),
        "expected IS_DIRECTORY ErrorInfo in {:?}",
        dir_err.details
    );

    src_harness.shutdown().await;
}

#[tokio::test]
async fn direct_copy_detects_dest_sha256_mismatch_and_cleans_up_staging() {
    let src_harness = DaemonHarness::spawn().await;
    let gate = FileRpcGate::new(FileRpc::Write, FileRpcGatePoint::AfterExecution);
    let dst_harness = DaemonHarness::spawn_with_file_gate(Arc::clone(&gate)).await;

    let src_file = src_harness.workspace_root().join("good.bin");
    std::fs::write(&src_file, b"verified payload bytes").unwrap();

    let dst_file = dst_harness.workspace_root().join("target.bin");
    let original_dest = b"original untouched content".to_vec();
    std::fs::write(&dst_file, &original_dest).unwrap();

    let mut daemons = HashMap::new();
    daemons.insert(
        ("org-1".to_owned(), "env-src".to_owned()),
        src_harness.client().await,
    );
    daemons.insert(
        ("org-1".to_owned(), "env-dst".to_owned()),
        dst_harness.client().await,
    );
    let bridge = FileBridge::new(TwoEnvBackend {
        daemons,
        deny_authorization: false,
    });

    let mut frames = call_copy_file(
        &bridge,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_environment_id: "env-dst".into(),
            dest_path: dst_file.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .expect("stream starts")
    .body;

    // Wait until the real daemon has written the staging file, then corrupt
    // a byte on disk before the destination read-back verification runs.
    gate.wait().await;
    let staging_path = std::fs::read_dir(dst_harness.workspace_root())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(UPLOAD_STAGING_PREFIX))
        })
        .expect("staging file present after Write");
    let mut bytes = std::fs::read(&staging_path).unwrap();
    bytes[0] ^= 0xff;
    std::fs::write(&staging_path, &bytes).unwrap();
    gate.release();

    let mut stream_err = None;
    while let Some(frame) = frames.next().await {
        if let Err(err) = frame {
            stream_err = Some(err);
            break;
        }
    }
    let err = stream_err.expect("expected DataLoss on SHA-256 mismatch");
    assert_eq!(err.code, connectrpc::ErrorCode::DataLoss);
    assert!(
        err.message
            .as_deref()
            .unwrap_or("")
            .contains("SHA-256 mismatch"),
        "unexpected error: {err:?}"
    );

    // Staging file was removed and original destination is untouched.
    assert!(!staging_path.exists(), "staging file must be removed");
    assert_eq!(std::fs::read(&dst_file).unwrap(), original_dest);

    src_harness.shutdown().await;
    dst_harness.shutdown().await;
}

#[tokio::test]
async fn direct_copy_cleans_up_staging_on_client_cancel() {
    let src_harness = DaemonHarness::spawn().await;
    let gate = FileRpcGate::new(FileRpc::Write, FileRpcGatePoint::BeforeExecution);
    let dst_harness = DaemonHarness::spawn_with_file_gate(Arc::clone(&gate)).await;

    let src_file = src_harness.workspace_root().join("source.bin");
    std::fs::write(&src_file, vec![0x42_u8; 512 * 1024]).unwrap();

    let dst_file = dst_harness.workspace_root().join("existing.bin");
    let original_dest = b"keep me".to_vec();
    std::fs::write(&dst_file, &original_dest).unwrap();

    let mut daemons = HashMap::new();
    daemons.insert(
        ("org-1".to_owned(), "env-src".to_owned()),
        src_harness.client().await,
    );
    daemons.insert(
        ("org-1".to_owned(), "env-dst".to_owned()),
        dst_harness.client().await,
    );
    let bridge = FileBridge::new(TwoEnvBackend {
        daemons,
        deny_authorization: false,
    });

    let frames = call_copy_file(
        &bridge,
        proto::CopyFileRequest {
            org_id: "org-1".into(),
            source_environment_id: "env-src".into(),
            source_path: src_file.to_string_lossy().into_owned(),
            dest_environment_id: "env-dst".into(),
            dest_path: dst_file.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .expect("stream starts")
    .body;

    gate.wait().await;
    // Simulate client disconnect mid-transfer.
    drop(frames);
    gate.release();
    gate.wait_for_removal().await;

    assert_eq!(std::fs::read(&dst_file).unwrap(), original_dest);
    for entry in std::fs::read_dir(dst_harness.workspace_root()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(UPLOAD_STAGING_PREFIX),
            "staging residue left behind after cancel: {name}"
        );
    }

    src_harness.shutdown().await;
    dst_harness.shutdown().await;
}
