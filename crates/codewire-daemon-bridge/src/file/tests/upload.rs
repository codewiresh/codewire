//! Whole-file uploads batched into large daemon writes, and ended at the drain
//! deadline (#4460), through the actual confined daemon.

use super::*;

fn header(destination: &str) -> proto::UploadFileRequest {
    proto::UploadFileRequest {
        payload: Some(proto::upload_file_request::Payload::Header(Box::new(
            proto::UploadFileHeader {
                org_id: "local".into(),
                environment_id: "environment".into(),
                path: destination.to_owned(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }
}

fn chunk(data: &[u8]) -> proto::UploadFileRequest {
    proto::UploadFileRequest {
        payload: Some(proto::upload_file_request::Payload::Chunk(data.to_vec())),
        ..Default::default()
    }
}

fn staging_entries(workspace: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(workspace)
        .expect("read test workspace")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(UPLOAD_STAGING_PREFIX)
        })
        .collect()
}

#[tokio::test]
async fn an_upload_spanning_write_batches_arrives_whole() {
    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });
    let destination = harness.workspace_root().join("batched.bin");
    // More than UPLOAD_MAX_IN_FLIGHT (4) batches so pipelined backpressure and
    // ordered confirmation both exercise end-to-end.
    let data = (0..(6 * staged::UPLOAD_WRITE_BYTES + 17))
        .map(|index| ((index * 17 + 3) % 251) as u8)
        .collect::<Vec<_>>();
    let mut requests = vec![header(&destination.to_string_lossy())];
    requests.extend(data.chunks(UPLOAD_CHUNK_BYTES).map(chunk));
    let uploaded = proto::FileService::upload_file(
        &bridge,
        RequestContext::default(),
        Box::pin(futures::stream::iter(requests.into_iter().map(|request| {
            Ok(connectrpc::StreamMessage::from_message(&request))
        }))),
    )
    .await
    .expect("upload")
    .body;
    assert_eq!(uploaded.size, i64::try_from(data.len()).unwrap());
    assert_eq!(std::fs::read(&destination).unwrap(), data);
    assert!(staging_entries(harness.workspace_root()).is_empty());
    harness.shutdown().await;
}

#[tokio::test]
async fn an_upload_open_at_the_drain_deadline_ends_retryably_and_leaves_nothing() {
    let harness = DaemonHarness::spawn().await;
    let (deadline, restart_deadline) = tokio::sync::watch::channel(false);
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: Some(restart_deadline),
    });
    let destination = harness.workspace_root().join("never.bin");
    let data = vec![7_u8; 2 * staged::UPLOAD_WRITE_BYTES];

    let (messages, receiver) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        proto::FileService::upload_file(
            &bridge,
            RequestContext::default(),
            Box::pin(tokio_stream::wrappers::ReceiverStream::new(receiver)),
        )
        .await
    });
    for request in [header(&destination.to_string_lossy()), chunk(&data)] {
        messages
            .send(Ok(connectrpc::StreamMessage::from_message(&request)))
            .await
            .unwrap();
    }
    // Both batches written, the stream still open.
    let wait = Instant::now() + Duration::from_secs(5);
    while staging_entries(harness.workspace_root())
        .first()
        .and_then(|staging| std::fs::metadata(staging).ok())
        .map_or(0, |metadata| metadata.len())
        != data.len() as u64
    {
        assert!(Instant::now() < wait, "the upload was not staged");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    deadline.send_replace(true);
    let error = match task.await.expect("upload task") {
        Ok(_) => panic!("an upload open at the drain deadline must end"),
        Err(error) => error,
    };
    assert_eq!(error.code, connectrpc::ErrorCode::Unavailable);
    assert!(
        error
            .message
            .as_deref()
            .is_some_and(|message| message.contains("copy it again")),
        "{error:?}"
    );
    drop(messages);
    // A whole-file upload cannot resume: no staging file, no destination.
    let wait = Instant::now() + Duration::from_secs(5);
    while !staging_entries(harness.workspace_root()).is_empty() {
        assert!(Instant::now() < wait, "the staging file was not removed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!destination.exists());
    harness.shutdown().await;
}

#[tokio::test]
async fn upload_creates_missing_nested_parent_and_rejects_file_parent() {
    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });

    // Missing nested parent directory: folded open_file falls back to
    // ensure_upload_parent, creates the parent tree, and commits the file.
    let nested = harness.workspace_root().join("deep/nested/dir/hello.txt");
    let requests = vec![header(&nested.to_string_lossy()), chunk(b"nested-payload")];
    let uploaded = proto::FileService::upload_file(
        &bridge,
        RequestContext::default(),
        Box::pin(futures::stream::iter(requests.into_iter().map(|request| {
            Ok(connectrpc::StreamMessage::from_message(&request))
        }))),
    )
    .await
    .expect("nested parent upload must succeed")
    .body;
    assert_eq!(uploaded.size, 14);
    assert_eq!(std::fs::read(&nested).unwrap(), b"nested-payload");

    // Non-directory parent component: must fail with invalid file type.
    let file_parent = harness.workspace_root().join("regular-file");
    std::fs::write(&file_parent, b"not-a-dir").unwrap();
    let bad_dst = file_parent.join("child.txt");
    let bad_requests = vec![header(&bad_dst.to_string_lossy()), chunk(b"nope")];
    let err = proto::FileService::upload_file(
        &bridge,
        RequestContext::default(),
        Box::pin(futures::stream::iter(bad_requests.into_iter().map(
            |request| Ok(connectrpc::StreamMessage::from_message(&request)),
        ))),
    )
    .await
    .expect_err("upload under regular file parent must fail");
    assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    harness.shutdown().await;
}

#[tokio::test]
async fn upload_streams_chunks_below_1mib_immediately_and_publishes_with_final_mode() {
    use std::os::unix::fs::PermissionsExt as _;

    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });
    let destination = harness.workspace_root().join("streamed.bin");
    // 512 KiB first chunk (below the old 1 MiB store-and-forward threshold,
    // matching `cw cp`'s chunk size) must be written to the staging file while
    // the upload stream is still open.
    let first_chunk: Vec<u8> = (0..(512 * 1024))
        .map(|index| ((index * 13 + 7) % 251) as u8)
        .collect();
    let tail_chunk: Vec<u8> = (0..(512 * 1024 + 19))
        .map(|index| ((index * 29 + 5) % 251) as u8)
        .collect();

    let (messages, receiver) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        proto::FileService::upload_file(
            &bridge,
            RequestContext::default(),
            Box::pin(tokio_stream::wrappers::ReceiverStream::new(receiver)),
        )
        .await
    });
    for request in [header(&destination.to_string_lossy()), chunk(&first_chunk)] {
        messages
            .send(Ok(connectrpc::StreamMessage::from_message(&request)))
            .await
            .unwrap();
    }
    let wait = Instant::now() + Duration::from_secs(5);
    while staging_entries(harness.workspace_root())
        .first()
        .and_then(|staging| std::fs::metadata(staging).ok())
        .map_or(0, |metadata| metadata.len())
        != first_chunk.len() as u64
    {
        assert!(
            Instant::now() < wait,
            "512 KiB chunk stalled in store-and-forward buffer instead of streaming to staging"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    messages
        .send(Ok(connectrpc::StreamMessage::from_message(&chunk(
            &tail_chunk,
        ))))
        .await
        .unwrap();
    drop(messages);

    let uploaded = task.await.expect("upload task").expect("upload").body;
    let mut expected = first_chunk;
    expected.extend_from_slice(&tail_chunk);
    assert_eq!(uploaded.size, i64::try_from(expected.len()).unwrap());
    assert_eq!(std::fs::read(&destination).unwrap(), expected);
    let mode = std::fs::metadata(&destination)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, UPLOAD_MODE);
    assert!(staging_entries(harness.workspace_root()).is_empty());
    harness.shutdown().await;
}

#[derive(Clone)]
struct ConcurrentFileBackend {
    daemon: DaemonClient,
    barrier: Arc<tokio::sync::Barrier>,
    admit_err: Option<connectrpc::ErrorCode>,
    daemon_err: Option<connectrpc::ErrorCode>,
}

#[async_trait]
impl FileBackend for ConcurrentFileBackend {
    fn authorize(&self, _ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
        Ok(())
    }

    async fn admit_stream(
        &self,
        _ctx: &RequestContext,
        _org_id: &str,
        _environment_id: &str,
    ) -> Result<Option<crate::drain::EndSignal>, connectrpc::ConnectError> {
        self.barrier.wait().await;
        if let Some(code) = self.admit_err {
            return Err(connectrpc::ConnectError::new(code, "access revoked"));
        }
        Ok(None)
    }

    fn validation_error(
        &self,
        _violations: Vec<FieldViolation>,
        _request_id: Option<&str>,
    ) -> connectrpc::ConnectError {
        connectrpc::ConnectError::invalid_argument("invalid")
    }

    fn daemon_error(
        &self,
        error: DaemonClientError,
        _request_id: Option<&str>,
    ) -> connectrpc::ConnectError {
        connectrpc::ConnectError::internal(format!("{error:?}"))
    }

    fn invalid_file_type(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
        connectrpc::ConnectError::invalid_argument("not a regular file")
    }

    fn is_directory(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
        connectrpc::ConnectError::invalid_argument("is a directory")
    }

    async fn daemon(
        &self,
        _ctx: &RequestContext,
        _org_id: &str,
        _environment_id: &str,
    ) -> Result<DaemonClient, connectrpc::ConnectError> {
        self.barrier.wait().await;
        if let Some(code) = self.daemon_err {
            return Err(connectrpc::ConnectError::new(code, "daemon unavailable"));
        }
        Ok(self.daemon.clone())
    }
}

#[tokio::test]
async fn upload_and_download_run_admit_stream_and_daemon_concurrently_with_admit_precedence() {
    let harness = DaemonHarness::spawn().await;
    let destination = harness.workspace_root().join("concurrent.bin");
    // Mixed chunk sizes exercise every `StagedWrites::push_owned` branch:
    // empty, <256 KiB takeover, 512 KiB zero-copy direct dispatch, and >1 MiB split.
    let small: Vec<u8> = vec![1_u8; 4096];
    let medium: Vec<u8> = vec![2_u8; 512 * 1024];
    let large: Vec<u8> = vec![3_u8; 1024 * 1024 + 37];
    let mut expected = Vec::new();
    expected.extend_from_slice(&medium);
    expected.extend_from_slice(&small);
    expected.extend_from_slice(&large);

    let upload_bridge = FileBridge::new(ConcurrentFileBackend {
        daemon: harness.client().await,
        barrier: Arc::new(tokio::sync::Barrier::new(2)),
        admit_err: None,
        daemon_err: None,
    });
    let requests = vec![
        header(&destination.to_string_lossy()),
        chunk(&[]),
        chunk(&medium),
        chunk(&small),
        chunk(&large),
    ];
    let uploaded = tokio::time::timeout(
        Duration::from_secs(5),
        proto::FileService::upload_file(
            &upload_bridge,
            RequestContext::default(),
            Box::pin(futures::stream::iter(requests.into_iter().map(|request| {
                Ok(connectrpc::StreamMessage::from_message(&request))
            }))),
        ),
    )
    .await
    .expect("upload_file admit_stream and daemon must run concurrently")
    .expect("upload")
    .body;
    assert_eq!(uploaded.size, i64::try_from(expected.len()).unwrap());
    assert_eq!(std::fs::read(&destination).unwrap(), expected);

    // Verify admit_stream error takes precedence over daemon error on upload_file.
    let denied_bridge = FileBridge::new(ConcurrentFileBackend {
        daemon: harness.client().await,
        barrier: Arc::new(tokio::sync::Barrier::new(2)),
        admit_err: Some(connectrpc::ErrorCode::Unauthenticated),
        daemon_err: Some(connectrpc::ErrorCode::Unavailable),
    });
    let denied_err = match tokio::time::timeout(
        Duration::from_secs(5),
        proto::FileService::upload_file(
            &denied_bridge,
            RequestContext::default(),
            Box::pin(futures::stream::iter(
                [header(&destination.to_string_lossy())]
                    .into_iter()
                    .map(|request| Ok(connectrpc::StreamMessage::from_message(&request))),
            )),
        ),
    )
    .await
    .expect("upload_file admit_stream and daemon must run concurrently")
    {
        Ok(_) => panic!("expected unauthenticated from admit_stream"),
        Err(err) => err,
    };
    assert_eq!(denied_err.code, connectrpc::ErrorCode::Unauthenticated);

    // Verify download_file runs admit_stream and daemon concurrently.
    let download_bridge = FileBridge::new(ConcurrentFileBackend {
        daemon: harness.client().await,
        barrier: Arc::new(tokio::sync::Barrier::new(2)),
        admit_err: None,
        daemon_err: None,
    });
    let dl_req = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: destination.to_string_lossy().into_owned(),
        ..Default::default()
    };
    use buffa::HasMessageView as _;
    let dl_body = bytes::Bytes::from(buffa::Message::encode_to_vec(&dl_req));
    let dl_view = proto::DownloadFileRequest::decode_view(&dl_body).expect("decode download view");
    let mut dl_stream = tokio::time::timeout(
        Duration::from_secs(5),
        proto::FileService::download_file(
            &download_bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&dl_view, &dl_body),
        ),
    )
    .await
    .expect("download_file admit_stream and daemon must run concurrently")
    .expect("download")
    .body;
    let mut downloaded = Vec::new();
    while let Some(frame) = dl_stream.next().await {
        if let Some(proto::download_file_response::Payload::Chunk(bytes)) =
            frame.expect("download frame").payload
        {
            downloaded.extend_from_slice(&bytes);
        }
    }
    assert_eq!(downloaded, expected);
    harness.shutdown().await;
}

#[tokio::test]
async fn upload_makes_forward_progress_when_replica_budget_is_saturated_and_releases_permits() {
    let harness = DaemonHarness::spawn().await;
    let data = (0..(4 * staged::UPLOAD_WRITE_BYTES + 123))
        .map(|index| ((index * 23 + 11) % 251) as u8)
        .collect::<Vec<_>>();

    for budget in [0_usize, staged::UPLOAD_WRITE_BYTES] {
        let bridge = FileBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            restart_deadline: None,
        })
        .with_stream_budget(budget);
        let destination = harness
            .workspace_root()
            .join(format!("upload-budget-{budget}.bin"));
        let mut requests = vec![header(&destination.to_string_lossy())];
        requests.extend(data.chunks(UPLOAD_CHUNK_BYTES).map(chunk));
        let uploaded = proto::FileService::upload_file(
            &bridge,
            RequestContext::default(),
            Box::pin(futures::stream::iter(requests.into_iter().map(|request| {
                Ok(connectrpc::StreamMessage::from_message(&request))
            }))),
        )
        .await
        .expect("upload under constrained replica budget")
        .body;
        assert_eq!(uploaded.size, i64::try_from(data.len()).unwrap());
        assert_eq!(std::fs::read(&destination).unwrap(), data);
        assert_eq!(
            bridge.stream_budget.available_bytes(),
            budget,
            "upload must release all replica window permits on completion"
        );
    }

    harness.shutdown().await;
}
