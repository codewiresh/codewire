//! Downloads through the actual confined daemon.

use buffa::{HasMessageView as _, Message as _};

use super::*;

#[tokio::test]
async fn download_streams_the_whole_file_uncompressed() {
    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });
    // More than one daemon read, ending in a short public chunk.
    let read_bytes = usize::try_from(DOWNLOAD_READ_BYTES).unwrap();
    let payload = (0..(read_bytes + 3 * DOWNLOAD_CHUNK_BYTES + 17))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let source = harness.workspace_root().join("download.bin");
    std::fs::write(&source, &payload).expect("write download source");
    let message = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: source.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::DownloadFileRequest::decode_view(&body).expect("decode download view");

    let response = proto::FileService::download_file(
        &bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download a workspace file");
    // The override holds even when the client accepts gzip.
    assert_eq!(response.compress, Some(false));

    let mut frames = response.body;
    let info = match frames.next().await {
        Some(Ok(proto::DownloadFileResponse {
            payload: Some(proto::download_file_response::Payload::Info(info)),
            ..
        })) => info,
        _ => panic!("a download starts with the file information"),
    };
    assert_eq!(info.size, i64::try_from(payload.len()).unwrap());
    let mut received = Vec::new();
    let mut chunks = 0;
    while let Some(frame) = frames.next().await {
        match frame.expect("download frame").payload {
            Some(proto::download_file_response::Payload::Chunk(chunk)) => {
                assert!(chunk.len() <= DOWNLOAD_CHUNK_BYTES);
                received.extend_from_slice(&chunk);
                chunks += 1;
            }
            _ => panic!("only chunks follow the file information"),
        }
    }
    let first_read = usize::try_from(crate::file::download::DOWNLOAD_FIRST_READ_BYTES).unwrap();
    let expected_chunks = if payload.len() <= first_read {
        1
    } else {
        1 + (payload.len() - first_read).div_ceil(DOWNLOAD_CHUNK_BYTES)
    };
    assert_eq!(chunks, expected_chunks);
    assert_eq!(received, payload);

    // Small file (<= DOWNLOAD_CHUNK_BYTES) takes the single-chunk zero-copy path.
    let small_payload = vec![0x5a_u8; 4096];
    let small_source = harness.workspace_root().join("small-download.bin");
    std::fs::write(&small_source, &small_payload).expect("write small download source");
    let small_msg = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: small_source.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let small_body = bytes::Bytes::from(small_msg.encode_to_vec());
    let small_view =
        proto::DownloadFileRequest::decode_view(&small_body).expect("decode small download view");
    let mut small_frames = proto::FileService::download_file(
        &bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&small_view, &small_body),
    )
    .await
    .expect("download small workspace file")
    .body;
    let _ = small_frames.next().await.expect("small info").expect("ok");
    let small_chunk = match small_frames.next().await {
        Some(Ok(proto::DownloadFileResponse {
            payload: Some(proto::download_file_response::Payload::Chunk(chunk)),
            ..
        })) => chunk,
        _ => panic!("expected single chunk for small file"),
    };
    assert_eq!(small_chunk, small_payload);
    assert!(small_frames.next().await.is_none());

    harness.shutdown().await;
}

#[tokio::test]
async fn pipelined_download_preserves_byte_order_across_many_read_ahead_batches() {
    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });
    // Spans 18 daemon read batches (> DOWNLOAD_READ_AHEAD = 16) with a non-aligned tail.
    let read_bytes = usize::try_from(DOWNLOAD_READ_BYTES).unwrap();
    let payload = (0..((DOWNLOAD_READ_AHEAD + 2) * read_bytes + 123_457))
        .map(|index| ((index * 31 + 7) % 251) as u8)
        .collect::<Vec<_>>();
    let source = harness.workspace_root().join("pipelined-download.bin");
    std::fs::write(&source, &payload).expect("write pipelined download source");
    let message = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: source.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::DownloadFileRequest::decode_view(&body).expect("decode download view");

    let response = proto::FileService::download_file(
        &bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download large file");

    let mut frames = response.body;
    let info = match frames.next().await {
        Some(Ok(proto::DownloadFileResponse {
            payload: Some(proto::download_file_response::Payload::Info(info)),
            ..
        })) => info,
        _ => panic!("download must start with info frame"),
    };
    assert_eq!(info.size, i64::try_from(payload.len()).unwrap());
    let mut received = Vec::with_capacity(payload.len());
    while let Some(frame) = frames.next().await {
        match frame.expect("download frame").payload {
            Some(proto::download_file_response::Payload::Chunk(chunk)) => {
                assert!(chunk.len() <= DOWNLOAD_CHUNK_BYTES);
                received.extend_from_slice(&chunk);
            }
            _ => panic!("only chunks follow info"),
        }
    }
    assert_eq!(received, payload);
    assert_eq!(
        bridge.stream_budget.available_bytes(),
        window::STREAM_WINDOW_REPLICA_BUDGET_BYTES,
        "download must return all replica window permits on completion"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn download_makes_forward_progress_when_replica_budget_is_saturated_and_releases_on_drop() {
    assert_eq!(
        DOWNLOAD_READ_AHEAD * usize::try_from(DOWNLOAD_READ_BYTES).unwrap(),
        16 * 1024 * 1024
    );
    assert_eq!(staged::UPLOAD_MAX_IN_FLIGHT_BYTES, 16 * 1024 * 1024);
    assert_eq!(window::STREAM_WINDOW_REPLICA_BUDGET_BYTES, 64 * 1024 * 1024);

    let harness = DaemonHarness::spawn().await;
    let read_bytes = usize::try_from(DOWNLOAD_READ_BYTES).unwrap();
    let payload = (0..(3 * read_bytes + 4099))
        .map(|index| ((index * 19 + 5) % 251) as u8)
        .collect::<Vec<_>>();
    let source = harness.workspace_root().join("budget-download.bin");
    std::fs::write(&source, &payload).expect("write budget download source");

    // Even with a zero-byte replica budget, a download must still make forward
    // progress one read at a time instead of stalling.
    let zero_budget_bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    })
    .with_stream_budget(0);
    let message = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: source.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::DownloadFileRequest::decode_view(&body).expect("decode download view");
    let mut frames = proto::FileService::download_file(
        &zero_budget_bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download under zero budget")
    .body;
    let mut received = Vec::with_capacity(payload.len());
    while let Some(frame) = frames.next().await {
        if let Some(proto::download_file_response::Payload::Chunk(chunk)) =
            frame.expect("download frame").payload
        {
            received.extend_from_slice(&chunk);
        }
    }
    assert_eq!(received, payload);

    // Dropping a download mid-stream must release all held replica permits.
    let tight_budget = 2 * read_bytes;
    let tight_bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    })
    .with_stream_budget(tight_budget);
    let mut frames = proto::FileService::download_file(
        &tight_bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download under tight budget")
    .body;
    let _info = frames.next().await.expect("info frame").expect("info ok");
    drop(frames);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if tight_bridge.stream_budget.available_bytes() == tight_budget {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped download must release replica window permits");

    harness.shutdown().await;
}

#[test]
fn download_read_ahead_slow_start_ramps_smoothly_to_full_window() {
    use crate::file::download::{
        DOWNLOAD_CHUNK_BYTES, DOWNLOAD_FIRST_READ_BYTES, DOWNLOAD_READ_AHEAD,
        next_read_ahead_target,
    };

    assert_eq!(DOWNLOAD_FIRST_READ_BYTES, 256 * 1024);
    assert_eq!(
        i64::try_from(DOWNLOAD_CHUNK_BYTES).unwrap(),
        crate::file::download::DOWNLOAD_READ_BYTES
    );
    let mut target = 1_usize;
    let mut sequence = vec![target];
    for _ in 0..6 {
        target = next_read_ahead_target(target);
        sequence.push(target);
    }
    assert_eq!(
        sequence,
        vec![
            1,
            2,
            4,
            8,
            DOWNLOAD_READ_AHEAD,
            DOWNLOAD_READ_AHEAD,
            DOWNLOAD_READ_AHEAD,
        ]
    );
}

#[tokio::test]
async fn download_streams_64mib_file_with_high_throughput_and_exact_bounds() {
    const PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });

    // Fill 64 MiB with a deterministic non-constant pattern using a 1 MiB page.
    let page: Vec<u8> = (0_usize..(1024 * 1024))
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 8)) & 0xff) as u8)
        .collect();
    let source = harness.workspace_root().join("throughput-64m.bin");
    {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&source).expect("create 64 MiB fixture");
        for _ in 0..64 {
            file.write_all(&page).expect("write 1 MiB page");
        }
        file.flush().expect("flush 64 MiB fixture");
    }

    let message = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: source.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::DownloadFileRequest::decode_view(&body).expect("decode download view");

    let started = std::time::Instant::now();
    let mut frames = proto::FileService::download_file(
        &bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download 64 MiB file")
    .body;

    let info = match frames.next().await {
        Some(Ok(proto::DownloadFileResponse {
            payload: Some(proto::download_file_response::Payload::Info(info)),
            ..
        })) => info,
        _ => panic!("download must start with info frame"),
    };
    assert_eq!(info.size, i64::try_from(PAYLOAD_BYTES).unwrap());

    let mut total_bytes = 0_usize;
    let mut chunk_count = 0_usize;
    let mut first_chunk_len = None;
    while let Some(frame) = frames.next().await {
        match frame.expect("download frame").payload {
            Some(proto::download_file_response::Payload::Chunk(chunk)) => {
                assert!(!chunk.is_empty());
                assert!(chunk.len() <= DOWNLOAD_CHUNK_BYTES);
                if first_chunk_len.is_none() {
                    first_chunk_len = Some(chunk.len());
                }
                // Spot-check byte integrity at chunk start and end against the 1 MiB page pattern.
                assert_eq!(chunk[0], page[total_bytes % page.len()]);
                let last_idx = total_bytes + chunk.len() - 1;
                assert_eq!(chunk[chunk.len() - 1], page[last_idx % page.len()]);
                total_bytes += chunk.len();
                chunk_count += 1;
            }
            _ => panic!("only chunks follow info"),
        }
    }
    let elapsed = started.elapsed();
    let throughput_mb_s = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();

    assert_eq!(total_bytes, PAYLOAD_BYTES);
    assert_eq!(
        first_chunk_len,
        Some(usize::try_from(crate::file::download::DOWNLOAD_FIRST_READ_BYTES).unwrap())
    );
    assert!(chunk_count > 1);
    assert!(
        throughput_mb_s >= 35.0,
        "streaming 64 MiB loopback download throughput {throughput_mb_s:.1} MiB/s fell below 35 MiB/s floor"
    );
    assert_eq!(
        bridge.stream_budget.available_bytes(),
        window::STREAM_WINDOW_REPLICA_BUDGET_BYTES,
        "download must return all replica window permits on completion"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn download_streams_empty_file_and_rejects_symlink_escape() {
    let harness = DaemonHarness::spawn().await;
    let bridge = FileBridge::new(TestBackend {
        daemon: harness.client().await,
        deny_authorization: false,
        restart_deadline: None,
    });

    // Empty file emits only Info, then clean EOF.
    let empty_path = harness.workspace_root().join("empty.bin");
    std::fs::write(&empty_path, b"").expect("write empty file");
    let message = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: empty_path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::DownloadFileRequest::decode_view(&body).expect("decode empty view");
    let mut frames = proto::FileService::download_file(
        &bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download empty file")
    .body;
    let info = match frames.next().await {
        Some(Ok(proto::DownloadFileResponse {
            payload: Some(proto::download_file_response::Payload::Info(info)),
            ..
        })) => info,
        _ => panic!("expected info frame for empty file"),
    };
    assert_eq!(info.size, 0);
    assert!(frames.next().await.is_none());

    // Symlink pointing outside the workspace must be refused.
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret = outside.path().join("outside-secret.txt");
        std::fs::write(&secret, b"must-not-read").expect("write secret");
        let escape_link = harness.workspace_root().join("escape-download-link");
        std::os::unix::fs::symlink(&secret, &escape_link).expect("symlink");
        let escape_msg = proto::DownloadFileRequest {
            org_id: "local".into(),
            environment_id: "environment".into(),
            path: escape_link.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let escape_body = bytes::Bytes::from(escape_msg.encode_to_vec());
        let escape_view =
            proto::DownloadFileRequest::decode_view(&escape_body).expect("decode escape view");
        let err = match proto::FileService::download_file(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&escape_view, &escape_body),
        )
        .await
        {
            Ok(_) => panic!("symlink escape download must fail"),
            Err(err) => err,
        };
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn download_falls_back_to_unary_read_when_daemon_lacks_read_stream() {
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use codewire_daemon::config::Config;
    use codewire_daemon::service::DaemonServiceImpl;
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonServiceServer;
    use tonic::body::Body;
    use tonic::server::NamedService;
    use tower::Service;

    #[derive(Clone)]
    struct UnimplementedReadStreamService {
        inner: DaemonServiceServer<DaemonServiceImpl>,
    }

    impl NamedService for UnimplementedReadStreamService {
        const NAME: &'static str = <DaemonServiceServer<DaemonServiceImpl> as NamedService>::NAME;
    }

    impl Service<http::Request<Body>> for UnimplementedReadStreamService {
        type Response = http::Response<Body>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            <DaemonServiceServer<DaemonServiceImpl> as Service<http::Request<Body>>>::poll_ready(
                &mut self.inner,
                cx,
            )
        }

        fn call(&mut self, request: http::Request<Body>) -> Self::Future {
            if request.uri().path().ends_with("/ReadStream") {
                return Box::pin(async {
                    let response = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "12")
                        .header("grpc-message", "ReadStream unimplemented")
                        .body(Body::empty())
                        .expect("build unimplemented grpc response");
                    Ok(response)
                });
            }
            let fut = self.inner.call(request);
            Box::pin(fut)
        }
    }

    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let payload: Vec<u8> = (0..(2 * DOWNLOAD_CHUNK_BYTES + 1234))
        .map(|i| (i % 251) as u8)
        .collect();
    let source = workspace.path().join("legacy.bin");
    std::fs::write(&source, &payload).expect("write legacy fixture");

    let token = "legacy-daemon-test-token";
    let config = Config {
        interception: None,
        listen_addr: "127.0.0.1:0".into(),
        workspace_root: workspace.path().to_path_buf(),
        home_root: workspace.path().to_path_buf(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: codewire_daemon::DaemonAuthToken::new(token).unwrap(),
        process_execution: codewire_daemon::execution::ProcessExecution::Native,
        credential_bridge: None,
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: None,
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind legacy daemon");
    let addr = listener.local_addr().expect("local addr");
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let service = UnimplementedReadStreamService {
        inner: DaemonServiceServer::new(DaemonServiceImpl::new(config)),
    };
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_rx.await;
            }),
    );

    let client = crate::client::DaemonClient::connect(format!("http://{addr}"), token)
        .await
        .expect("connect legacy daemon");
    let bridge = FileBridge::new(TestBackend {
        daemon: client,
        deny_authorization: false,
        restart_deadline: None,
    });
    let message = proto::DownloadFileRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: source.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::DownloadFileRequest::decode_view(&body).expect("decode legacy view");
    let mut frames = proto::FileService::download_file(
        &bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await
    .expect("download from legacy daemon")
    .body;

    let _info = frames.next().await.expect("info").expect("info ok");
    let mut received = Vec::with_capacity(payload.len());
    while let Some(frame) = frames.next().await {
        if let Some(proto::download_file_response::Payload::Chunk(chunk)) =
            frame.expect("chunk").payload
        {
            received.extend_from_slice(&chunk);
        }
    }
    assert_eq!(received, payload);

    let _ = shutdown_tx.send(());
    let _ = server.await;
}
