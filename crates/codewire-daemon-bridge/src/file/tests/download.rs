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
