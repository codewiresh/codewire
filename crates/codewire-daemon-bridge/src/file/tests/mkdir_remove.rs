//! Typed `Mkdir` and `Remove` RPCs and symlink downloads (#7313) against the
//! actual confined daemon.

use std::os::unix::fs::PermissionsExt as _;

use buffa::{HasMessageView as _, Message as _};

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(30);

fn bridge(daemon: DaemonClient) -> FileBridge<TestBackend> {
    FileBridge::new(TestBackend {
        daemon,
        deny_authorization: false,
        restart_deadline: None,
    })
}

async fn mkdir(
    bridge: &FileBridge<TestBackend>,
    path: &str,
    parents: bool,
    mode: u32,
) -> Result<proto::MkdirResponse, connectrpc::ConnectError> {
    let message = proto::MkdirRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: path.to_owned(),
        parents,
        mode,
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::MkdirRequest::decode_view(&body).expect("decode mkdir view");
    let response = proto::FileService::mkdir(
        bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await?;
    Ok(response.body)
}

async fn remove(
    bridge: &FileBridge<TestBackend>,
    path: &str,
    recursive: bool,
    force: bool,
) -> Result<(), connectrpc::ConnectError> {
    let message = proto::RemoveRequest {
        org_id: "local".into(),
        environment_id: "environment".into(),
        path: path.to_owned(),
        recursive,
        force,
        ..Default::default()
    };
    let body = bytes::Bytes::from(message.encode_to_vec());
    let view = proto::RemoveRequest::decode_view(&body).expect("decode remove view");
    proto::FileService::remove(
        bridge,
        RequestContext::default(),
        ServiceRequest::from_parts(&view, &body),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn mkdir_supports_parents_mode_and_validation() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let harness = DaemonHarness::spawn().await;
        let bridge = bridge(harness.client().await);
        let root = harness.workspace_root().to_owned();

        // parents=false fails on missing parent.
        let nested = root.join("a/b/c");
        let missing = mkdir(&bridge, nested.to_str().unwrap(), false, 0)
            .await
            .expect_err("parents=false must fail when parent is missing");
        assert_eq!(missing.code, connectrpc::ErrorCode::NotFound);

        // parents=true creates missing ancestors and succeeds idempotently.
        let created = mkdir(&bridge, nested.to_str().unwrap(), true, 0o750)
            .await
            .expect("mkdir -p");
        assert_eq!(created.path, nested.to_string_lossy());
        assert!(nested.is_dir());
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o750
        );
        mkdir(&bridge, nested.to_str().unwrap(), true, 0)
            .await
            .expect("mkdir -p is idempotent on existing directory");

        // parents=true fails when path exists as a regular file.
        let file = root.join("plain.txt");
        std::fs::write(&file, b"hi").unwrap();
        let file_err = mkdir(&bridge, file.to_str().unwrap(), true, 0)
            .await
            .expect_err("mkdir on a regular file must fail");
        assert_eq!(file_err.code, connectrpc::ErrorCode::InvalidArgument);

        // Invalid mode and NUL bytes are rejected before touching the daemon.
        let bad_mode = mkdir(
            &bridge,
            root.join("bad-mode").to_str().unwrap(),
            false,
            0o10000,
        )
        .await
        .expect_err("mode > 07777 must fail");
        assert_eq!(bad_mode.code, connectrpc::ErrorCode::InvalidArgument);
        let bad_nul = mkdir(&bridge, "/workspace/a\0b", true, 0)
            .await
            .expect_err("NUL path must fail");
        assert_eq!(bad_nul.code, connectrpc::ErrorCode::InvalidArgument);

        harness.shutdown().await;
    })
    .await
    .expect("mkdir test timed out");
}

#[tokio::test]
async fn remove_handles_files_symlinks_recursive_trees_and_force() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let harness = DaemonHarness::spawn().await;
        let bridge = bridge(harness.client().await);
        let root = harness.workspace_root().to_owned();

        // Missing path: force=false -> NotFound; force=true -> Ok.
        let missing = root.join("nope");
        let err = remove(&bridge, missing.to_str().unwrap(), false, false)
            .await
            .expect_err("missing path without force must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::NotFound);
        remove(&bridge, missing.to_str().unwrap(), false, true)
            .await
            .expect("force=true ignores missing path");

        // Removing a symlink removes only the link, never its target.
        let target = root.join("keep.txt");
        let link = root.join("link.txt");
        std::fs::write(&target, b"kept").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        remove(&bridge, link.to_str().unwrap(), false, false)
            .await
            .expect("remove symlink");
        assert!(!link.exists() && std::fs::symlink_metadata(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"kept");

        // Non-empty directory: recursive=false fails, recursive=true removes tree.
        let tree = root.join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub/file.txt"), b"data").unwrap();
        std::os::unix::fs::symlink(&target, tree.join("sub/link-to-keep")).unwrap();
        let err = remove(&bridge, tree.to_str().unwrap(), false, false)
            .await
            .expect_err("non-recursive remove on non-empty dir must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        assert!(tree.exists());

        remove(&bridge, tree.to_str().unwrap(), true, false)
            .await
            .expect("recursive remove");
        assert!(!tree.exists());
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"kept",
            "symlink target outside removed tree must stay untouched"
        );

        // Removing workspace root itself is refused and must never touch its contents.
        for force in [false, true] {
            let root_err = remove(&bridge, root.to_str().unwrap(), true, force)
                .await
                .expect_err("removing workspace root must fail");
            assert_eq!(root_err.code, connectrpc::ErrorCode::InvalidArgument);
            assert!(root.is_dir());
            assert_eq!(
                std::fs::read(&target).unwrap(),
                b"kept",
                "keep.txt inside workspace root must survive refused recursive remove (force={force})"
            );
        }

        harness.shutdown().await;
    })
    .await
    .expect("remove test timed out");
}

#[tokio::test]
async fn download_follows_valid_in_bounds_symlink_and_refuses_escape() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let harness = DaemonHarness::spawn().await;
        let bridge = bridge(harness.client().await);
        let root = harness.workspace_root().to_owned();

        let real = root.join("real.txt");
        let rel_link = root.join("rel-link.txt");
        let abs_link = root.join("abs-link.txt");
        let escape_link = root.join("escape-link.txt");
        std::fs::write(&real, b"symlink-payload").unwrap();
        std::os::unix::fs::symlink("real.txt", &rel_link).unwrap();
        std::os::unix::fs::symlink(&real, &abs_link).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &escape_link).unwrap();

        for link in [&rel_link, &abs_link] {
            let message = proto::DownloadFileRequest {
                org_id: "local".into(),
                environment_id: "environment".into(),
                path: link.to_string_lossy().into_owned(),
                ..Default::default()
            };
            let body = bytes::Bytes::from(message.encode_to_vec());
            let view = proto::DownloadFileRequest::decode_view(&body).expect("decode view");
            let response = proto::FileService::download_file(
                &bridge,
                RequestContext::default(),
                ServiceRequest::from_parts(&view, &body),
            )
            .await
            .expect("download valid symlink");
            let mut frames = response.body;
            let mut received = Vec::new();
            while let Some(frame) = frames.next().await {
                if let Some(proto::download_file_response::Payload::Chunk(chunk)) =
                    frame.expect("frame").payload
                {
                    received.extend_from_slice(&chunk);
                }
            }
            assert_eq!(received, b"symlink-payload");
        }

        let escape_msg = proto::DownloadFileRequest {
            org_id: "local".into(),
            environment_id: "environment".into(),
            path: escape_link.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let body = bytes::Bytes::from(escape_msg.encode_to_vec());
        let view = proto::DownloadFileRequest::decode_view(&body).expect("decode view");
        let err = match proto::FileService::download_file(
            &bridge,
            RequestContext::default(),
            ServiceRequest::from_parts(&view, &body),
        )
        .await
        {
            Ok(_) => panic!("escaping symlink must be refused"),
            Err(err) => err,
        };
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);

        harness.shutdown().await;
    })
    .await
    .expect("download symlink test timed out");
}

#[test]
fn legacy_directory_not_empty_classifier_never_matches_invalid_argument() {
    assert!(is_legacy_directory_not_empty(&tonic::Status::internal(
        "Directory not empty (os error 39)"
    )));
    assert!(!is_legacy_directory_not_empty(
        &tonic::Status::invalid_argument("Directory not empty (os error 39)")
    ));
    assert!(!is_legacy_directory_not_empty(
        &tonic::Status::invalid_argument("operation requires a path below the workspace root")
    ));
    assert!(!is_legacy_directory_not_empty(&tonic::Status::internal(
        "unexpected io failure"
    )));
}
