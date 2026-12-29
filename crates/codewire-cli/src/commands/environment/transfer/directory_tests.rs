use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use codewire_proto::codewire::v1::{
    DownloadFileRequest, DownloadFileResponse, FileEntry, FileService, ListFilesRequest,
    ListFilesResponse, MkdirRequest, MkdirResponse, RemoveRequest, RemoveResponse, StatFileRequest,
    StatFileResponse, UploadFilePartRequest, UploadFilePartResponse, UploadFileRequest,
    UploadFileResponse, WriteFilesRequest, WriteFilesResponse, download_file_response,
    upload_file_request,
};
use connectrpc::{
    ConnectError, InboundStream, RequestContext, Response, ServiceRequest, ServiceResult,
    ServiceStream,
};
use futures::StreamExt as _;

use super::*;

#[derive(Default)]
struct MemoryState {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
    symlinks: BTreeSet<String>,
    stat_calls: Vec<String>,
    mkdir_calls: Vec<String>,
    upload_calls: Vec<String>,
    list_calls: Vec<String>,
    download_calls: Vec<String>,
    legacy_invalid_argument_on_dir: bool,
}

#[derive(Default)]
struct MemoryRemoteFs {
    state: Mutex<MemoryState>,
}

impl MemoryRemoteFs {
    fn add_dir(&self, path: &str) {
        self.state.lock().unwrap().dirs.insert(path.to_owned());
    }

    fn add_file(&self, path: &str, data: &[u8]) {
        self.state
            .lock()
            .unwrap()
            .files
            .insert(path.to_owned(), data.to_vec());
    }

    fn add_symlink(&self, path: &str) {
        self.state.lock().unwrap().symlinks.insert(path.to_owned());
    }

    fn dir_entries(&self, dir: &str) -> Vec<FileEntry> {
        let state = self.state.lock().unwrap();
        let prefix = if dir == "/" {
            "/".to_owned()
        } else {
            format!("{}/", dir.trim_end_matches('/'))
        };
        let mut entries = Vec::new();
        for path in &state.dirs {
            if let Some(rest) = path.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.push(FileEntry {
                    name: rest.to_owned(),
                    is_dir: true,
                    mode: 0o040755,
                    ..Default::default()
                });
            }
        }
        for (path, data) in &state.files {
            if let Some(rest) = path.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.push(FileEntry {
                    name: rest.to_owned(),
                    size: data.len() as i64,
                    is_dir: false,
                    mode: 0o100644,
                    ..Default::default()
                });
            }
        }
        for path in &state.symlinks {
            if let Some(rest) = path.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.push(FileEntry {
                    name: rest.to_owned(),
                    is_dir: false,
                    mode: 0o120777,
                    ..Default::default()
                });
            }
        }
        entries
    }
}

impl RemoteFs for MemoryRemoteFs {
    async fn stat(&self, remote_path: &str) -> anyhow::Result<RemoteStat> {
        let mut state = self.state.lock().unwrap();
        state.stat_calls.push(remote_path.to_owned());
        if state.dirs.contains(remote_path) {
            return Ok(RemoteStat::Found(FileEntry {
                name: remote_path.to_owned(),
                is_dir: true,
                mode: 0o040755,
                ..Default::default()
            }));
        }
        if let Some(data) = state.files.get(remote_path) {
            return Ok(RemoteStat::Found(FileEntry {
                name: remote_path.to_owned(),
                size: data.len() as i64,
                is_dir: false,
                mode: 0o100644,
                ..Default::default()
            }));
        }
        Ok(RemoteStat::NotFound(anyhow::anyhow!(
            "not found: {remote_path}"
        )))
    }

    async fn list(&self, remote_path: &str) -> anyhow::Result<Vec<FileEntry>> {
        self.state
            .lock()
            .unwrap()
            .list_calls
            .push(remote_path.to_owned());
        Ok(self.dir_entries(remote_path))
    }

    async fn mkdir(&self, remote_path: &str) -> anyhow::Result<()> {
        let mut state = self.state.lock().unwrap();
        state.mkdir_calls.push(remote_path.to_owned());
        state.dirs.insert(remote_path.to_owned());
        Ok(())
    }

    async fn upload_file(&self, local_path: &Path, remote_path: &str) -> anyhow::Result<u64> {
        let data = tokio::fs::read(local_path).await?;
        let len = data.len() as u64;
        let mut state = self.state.lock().unwrap();
        state.upload_calls.push(remote_path.to_owned());
        state.files.insert(remote_path.to_owned(), data);
        Ok(len)
    }

    async fn download_file(&self, remote_path: &str, local_path: &Path) -> anyhow::Result<u64> {
        let data = {
            let mut state = self.state.lock().unwrap();
            state.download_calls.push(remote_path.to_owned());
            if state.dirs.contains(remote_path) {
                if state.legacy_invalid_argument_on_dir {
                    return Err(anyhow::Error::new(ConnectError::invalid_argument(
                        "path is not a regular file",
                    )));
                }
                return Err(anyhow::Error::new(
                    ConnectError::invalid_argument("path is a directory").with_detail(
                        connectrpc::ErrorDetail::from_message(
                            "google.rpc.ErrorInfo",
                            &codewire_proto::google::rpc::ErrorInfo {
                                reason: "IS_DIRECTORY".into(),
                                domain: "codewire.sh".into(),
                                ..Default::default()
                            },
                        ),
                    ),
                ));
            }
            state
                .files
                .get(remote_path)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing remote file {remote_path}"))?
        };
        tokio::fs::write(local_path, &data).await?;
        Ok(data.len() as u64)
    }
}

#[tokio::test]
async fn upload_directory_without_recursive_is_refused_naming_flag() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("tree");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("a.txt"), b"hello").unwrap();

    let remote = MemoryRemoteFs::default();
    let error = copy_upload(&remote, &src, "my-env", "/workspace/tree", false)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("is a directory") && message.contains("-r"),
        "expected directory refusal naming -r, got: {message}"
    );
    let state = remote.state.lock().unwrap();
    assert!(state.mkdir_calls.is_empty());
    assert!(state.upload_calls.is_empty());
}

#[tokio::test]
async fn download_directory_without_recursive_is_refused_naming_flag() {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("out");

    let remote = MemoryRemoteFs::default();
    remote.add_dir("/workspace/tree");
    remote.add_file("/workspace/tree/a.txt", b"hello");

    let error = copy_download(&remote, "my-env", "/workspace/tree", &dst, false)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("is a directory") && message.contains("-r"),
        "expected directory refusal naming -r, got: {message}"
    );
    assert!(
        !dst.exists(),
        "refused download must not create destination"
    );
    let state = remote.state.lock().unwrap();
    assert!(
        state.stat_calls.is_empty(),
        "non-recursive download must skip upfront StatFile"
    );
    assert!(state.list_calls.is_empty());
    assert_eq!(state.download_calls, vec!["/workspace/tree"]);
}

#[tokio::test]
async fn non_recursive_file_download_skips_stat_rpc() {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("out.txt");

    let remote = MemoryRemoteFs::default();
    remote.add_file("/workspace/file.txt", b"fast-download");

    let summary = copy_download(&remote, "my-env", "/workspace/file.txt", &dst, false)
        .await
        .unwrap();
    assert_eq!(summary, CopySummary::File { bytes: 13 });
    assert_eq!(std::fs::read(&dst).unwrap(), b"fast-download");

    let state = remote.state.lock().unwrap();
    assert!(
        state.stat_calls.is_empty(),
        "must not call StatFile on non-recursive file download"
    );
    assert_eq!(state.download_calls, vec!["/workspace/file.txt"]);
}

#[tokio::test]
async fn non_recursive_directory_download_falls_back_to_stat_on_legacy_invalid_argument() {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("out");

    let remote = MemoryRemoteFs::default();
    remote.state.lock().unwrap().legacy_invalid_argument_on_dir = true;
    remote.add_dir("/workspace/tree");

    let error = copy_download(&remote, "my-env", "/workspace/tree", &dst, false)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("is a directory") && message.contains("-r"),
        "expected directory refusal naming -r, got: {message}"
    );
    let state = remote.state.lock().unwrap();
    assert_eq!(state.stat_calls, vec!["/workspace/tree"]);
}

#[tokio::test]
async fn upload_directory_recursive_copies_nested_files_and_empty_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("tree");
    std::fs::create_dir_all(src.join("sub/empty")).unwrap();
    std::fs::write(src.join("root.txt"), b"root-bytes").unwrap();
    std::fs::write(src.join("sub/nested.txt"), b"nested").unwrap();

    let remote = MemoryRemoteFs::default();
    let summary = copy_upload(&remote, &src, "my-env", "/workspace/tree", true)
        .await
        .unwrap();
    assert_eq!(
        summary,
        CopySummary::Directory {
            files: 2,
            bytes: 16
        }
    );

    let state = remote.state.lock().unwrap();
    assert!(state.dirs.contains("/workspace/tree"));
    assert!(state.dirs.contains("/workspace/tree/sub"));
    assert!(state.dirs.contains("/workspace/tree/sub/empty"));
    assert_eq!(
        state
            .files
            .get("/workspace/tree/root.txt")
            .map(Vec::as_slice),
        Some(b"root-bytes".as_slice())
    );
    assert_eq!(
        state
            .files
            .get("/workspace/tree/sub/nested.txt")
            .map(Vec::as_slice),
        Some(b"nested".as_slice())
    );
}

#[tokio::test]
async fn upload_directory_recursive_into_existing_remote_dir_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("tree");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("big.bin"), b"payload").unwrap();

    let remote = MemoryRemoteFs::default();
    remote.add_dir("/workspace/tree");

    let summary = copy_upload(&remote, &src, "my-env", "/workspace/tree", true)
        .await
        .unwrap();
    assert_eq!(summary, CopySummary::Directory { files: 1, bytes: 7 });

    let state = remote.state.lock().unwrap();
    assert_eq!(
        state
            .files
            .get("/workspace/tree/big.bin")
            .map(Vec::as_slice),
        Some(b"payload".as_slice())
    );
    assert!(
        !state.dirs.contains("/workspace/tree/tree"),
        "rerunning cw cp -r must not nest the directory"
    );
}

#[tokio::test]
async fn upload_directory_recursive_refuses_existing_remote_file_destination() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("tree");
    std::fs::create_dir(&src).unwrap();

    let remote = MemoryRemoteFs::default();
    remote.add_file("/workspace/file.txt", b"existing");

    let error = copy_upload(&remote, &src, "my-env", "/workspace/file.txt", true)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("not a directory"),
        "got: {error:#}"
    );
}

#[tokio::test]
async fn download_directory_recursive_copies_nested_files_and_empty_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("downloaded");

    let remote = MemoryRemoteFs::default();
    remote.add_dir("/workspace/tree");
    remote.add_dir("/workspace/tree/sub");
    remote.add_dir("/workspace/tree/sub/empty");
    remote.add_file("/workspace/tree/root.txt", b"root-bytes");
    remote.add_file("/workspace/tree/sub/nested.txt", b"nested");
    remote.add_symlink("/workspace/tree/link");

    let summary = copy_download(&remote, "my-env", "/workspace/tree", &dst, true)
        .await
        .unwrap();
    assert_eq!(
        summary,
        CopySummary::Directory {
            files: 2,
            bytes: 16
        }
    );

    assert!(dst.join("sub/empty").is_dir());
    assert_eq!(std::fs::read(dst.join("root.txt")).unwrap(), b"root-bytes");
    assert_eq!(
        std::fs::read(dst.join("sub/nested.txt")).unwrap(),
        b"nested"
    );
    assert!(!dst.join("link").exists(), "symlinks should be skipped");
}

#[tokio::test]
async fn download_directory_recursive_refuses_existing_local_file_destination() {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("existing.txt");
    std::fs::write(&dst, b"keep").unwrap();

    let remote = MemoryRemoteFs::default();
    remote.add_dir("/workspace/tree");

    let error = copy_download(&remote, "my-env", "/workspace/tree", &dst, true)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("not a directory"),
        "got: {error:#}"
    );
    assert_eq!(std::fs::read(&dst).unwrap(), b"keep");
}

#[test]
fn remote_entry_name_validation_rejects_traversal() {
    for bad in ["", ".", "..", "a/b", "a\\b", "bad\0name"] {
        assert!(
            validate_remote_entry_name(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
    assert!(validate_remote_entry_name("normal.txt").is_ok());
    assert!(validate_remote_entry_name(".git").is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn upload_directory_recursive_skips_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("tree");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("real.txt"), b"ok").unwrap();
    std::os::unix::fs::symlink(src.join("real.txt"), src.join("sym.txt")).unwrap();

    let remote = MemoryRemoteFs::default();
    let summary = copy_upload(&remote, &src, "my-env", "/workspace/tree", true)
        .await
        .unwrap();
    assert_eq!(summary, CopySummary::Directory { files: 1, bytes: 2 });
    let state = remote.state.lock().unwrap();
    assert!(state.files.contains_key("/workspace/tree/real.txt"));
    assert!(!state.files.contains_key("/workspace/tree/sym.txt"));
}

#[tokio::test]
async fn single_file_works_with_recursive_flag_in_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("one.txt");
    let dst = dir.path().join("back.txt");
    std::fs::write(&src, b"single").unwrap();

    let remote = MemoryRemoteFs::default();
    let uploaded = copy_upload(&remote, &src, "my-env", "/workspace/one.txt", true)
        .await
        .unwrap();
    assert_eq!(uploaded, CopySummary::File { bytes: 6 });

    let downloaded = copy_download(&remote, "my-env", "/workspace/one.txt", &dst, true)
        .await
        .unwrap();
    assert_eq!(downloaded, CopySummary::File { bytes: 6 });
    assert_eq!(std::fs::read(&dst).unwrap(), b"single");
}

/// End-to-end ConnectRPC `FileService` backing a tree in memory, verifying
/// `CloudRemoteFs` + `EnvironmentClient` for both directions and refusal.
#[derive(Default)]
struct FakeTreeService {
    fs: MemoryRemoteFs,
}

#[allow(refining_impl_trait)]
impl FileService for FakeTreeService {
    async fn list_files(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, ListFilesRequest>,
    ) -> ServiceResult<ListFilesResponse> {
        let path = request.to_owned_message().path;
        let entries = self.fs.dir_entries(&path);
        Response::ok(ListFilesResponse {
            entries,
            next_page_token: String::new(),
            ..Default::default()
        })
    }

    async fn stat_file(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, StatFileRequest>,
    ) -> ServiceResult<StatFileResponse> {
        let path = request.to_owned_message().path;
        let state = self.fs.state.lock().unwrap();
        if state.dirs.contains(&path) {
            return Response::ok(StatFileResponse {
                entry: buffa::MessageField::some(FileEntry {
                    name: path,
                    is_dir: true,
                    mode: 0o040755,
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        if let Some(data) = state.files.get(&path) {
            return Response::ok(StatFileResponse {
                entry: buffa::MessageField::some(FileEntry {
                    name: path,
                    size: data.len() as i64,
                    is_dir: false,
                    mode: 0o100644,
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        Err(ConnectError::not_found("file not found"))
    }

    async fn download_file(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, DownloadFileRequest>,
    ) -> ServiceResult<ServiceStream<DownloadFileResponse>> {
        let path = request.to_owned_message().path;
        let data = {
            let state = self.fs.state.lock().unwrap();
            if state.dirs.contains(&path) {
                return Err(ConnectError::invalid_argument("path is a directory"));
            }
            state
                .files
                .get(&path)
                .cloned()
                .ok_or_else(|| ConnectError::not_found("file not found"))?
        };
        let info = DownloadFileResponse {
            payload: Some(download_file_response::Payload::Info(Box::new(FileEntry {
                size: data.len() as i64,
                mode: 0o100644,
                ..Default::default()
            }))),
            ..Default::default()
        };
        let chunk = DownloadFileResponse {
            payload: Some(download_file_response::Payload::Chunk(data)),
            ..Default::default()
        };
        Response::stream_ok(futures::stream::iter(vec![Ok(info), Ok(chunk)]))
    }

    async fn upload_file(
        &self,
        _: RequestContext,
        mut requests: InboundStream<UploadFileRequest>,
    ) -> ServiceResult<UploadFileResponse> {
        let mut path = String::new();
        let mut data = Vec::new();
        while let Some(message) = requests.next().await {
            match message?.to_owned_message().payload {
                Some(upload_file_request::Payload::Header(header)) => path = header.path,
                Some(upload_file_request::Payload::Chunk(chunk)) => data.extend(chunk),
                None => {}
            }
        }
        let size = data.len() as i64;
        self.fs
            .state
            .lock()
            .unwrap()
            .files
            .insert(path.clone(), data);
        Response::ok(UploadFileResponse {
            path,
            size,
            ..Default::default()
        })
    }

    async fn upload_file_part(
        &self,
        _: RequestContext,
        _: InboundStream<UploadFilePartRequest>,
    ) -> ServiceResult<UploadFilePartResponse> {
        Err(ConnectError::unimplemented("upload_file_part"))
    }

    async fn write_files(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, WriteFilesRequest>,
    ) -> ServiceResult<WriteFilesResponse> {
        Err(ConnectError::unimplemented("write_files"))
    }

    async fn mkdir(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, MkdirRequest>,
    ) -> ServiceResult<MkdirResponse> {
        let path = request.to_owned_message().path;
        self.fs.state.lock().unwrap().dirs.insert(path.clone());
        Response::ok(MkdirResponse {
            path,
            ..Default::default()
        })
    }

    async fn remove(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, RemoveRequest>,
    ) -> ServiceResult<RemoveResponse> {
        Err(ConnectError::unimplemented("remove"))
    }

    async fn copy_file(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, codewire_proto::codewire::v1::CopyFileRequest>,
    ) -> ServiceResult<ServiceStream<codewire_proto::codewire::v1::CopyFileResponse>> {
        Err(ConnectError::unimplemented("copy_file"))
    }
}

#[tokio::test]
async fn cloud_client_roundtrips_directory_and_refuses_without_recursive() {
    let service = Arc::new(FakeTreeService::default());
    let app = axum::Router::new().fallback_service(
        connectrpc::Router::new()
            .add_service(Arc::clone(&service))
            .into_axum_service(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let platform = crate::config::ResolvedPlatformConfig::static_token(
        format!("http://{address}"),
        "synthetic-dir-transfer-token",
        true,
        None,
    );
    let client = crate::environment_client::EnvironmentClient::new(&platform).unwrap();
    let remote = crate::commands::environment::CloudRemoteFs {
        environment_client: &client,
        org_id: "org_1",
        environment_id: "env_1",
    };

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(src.join("nested/empty")).unwrap();
    std::fs::write(src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("nested/b.txt"), b"beta").unwrap();

    // Refused without -r on upload.
    let err = copy_upload(&remote, &src, "my-env", "/workspace/proj", false)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("-r"), "got: {err:#}");

    // Succeeds with -r on upload.
    let uploaded = copy_upload(&remote, &src, "my-env", "/workspace/proj", true)
        .await
        .unwrap();
    assert_eq!(uploaded, CopySummary::Directory { files: 2, bytes: 9 });

    // Refused without -r on download.
    let dst = dir.path().join("dst");
    let err = copy_download(&remote, "my-env", "/workspace/proj", &dst, false)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("-r"), "got: {err:#}");
    assert!(!dst.exists());

    // Succeeds with -r on download.
    let downloaded = copy_download(&remote, "my-env", "/workspace/proj", &dst, true)
        .await
        .unwrap();
    assert_eq!(downloaded, CopySummary::Directory { files: 2, bytes: 9 });
    assert_eq!(std::fs::read(dst.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(dst.join("nested/b.txt")).unwrap(), b"beta");
    assert!(dst.join("nested/empty").is_dir());
}

#[cfg(unix)]
#[tokio::test]
async fn download_directory_recursive_refuses_preexisting_interior_file_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside-canary.txt");
    std::fs::write(&outside, b"keep-me").unwrap();
    let dst = dir.path().join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    std::os::unix::fs::symlink(&outside, dst.join("escape.txt")).unwrap();

    let remote = MemoryRemoteFs::default();
    remote.add_dir("/workspace/tree");
    remote.add_file("/workspace/tree/escape.txt", b"overwritten");

    let err = copy_download(&remote, "my-env", "/workspace/tree", &dst, true)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("symlink"),
        "expected symlink refusal, got: {err:#}"
    );
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"keep-me",
        "symlink target outside destination must remain untouched"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn download_directory_recursive_refuses_preexisting_interior_dir_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let outside_dir = dir.path().join("outside-dir");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let dst = dir.path().join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    std::os::unix::fs::symlink(&outside_dir, dst.join("sub")).unwrap();

    let remote = MemoryRemoteFs::default();
    remote.add_dir("/workspace/tree");
    remote.add_dir("/workspace/tree/sub");
    remote.add_file("/workspace/tree/sub/pwn.txt", b"overwritten");

    let err = copy_download(&remote, "my-env", "/workspace/tree", &dst, true)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("symlink"),
        "expected symlink refusal, got: {err:#}"
    );
    assert!(
        !outside_dir.join("pwn.txt").exists(),
        "must not write through symlinked directory"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn single_file_download_still_follows_top_level_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real.txt");
    std::fs::write(&target, b"before").unwrap();
    let link = dir.path().join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let remote = MemoryRemoteFs::default();
    remote.add_file("/workspace/file.txt", b"after");

    let summary = copy_download(&remote, "my-env", "/workspace/file.txt", &link, false)
        .await
        .unwrap();
    assert_eq!(summary, CopySummary::File { bytes: 5 });
    assert_eq!(std::fs::read(&target).unwrap(), b"after");
}
