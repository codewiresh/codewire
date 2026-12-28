//! Bounded sequential streaming file reader for `DaemonService::ReadStream`.
//!
//! Opens the confined target file once under the workload user identity, then
//! streams chunks over a single bounded channel from a blocking reader task so
//! large downloads avoid per-chunk `openat2`/`setfsuid` overhead and HTTP/2
//! multi-stream head-of-line contention while preserving sequential kernel
//! readahead.

use std::fs::File;
use std::io;
#[cfg(not(unix))]
use std::io::{Read as _, Seek as _, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt as _;

use codewire_daemon_proto::daemon::v1;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;

use super::FileError;

/// First streamed chunk size (256 KiB), matching `DOWNLOAD_FIRST_READ_BYTES`
/// for fast time-to-first-byte without waiting for a full 1 MiB read.
pub const READ_STREAM_FIRST_CHUNK_BYTES: usize = 256 * 1024;

/// Steady-state streamed chunk size (1 MiB), matching `DOWNLOAD_CHUNK_BYTES`
/// so each daemon chunk moves zero-copy into a public `DownloadFileResponse`.
pub const READ_STREAM_CHUNK_BYTES: usize = 1024 * 1024;

/// Bounded channel depth in the guest daemon (8 * 1 MiB = 8 MiB ceiling) so a
/// stalled receiver exerts backpressure without unbounded guest memory growth.
pub const READ_STREAM_CHANNEL_CAPACITY: usize = 8;

/// Confined file descriptor opened for reading, with validated start offset
/// and byte count clamped to the file's size at open time.
pub struct OpenedRead {
    pub file: File,
    pub offset: u64,
    pub to_read: u64,
}

/// Spawns a single blocking reader for `opened` and returns its bounded gRPC
/// response stream. Dropping the receiver stops the reader on its next send.
pub fn spawn_read_stream(
    opened: OpenedRead,
    map_error: fn(FileError) -> Status,
) -> ReceiverStream<Result<v1::ReadResponse, Status>> {
    if opened.to_read == 0 {
        let (_tx, rx) = mpsc::channel(1);
        return ReceiverStream::new(rx);
    }

    let (tx, rx) = mpsc::channel(READ_STREAM_CHANNEL_CAPACITY);
    tokio::task::spawn_blocking(move || {
        stream_opened_read(opened, tx, map_error);
    });
    ReceiverStream::new(rx)
}

fn stream_opened_read(
    mut opened: OpenedRead,
    tx: mpsc::Sender<Result<v1::ReadResponse, Status>>,
    map_error: fn(FileError) -> Status,
) {
    let mut offset = opened.offset;
    let mut remaining = opened.to_read;
    let mut first = true;

    #[cfg(not(unix))]
    if let Err(err) = opened.file.seek(SeekFrom::Start(offset)) {
        let _ = tx.blocking_send(Err(map_error(FileError::Io(err))));
        return;
    }

    while remaining > 0 {
        let cap = if first {
            READ_STREAM_FIRST_CHUNK_BYTES
        } else {
            READ_STREAM_CHUNK_BYTES
        };
        let target_len = usize::try_from(remaining).unwrap_or(usize::MAX).min(cap);
        first = false;

        let mut buf = vec![0_u8; target_len];
        match read_chunk(&mut opened.file, offset, &mut buf) {
            Ok(0) => break,
            Ok(filled) => {
                buf.truncate(filled);
                let Ok(filled_u64) = u64::try_from(filled) else {
                    let _ = tx.blocking_send(Err(map_error(FileError::InvalidLength)));
                    return;
                };
                let Some(next_offset) = offset.checked_add(filled_u64) else {
                    let _ = tx.blocking_send(Err(map_error(FileError::InvalidOffset)));
                    return;
                };
                offset = next_offset;
                remaining = remaining.saturating_sub(filled_u64);
                if tx
                    .blocking_send(Ok(v1::ReadResponse { data: buf }))
                    .is_err()
                {
                    // Receiver cancelled or dropped the stream.
                    return;
                }
            }
            Err(err) => {
                // Best-effort error delivery; receiver may already have disconnected.
                let _ = tx.blocking_send(Err(map_error(FileError::Io(err))));
                return;
            }
        }
    }
}

#[cfg(unix)]
fn read_chunk(file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0_usize;
    while filled < buf.len() {
        let read_offset = offset
            .checked_add(
                u64::try_from(filled).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow")
                })?,
            )
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        match file.read_at(&mut buf[filled..], read_offset) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

#[cfg(not(unix))]
fn read_chunk(file: &mut File, _offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0_usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tokio_stream::StreamExt as _;

    use super::*;
    use crate::config::Config;
    use crate::files::{FileError, open_for_read};

    fn test_config(root: PathBuf) -> Config {
        Config {
            interception: None,
            listen_addr: "127.0.0.1:0".into(),
            workspace_root: root.clone(),
            home_root: root,
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: crate::DaemonAuthToken::new("daemon-read-stream-test-token").unwrap(),
            process_execution: crate::execution::ProcessExecution::Native,
            credential_bridge: None,
            managed_credential_clients: Default::default(),
            host: None,
            launch_projection: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        }
    }

    #[tokio::test]
    async fn open_for_read_and_stream_enforce_bounds_and_chunk_sizes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = test_config(dir.path().to_path_buf());
        let file_path = dir.path().join("payload.bin");
        let payload: Vec<u8> = (0..(READ_STREAM_FIRST_CHUNK_BYTES + READ_STREAM_CHUNK_BYTES + 77))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&file_path, &payload).expect("write payload");
        let path_str = file_path.to_string_lossy().into_owned();

        // Negative offset / length are rejected.
        assert!(matches!(
            open_for_read(&cfg, &path_str, -1, 10),
            Err(FileError::InvalidOffset)
        ));
        assert!(matches!(
            open_for_read(&cfg, &path_str, 0, -1),
            Err(FileError::InvalidLength)
        ));

        // Offset past EOF yields an empty stream.
        let past_eof = open_for_read(
            &cfg,
            &path_str,
            i64::try_from(payload.len() + 10).unwrap(),
            0,
        )
        .expect("open past eof");
        assert_eq!(past_eof.to_read, 0);
        let mut empty_stream = spawn_read_stream(past_eof, |e| Status::internal(e.to_string()));
        assert!(empty_stream.next().await.is_none());

        // Full streaming read produces 256 KiB first chunk, 1 MiB steady-state, and tail.
        let opened = open_for_read(&cfg, &path_str, 0, 0).expect("open full");
        assert_eq!(opened.to_read, u64::try_from(payload.len()).unwrap());
        let mut stream = spawn_read_stream(opened, |e| Status::internal(e.to_string()));
        let mut received = Vec::with_capacity(payload.len());
        let mut sizes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let data = chunk.expect("stream chunk").data;
            assert!(!data.is_empty());
            assert!(data.len() <= READ_STREAM_CHUNK_BYTES);
            sizes.push(data.len());
            received.extend_from_slice(&data);
        }
        assert_eq!(
            sizes,
            vec![READ_STREAM_FIRST_CHUNK_BYTES, READ_STREAM_CHUNK_BYTES, 77]
        );
        assert_eq!(received, payload);

        // Slice read from non-zero offset with explicit length bound.
        let slice_open = open_for_read(&cfg, &path_str, 1234, 4096).expect("open slice");
        let mut slice_stream = spawn_read_stream(slice_open, |e| Status::internal(e.to_string()));
        let mut slice_bytes = Vec::new();
        while let Some(chunk) = slice_stream.next().await {
            slice_bytes.extend_from_slice(&chunk.expect("slice chunk").data);
        }
        assert_eq!(slice_bytes, payload[1234..1234 + 4096]);
    }

    #[test]
    fn open_for_read_enforces_path_confinement_and_rejects_symlinks_and_dirs() {
        let workspace = tempfile::tempdir().expect("workspace tempdir");
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"top-secret").expect("write outside secret");

        let cfg = test_config(workspace.path().to_path_buf());

        // Direct outside path is denied.
        assert!(matches!(
            open_for_read(&cfg, &secret.to_string_lossy(), 0, 0),
            Err(FileError::PathOutsideWorkspace)
        ));

        // Directory is rejected as non-regular / directory.
        let subdir = workspace.path().join("subdir");
        std::fs::create_dir(&subdir).expect("create subdir");
        assert!(matches!(
            open_for_read(&cfg, &subdir.to_string_lossy(), 0, 0),
            Err(FileError::NotRegularFile | FileError::IsDirectory)
        ));

        // Symlink escaping workspace is rejected.
        #[cfg(unix)]
        {
            let escape_link = workspace.path().join("escape-link");
            std::os::unix::fs::symlink(&secret, &escape_link).expect("create escape symlink");
            assert!(matches!(
                open_for_read(&cfg, &escape_link.to_string_lossy(), 0, 0),
                Err(FileError::TraversalDenied)
            ));
        }
    }
}
