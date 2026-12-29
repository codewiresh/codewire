//! Direct sandbox-to-sandbox file copy with live progress and dual-end SHA-256
//! verification (`cw cp <src-env>:<path> <dst-env>:<path>`, #9013).
//!
//! Payload bytes move directly between the source and destination sandboxes
//! without transiting the CLI host. The CLI consumes progress frames on stderr
//! via [`crate::output::StatusLine`] and prints the verified source and
//! destination SHA-256 digests on stdout.

use std::collections::VecDeque;
use std::future::Future;
use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use codewire_proto::codewire::v1::{
    CopyFilePhase, CopyFileResponse, FileEntry, copy_file_response,
};
use futures::{Stream, StreamExt as _};

use crate::commands::environment::transfer::directory::{RemoteFs, RemoteStat};
use crate::output::{Capabilities, OutputMode, StatusLine};

const POSIX_FILE_TYPE_MASK: u32 = 0o170000;
const POSIX_REGULAR_FILE: u32 = 0o100000;
const POSIX_SYMLINK: u32 = 0o120000;

/// Verified outcome of a single direct sandbox-to-sandbox file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectCopyResult {
    pub(crate) source_path: String,
    pub(crate) dest_path: String,
    pub(crate) bytes_transferred: u64,
    pub(crate) source_sha256: String,
    pub(crate) dest_sha256: String,
}

/// Summary of a completed direct sandbox-to-sandbox copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DirectCopySummary {
    File(DirectCopyResult),
    Directory {
        files: u64,
        bytes: u64,
        results: Vec<DirectCopyResult>,
    },
}

/// Consumes a `FileService.CopyFile` server stream, rendering live progress on
/// `progress_out` and verifying that both endpoints returned matching SHA-256
/// digests.
pub(crate) async fn consume_copy_stream<E, W>(
    src_label: &str,
    dst_label: &str,
    responses: impl Stream<Item = Result<CopyFileResponse, E>>,
    progress_out: W,
    caps: &Capabilities,
) -> anyhow::Result<DirectCopyResult>
where
    E: Into<anyhow::Error>,
    W: Write,
{
    let mut responses = std::pin::pin!(responses);
    let mut status = StatusLine::new(progress_out, caps);
    let _ = status.begin(&format!("Copying {src_label} -> {dst_label}"));
    let started = Instant::now();
    let mut verifying = false;

    loop {
        let next = tokio::select! {
            item = responses.next() => item,
            _ = tokio::signal::ctrl_c() => {
                let _ = status.fail("Transfer interrupted");
                bail!("interrupted; destination {dst_label} is unchanged");
            }
        };
        let Some(frame) = next else {
            let _ = status.fail("Transfer ended before completion");
            bail!("the server ended the transfer before confirming completion");
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(error) => {
                let _ = status.fail("Transfer failed");
                return Err(error.into());
            }
        };
        match frame.payload {
            Some(copy_file_response::Payload::Progress(progress)) => {
                let transferred = u64::try_from(progress.bytes_transferred).unwrap_or(0);
                let total = u64::try_from(progress.total_bytes).unwrap_or(0);
                if progress.phase.as_known() == Some(CopyFilePhase::COPY_FILE_PHASE_VERIFYING) {
                    if !verifying {
                        verifying = true;
                        let _ = status.done(&format!(
                            "Transferred {} ({})",
                            format_bytes(total),
                            format_rate(total, started.elapsed()),
                        ));
                        let _ = status.begin("Verifying SHA-256 on both endpoints");
                    }
                } else {
                    let detail = format_progress_detail(transferred, total, started.elapsed());
                    let _ = status.detail(Some(&detail));
                }
            }
            Some(copy_file_response::Payload::Completed(completed)) => {
                if completed.source_sha256.is_empty() || completed.dest_sha256.is_empty() {
                    let _ = status.fail("Missing SHA-256 verification digest");
                    bail!("the server did not return SHA-256 digests for both endpoints");
                }
                if completed.source_sha256 != completed.dest_sha256 {
                    let _ = status.fail("SHA-256 verification mismatch");
                    bail!(
                        "SHA-256 mismatch between source ({}) and destination ({})",
                        completed.source_sha256,
                        completed.dest_sha256,
                    );
                }
                let bytes = u64::try_from(completed.bytes_transferred).unwrap_or(0);
                let _ = status.done(&format!("Verified {} · SHA-256 match", format_bytes(bytes),));
                return Ok(DirectCopyResult {
                    source_path: completed.source_path,
                    dest_path: completed.dest_path,
                    bytes_transferred: bytes,
                    source_sha256: completed.source_sha256,
                    dest_sha256: completed.dest_sha256,
                });
            }
            None => {
                let _ = status.fail("Unexpected transfer frame");
                bail!("the server sent an unexpected copy frame");
            }
        }
    }
}

/// Copies a single file or (with `recursive`) a directory tree directly
/// between `src_fs` and `dst_fs`, invoking `copy_one` for each regular file.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn copy_direct<S, D, F, Fut>(
    src_fs: &S,
    dst_fs: &D,
    src_env: &str,
    src_path: &str,
    dst_env: &str,
    dst_path: &str,
    recursive: bool,
    mut copy_one: F,
) -> anyhow::Result<DirectCopySummary>
where
    S: RemoteFs,
    D: RemoteFs,
    F: FnMut(String, String) -> Fut,
    Fut: Future<Output = anyhow::Result<DirectCopyResult>>,
{
    if !recursive {
        let effective_dst = resolve_single_file_dest(dst_fs, src_path, dst_path).await?;
        match copy_one(src_path.to_owned(), effective_dst).await {
            Ok(result) => return Ok(DirectCopySummary::File(result)),
            Err(error) if is_directory_error(&error) => bail!(
                "copy: remote path {src_env}:{src_path} is a directory; pass `-r` to copy directories"
            ),
            Err(error) => return Err(error),
        }
    }

    match src_fs.stat(src_path).await? {
        RemoteStat::Found(entry) if entry.is_dir => {
            if let RemoteStat::Found(dst_entry) = dst_fs.stat(dst_path).await?
                && !dst_entry.is_dir
            {
                bail!("copy: destination {dst_env}:{dst_path} exists and is not a directory");
            }
            copy_direct_tree(src_fs, dst_fs, src_path, dst_path, &mut copy_one).await
        }
        RemoteStat::Found(_) | RemoteStat::Unsupported => {
            let effective_dst = resolve_single_file_dest(dst_fs, src_path, dst_path).await?;
            let result = copy_one(src_path.to_owned(), effective_dst).await?;
            Ok(DirectCopySummary::File(result))
        }
        RemoteStat::NotFound(error) => Err(error),
    }
}

async fn resolve_single_file_dest<D: RemoteFs>(
    dst_fs: &D,
    src_path: &str,
    dst_path: &str,
) -> anyhow::Result<String> {
    let treat_as_dir = if dst_path.ends_with('/') {
        true
    } else {
        matches!(dst_fs.stat(dst_path).await, Ok(RemoteStat::Found(entry)) if entry.is_dir)
    };
    if !treat_as_dir {
        return Ok(dst_path.to_owned());
    }
    let basename = src_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .with_context(|| format!("source path {src_path} names no file"))?;
    Ok(join_remote_path(dst_path, basename))
}

async fn copy_direct_tree<S, D, F, Fut>(
    src_fs: &S,
    dst_fs: &D,
    src_root: &str,
    dst_root: &str,
    copy_one: &mut F,
) -> anyhow::Result<DirectCopySummary>
where
    S: RemoteFs,
    D: RemoteFs,
    F: FnMut(String, String) -> Fut,
    Fut: Future<Output = anyhow::Result<DirectCopyResult>>,
{
    let mut queue = VecDeque::from([(src_root.to_owned(), dst_root.to_owned())]);
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut results = Vec::new();

    while let Some((src_dir, dst_dir)) = queue.pop_front() {
        dst_fs
            .mkdir(&dst_dir)
            .await
            .with_context(|| format!("create destination directory {dst_dir}"))?;

        let mut entries = src_fs
            .list(&src_dir)
            .await
            .with_context(|| format!("list source directory {src_dir}"))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        for entry in entries {
            if entry.name.is_empty()
                || entry.name == "."
                || entry.name == ".."
                || entry.name.contains('/')
            {
                continue;
            }
            let child_src = join_remote_path(&src_dir, &entry.name);
            let child_dst = join_remote_path(&dst_dir, &entry.name);
            if entry.is_dir && !is_symlink(&entry) {
                queue.push_back((child_src, child_dst));
            } else if is_regular_file(&entry) {
                let result = copy_one(child_src, child_dst).await?;
                files += 1;
                bytes += result.bytes_transferred;
                results.push(result);
            } else {
                eprintln!("cw cp: skipping non-regular entry {child_src}");
            }
        }
    }

    Ok(DirectCopySummary::Directory {
        files,
        bytes,
        results,
    })
}

pub(crate) fn format_direct_copy_text(
    src_env: &str,
    dst_env: &str,
    result: &DirectCopyResult,
) -> String {
    format!(
        "Copied {src_env}:{} -> {dst_env}:{} ({} bytes)\n  source sha256: {}\n  dest   sha256: {}\n",
        result.source_path,
        result.dest_path,
        result.bytes_transferred,
        result.source_sha256,
        result.dest_sha256,
    )
}

pub(crate) fn format_direct_copy_dir_text(
    src_env: &str,
    src_path: &str,
    dst_env: &str,
    dst_path: &str,
    files: u64,
    bytes: u64,
    results: &[DirectCopyResult],
) -> String {
    let noun = if files == 1 { "file" } else { "files" };
    let mut out = format!(
        "Copied {src_env}:{src_path} -> {dst_env}:{dst_path} ({files} {noun}, {bytes} bytes)\n"
    );
    for result in results {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "  {} -> {}  source sha256: {}  dest sha256: {}",
            result.source_path, result.dest_path, result.source_sha256, result.dest_sha256
        );
    }
    out
}

pub(crate) fn stderr_capabilities() -> Capabilities {
    Capabilities::from_process(OutputMode::Text)
}

pub(crate) fn format_progress_detail(transferred: u64, total: u64, elapsed: Duration) -> String {
    if total == 0 {
        return "0 B".to_owned();
    }
    let pct = transferred.saturating_mul(100) / total;
    let rate = format_rate(transferred, elapsed);
    format!(
        "{} / {} ({pct}%) · {rate}",
        format_bytes(transferred),
        format_bytes(total),
    )
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_rate(bytes: u64, elapsed: Duration) -> String {
    let secs = elapsed.as_secs_f64();
    if secs < 0.05 || bytes == 0 {
        return "0 B/s".to_owned();
    }
    let per_sec = (bytes as f64 / secs) as u64;
    format!("{}/s", format_bytes(per_sec))
}

fn join_remote_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn is_symlink(entry: &FileEntry) -> bool {
    (entry.mode & POSIX_FILE_TYPE_MASK) == POSIX_SYMLINK
}

fn is_regular_file(entry: &FileEntry) -> bool {
    if entry.is_dir {
        return false;
    }
    let file_type = entry.mode & POSIX_FILE_TYPE_MASK;
    file_type == 0 || file_type == POSIX_REGULAR_FILE
}

fn is_directory_error(error: &anyhow::Error) -> bool {
    const IS_DIRECTORY_REASON: &str = "IS_DIRECTORY";
    error.chain().any(|cause| {
        if let Some(err) = cause.downcast_ref::<codewire_client::ClientError>() {
            return err.reason() == Some(IS_DIRECTORY_REASON);
        }
        if let Some(err) = cause.downcast_ref::<connectrpc::ConnectError>() {
            return codewire_client::ClientError::from(err.clone()).reason()
                == Some(IS_DIRECTORY_REASON);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(codewire_local_vmm::public_client::NativePublicClientError::Rpc(err)) =
            cause.downcast_ref::<codewire_local_vmm::public_client::NativePublicClientError>()
        {
            return codewire_client::ClientError::from(err.clone()).reason()
                == Some(IS_DIRECTORY_REASON);
        }
        false
    })
}

#[cfg(test)]
#[path = "direct_tests.rs"]
mod tests;
