//! Recursive directory copy and non-recursive directory refusal for `cw cp`
//! (`docs/journeys/cloud-sandbox.md`, `sandbox-cp-directory`, #5481).

use std::collections::VecDeque;
use std::future::Future;
use std::path::Path;

use anyhow::{Context as _, bail};
use codewire_proto::codewire::v1::FileEntry;

const POSIX_FILE_TYPE_MASK: u32 = 0o170000;
const POSIX_REGULAR_FILE: u32 = 0o100000;
const POSIX_SYMLINK: u32 = 0o120000;

/// Outcome of probing a remote path with `StatFile`.
pub(crate) enum RemoteStat {
    Found(FileEntry),
    /// The remote path does not exist. Carries the original service error so
    /// downloads keep its code and trace ID while uploads can treat it as a
    /// fresh destination.
    NotFound(anyhow::Error),
    /// An older server without `StatFile`; callers fall back to single-file
    /// transfer.
    Unsupported,
}

/// Summary of a completed `cw cp` transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopySummary {
    File { bytes: u64 },
    Directory { files: u64, bytes: u64 },
}

/// Placement-neutral remote filesystem operations used by `cw cp`.
pub(crate) trait RemoteFs {
    fn stat(&self, remote_path: &str) -> impl Future<Output = anyhow::Result<RemoteStat>>;
    fn list(&self, remote_path: &str) -> impl Future<Output = anyhow::Result<Vec<FileEntry>>>;
    fn mkdir(&self, remote_path: &str) -> impl Future<Output = anyhow::Result<()>>;
    fn upload_file(
        &self,
        local_path: &Path,
        remote_path: &str,
    ) -> impl Future<Output = anyhow::Result<u64>>;
    fn download_file(
        &self,
        remote_path: &str,
        local_path: &Path,
    ) -> impl Future<Output = anyhow::Result<u64>>;
}

/// Copies a local file or (with `recursive`) a local directory tree to
/// `remote_dst` on `remote`.
pub(crate) async fn copy_upload<R: RemoteFs>(
    remote: &R,
    local_src: &Path,
    env_label: &str,
    remote_dst: &str,
    recursive: bool,
) -> anyhow::Result<CopySummary> {
    let metadata = tokio::fs::metadata(local_src)
        .await
        .context("open local file")?;
    if !metadata.is_dir() {
        let bytes = remote.upload_file(local_src, remote_dst).await?;
        return Ok(CopySummary::File { bytes });
    }
    if !recursive {
        bail!(
            "upload: local path {} is a directory; pass `-r` to copy directories",
            local_src.display()
        );
    }
    if let RemoteStat::Found(entry) = remote.stat(remote_dst).await?
        && !entry.is_dir
    {
        bail!("upload: remote destination {env_label}:{remote_dst} exists and is not a directory");
    }
    upload_directory_tree(remote, local_src, remote_dst).await
}

async fn upload_directory_tree<R: RemoteFs>(
    remote: &R,
    local_root: &Path,
    remote_root: &str,
) -> anyhow::Result<CopySummary> {
    let mut queue = VecDeque::from([(local_root.to_path_buf(), remote_root.to_owned())]);
    let mut files = 0_u64;
    let mut bytes = 0_u64;

    while let Some((local_dir, remote_dir)) = queue.pop_front() {
        remote
            .mkdir(&remote_dir)
            .await
            .with_context(|| format!("create remote directory {remote_dir}"))?;

        let mut dir_entries = Vec::new();
        let mut reader = tokio::fs::read_dir(&local_dir)
            .await
            .with_context(|| format!("read local directory {}", local_dir.display()))?;
        while let Some(entry) = reader
            .next_entry()
            .await
            .with_context(|| format!("read local directory {}", local_dir.display()))?
        {
            dir_entries.push(entry);
        }
        dir_entries.sort_by_key(tokio::fs::DirEntry::file_name);

        for entry in dir_entries {
            let local_path = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                eprintln!("cw cp: skipping non-UTF-8 entry {}", local_path.display());
                continue;
            };
            let metadata = tokio::fs::symlink_metadata(&local_path)
                .await
                .with_context(|| format!("inspect local entry {}", local_path.display()))?;
            let file_type = metadata.file_type();
            let child_remote = join_remote_path(&remote_dir, name_str);

            if file_type.is_dir() {
                queue.push_back((local_path, child_remote));
            } else if file_type.is_file() {
                let uploaded = remote.upload_file(&local_path, &child_remote).await?;
                files += 1;
                bytes += uploaded;
            } else {
                eprintln!("cw cp: skipping non-regular entry {}", local_path.display());
            }
        }
    }

    Ok(CopySummary::Directory { files, bytes })
}

/// Copies a remote file or (with `recursive`) a remote directory tree to
/// `local_dst`.
pub(crate) async fn copy_download<R: RemoteFs>(
    remote: &R,
    env_label: &str,
    remote_src: &str,
    local_dst: &Path,
    recursive: bool,
) -> anyhow::Result<CopySummary> {
    if !recursive {
        return match remote.download_file(remote_src, local_dst).await {
            Ok(bytes) => Ok(CopySummary::File { bytes }),
            Err(error) if is_directory_error(&error) => bail!(
                "download: remote path {env_label}:{remote_src} is a directory; pass `-r` to copy directories"
            ),
            Err(error) if is_invalid_argument_error(&error) => {
                // Backward compatibility with servers predating `IS_DIRECTORY`:
                // probe only on an `InvalidArgument` error so regular downloads
                // never pay an upfront `StatFile` round trip.
                if let Ok(RemoteStat::Found(entry)) = remote.stat(remote_src).await
                    && entry.is_dir
                {
                    bail!(
                        "download: remote path {env_label}:{remote_src} is a directory; pass `-r` to copy directories"
                    );
                }
                Err(error)
            }
            Err(error) => Err(error),
        };
    }

    match remote.stat(remote_src).await? {
        RemoteStat::NotFound(error) => Err(error),
        RemoteStat::Found(entry) if entry.is_dir => {
            if let Ok(metadata) = tokio::fs::metadata(local_dst).await
                && !metadata.is_dir()
            {
                bail!(
                    "download: local destination {} exists and is not a directory",
                    local_dst.display()
                );
            }
            download_directory_tree(remote, env_label, remote_src, local_dst).await
        }
        RemoteStat::Found(_) | RemoteStat::Unsupported => {
            let bytes = remote.download_file(remote_src, local_dst).await?;
            Ok(CopySummary::File { bytes })
        }
    }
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

fn is_invalid_argument_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if let Some(err) = cause.downcast_ref::<codewire_client::ClientError>() {
            return err.code() == codewire_client::ErrorCode::InvalidArgument;
        }
        if let Some(err) = cause.downcast_ref::<connectrpc::ConnectError>() {
            return err.code == codewire_client::ErrorCode::InvalidArgument;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(codewire_local_vmm::public_client::NativePublicClientError::Rpc(err)) =
            cause.downcast_ref::<codewire_local_vmm::public_client::NativePublicClientError>()
        {
            return err.code == codewire_client::ErrorCode::InvalidArgument;
        }
        false
    })
}

async fn download_directory_tree<R: RemoteFs>(
    remote: &R,
    env_label: &str,
    remote_root: &str,
    local_root: &Path,
) -> anyhow::Result<CopySummary> {
    let mut queue = VecDeque::from([(remote_root.to_owned(), local_root.to_path_buf())]);
    let mut files = 0_u64;
    let mut bytes = 0_u64;

    while let Some((remote_dir, local_dir)) = queue.pop_front() {
        tokio::fs::create_dir_all(&local_dir)
            .await
            .with_context(|| format!("create local directory {}", local_dir.display()))?;

        let mut entries = remote
            .list(&remote_dir)
            .await
            .with_context(|| format!("list remote directory {env_label}:{remote_dir}"))?;
        entries.sort_by(|left, right| left.name.cmp(&right.name));

        for entry in entries {
            validate_remote_entry_name(&entry.name)?;
            let child_remote = join_remote_path(&remote_dir, &entry.name);
            let child_local = local_dir.join(&entry.name);

            if is_symlink_entry(&entry) {
                eprintln!("cw cp: skipping non-regular entry {env_label}:{child_remote}");
            } else if entry.is_dir {
                ensure_not_local_symlink(&child_local).await?;
                queue.push_back((child_remote, child_local));
            } else if is_regular_entry(&entry) {
                ensure_not_local_symlink(&child_local).await?;
                let written = remote.download_file(&child_remote, &child_local).await?;
                files += 1;
                bytes += written;
            } else {
                eprintln!("cw cp: skipping non-regular entry {env_label}:{child_remote}");
            }
        }
    }

    Ok(CopySummary::Directory { files, bytes })
}

fn join_remote_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", base.trim_end_matches('/'))
    }
}

fn validate_remote_entry_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        bail!("invalid remote directory entry name {name:?}");
    }
    Ok(())
}

async fn ensure_not_local_symlink(path: &Path) -> anyhow::Result<()> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "download: refusing to traverse or overwrite local symlink {}",
                path.display()
            );
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("inspect local path {}", path.display())),
    }
}

fn is_symlink_entry(entry: &FileEntry) -> bool {
    entry.mode & POSIX_FILE_TYPE_MASK == POSIX_SYMLINK
}

fn is_regular_entry(entry: &FileEntry) -> bool {
    if entry.is_dir {
        return false;
    }
    let file_type = entry.mode & POSIX_FILE_TYPE_MASK;
    file_type == 0 || file_type == POSIX_REGULAR_FILE
}

#[cfg(test)]
#[path = "directory_tests.rs"]
mod tests;
