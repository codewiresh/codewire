//! High-level file operations on a [`Sandbox`](crate::Sandbox).

use crate::sandbox::commands::{CommandRunOptions, SandboxCommands};
use crate::sandbox::error::SandboxError;
use crate::{EnvironmentHandle, FileEntry, ListFilesRequest, UploadFileResponse};

const WRITE_MANY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Options for [`SandboxFiles::remove`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRemoveOptions {
    /// Remove directories recursively (`rm -rf -- <path>`). Defaults to `true`.
    pub recursive: bool,
}

impl Default for FileRemoveOptions {
    fn default() -> Self {
        Self { recursive: true }
    }
}

/// High-level file operations on a [`Sandbox`](crate::Sandbox).
#[derive(Clone)]
pub struct SandboxFiles {
    pub(crate) handle: EnvironmentHandle,
    pub(crate) commands: SandboxCommands,
}

impl SandboxFiles {
    /// Read a file as UTF-8 text.
    pub async fn read(&self, path: impl AsRef<str>) -> Result<String, SandboxError> {
        let bytes = self.read_bytes(path).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Read a file as raw bytes.
    pub async fn read_bytes(&self, path: impl AsRef<str>) -> Result<Vec<u8>, SandboxError> {
        let validated = validate_non_empty_path(path.as_ref(), "path")?;
        Ok(self.handle.download(validated).await?)
    }

    /// Write bytes or UTF-8 text to `path`, creating missing parent
    /// directories. Payloads up to 16 MiB use atomic `WriteFiles`; larger
    /// payloads stream through `UploadFile`.
    pub async fn write(
        &self,
        path: impl AsRef<str>,
        data: impl AsRef<[u8]>,
    ) -> Result<(), SandboxError> {
        let validated = validate_non_empty_path(path.as_ref(), "path")?;
        let bytes = data.as_ref();
        if bytes.len() <= WRITE_MANY_LIMIT_BYTES {
            self.handle
                .write_files([(validated.to_owned(), bytes.to_vec())])
                .await?;
            return Ok(());
        }
        self.handle.upload(validated, bytes.to_vec()).await?;
        Ok(())
    }

    /// Write multiple files atomically in one `WriteFiles` request.
    pub async fn write_many<P, C>(
        &self,
        files: impl IntoIterator<Item = (P, C)>,
    ) -> Result<Vec<UploadFileResponse>, SandboxError>
    where
        P: Into<String>,
        C: Into<Vec<u8>>,
    {
        let mut pairs = Vec::new();
        for (path, content) in files {
            let path = path.into();
            validate_non_empty_path(&path, "path")?;
            pairs.push((path, content.into()));
        }
        Ok(self.handle.write_files(pairs).await?)
    }

    /// List all entries in a directory (defaults to the workspace root when
    /// `dir_path` is `None`).
    pub async fn list(&self, dir_path: Option<&str>) -> Result<Vec<FileEntry>, SandboxError> {
        let mut page_token = String::new();
        let mut entries = Vec::new();
        loop {
            let response = self
                .handle
                .list_files(ListFilesRequest {
                    path: dir_path.unwrap_or_default().to_owned(),
                    page_token,
                    ..Default::default()
                })
                .await?;
            entries.extend(response.entries);
            if response.next_page_token.is_empty() {
                return Ok(entries);
            }
            page_token = response.next_page_token;
        }
    }

    /// Inspect metadata for a single path without following a final symlink.
    pub async fn stat(&self, path: impl AsRef<str>) -> Result<FileEntry, SandboxError> {
        let validated = validate_non_empty_path(path.as_ref(), "path")?;
        Ok(self.handle.stat_file(validated).await?)
    }

    /// Return `true` when `path` exists and `false` only on `FILE_NOT_FOUND`.
    pub async fn exists(&self, path: impl AsRef<str>) -> Result<bool, SandboxError> {
        let validated = validate_non_empty_path(path.as_ref(), "path")?;
        Ok(self.handle.file_exists(validated).await?)
    }

    /// Remove a file or directory. Defaults to recursive removal
    /// (`rm -rf -- <path>`).
    pub async fn remove(
        &self,
        path: impl AsRef<str>,
        opts: FileRemoveOptions,
    ) -> Result<(), SandboxError> {
        let validated = validate_non_empty_path(path.as_ref(), "path")?;
        let flag = if opts.recursive { "-rf" } else { "-f" };
        self.commands
            .run(
                ["rm", flag, "--", validated],
                CommandRunOptions::new().check(true),
            )
            .await?;
        Ok(())
    }

    /// Rename or move a file or directory (`mv -- <old_path> <new_path>`).
    pub async fn rename(
        &self,
        old_path: impl AsRef<str>,
        new_path: impl AsRef<str>,
    ) -> Result<(), SandboxError> {
        let src = validate_non_empty_path(old_path.as_ref(), "old_path")?;
        let dst = validate_non_empty_path(new_path.as_ref(), "new_path")?;
        self.commands
            .run(["mv", "--", src, dst], CommandRunOptions::new().check(true))
            .await?;
        Ok(())
    }

    /// Create a directory and any missing parent directories
    /// (`mkdir -p -- <path>`).
    pub async fn make_dir(&self, path: impl AsRef<str>) -> Result<(), SandboxError> {
        let validated = validate_non_empty_path(path.as_ref(), "path")?;
        self.commands
            .run(
                ["mkdir", "-p", "--", validated],
                CommandRunOptions::new().check(true),
            )
            .await?;
        Ok(())
    }
}

fn validate_non_empty_path<'a>(path: &'a str, field: &str) -> Result<&'a str, SandboxError> {
    if path.trim().is_empty() {
        return Err(SandboxError::invalid_argument(format!(
            "{field} must be a non-empty string"
        )));
    }
    Ok(path)
}
